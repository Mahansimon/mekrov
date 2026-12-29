package main

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type auditUDPTestSession struct {
	*failedProbeSession
	open      func(context.Context) (Stream, error)
	datagrams bool
	sent      chan []byte
	send      func([]byte) error
}

func (s *auditUDPTestSession) Open(c context.Context) (Stream, error) {
	if s.open == nil {
		return nil, errors.New("unused")
	}
	return s.open(c)
}
func (s *auditUDPTestSession) Datagrams() bool { return s.datagrams }
func (s *auditUDPTestSession) SendDatagram(b []byte) error {
	if s.send != nil {
		return s.send(b)
	}
	select {
	case s.sent <- append([]byte(nil), b...):
		return nil
	default:
		return errors.New("test queue full")
	}
}
func auditMakeUDPEngine(t *testing.T, links map[string]*link) (*Engine, *net.UDPConn) {
	t.Helper()
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := Config{Mode: "udp", CapacityMode: "fixed", MaxStreams: 64, Profile: "balanced"}
	e := &Engine{c: c, ctx: ctx, cancel: cancel, started: time.Now(), links: links, gate: newAdaptiveGate(c), udp: u, flows: map[string]*udpFlow{}, lookup: map[udpKey]*udpFlow{}, remote: map[udpKey]*remoteFlow{}}
	e.startTask(e.udpLoop)
	t.Cleanup(func() {
		e.Close()
		e.Wait()
		if n := e.gate.Snapshot().Used; n != 0 {
			t.Errorf("leaked %d slots", n)
		}
		if n := e.udpQueuedBytes.Load(); n != 0 {
			t.Errorf("leaked %d queued bytes", n)
		}
	})
	return e, u
}
func auditUDPSender(t *testing.T, u *net.UDPConn) *net.UDPConn {
	t.Helper()
	c, e := net.DialUDP("udp", nil, u.LocalAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestUDPStreamSlowFlowDoesNotBlockOtherSource(t *testing.T) {
	opened := make(chan net.Conn, 4)
	peerAck := make(chan struct{}, 4)
	var peers []net.Conn
	var mu sync.Mutex
	s := &auditUDPTestSession{failedProbeSession: &failedProbeSession{done: make(chan struct{})}}
	s.open = func(ctx context.Context) (Stream, error) {
		a, b := net.Pipe()
		mu.Lock()
		peers = append(peers, b)
		mu.Unlock()
		opened <- b
		go func() {
			var h [1]byte
			if _, err := io.ReadFull(b, h[:]); err == nil && h[0] == opUDP {
				_, _ = b.Write([]byte{1})
				peerAck <- struct{}{}
			}
		}()
		return a, nil
	}
	l := &link{s: s, ep: Endpoint{Transport: "mekrov-tcp"}, online: true, rtt: 10}
	e, listener := auditMakeUDPEngine(t, map[string]*link{"mekrov-tcp": l})
	t.Cleanup(func() {
		mu.Lock()
		for _, p := range peers {
			p.Close()
		}
		mu.Unlock()
	})
	one := auditUDPSender(t, listener)
	two := auditUDPSender(t, listener)
	_, _ = one.Write([]byte("first"))
	var stalled net.Conn
	select {
	case stalled = <-opened:
	case <-time.After(time.Second):
		t.Fatal("first flow did not open")
	}
	select {
	case <-peerAck:
	case <-time.After(time.Second):
		t.Fatal("first flow did not ACK")
	}
	_, _ = two.Write([]byte("independent"))
	select {
	case p := <-opened:
		defer p.Close()
		select {
		case <-peerAck:
		case <-time.After(time.Second):
			t.Fatal("independent flow not ACKed")
		}
		p.SetReadDeadline(time.Now().Add(time.Second))
		got, err := readPacket(p)
		if err != nil || string(got) != "independent" {
			t.Fatalf("independent UDP did not transfer: %q, %v", got, err)
		}
	case <-time.After(time.Second):
		t.Fatal("independent flow stalled")
	}
	for i := 0; i < 100; i++ {
		_, _ = one.Write(make([]byte, 1500))
	}
	deadline := time.Now().Add(time.Second)
	for e.drops.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if e.drops.Load() == 0 {
		t.Fatal("queue full did not drop packets")
	}
	if n := e.udpQueuedBytes.Load(); n > udpQueueByteLimit {
		t.Fatalf("queue bound violated: %d", n)
	}
	stalled.Close()
}
func TestUDPDatagramSlowSendDoesNotBlockOtherSource(t *testing.T) {
	entered := make(chan struct{})
	good := make(chan string, 1)
	s := &auditUDPTestSession{failedProbeSession: &failedProbeSession{done: make(chan struct{})}, datagrams: true}
	s.send = func(b []byte) error {
		_, _, payload, ok := datagram(b)
		if !ok {
			return errors.New("bad datagram")
		}
		if string(payload) == "stall" {
			close(entered)
			<-s.Done()
			return net.ErrClosed
		}
		select {
		case good <- string(payload):
		default:
		}
		return nil
	}
	l := &link{s: s, ep: Endpoint{Transport: "quic-datagram"}, online: true, rtt: 10}
	e, listener := auditMakeUDPEngine(t, map[string]*link{"quic-datagram": l})
	one := auditUDPSender(t, listener)
	two := auditUDPSender(t, listener)
	_, _ = one.Write([]byte("stall"))
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first send did not enter")
	}
	_, _ = two.Write([]byte("independent"))
	select {
	case p := <-good:
		if p != "independent" {
			t.Fatalf("unexpected payload %q", p)
		}
	case <-time.After(time.Second):
		t.Fatal("datagram send blocked other source")
	}
	// Quit while the stalled path is still blocked. Closing the carrier
	// must release the worker, pending bytes, and all slots, not deadlock.
	e.Close()
	finished := make(chan struct{})
	go func() { e.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not release stalled worker")
	}
}

func TestUDPStreamOpenCancellationAndCleanup(t *testing.T) {
	entered := make(chan struct{})
	s := &auditUDPTestSession{failedProbeSession: &failedProbeSession{done: make(chan struct{})}}
	s.open = func(ctx context.Context) (Stream, error) { close(entered); <-ctx.Done(); return nil, ctx.Err() }
	l := &link{s: s, ep: Endpoint{Transport: "mekrov-tcp"}, online: true, rtt: 10}
	e, listener := auditMakeUDPEngine(t, map[string]*link{"mekrov-tcp": l})
	c := auditUDPSender(t, listener)
	_, _ = c.Write([]byte("first"))
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first open did not enter")
	}
	for i := 0; i < 20; i++ {
		_, _ = c.Write(make([]byte, 1500))
	}
	e.Close()
	done := make(chan struct{})
	go func() { e.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("pending UDP open not cancelled")
	}
}

func TestUDPFlowPinsHealthyRouteAndRebindsOnFailure(t *testing.T) {
	s1 := &auditUDPTestSession{failedProbeSession: &failedProbeSession{done: make(chan struct{})}, datagrams: true, sent: make(chan []byte, 4)}
	s2 := &auditUDPTestSession{failedProbeSession: &failedProbeSession{done: make(chan struct{})}, datagrams: true, sent: make(chan []byte, 4)}
	l1 := &link{s: s1, ep: Endpoint{Transport: "quic-datagram"}, online: true, rtt: 10}
	l2 := &link{s: s2, ep: Endpoint{Transport: "dtls"}, online: true, rtt: 100}
	e, u := auditMakeUDPEngine(t, map[string]*link{"quic-datagram": l1, "dtls": l2})
	c := auditUDPSender(t, u)
	_, _ = c.Write([]byte("first"))
	var id1 uint64
	select {
	case pkt := <-s1.sent:
		_, id1, _, _ = datagram(pkt)
	case <-time.After(time.Second):
		t.Fatal("first route unused")
	}
	e.mu.Lock()
	e.forced = "dtls"
	e.mu.Unlock()
	_, _ = c.Write([]byte("second"))
	select {
	case pkt := <-s1.sent:
		_, id, _, _ := datagram(pkt)
		if id != id1 {
			t.Fatalf("healthy source changed ID %d to %d", id1, id)
		}
	case <-s2.sent:
		t.Fatal("existing flow moved to another healthy route")
	case <-time.After(time.Second):
		t.Fatal("healthy flow not forwarded")
	}
	c2 := auditUDPSender(t, u)
	_, _ = c2.Write([]byte("new-flow"))
	select {
	case <-s2.sent:
	case <-time.After(time.Second):
		t.Fatal("new source should use selected route")
	}
	s1.Close()
	_, _ = c.Write([]byte("after-failure"))
	var id2 uint64
	select {
	case pkt := <-s2.sent:
		_, id2, _, _ = datagram(pkt)
	case <-time.After(time.Second):
		t.Fatal("failed route not rebound")
	}
	e.flowMu.Lock()
	old := e.lookup[udpKey{l1, id1}]
	e.flowMu.Unlock()
	if id2 == id1 || old != nil {
		t.Fatal("stale failed route mapping")
	}

}

func auditSilentUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	u, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			if _, _, e := u.ReadFromUDP(b); e != nil {
				return
			}
		}
	}()
	return u
}
func TestUDPUnidirectionalActivityKeepsFlow(t *testing.T) {
	t.Run("datagram", func(t *testing.T) {
		t.Parallel()
		target := auditSilentUDP(t)
		ctx, cancel := context.WithCancel(context.Background())
		c := Config{Mode: "udp", TargetHost: "127.0.0.1", TargetPort: target.LocalAddr().(*net.UDPAddr).Port, CapacityMode: "fixed", MaxStreams: 64}
		e := &Engine{c: c, ctx: ctx, cancel: cancel, gate: newAdaptiveGate(c), remote: map[udpKey]*remoteFlow{}}
		s := &auditUDPTestSession{failedProbeSession: &failedProbeSession{done: make(chan struct{})}, datagrams: true, sent: make(chan []byte, 1)}
		l := &link{s: s}
		key := udpKey{l, 1}
		t.Cleanup(func() {
			cancel()
			e.flowMu.Lock()
			for _, f := range e.remote {
				f.c.Close()
			}
			e.flowMu.Unlock()
			e.Wait()
		})
		e.remoteDatagram(l, 1, []byte("one-way"))
		e.flowMu.Lock()
		initial := e.remote[key]
		e.flowMu.Unlock()
		if initial == nil {
			t.Fatal("flow missing")
		}
		start := time.Now()
		for time.Since(start) < 33*time.Second {
			time.Sleep(500 * time.Millisecond)
			e.remoteDatagram(l, 1, []byte("one-way"))
			e.flowMu.Lock()
			cur := e.remote[key]
			e.flowMu.Unlock()
			if cur != initial {
				t.Fatalf("active upload-only UDP flow changed destination socket after %.2fs", time.Since(start).Seconds())
			}
		}
	})
	t.Run("stream", func(t *testing.T) {
		t.Parallel()
		target := auditSilentUDP(t)
		u, err := net.DialUDP("udp", nil, target.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e := &Engine{ctx: ctx, cancel: cancel, started: time.Now()}
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		done := make(chan struct{})
		go func() { e.bridgeUDPStream(a, u, nil); close(done) }()
		start := time.Now()
		for time.Since(start) < 33*time.Second {
			b.SetDeadline(time.Now().Add(time.Second))
			if err := writePacket(b, []byte("one-way")); err != nil {
				t.Fatalf("one-way active UDP closed at %.2fs: %v", time.Since(start).Seconds(), err)
			}
			time.Sleep(500 * time.Millisecond)
		}
		select {
		case <-done:
			t.Fatal("active stream closed")
		default:
		}
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("stream did not cancel promptly")
		}
	})
}
