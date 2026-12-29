package main

import (
	"context"
	"errors"
	"github.com/pion/dtls/v3"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type auditErrOnceListener struct {
	net.Listener
	calls atomic.Int32
}

func (l *auditErrOnceListener) Accept() (net.Conn, error) {
	if l.calls.Add(1) == 1 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}
func TestPublishedTCPTransientAcceptRecovers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &auditErrOnceListener{Listener: ln}
	c, err := newServer("accept-retry", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", freePort(t, false), freePort(t, false), echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewEngine(c)
	if err != nil {
		t.Fatal(err)
	}
	engine.tcp = wrapped
	engine.startTask(engine.tcpLoop)
	t.Cleanup(func() { engine.Close(); engine.Wait() })
	deadline := time.Now().Add(time.Second)
	for wrapped.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if wrapped.calls.Load() != 2 {
		t.Fatalf("expected a retry: %d calls", wrapped.calls.Load())
	}
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline = time.Now().Add(time.Second)
	for wrapped.calls.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if wrapped.calls.Load() != 3 {
		t.Fatalf("listener did not accept subsequent connection: %d calls", wrapped.calls.Load())
	}
	select {
	case e := <-engine.listenerErr:
		t.Fatalf("transient error was fatal: %v", e)
	default:
	}
}

func TestCarrierTCPTransientAcceptRecovers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := newServer("accept-retry", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", freePort(t, false), freePort(t, false), echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := makePair(c)
	if err != nil {
		t.Fatal(err)
	}
	client, err := parsePair(pair)
	if err != nil {
		t.Fatal(err)
	}
	client.Endpoints[0].Address = ln.Addr().String()
	wrapped := &auditErrOnceListener{Listener: ln}
	a := newTCPAcceptor(wrapped, nil, true, false, &c)
	defer a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s, err := dialTransport(ctx, client, client.Endpoints[0])
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	accepted, err := a.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	if wrapped.calls.Load() < 2 {
		t.Fatal("did not retry Accept")
	}
}

type auditFatalListener struct {
	net.Listener
	calls atomic.Int32
}

func (l *auditFatalListener) Accept() (net.Conn, error) {
	l.calls.Add(1)
	return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EBADF}
}

func TestListenerPermanentFailureSurfaces(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := newServer("accept-fatal", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", freePort(t, false), freePort(t, false), echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewEngine(c)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &auditFatalListener{Listener: ln}
	engine.tcp = wrapped
	engine.startTask(engine.tcpLoop)
	defer func() { engine.Close(); engine.Wait() }()
	select {
	case err := <-engine.listenerErr:
		if err == nil {
			t.Fatal("nil listener error")
		}
	case <-time.After(time.Second):
		t.Fatal("listener error not surfaced")
	}
	if wrapped.calls.Load() != 1 {
		t.Fatal("permanent failure was retried")
	}
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrapped2 := &auditFatalListener{Listener: ln2}
	acc := newTCPAcceptor(wrapped2, nil, true, false, &c)
	defer acc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = acc.Accept(ctx)
	var terminal listenerFailure
	if !errors.As(err, &terminal) || !errors.Is(err, syscall.EBADF) {
		t.Fatalf("expected original terminal error, got %v", err)
	}
	if wrapped2.calls.Load() != 1 {
		t.Fatal("permanent failure was retried")
	}
}

type auditConnOnceListener struct {
	net.Listener
	first net.Conn
	calls atomic.Int32
}

func (l *auditConnOnceListener) Accept() (net.Conn, error) {
	if l.calls.Add(1) == 1 {
		return l.first, nil
	}
	return l.Listener.Accept()
}
func TestDTLSHandshakeDoesNotBlockOtherPeers(t *testing.T) {
	token, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	c := Config{Token: token}
	// A genuine Pion server connection with no response from its loopback
	// peer simulates a stalled handshake without attacking a live service.
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cfg, err := dtlsConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	stalled, err := dtls.Server(raw, silent.LocalAddr(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := dtls.Listen("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &auditConnOnceListener{Listener: listener, first: stalled}
	a := newDTLSAcceptor(wrapped)
	defer a.Close()
	deadline := time.Now().Add(time.Second)
	for wrapped.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if wrapped.calls.Load() < 2 {
		t.Fatal("accept blocked behind first handshake")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s, err := dialDTLS(ctx, c, Endpoint{Address: listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := a.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	if err = s.SendDatagram([]byte("healthy")); err != nil {
		t.Fatal(err)
	}
	data, err := got.RecvDatagram(ctx)
	if err != nil || string(data) != "healthy" {
		t.Fatalf("datagram %q %v", data, err)
	}
}

func TestAuditParallelStartupAfterOneAuthFailure(t *testing.T) {
	control, published, target := freePort(t, false), freePort(t, false), echoTCP(t)
	s, e := newServer("audit-auth", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
	if e != nil {
		t.Fatal(e)
	}
	s.ListenHost = "127.0.0.1"
	s.MaxStreams = 512
	s.CapacityMode = "fixed"
	pair, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(pair)
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	c.MaxStreams = 512
	c.CapacityMode = "fixed"
	a, e := NewEngine(s)
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
	ep := s.Endpoints[0]
	acc, e := listenTransport(s, ep)
	if e != nil {
		t.Fatal(e)
	}
	a.acceptors = append(a.acceptors, acc)
	var count atomic.Int32
	a.startTask(func() {
		first, er := acc.Accept(a.ctx)
		if er != nil {
			return
		}
		count.Add(1)
		// Deterministically simulate a single failure in app-layer authentication
		// after real native transport encryption has already succeeded.
		st, er := first.Accept(a.ctx)
		if er == nil {
			st.Close()
		}
		first.Close()
		a.acceptLoop(ep, acc)
	})
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	waitOnline(t, a, b)
	if count.Load() != 1 {
		t.Fatal("one injected auth failure not observed")
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	t.Log("a transient post-encryption app auth failure recovered four lanes without legacy downgrade")
}

func TestHandshakeAdmissionAndCancellationBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var active, maxActive, total atomic.Int32
	a := newSessionAcceptor(ln, func(ctx context.Context, c net.Conn) (Session, error) {
		n := active.Add(1)
		defer active.Add(-1)
		total.Add(1)
		for old := maxActive.Load(); n > old; old = maxActive.Load() {
			if maxActive.CompareAndSwap(old, n) {
				break
			}
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	defer a.Close()
	var clients []net.Conn
	defer func() {
		for _, c := range clients {
			c.Close()
		}
	}()
	for i := 0; i < 64; i++ {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	deadline := time.Now().Add(time.Second)
	for active.Load() < 32 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if active.Load() != 32 || maxActive.Load() != 32 || total.Load() != 32 {
		t.Fatalf("expected 32 bounded pending handshake workers, active=%d max=%d total=%d", active.Load(), maxActive.Load(), total.Load())
	}
	a.Close()
	select {
	case _, ok := <-a.ready:
		if ok {
			t.Fatal("unexpected session")
		}
	case <-time.After(time.Second):
		t.Fatal("acceptor did not cancel pending handshakes")
	}
	if active.Load() != 0 {
		t.Fatal("handshake worker leak")
	}
}

func TestSmartCarrierListenerRebindPreservesFlows(t *testing.T) {
	a, b, p := makeEngines(t, "smart", "tcp", "reverse")
	var listener *recoveringAcceptor
	for i, ep := range a.c.Endpoints {
		if ep.Transport == "mekrov-tcp" {
			listener = a.acceptors[i].(*recoveringAcceptor)
			break
		}
	}
	if listener == nil {
		t.Fatal("missing native listener")
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	deadline := time.Now().Add(5 * time.Second)
	var web *link
	for time.Now().Before(deadline) {
		a.mu.Lock()
		web = a.links["wss"]
		a.mu.Unlock()
		if web != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if web == nil {
		t.Fatal("healthy alternate route missing")
	}
	a.mu.Lock()
	a.forced = "wss"
	a.mu.Unlock()
	webConns := openCapacity(t, p, 8)
	a.mu.Lock()
	a.forced = "mekrov-tcp"
	a.mu.Unlock()
	nativeConns := openCapacity(t, p, 8)
	listener.mu.Lock()
	old := listener.current
	listener.mu.Unlock()
	raw := old.(*sessionAcceptor)
	// Close the underlying socket unexpectedly, leaving the recovering wrapper
	// and authenticated sessions running.
	if err := raw.ln.Close(); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	rebound := false
	for time.Now().Before(deadline) {
		listener.mu.Lock()
		current := listener.current
		listener.mu.Unlock()
		if current != nil && current != old {
			rebound = true
			break
		}
		for i, c := range webConns {
			if err := capacityEcho(c, 200+i); err != nil {
				t.Fatal(err)
			}
		}
		for i, c := range nativeConns {
			if err := capacityEcho(c, 300+i); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !rebound {
		t.Fatal("failed listener not rebound")
	}
	for i, c := range webConns {
		if err := capacityEcho(c, 400+i); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range nativeConns {
		if err := capacityEcho(c, 500+i); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	a.mu.Lock()
	sameWeb := a.links["wss"] == web
	lane := a.tcpLanes[0]
	a.mu.Unlock()
	if !sameWeb || lane == nil {
		t.Fatal("healthy route/lane reset by listener recovery")
	}
	select {
	case err := <-a.listenerErr:
		t.Fatalf("unexpected whole-engine failure: %v", err)
	default:
	}
	// The newly bound listener must actually admit a new authenticated lane.
	lane.s.Close()
	deadline = time.Now().Add(5 * time.Second)
	reconnected := false
	for time.Now().Before(deadline) {
		a.mu.Lock()
		fresh := a.tcpLanes[0]
		a.mu.Unlock()
		if fresh != nil && fresh != lane {
			reconnected = true
			break
		}
		for i, c := range webConns {
			if err := capacityEcho(c, 600+i); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !reconnected {
		t.Fatal("new authenticated lane could not reconnect after rebind")
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	for i, c := range webConns {
		if err := capacityEcho(c, 700+i); err != nil {
			t.Fatal(err)
		}
	}
	transferTCP(t, p, 8)
}

func TestCarrierRebindRetryAndCancellation(t *testing.T) {
	var attempts atomic.Int32
	a := newRecoveringAcceptor(nil, func() (Acceptor, error) {
		attempts.Add(1)
		return nil, syscall.EADDRINUSE
	}, func(string) {})
	defer a.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := a.Accept(ctx); done <- err }()
	deadline := time.Now().Add(2 * time.Second)
	for attempts.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected two rebind retries, got %d", attempts.Load())
	}
	a.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("unexpected close error: %v", err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("rebind cancellation ignored")
	}
}

func TestPublishedUDPListenerPermanentFailureSurfaces(t *testing.T) {
	a, _, port := makeEngines(t, "mekrov-tcp", "udp", "reverse")
	transferUDP(t, port, 1)
	if err := a.udp.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-a.listenerErr:
		if err == nil {
			t.Fatal("nil UDP listener failure")
		}
	case <-time.After(time.Second):
		t.Fatal("closed UDP listener remained silently active")
	}
}
