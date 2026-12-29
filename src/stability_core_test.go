package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

func TestTCPDelayedHalfCloseRegression(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		got, e := io.ReadAll(c)
		if e != nil || string(got) != "request" {
			return
		}
		// The actual rc4 regression was response truncation after exactly 15s.
		time.Sleep(17 * time.Second)
		_, _ = c.Write([]byte("delayed response"))
	}()
	s, e := newServer("lab", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", freePort(t, false), freePort(t, false), ln.Addr().(*net.TCPAddr).Port)
	if e != nil {
		t.Fatal(e)
	}
	s.ListenHost = "127.0.0.1"
	pair, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(pair)
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	a, e := NewEngine(s)
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { a.Close(); b.Close(); a.Wait(); b.Wait() }()
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	waitOnline(t, a, b)
	cn, e := net.Dial("tcp", addrFor("127.0.0.1", s.ServicePort))
	if e != nil {
		t.Fatal(e)
	}
	defer cn.Close()
	_ = cn.SetDeadline(time.Now().Add(25 * time.Second))
	if _, e = cn.Write([]byte("request")); e != nil {
		t.Fatal(e)
	}
	if e = cn.(*net.TCPConn).CloseWrite(); e != nil {
		t.Fatal(e)
	}
	data, e := io.ReadAll(cn)
	if e != nil || string(data) != "delayed response" {
		t.Fatalf("half-close response: %q, err=%v", data, e)
	}
}

func tcpPairForStability(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, e := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	dial, e := net.DialTCP("tcp", nil, l.Addr().(*net.TCPAddr))
	if e != nil {
		t.Fatal(e)
	}
	peer, e := l.AcceptTCP()
	if e != nil {
		dial.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { dial.Close(); peer.Close() })
	return dial, peer
}

func yamPairForStability(t *testing.T) (*yamux.Session, *yamux.Session) {
	t.Helper()
	a, b := net.Pipe()
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = false
	// A deliberately tiny original absolute timeout proves CloseWrite avoids it.
	cfg.StreamCloseTimeout = 50 * time.Millisecond
	y1, e := yamux.Client(a, cfg)
	if e != nil {
		t.Fatal(e)
	}
	y2, e := yamux.Server(b, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { y1.Close(); y2.Close() })
	return y1, y2
}

func awaitTest(t *testing.T, done <-chan struct{}, d time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatal("bridge did not finish")
	}
}

func TestTCPHalfCloseActivityAndIdleReset(t *testing.T) {
	for _, active := range []bool{true, false} {
		t.Run(map[bool]string{true: "sustained response", false: "idle reset"}[active], func(t *testing.T) {
			y1, y2 := yamPairForStability(t)
			s1, e := y1.OpenStream()
			if e != nil {
				t.Fatal(e)
			}
			s2, e := y2.AcceptStream()
			if e != nil {
				t.Fatal(e)
			}
			client, bridgeSide := tcpPairForStability(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			engine := &Engine{ctx: ctx, started: time.Now()}
			done := make(chan struct{})
			go func() { defer close(done); engine.bridgeWithIdle(bridgeSide, s1, true, nil, 250*time.Millisecond) }()
			defer awaitTest(t, done, 4*time.Second)
			if _, e := client.Write([]byte("req")); e != nil {
				t.Fatal(e)
			}
			if e := client.CloseWrite(); e != nil {
				t.Fatal(e)
			}
			request, e := io.ReadAll(s2)
			if e != nil || string(request) != "req" {
				t.Fatalf("request=%q err=%v", request, e)
			}
			if active {
				expected := bytes.Repeat([]byte("response"), 6)
				for i := 0; i < 6; i++ {
					time.Sleep(100 * time.Millisecond)
					if _, e := s2.Write([]byte("response")); e != nil {
						t.Fatal(e)
					}
				}
				if e := s2.CloseWrite(); e != nil {
					t.Fatal(e)
				}
				_ = client.SetReadDeadline(time.Now().Add(time.Second))
				result, e := io.ReadAll(client)
				if e != nil || !bytes.Equal(result, expected) {
					t.Fatalf("response=%q err=%v", result, e)
				}
			} else {
				// Never return FIN from the peer. The bridge must reset only this flow.
				awaitTest(t, done, 2*time.Second)
				// Reset queues a standard RST asynchronously; wait for its
				// arrival at the opposite mux before checking the remote API.
				until := time.Now().Add(time.Second)
				for time.Now().Before(until) && y2.NumStreams() != 0 {
					time.Sleep(time.Millisecond)
				}
				if y1.NumStreams() != 0 || y2.NumStreams() != 0 {
					t.Fatalf("stream leak %d/%d", y1.NumStreams(), y2.NumStreams())
				}
				_ = s2.SetDeadline(time.Now().Add(time.Second))
				_, e := s2.Write([]byte("late"))
				if e == nil {
					t.Fatal("idle stream still writable after remote RST")
				}
			}
			if _, e := y1.Ping(); e != nil {
				t.Fatalf("shared session unexpectedly broken: %v", e)
			}
		})
	}
}

func TestFairPacerPacesAndCancels(t *testing.T) {
	p := newFairPacer(2)
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 16; i++ {
		if e := p.wait(ctx, fairChunk); e != nil {
			t.Fatal(e)
		}
	}
	elapsed := time.Since(start)
	// With 64 KiB burst, 192KiB remaining at 250KB/s takes ~0.79s.
	if elapsed < 650*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("rate not paced: %s", elapsed)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if e := p.wait(canceled, fairChunk); !errors.Is(e, context.Canceled) {
		t.Fatalf("cancellation: %v", e)
	}
}
func TestFairPacerBackloggedFlows(t *testing.T) {
	p := newFairPacer(4)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	// Start multiple always-backlogged streams, each gets a bounded chunk/turn.
	progressed := make(chan int, 48)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 16; j++ {
				if p.wait(ctx, fairChunk) != nil {
					return
				}
				progressed <- id
			}
		}(i)
	}
	go func() { wg.Wait(); close(progressed) }()
	counts := [3]int{}
	total := 0
	for id := range progressed {
		counts[id]++
		total++
		// Once the small idle burst is exhausted, no bulk writer may
		// finish by monopolizing a long series of ready write turns.
		if total == 24 {
			for i, n := range counts {
				if n < 4 || n > 12 {
					t.Fatalf("backlogged flow %d was starved or monopolized: %v", i, counts)
				}
			}
		}
	}
	if counts != ([3]int{16, 16, 16}) {
		t.Fatalf("flow progress: %v", counts)
	}
}

// Simulated probe failures are not evidence of a failure if this very
// authenticated link is still receiving payload. Once proof is stale, close.
type failedProbeSession struct {
	done chan struct{}
	once sync.Once
}

func (f *failedProbeSession) Open(context.Context) (Stream, error) {
	return nil, errors.New("probe timeout")
}
func (f *failedProbeSession) Accept(context.Context) (Stream, error) {
	return nil, errors.New("unused")
}
func (f *failedProbeSession) Close() error              { f.once.Do(func() { close(f.done) }); return nil }
func (f *failedProbeSession) Done() <-chan struct{}     { return f.done }
func (f *failedProbeSession) SendDatagram([]byte) error { return errors.New("unused") }
func (f *failedProbeSession) RecvDatagram(context.Context) ([]byte, error) {
	return nil, errors.New("unused")
}
func (f *failedProbeSession) Datagrams() bool { return false }
func TestSmartRecoveryUsesRecentInboundEvidence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Offset the engine's monotonic clock to test stale proof without waiting
	// for the entire recent-traffic timeout.
	e := &Engine{ctx: ctx, started: time.Now().Add(-30 * time.Second), c: Config{HealthIntervalSec: 1, HealthTimeoutSec: 1}, errors: map[string]string{}, peerEvents: map[string]peerHistory{}}
	session := &failedProbeSession{done: make(chan struct{})}
	l := &link{s: session, ep: Endpoint{Transport: "quic"}}
	l.lastInbound.Store(time.Since(e.started).Nanoseconds() + 1)
	finished := make(chan struct{})
	go func() { defer close(finished); e.probeLoop(ctx, l) }()
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) && e.recoveryPreserved.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if e.recoveryPreserved.Load() == 0 {
		t.Fatal("failed probes destroyed a proven active link")
	}
	select {
	case <-session.Done():
		t.Fatal("peer closed")
	default:
	}
	// Mark evidence stale without altering active counters. The next series of
	// failed probes must close this carrier, not keep a dead route forever.
	l.lastInbound.Store(1)
	awaitTest(t, finished, 5*time.Second)
	select {
	case <-session.Done():
	default:
		t.Fatal("dead route not closed")
	}
}

func TestFairNativeTCPForwarding(t *testing.T) {
	control, published, target := freePort(t, false), freePort(t, false), echoTCP(t)
	s, e := newServer("fair", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
	if e != nil {
		t.Fatal(e)
	}
	s.ListenHost = "127.0.0.1"
	s.FairRateMbps = 8
	pair, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(pair)
	if e != nil {
		t.Fatal(e)
	}
	if c.FairRateMbps != 0 {
		t.Fatal("local rate leaked into pairing")
	}
	c.ListenHost = "127.0.0.1"
	a, e := NewEngine(s)
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { a.Close(); b.Close(); a.Wait(); b.Wait() }()
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	waitOnline(t, a, b)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	start := time.Now()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, err := net.Dial("tcp", addrFor("127.0.0.1", published))
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			payload := bytes.Repeat([]byte{byte('A' + i)}, fairChunk)
			response := make([]byte, len(payload))
			for j := 0; j < 8; j++ {
				if err = writeAll(conn, payload); err != nil {
					errs <- err
					return
				}
				if _, err = io.ReadFull(conn, response); err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(payload, response) {
					errs <- errors.New("data mismatch")
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	elapsed := time.Since(start)
	if elapsed < 350*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("aggregate rate shaping interval: %v", elapsed)
	}
	// A client may observe the last bytes before the bridge worker wakes
	// from its successful socket write and increments the byte counter.
	// Wait for the four closed client flows to finish their bridge workers
	// before comparing exact totals. The old 0.2.13 test also races this
	// observation boundary; production accounting is unchanged.
	var measured Stats
	deadline := time.Now().Add(2 * time.Second)
	for {
		measured = a.Status()
		if measured.Connections == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if measured.Connections != 0 || measured.FairRateMbps != 8 || measured.Upload != 4*8*fairChunk || measured.Download != 4*8*fairChunk {
		t.Fatalf("bad rate/accounting: %+v", measured)
	}
}

func TestFairPacerShortRequestBypassesBulkWaiters(t *testing.T) {
	p := newFairPacer(1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Empty the four-chunk idle burst.
	for i := 0; i < 5; i++ {
		if e := p.wait(ctx, fairChunk); e != nil {
			t.Fatal(e)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = p.wait(ctx, fairChunk) }()
	}
	defer func() { cancel(); wg.Wait() }()
	deadline := time.Now().Add(time.Second)
	for p.waiters.Load() < 60 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if p.waiters.Load() < 60 {
		t.Fatal("did not reproduce bulk backlog")
	}
	start := time.Now()
	if e := p.wait(ctx, 128); e != nil {
		t.Fatalf("short request starved behind bulk: %v", e)
	}
	if d := time.Since(start); d > 600*time.Millisecond {
		t.Fatalf("short request delayed %s", d)
	} else {
		t.Logf("short request received token in %s with 100 bulk waiters", d)
	}
}
