package yamux

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func nativeOpenReviewConfig() *Config {
	cfg := DefaultConfig()
	cfg.EnableKeepAlive = false
	cfg.PriorityControl = true
	cfg.IsolateStreamOpenTimeout = true
	cfg.ReleaseClosedSessionResources = true
	cfg.ConnectionWriteTimeout = 2 * time.Second
	cfg.StreamOpenTimeout = 1200 * time.Millisecond
	cfg.MaxStreamWindowSize = 512 * 1024
	cfg.AcceptBacklog = 256
	return cfg
}
func waitOpenReview(t *testing.T, what string, fn func() bool) {
	t.Helper()
	end := time.Now().Add(time.Second)
	for time.Now().Before(end) {
		if fn() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal(what)
}
func TestNativeAcceptSkipsRetiredSyns(t *testing.T) {
	rawA, rawB := net.Pipe()
	cfg := nativeOpenReviewConfig()
	a, err := Client(rawA, cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Server(rawB, cfg.Clone())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()
	live, err := a.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStreamWithContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer live.Reset()
	defer peer.Reset()
	// A burst of OPENs expired/cancelled before remote application Accept.
	for i := 0; i < 64; i++ {
		st, err := a.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		if err = st.Reset(); err != nil {
			t.Fatal(err)
		}
	}
	waitOpenReview(t, "RSTs did not reach peer", func() bool { return b.NumStreams() == 1 && len(b.acceptCh) == 64 })
	if n := len(b.acceptCh); n != 64 {
		t.Fatalf("fixture expected 64 retired queued pointers, got %d", n)
	}
	fresh, err := a.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	accepted, err := b.AcceptStreamWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if accepted.StreamID() != fresh.StreamID() {
		t.Fatalf("stale stream delivered to application: got %d want %d", accepted.StreamID(), fresh.StreamID())
	}
	if err = fresh.WaitEstablished(ctx); err != nil {
		t.Fatal(err)
	}
	go live.Write([]byte("retained"))
	read := make([]byte, 8)
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = io.ReadFull(peer, read); err != nil || string(read) != "retained" {
		t.Fatalf("existing flow changed %q %v", read, err)
	}
	if a.IsClosed() || b.IsClosed() {
		t.Fatal("carrier closed")
	}
	t.Log("64 retired entries skipped, new OPEN acknowledged, existing data exact")
}
func TestNativeAcceptCancelledACKMovesToLiveStream(t *testing.T) {
	rawA, rawB := net.Pipe()
	cfg := nativeOpenReviewConfig()
	g := &gatedCarrierWriter{Conn: rawB, blocked: make(chan struct{}, 1), release: make(chan struct{})}
	a, err := Client(rawA, cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Server(g, cfg.Clone())
	if err != nil {
		t.Fatal(err)
	}
	var release sync.Once
	unblock := func() { g.hold.Store(false); release.Do(func() { close(g.release) }) }
	defer func() { unblock(); a.Close(); b.Close() }()
	g.hold.Store(true)
	first, err := a.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got := make(chan *Stream, 1)
	errs := make(chan error, 1)
	go func() {
		s, e := b.AcceptStreamWithContext(ctx)
		if e != nil {
			errs <- e
		} else {
			got <- s
		}
	}()
	select {
	case <-g.blocked:
	case <-time.After(time.Second):
		t.Fatal("ACK not gated")
	}
	if err = first.Reset(); err != nil {
		t.Fatal(err)
	}
	waitOpenReview(t, "remote reset not received", func() bool { return b.NumStreams() == 0 })
	fresh, err := a.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	// The remote read loop remains active and sees both reset and new SYN.
	// Release carrier after reset, well before the old ACK's 600ms deadline.
	time.Sleep(20 * time.Millisecond)
	unblock()
	select {
	case s := <-got:
		if s.id != fresh.id {
			t.Fatalf("abandoned ACK returned retired stream %d, want %d", s.id, fresh.id)
		}
	case e := <-errs:
		t.Fatal(e)
	case <-ctx.Done():
		t.Fatal("healthy next OPEN starved")
	}
	if err = fresh.WaitEstablished(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("cancelled old ACK did not occupy acceptance; fresh OPEN acknowledged")
}

func TestNativeAbandonedUnsentSynNeverEntersPeerAcceptQueue(t *testing.T) {
	rawA, rawB := net.Pipe()
	cfg := nativeOpenReviewConfig()
	g := &gatedCarrierWriter{Conn: rawA, blocked: make(chan struct{}, 1), release: make(chan struct{})}
	a, err := Client(g, cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Server(rawB, cfg.Clone())
	if err != nil {
		t.Fatal(err)
	}
	var release sync.Once
	unblock := func() { g.hold.Store(false); release.Do(func() { close(g.release) }) }
	defer func() { unblock(); a.Close(); b.Close() }()
	live, err := a.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := b.AcceptStreamWithContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	g.hold.Store(true)
	written := make(chan error, 1)
	go func() { _, e := live.Write([]byte("retained")); written <- e }()
	select {
	case <-g.blocked:
	case <-time.After(time.Second):
		t.Fatal("writer didn't stall")
	}
	const count = 8
	results := make(chan error, count)
	for i := 0; i < count; i++ {
		go func() {
			ctx, stop := context.WithTimeout(context.Background(), 60*time.Millisecond)
			defer stop()
			_, e := a.OpenStreamWithContext(ctx)
			results <- e
		}()
	}
	for i := 0; i < count; i++ {
		select {
		case e := <-results:
			if e == nil {
				t.Fatal("abandoned OPEN succeeded")
			}
		case <-time.After(time.Second):
			t.Fatal("open cleanup blocked")
		}
	}
	if a.NumStreams() != 1 {
		t.Fatal("local stale stream bookkeeping")
	}
	unblock()
	select {
	case e := <-written:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("existing data stalled")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	r := make([]byte, 8)
	if _, err = io.ReadFull(peer, r); err != nil || string(r) != "retained" {
		t.Fatalf("existing traffic not exact %q %v", r, err)
	}
	waitOpenReview(t, "queue did not drain", func() bool { return len(a.interactiveCh) == 0 })
	time.Sleep(30 * time.Millisecond)
	if queued := len(b.acceptCh); queued != 0 {
		t.Fatalf("%d abandoned unsent SYNs reached peer queue", queued)
	}
	fresh, err := a.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	accepted, err := b.AcceptStreamWithContext(ctx)
	if err != nil || accepted.id != fresh.id {
		t.Fatalf("fresh open blocked: %v", err)
	}
	if err = fresh.WaitEstablished(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("8 unsent cancelled OPENs never reached peer, existing/fresh flows intact")
}

// A continuously replenished control queue currently never gives the
// native interactive queue (which carries SYN/RST) a turn, even though
// bulk itself has an eight-priority-frame starvation guard.
func TestNativeInteractiveOpenHasBoundedTurn(t *testing.T) {
	cfg := nativeOpenReviewConfig()
	s := &Session{config: cfg, controlCh: make(chan *sendReady, 32), interactiveCh: make(chan *sendReady, 16), sendCh: make(chan *sendReady, 4), shutdownCh: make(chan struct{})}
	ctrl := &sendReady{}
	syn := &sendReady{}
	bulk := &sendReady{}
	s.controlCh <- ctrl
	s.interactiveCh <- syn
	s.sendCh <- bulk
	priorityRun, controlRun := 0, 0
	seen := false
	for i := 0; i < 16; i++ {
		got := s.nextReady(&priorityRun, &controlRun)
		if got == syn {
			seen = true
			break
		}
		if got == ctrl {
			s.controlCh <- ctrl
		} else if got == bulk {
			s.sendCh <- bulk
		}
	}
	if !seen {
		t.Fatal("interactive OPEN starved behind persistent control traffic")
	}
}
func TestNativeQueueLivenessUnderAllClasses(t *testing.T) {
	cfg := nativeOpenReviewConfig()
	s := &Session{config: cfg, controlCh: make(chan *sendReady, 32), interactiveCh: make(chan *sendReady, 16), sendCh: make(chan *sendReady, 4), shutdownCh: make(chan struct{})}
	ctrl, interactive, bulk := &sendReady{}, &sendReady{}, &sendReady{}
	s.controlCh <- ctrl
	s.interactiveCh <- interactive
	s.sendCh <- bulk
	priorityRun, controlRun := 0, 0
	last := [3]int{-1, -1, -1}
	maxGap := [3]int{}
	for i := 0; i < 1000; i++ {
		got := s.nextReady(&priorityRun, &controlRun)
		var j int
		if got == ctrl {
			j = 0
			s.controlCh <- ctrl
		} else if got == interactive {
			j = 1
			s.interactiveCh <- interactive
		} else if got == bulk {
			j = 2
			s.sendCh <- bulk
		} else {
			t.Fatal("unexpected")
		}
		if gap := i - last[j]; gap > maxGap[j] {
			maxGap[j] = gap
		}
		last[j] = i
	}
	if maxGap[0] > 4 || maxGap[1] > 7 || maxGap[2] > 9 {
		t.Fatalf("starvation gap %v", maxGap)
	}
	t.Logf("max selection gaps control/interactive/bulk: %v", maxGap)
}
