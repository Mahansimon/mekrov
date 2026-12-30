package main

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

func waitLanes(t *testing.T, e *Engine, n int) {
	t.Helper()
	until := time.Now().Add(15 * time.Second)
	for time.Now().Before(until) {
		st := e.Status()
		for _, r := range st.Routes {
			if r.Lanes == n {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("want %d lanes; got %+v", n, e.Status())
}

func TestParallelTCPFailureIsolation(t *testing.T) {
	a, b, p := capacityPair(t, "mekrov-tcp", 256)
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	// Associate actual connections with the carrier chosen by the engine.
	var survivors []net.Conn
	var all []net.Conn
	t.Cleanup(func() {
		for _, c := range all {
			c.Close()
		}
	})
	counts := func() [tcpLaneCount]int {
		var out [tcpLaneCount]int
		a.mu.Lock()
		defer a.mu.Unlock()
		for i, l := range a.tcpLanes {
			if l != nil {
				out[i] = l.s.(*yamSession).Session.NumStreams()
			}
		}
		return out
	}
	assigned := [tcpLaneCount]int{}
	for i := 0; i < 80; i++ {
		before := counts()
		c, err := net.DialTimeout("tcp", addrFor("127.0.0.1", p), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, c)
		if err = capacityEcho(c, i); err != nil {
			t.Fatal(err)
		}
		after := counts()
		for k := range before {
			if after[k] > before[k] {
				assigned[k]++
				if k != 0 {
					survivors = append(survivors, c)
				}
				break
			}
		}
	}
	for j, n := range assigned {
		if n < 8 {
			t.Fatalf("unbalanced lane %d: %v", j, assigned)
		}
	}
	if len(survivors) < 45 {
		t.Fatalf("insufficient identified survivors: %v", assigned)
	}
	first := a.Status().LastConnectedAt
	a.mu.Lock()
	lane := a.tcpLanes[0]
	a.mu.Unlock()
	lane.s.Close()
	for i, c := range survivors {
		if err := capacityEcho(c, 1000+i); err != nil {
			t.Fatalf("healthy lane flow %d lost: %v", i, err)
		}
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	if a.Status().LastConnectedAt != first {
		t.Fatal("one lane loss reported a complete reconnect")
	}
	t.Logf("lane assignment %v; %d unaffected existing streams verified after lane failure", assigned, len(survivors))
	// New connections while the recovered group is processing existing traffic.
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", p), time.Second)
			if e == nil {
				defer c.Close()
				e = capacityEcho(c, 2000+i)
			}
			if e != nil {
				errs <- fmt.Errorf("new flow %d: %w", i, e)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// A small or old-protocol server rejects version two; the new client must
// establish version one without creating additional competing sessions.
func TestParallelTCPLegacyFallback(t *testing.T) {
	control, published, target := freePort(t, false), freePort(t, false), echoTCP(t)
	s, e := newServer("fallback", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
	if e != nil {
		t.Fatal(e)
	}
	s.ListenHost = "127.0.0.1"
	s.MaxStreams = 64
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
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	waitOnline(t, a, b)
	cs := openCapacity(t, published, 16)
	for i, c := range cs {
		if e = capacityEcho(c, i+200); e != nil {
			t.Fatal(e)
		}
	}
	for _, engine := range []*Engine{a, b} {
		for _, r := range engine.Status().Routes {
			if r.Lanes != 0 || r.LaneTarget != 0 {
				t.Fatal("legacy peer incorrectly reports parallel lanes")
			}
		}
	}
}

type retryOpenSession struct {
	failedProbeSession
	stream Stream
	calls  int
}

func (s *retryOpenSession) Open(context.Context) (Stream, error) {
	s.calls++
	if s.stream != nil {
		return s.stream, nil
	}
	return nil, context.DeadlineExceeded
}
func TestNativeOpenTriesOneAlternateBeforeApplication(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	one, two := net.Pipe()
	defer one.Close()
	defer two.Close()
	bad := &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}}
	good := &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}, stream: one}
	a := &link{s: bad, lane: laneIdentity{Multi: true, Index: 0}, online: true, rtt: 10}
	b := &link{s: good, lane: laneIdentity{Multi: true, Index: 1}, online: true, rtt: 20}
	engine := &Engine{ctx: ctx, started: time.Now()}
	engine.tcpLanes[0], engine.tcpLanes[1] = a, b
	stream, selected, e := engine.openTCPPeer(a)
	if e != nil || stream != one || selected != b || bad.calls != 1 || good.calls != 1 || engine.openRetryRecovered.Load() != 1 {
		t.Fatalf("alternate failed: %v bad=%d good=%d", e, bad.calls, good.calls)
	}
	if a.openings.Load() != 0 || b.openings.Load() != 0 {
		t.Fatal("pending lane reservations leaked")
	}
	two.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, e = two.Read(make([]byte, 1)); e == nil {
		t.Fatal("application bytes sent during retry")
	}
	for _, s := range []Session{bad, good} {
		select {
		case <-s.Done():
			t.Fatal("unrelated carrier closed")
		default:
		}
	}
}
func TestLateProbeNewOpensFavorHealthyLane(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &link{s: &failedProbeSession{done: make(chan struct{})}, lane: laneIdentity{Multi: true, Index: 0}, online: true, rtt: 10}
	b := &link{s: &failedProbeSession{done: make(chan struct{})}, lane: laneIdentity{Multi: true, Index: 1}, online: true, rtt: 100}
	e := &Engine{ctx: ctx, started: time.Now().Add(-time.Second)}
	e.tcpLanes[0], e.tcpLanes[1] = a, b
	a.probeStarted.Store(1)
	if choice := e.reserveTCPLink(a, nil); choice != b {
		t.Fatal("abnormally late lane selected for new stream")
	}
	b.openings.Add(-1)
}

type ackWaitTestStream struct {
	Stream
	waitErr       error
	waited, reset bool
}

func (s *ackWaitTestStream) WaitEstablished(context.Context) error { s.waited = true; return s.waitErr }
func (s *ackWaitTestStream) ResetContext(context.Context) error {
	s.reset = true
	return s.Stream.Close()
}

func TestUnacknowledgedMuxOpenRetriesBeforeOperation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	badLocal, badRemote := net.Pipe()
	defer badLocal.Close()
	defer badRemote.Close()
	goodLocal, goodRemote := net.Pipe()
	defer goodLocal.Close()
	defer goodRemote.Close()
	badStream := &ackWaitTestStream{Stream: badLocal, waitErr: context.DeadlineExceeded}
	goodStream := &ackWaitTestStream{Stream: goodLocal}
	bad := &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}, stream: badStream}
	good := &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}, stream: goodStream}
	a := &link{s: bad, lane: laneIdentity{Multi: true, Index: 0}, online: true, rtt: 10}
	b := &link{s: good, lane: laneIdentity{Multi: true, Index: 1}, online: true, rtt: 20}
	e := &Engine{ctx: ctx, started: time.Now()}
	e.tcpLanes[0], e.tcpLanes[1] = a, b
	stream, selected, err := e.openTCPPeer(a)
	if err != nil || stream != goodStream || selected != b || !badStream.waited || !badStream.reset || !goodStream.waited {
		t.Fatalf("unacknowledged SYN incorrectly treated as usable: err=%v waited=%t/%t reset=%t", err, badStream.waited, goodStream.waited, badStream.reset)
	}
	if a.openings.Load() != 0 || b.openings.Load() != 0 {
		t.Fatal("reservation leaked")
	}
	goodRemote.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err = goodRemote.Read(make([]byte, 1)); err == nil {
		t.Fatal("application bytes sent during retry")
	}
}

func TestHealthyLaneWinsDespiteLowerSuspectSessionCount(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &link{s: &failedProbeSession{done: make(chan struct{})}, lane: laneIdentity{Multi: true, Index: 0}, online: true, rtt: 10}
	b := &link{s: &failedProbeSession{done: make(chan struct{})}, lane: laneIdentity{Multi: true, Index: 1}, online: true, rtt: 90}
	e := &Engine{ctx: ctx, started: time.Now().Add(-time.Second)}
	e.tcpLanes[0], e.tcpLanes[1] = a, b
	a.probeStarted.Store(1)
	b.openings.Store(1200)
	if got := e.reserveTCPLink(a, nil); got != b {
		t.Fatal("suspect lane preferred because it has fewer streams")
	}
}

func TestKernelStallNewOpensFavorHealthyLane(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &link{s: &failedProbeSession{done: make(chan struct{})}, lane: laneIdentity{Multi: true, Index: 0}, online: true, rtt: 50}
	b := &link{s: &failedProbeSession{done: make(chan struct{})}, lane: laneIdentity{Multi: true, Index: 1}, online: true, rtt: 90}
	e := &Engine{ctx: ctx, started: time.Now().Add(-time.Second)}
	e.tcpLanes[0], e.tcpLanes[1] = a, b
	a.kernelStallAt.Store(1)
	if got := e.reserveTCPLink(a, nil); got != b {
		t.Fatal("kernel-stalled lane selected")
	}
	b.openings.Add(-1)
	// All suspect: leave best-effort admission; never reset existing streams.
	b.kernelStallAt.Store(1)
	if got := e.reserveTCPLink(a, nil); got == nil {
		t.Fatal("all suspect lanes blocked")
	}
	a.kernelStallAt.Store(0)
	b.kernelStallAt.Store(0)
	if got := e.reserveTCPLink(a, nil); got != a {
		t.Fatal("recovered lane not restored")
	}
}
func TestCarrierKernelStallRequiresBacklog(t *testing.T) {
	// All four 6060 sockets had cwnd 2–4 and 17–56 KiB not yet sent.
	for _, v := range []uint32{2, 3, 4} {
		if !carrierSendStalled(carrierPathReading{cwnd: v, notsent: 17400}) {
			t.Fatal("field backlog ignored", v)
		}
	}
	if carrierSendStalled(carrierPathReading{cwnd: 2}) {
		t.Fatal("idle window treated as stall")
	}
	if !carrierSendStalled(carrierPathReading{cwnd: 10, unacked: 10, rtoUS: 2992000, notsent: 48 * 1024}) {
		t.Fatal("active stalled timer ignored")
	}
	if carrierSendStalled(carrierPathReading{cwnd: 30, unacked: 10, rtoUS: 300000, notsent: 48 * 1024}) {
		t.Fatal("healthy backlog treated as stall")
	}
}

// A 6-second ACK is within the existing 8-second total, but two stalled
// lanes must not each receive only 4 seconds and abandon both viable OPENs.
type budgetAckTestStream struct {
	Stream
	budget    time.Duration
	realClock bool
}

func (s *budgetAckTestStream) WaitEstablished(ctx context.Context) error {
	d, _ := ctx.Deadline()
	s.budget = time.Until(d)
	if s.realClock {
		timer := time.NewTimer(6500 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.budget < 6*time.Second {
		return context.DeadlineExceeded
	}
	return nil
}
func (s *budgetAckTestStream) ResetContext(context.Context) error { return nil }
func TestGroupStallOpenRetainsExistingBudget(t *testing.T)        { groupStallOpenBudget(t, false) }
func TestGroupStallOpenRealClock(t *testing.T)                    { groupStallOpenBudget(t, true) }
func groupStallOpenBudget(t *testing.T, realClock bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	aConn, aRemote := net.Pipe()
	defer aConn.Close()
	defer aRemote.Close()
	bConn, bRemote := net.Pipe()
	defer bConn.Close()
	defer bRemote.Close()
	as, bs := &budgetAckTestStream{Stream: aConn, realClock: realClock}, &budgetAckTestStream{Stream: bConn, realClock: realClock}
	a := &link{s: &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}, stream: as}, lane: laneIdentity{Multi: true, Index: 0}, online: true, rtt: 100}
	b := &link{s: &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}, stream: bs}, lane: laneIdentity{Multi: true, Index: 1}, online: true, rtt: 120}
	e := &Engine{ctx: ctx, started: time.Now().Add(-2 * time.Second)}
	e.tcpLanes[0], e.tcpLanes[1] = a, b
	a.probeStarted.Store(1)
	b.probeStarted.Store(1)
	stream, selected, err := e.openTCPPeer(a)
	if err != nil || stream != as || selected != a || as.budget < 6*time.Second || bs.budget != 0 {
		t.Fatalf("all suspect lanes: got %v selected=%p budgets %v / %v", err, selected, as.budget, bs.budget)
	}
	if a.openings.Load() != 0 || b.openings.Load() != 0 {
		t.Fatal("reservations leaked")
	}
}
