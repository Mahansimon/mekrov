package main

import (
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
