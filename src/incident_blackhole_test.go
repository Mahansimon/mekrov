package main

import (
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Local test relay that can silently discard carrier bytes without closing
// the sockets. This is a deterministic application-level delivery failure,
// not a simulation of TCP retransmission or real WAN congestion.
type incidentBlackholeRelay struct {
	ln      net.Listener
	mu      sync.Mutex
	blocked bool
	silent  atomic.Bool
	conns   map[net.Conn]struct{}
}

func newIncidentBlackholeRelay(t *testing.T, dest string) *incidentBlackholeRelay {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &incidentBlackholeRelay{ln: l, conns: map[net.Conn]struct{}{}}
	go func() {
		for {
			a, err := l.Accept()
			if err != nil {
				return
			}
			go func(a net.Conn) {
				r.mu.Lock()
				if r.blocked {
					r.mu.Unlock()
					a.Close()
					return
				}
				r.conns[a] = struct{}{}
				r.mu.Unlock()
				defer func() { a.Close(); r.mu.Lock(); delete(r.conns, a); r.mu.Unlock() }()
				b, err := net.DialTimeout("tcp4", dest, time.Second)
				if err != nil {
					return
				}
				r.mu.Lock()
				if r.blocked {
					r.mu.Unlock()
					b.Close()
					return
				}
				r.conns[b] = struct{}{}
				r.mu.Unlock()
				defer func() { b.Close(); r.mu.Lock(); delete(r.conns, b); r.mu.Unlock() }()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(incidentDropWriter{r, b}, a); done <- struct{}{} }()
				go func() { _, _ = io.Copy(incidentDropWriter{r, a}, b); done <- struct{}{} }()
				<-done
				a.Close()
				b.Close()
				<-done
			}(a)
		}
	}()
	t.Cleanup(func() { l.Close(); r.block() })
	return r
}
func (r *incidentBlackholeRelay) block() {
	r.mu.Lock()
	r.blocked = true
	for c := range r.conns {
		_ = c.Close()
	}
	r.mu.Unlock()
}
func (r *incidentBlackholeRelay) unblock() { r.mu.Lock(); r.blocked = false; r.mu.Unlock() }

type incidentDropWriter struct {
	r   *incidentBlackholeRelay
	dst net.Conn
}

func (w incidentDropWriter) Write(p []byte) (int, error) {
	if w.r.silent.Load() {
		return len(p), nil
	}
	return w.dst.Write(p)
}

// This intentionally exceeds the resumption grace period. Expired flows
// must release their capacity, then newly authenticated connections must work.
func TestIncidentSilentBlackhole(t *testing.T) {
	if os.Getenv("MEKROV_INCIDENT_BLACKHOLE_TEST") != "1" {
		t.Skip("opt-in prolonged silent loss fixture")
	}
	n := 128
	if raw := os.Getenv("MEKROV_RESUME_STRESS_SLOTS"); raw != "" {
		var err error
		n, err = strconv.Atoi(raw)
		if err != nil || n < 16 || n > 3400 {
			t.Fatal("bad stress slots", raw)
		}
	}
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var dialCount atomic.Int64
	var accepted sync.WaitGroup
	stopping := make(chan struct{})
	go func() {
		defer close(stopping)
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			dialCount.Add(1)
			accepted.Add(1)
			go func() {
				defer accepted.Done()
				defer c.Close()
				_, _ = io.Copy(c, c)
				_ = c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	t.Cleanup(func() { target.Close(); <-stopping; accepted.Wait() })
	// Reserve both ports at the same time until the engine is about to
	// bind; sequential freePort calls can legally choose the same port.
	controlLease, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer controlLease.Close()
	publishedLease, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer publishedLease.Close()
	control, published := controlLease.Addr().(*net.TCPAddr).Port, publishedLease.Addr().(*net.TCPAddr).Port
	relay := newIncidentBlackholeRelay(t, addrFor("127.0.0.1", control))
	s, err := newServer("resume-stress", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	s.ListenHost = "127.0.0.1"
	s.MaxStreams = max(n+16, 256)
	s.CapacityMode = "fixed"
	s.ResumeTCP = nil
	s.HealthIntervalSec = 1
	s.HealthTimeoutSec = 1
	pair, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(pair)
	if err != nil {
		t.Fatal(err)
	}
	c.ListenHost = "127.0.0.1"
	c.MaxStreams = s.MaxStreams
	c.CapacityMode = "fixed"
	c.ResumeTCP = nil
	c.Endpoints[0].Address = relay.ln.Addr().String()
	c.HealthIntervalSec = 1
	c.HealthTimeoutSec = 1
	a, err := NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEngine(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
	_ = controlLease.Close()
	_ = publishedLease.Close()
	if err = a.Start(); err != nil {
		t.Fatal(err)
	}
	if err = b.Start(); err != nil {
		t.Fatal(err)
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	// Give capability negotiation time to finish; each connection must already
	// have reached its backend before a cut, no replay of OPEN can be excused.
	readyDeadline := time.Now().Add(10 * time.Second)
	for !a.resumeReady() || !b.resumeReady() {
		if time.Now().After(readyDeadline) {
			t.Fatal("resume capability not negotiated")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if a.c.ResumeTCP != nil || b.c.ResumeTCP != nil || a.Status().NativeResume.Policy != "auto" || b.Status().NativeResume.Policy != "auto" {
		t.Fatal("fixture must exercise implicit AUTO")
	}
	conns := openCapacity(t, published, n)
	if dialCount.Load() != int64(n) {
		t.Fatalf("expected %d backend accepts got %d", n, dialCount.Load())
	}
	for _, c := range conns {
		defer c.Close()
	}
	t.Logf("established %d flows, starting silent delivery failure", n)
	relay.silent.Store(true)
	// Concurrent application traffic during a silent loss; expiry beyond Resume grace.
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			_ = c.SetDeadline(time.Now().Add(22 * time.Second))
			_, _ = c.Write(make([]byte, 16*1024))
			var b [1]byte
			_, _ = c.Read(b[:])
		}(c)
	}
	outage := time.Now()
	time.Sleep(35 * time.Second)
	relay.silent.Store(false)
	// Close stale relay connections, allow new real sessions.
	relay.block()
	relay.unblock()
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	t.Logf("all lanes recovered in %s from start of outage", time.Since(outage))
	wg.Wait()
	for _, c := range conns {
		c.Close()
	}
	until := time.Now().Add(20 * time.Second)
	for (a.gate.Snapshot().Used != 0 || b.gate.Snapshot().Used != 0) && time.Now().Before(until) {
		time.Sleep(50 * time.Millisecond)
	}
	if a.gate.Snapshot().Used != 0 || b.gate.Snapshot().Used != 0 {
		t.Fatalf("old slots remain %d %d", a.gate.Snapshot().Used, b.gate.Snapshot().Used)
	}
	t.Log("all expired sessions and slot accounting reclaimed")
	fresh := openCapacity(t, published, 128)
	for _, c := range fresh {
		c.Close()
	}
	t.Logf("128 fresh verified application flows passed after silent loss")
}
