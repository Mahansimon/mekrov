package main

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	rp "mekrov.local/engine/internal/resumeprototype"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Local TCP relay only for the test. During a blackout it rejects all new
// carriers and closes existing raw sockets, making simultaneous four-lane
// loss observable even while the engines are rapidly reconnecting.
type resumeBlackoutRelay struct {
	ln      net.Listener
	mu      sync.Mutex
	blocked bool
	conns   map[net.Conn]struct{}
}

func newResumeBlackoutRelay(t *testing.T, dest string) *resumeBlackoutRelay {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &resumeBlackoutRelay{ln: l, conns: map[net.Conn]struct{}{}}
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
				go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
				go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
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
func (r *resumeBlackoutRelay) block() {
	r.mu.Lock()
	r.blocked = true
	for c := range r.conns {
		_ = c.Close()
	}
	r.mu.Unlock()
}
func (r *resumeBlackoutRelay) unblock() { r.mu.Lock(); r.blocked = false; r.mu.Unlock() }

// This uses the actual Engine entry points and ordinary application TCP
// sockets, not the research adapter. No backend retry is allowed. A lost
// carrier must not destroy or duplicate a byte on an established connection.
func TestResumeRealEngineStress(t *testing.T) {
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
	relay := newResumeBlackoutRelay(t, addrFor("127.0.0.1", control))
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
	var credits []*rp.LaneCredit
	seenCredits := map[*rp.LaneCredit]bool{}
	collectCredits := func() {
		for _, e := range []*Engine{a, b} {
			e.mu.Lock()
			e.resume.mu.Lock()
			for _, l := range e.tcpLanes {
				if l != nil && l.resumeCredit != nil && !seenCredits[l.resumeCredit] {
					seenCredits[l.resumeCredit] = true
					credits = append(credits, l.resumeCredit)
				}
			}
			e.resume.mu.Unlock()
			e.mu.Unlock()
		}
	}
	collectCredits()
	conns := openCapacity(t, published, n)
	if x := dialCount.Load(); x != int64(n) {
		t.Fatalf("expected %d backend accepts, got %d", n, x)
	}
	var checked atomic.Int64
	wave := func(cut func()) {
		t.Helper()
		start := make(chan struct{})
		var wg sync.WaitGroup
		failures := make(chan error, n)
		for i, c := range conns {
			wg.Add(1)
			go func(i int, c net.Conn) {
				defer wg.Done()
				<-start
				payload := make([]byte, 16*1024+53)
				rng := rand.New(rand.NewSource(int64(i) + int64(checked.Load()) + 1))
				_, _ = rng.Read(payload)
				if err := c.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
					failures <- err
					return
				}
				if err := writeAll(c, payload); err != nil {
					failures <- fmt.Errorf("flow %d write: %w", i, err)
					return
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(c, got); err != nil {
					failures <- fmt.Errorf("flow %d read: %w", i, err)
					return
				}
				if !bytes.Equal(got, payload) {
					failures <- fmt.Errorf("flow %d corrupt/duplicate data", i)
					return
				}
				checked.Add(int64(len(got)))
			}(i, c)
		}
		close(start)
		cut()
		wg.Wait()
		close(failures)
		f := 0
		for err := range failures {
			if f < 10 {
				t.Error(err)
			}
			f++
		}
		if f != 0 {
			t.Fatalf("%d of %d established flows lost", f, n)
		}
		if x := dialCount.Load(); x != int64(n) {
			t.Fatalf("unexpected backend re-dial: got %d want %d", x, n)
		}
	}
	cut := func(all bool) {
		a.mu.Lock()
		var lanes []*link
		for i, l := range a.tcpLanes {
			if l != nil && (all || i == 0) {
				lanes = append(lanes, l)
			}
		}
		a.mu.Unlock()
		if len(lanes) == 0 {
			t.Fatal("no active lane to cut")
		}
		var closes sync.WaitGroup
		for _, l := range lanes {
			closes.Add(1)
			go func(l *link) { defer closes.Done(); l.s.Close() }(l)
		}
		closes.Wait()
	}
	wave(func() { cut(false) })
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	collectCredits()
	wave(func() {
		relay.block()
		defer relay.unblock()
		until := time.Now().Add(4 * time.Second)
		for {
			a.mu.Lock()
			n := 0
			for _, l := range a.tcpLanes {
				if l != nil {
					n++
				}
			}
			a.mu.Unlock()
			if n == 0 {
				t.Log("all four carrier sockets offline")
				break
			}
			if time.Now().After(until) {
				t.Fatal("blackout never reached zero live carriers")
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(400 * time.Millisecond)
	})
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	collectCredits()
	// Half-close all application sockets, check exact EOF rather than any
	// unexpected additional bytes, and demand reclamation of logical slots.
	for i, c := range conns {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if err := c.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatalf("FIN %d: %v", i, err)
		}
	}
	for i, c := range conns {
		var p [1]byte
		nr, err := c.Read(p[:])
		if nr != 0 || err != io.EOF {
			t.Fatalf("EOF %d: %d %v", i, nr, err)
		}
		c.Close()
	}
	until := time.Now().Add(15 * time.Second)
	for time.Now().Before(until) {
		if a.gate.Snapshot().Used == 0 && b.gate.Snapshot().Used == 0 {
			for i, c := range credits {
				v := c.Stats()
				if v.BulkUsed != 0 || v.ShortUsed != 0 || v.Faults != 0 || v.Waiters != 0 {
					t.Fatalf("old/current carrier %d leaked credit: %+v", i, v)
				}
			}
			t.Logf("%d application flows retained, %d bytes byte-exact, %d backend opens, all slots reclaimed; %d old/current lane credits zero/fault-free", n, checked.Load(), dialCount.Load(), len(credits))
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("unreclaimed logical slots: %d %d", a.gate.Snapshot().Used, b.gate.Snapshot().Used)
}
