package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A sustained local 90 ms / 65 Mbps path with no scripted link failure.
// A burst of extra authenticated TCP flows models the peak churn observed in the incident.
func TestWANPeakChurnSteady(t *testing.T) {
	if os.Getenv("MEKROV_WAN_CHURN_TEST") != "1" {
		t.Skip("opt-in 3,400-session local churn fixture")
	}
	const initial, burst, bulk = 1700, 1700, 90
	control, published, target := freePort(t, false), freePort(t, false), wanBackend(t)
	relay := newWANRelay(t, addrFor("127.0.0.1", control))
	relay.down.setMbps(65)
	relay.up.setMbps(19)
	relay.delayMS.Store(45)
	relay.enabled.Store(false)
	s, err := newServer("steady-test", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
	if err != nil {
		t.Fatal(err)
	}
	s.ListenHost = "127.0.0.1"
	s.MaxStreams = 2048
	s.CapacityMode = "auto"
	pair, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(pair)
	if err != nil {
		t.Fatal(err)
	}
	c.ListenHost = "127.0.0.1"
	c.MaxStreams = 2048
	c.CapacityMode = "auto"
	c.Endpoints[0].Address = relay.ln.Addr().String()
	a, err := NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEngine(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
	if err = a.Start(); err != nil {
		t.Fatal(err)
	}
	if err = b.Start(); err != nil {
		t.Fatal(err)
	}
	waitOnline(t, a, b)
	time.Sleep(time.Second)
	if !a.resumeReady() || !b.resumeReady() {
		t.Fatal("default AUTO resume not negotiated")
	}
	conns := make([]net.Conn, initial+burst)
	t.Cleanup(func() {
		for _, c := range conns {
			if c != nil {
				c.Close()
			}
		}
	})
	dial := func() (net.Conn, error) {
		c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", published), 3*time.Second)
		if e != nil {
			return nil, e
		}
		c.SetDeadline(time.Now().Add(8 * time.Second))
		var v [1]byte
		if e = writeAll(c, []byte{0}); e == nil {
			_, e = io.ReadFull(c, v[:])
			if e == nil && v[0] != 0 {
				e = fmt.Errorf("bad reply")
			}
		}
		if e != nil {
			c.Close()
			return nil, e
		}
		c.SetDeadline(time.Time{})
		return c, nil
	}
	fill := func(lo, hi, workers int) (int64, int64) {
		var wg sync.WaitGroup
		var ok, bad atomic.Int64
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := lo + w; i < hi; i += workers {
					c, e := dial()
					if e != nil {
						bad.Add(1)
						continue
					}
					conns[i] = c
					ok.Add(1)
				}
			}(w)
		}
		wg.Wait()
		return ok.Load(), bad.Load()
	}
	n, bad := fill(0, initial, 96)
	if bad != 0 {
		t.Fatalf("initial: ok=%d errors=%d", n, bad)
	}
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	start := time.Now()
	until := start.Add(45 * time.Second)
	var wg sync.WaitGroup
	var bytesOK, bulkErr, shortErr, burstOK, burstErr atomic.Int64
	var mu sync.Mutex
	var durations []float64
	// Maintain the 90 bulk flows while the short connection bursts arrive.
	for i := 0; i < bulk; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := conns[i]
			buf := make([]byte, 64*1024)
			want := bytes.Repeat([]byte{0x5a}, len(buf))
			for time.Now().Before(until) {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				if e := writeAll(c, []byte{1}); e != nil {
					bulkErr.Add(1)
					return
				}
				if _, e := io.ReadFull(c, buf); e != nil || !bytes.Equal(buf, want) {
					bulkErr.Add(1)
					return
				}
				bytesOK.Add(int64(len(buf)))
			}
		}(i)
	}
	// A small fixed population of short requests, independent from bulk transfers.
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(until) {
				ts := time.Now()
				c, e := dial()
				if e != nil {
					shortErr.Add(1)
				} else {
					c.Close()
					mu.Lock()
					durations = append(durations, float64(time.Since(ts))/float64(time.Millisecond))
					mu.Unlock()
				}
				time.Sleep(150 * time.Millisecond)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(12 * time.Second)
		ts := time.Now()
		n, bad := fill(initial, initial+burst, 128)
		burstOK.Store(n)
		burstErr.Store(bad)
		t.Logf("Burst added=%d failures=%d duration=%s", n, bad, time.Since(ts))
	}()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			goto result
		case <-ticker.C:
			sa, sb := a.Status(), b.Status()
			t.Logf("steady %.1fs slots=%d/%d pending=%d/%d rates=%d/%d waiters=%d/%d carriers=%d", time.Since(start).Seconds(), sa.StreamSlotsUsed, sb.StreamSlotsUsed, sa.PendingOpens, sb.PendingOpens, sa.AutoPaceMbps, sb.AutoPaceMbps, sa.AutoPaceWaiters, sb.AutoPaceWaiters, relay.ids.Load())
		}
	}
result:
	sort.Float64s(durations)
	p50, p95, p99 := 0.0, 0.0, 0.0
	if len(durations) > 0 {
		p50 = durations[len(durations)/2]
		p95 = durations[min(len(durations)-1, len(durations)*95/100)]
		p99 = durations[min(len(durations)-1, len(durations)*99/100)]
	}
	sa, sb := a.Status(), b.Status()
	t.Logf("STEADY_RESULT bytes=%d bulk_errors=%d short_ok=%d short_errors=%d p50_ms=%.1f p95_ms=%.1f p99_ms=%.1f burst_ok=%d burst_errors=%d slots=%d/%d full_reconnect=%t total_carriers=%d", bytesOK.Load(), bulkErr.Load(), len(durations), shortErr.Load(), p50, p95, p99, burstOK.Load(), burstErr.Load(), sa.StreamSlotsUsed, sb.StreamSlotsUsed, sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB, relay.ids.Load())
	t.Logf("Resume credit listener=%+v backend=%+v", sa.NativeResume, sb.NativeResume)
	t.Logf("steady selective moves: %d recovered: %d", a.resume.selectiveMoves.Load(), a.resumeRecovered.Load())
	if a.resume.selectiveMoves.Load() != 0 {
		t.Fatal("healthy steady test moved flows")
	}
	if bulkErr.Load() != 0 || shortErr.Load() != 0 || burstErr.Load() != 0 || burstOK.Load() != burst || sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB || sa.NativeResume == nil || sb.NativeResume == nil || sa.NativeResume.LaneCreditFaults != 0 || sb.NativeResume.LaneCreditFaults != 0 {
		t.Fatal("steady churn regression")
	}
}
