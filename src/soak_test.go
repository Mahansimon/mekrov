package main

// Opt-in local endurance test. No public host is contacted. The full 24-hour
// run retains long-lived flows while repeatedly opening and closing separate
// flows, verifies bytes in both directions and checks resource cleanup.
import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMekrovSoak(t *testing.T) {
	sec, err := strconv.Atoi(os.Getenv("MEKROV_SOAK_SECONDS"))
	if err != nil || sec <= 0 {
		t.Skip("set MEKROV_SOAK_SECONDS (up to 86400)")
	}
	if sec > 86400 {
		t.Fatal("MEKROV_SOAK_SECONDS exceeds 24 hours")
	}
	n := 100
	if v := os.Getenv("MEKROV_SOAK_SESSIONS"); v != "" {
		n, err = strconv.Atoi(v)
		if err != nil || n < 1 || n > 1024 {
			t.Fatal("MEKROV_SOAK_SESSIONS must be 1..1024")
		}
	}
	a, b, p := capacityPairMode(t, "mekrov-tcp", 512, "auto")
	cs := openAdaptiveCapacity(t, p, n)
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	// Start the clock only after all long-lived TCP connections are verified.
	ctx, stop := context.WithTimeout(context.Background(), time.Duration(sec)*time.Second)
	defer stop()
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, n+1)
	var transferred, opened atomic.Uint64
	for i, c := range cs {
		wg.Add(1)
		go func(i int, c net.Conn) {
			defer wg.Done()
			defer c.Close()
			block := bytes.Repeat([]byte{byte(i%251 + 1)}, 8192)
			got := make([]byte, len(block))
			for ctx.Err() == nil {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, e := c.Write(block); e != nil {
					errs <- fmt.Errorf("session %d: %w", i, e)
					stop()
					return
				}
				if _, e := io.ReadFull(c, got); e != nil {
					errs <- fmt.Errorf("session %d: %w", i, e)
					stop()
					return
				}
				if !bytes.Equal(block, got) {
					errs <- fmt.Errorf("session %d: corrupt data", i)
					stop()
					return
				}
				transferred.Add(uint64(len(block)))
				select {
				case <-ctx.Done():
					return
				case <-time.After(200 * time.Millisecond):
				}
			}
		}(i, c)
	}
	// Repeated short-lived traffic represents new and departing clients,
	// while the long-lived connections must remain unaffected.
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", p), 3*time.Second)
			if e == nil {
				e = capacityEcho(c, int(opened.Load()))
				c.Close()
			}
			if e != nil {
				errs <- fmt.Errorf("churn: %w", e)
				stop()
				return
			}
			opened.Add(1)
		}
	}()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	sample := func() {
		sa, sb := capacityAPI(t, a, false), capacityAPI(t, b, false)
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		t.Logf("soak elapsed=%s long=%d new=%d verified_each_dir=%d heap=%dMiB goroutines=%d FD=%d/%d slots=%d/%d",
			time.Since(start).Round(time.Second), n, opened.Load(), transferred.Load(), m.HeapAlloc/mib, runtime.NumGoroutine(),
			sa.CapacityFDUsed, sb.CapacityFDUsed, sa.StreamSlotsUsed, sb.StreamSlotsUsed)
		if sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB || sa.Active == "" || sb.Active == "" {
			t.Error("carrier disconnected or reconnected during endurance test")
			stop()
		}
		if ctx.Err() == nil && (sa.StreamSlotsUsed < n || sb.StreamSlotsUsed < n) {
			t.Error("long-lived flows were lost")
			stop()
		}
	}
	for {
		select {
		case <-tick.C:
			sample()
		case <-done:
			close(errs)
			for e := range errs {
				t.Error(e)
			}
			sample()
			if time.Since(start) < time.Duration(sec)*time.Second {
				t.Error("endurance test ended prematurely")
			}
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) && (a.gate.Snapshot().Used != 0 || b.gate.Snapshot().Used != 0) {
				time.Sleep(50 * time.Millisecond)
			}
			if a.gate.Snapshot().Used != 0 || b.gate.Snapshot().Used != 0 {
				t.Errorf("flow slots not released after teardown: %d / %d", a.gate.Snapshot().Used, b.gate.Snapshot().Used)
			}
			t.Logf("endurance completed: %d long-lived connections, %d short-lived connections, %d seconds; %d verified bytes per direction", n, opened.Load(), sec, transferred.Load())
			return
		}
	}
}
