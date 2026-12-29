package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestNativeFullFrameChurnAB(t *testing.T) {
	const workers, iterations, payloadSize = 90, 40, 16*1024 - 12
	a, b, port := capacityPair(t, "mekrov-tcp", 512)
	held := openCapacity(t, port, 256)
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			p := bytes.Repeat([]byte{byte(w + 1)}, payloadSize)
			buf := make([]byte, payloadSize)
			for i := 0; i < iterations; i++ {
				c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", port), 3*time.Second)
				if e == nil {
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					e = writeAll(c, p)
					if e == nil {
						_, e = io.ReadFull(c, buf)
						if e == nil && !bytes.Equal(p, buf) {
							e = fmt.Errorf("payload mismatch")
						}
					}
					c.Close()
				}
				if e != nil {
					errs <- fmt.Errorf("worker %d iteration %d: %w", w, i, e)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if t.Failed() {
		return
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	for i, c := range held {
		if e := capacityEcho(c, i); e != nil {
			t.Fatal(e)
		}
		c.Close()
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && (a.gate.Snapshot().Used != 0 || b.gate.Snapshot().Used != 0) {
		time.Sleep(25 * time.Millisecond)
	}
	if a.gate.Snapshot().Used != 0 || b.gate.Snapshot().Used != 0 || a.Status().LastConnectedAt != firstA || b.Status().LastConnectedAt != firstB {
		t.Fatal("slot or carrier lifecycle regression")
	}
	t.Logf("Full-frame churn: connections=%d payload_bytes=%d duration_ms=%.1f total_alloc_MiB=%.2f allocations=%d gc_cycles=%d", workers*iterations, 2*workers*iterations*payloadSize, float64(elapsed.Microseconds())/1000, float64(after.TotalAlloc-before.TotalAlloc)/(1<<20), after.Mallocs-before.Mallocs, after.NumGC-before.NumGC)
}
