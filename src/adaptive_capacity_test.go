package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sampleHealthy() resourceReading {
	return resourceReading{MemoryAvailable: 8 * 1024 * mib, MemoryTotal: 10 * 1024 * mib, FDLimit: 65536, FDUsed: 100, Known: true, CPUKnown: true, ProcessCPU: 20, HostCPU: 30}
}

func TestAdaptiveGateGrowsAndBacksOff(t *testing.T) {
	g := newAdaptiveGate(Config{MaxStreams: 512, CapacityMode: "auto"})
	g.Update(sampleHealthy())
	for i := 0; i < 1400; i++ {
		if !g.Acquire() {
			t.Fatalf("healthy resource budget stopped at %d: %+v", i, g.Snapshot())
		}
	}
	before := g.Snapshot()
	if before.Used != 1400 || before.Limit <= 512 {
		t.Fatalf("adaptive growth failed: %+v", before)
	}
	low := sampleHealthy()
	low.MemoryAvailable = 16 * mib
	g.Update(low)
	if g.Acquire() {
		t.Fatal("admitted flow despite exhausted memory reserve")
	}
	if g.Snapshot().Used != 1400 {
		t.Fatal("controller removed established connections")
	}
	for i := 0; i < 1000; i++ {
		g.Release()
	}
	if g.Acquire() {
		t.Fatal("admitted flow despite depleted available memory")
	}
	g.Update(sampleHealthy())
	if !g.Acquire() {
		t.Fatal("did not recover after available memory recovered")
	}
	if g.Snapshot().Used != 401 {
		t.Fatal("bad accounting")
	}
}

func TestAdaptiveGateCPUAndFDProtection(t *testing.T) {
	g := newAdaptiveGate(Config{MaxStreams: 512, CapacityMode: "auto"})
	g.Update(sampleHealthy())
	for i := 0; i < 500; i++ {
		if !g.Acquire() {
			t.Fatal("initial admission")
		}
	}
	hot := sampleHealthy()
	hot.ProcessCPU = 99
	g.Update(hot)
	g.Update(hot)
	if g.Acquire() {
		t.Fatal("admitted under sustained CPU saturation")
	}
	if g.Snapshot().Used != 500 {
		t.Fatal("CPU pressure evicted data flow")
	}
	g.Update(sampleHealthy())
	if !g.Acquire() {
		t.Fatal("did not recover from CPU pressure")
	}
	fd := sampleHealthy()
	fd.FDUsed = fd.FDLimit - 10
	g.Update(fd)
	if g.Acquire() {
		t.Fatal("admitted under FD exhaustion")
	}
	if g.Snapshot().Used != 501 {
		t.Fatal("FD pressure evicted data flow")
	}
}

func TestAdaptiveGateUnknownAndFixed(t *testing.T) {
	g := newAdaptiveGate(Config{MaxStreams: 32, CapacityMode: "auto"})
	g.Update(resourceReading{})
	for i := 0; i < 32; i++ {
		if !g.Acquire() {
			t.Fatal("fallback starting quota not honored")
		}
	}
	if g.Acquire() {
		t.Fatal("unknown resource budget permitted growth")
	}
	fixed := newAdaptiveGate(Config{MaxStreams: 8, CapacityMode: "fixed"})
	fixed.Update(sampleHealthy())
	for i := 0; i < 8; i++ {
		if !fixed.Acquire() {
			t.Fatal("fixed quota")
		}
	}
	if fixed.Acquire() {
		t.Fatal("fixed mode grew")
	}
}

func TestAdaptiveGateConcurrentAccounting(t *testing.T) {
	g := newAdaptiveGate(Config{MaxStreams: 512, CapacityMode: "auto"})
	g.Update(sampleHealthy())
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if g.Acquire() {
					g.Release()
				}
			}
		}()
	}
	wg.Wait()
	if g.Snapshot().Used != 0 {
		t.Fatalf("gate leaked slots: %+v", g.Snapshot())
	}
}

// Real loopback end-to-end admission: old starting quota 512, 1024 actual
// forwarded TCP sessions and repeated management API checks under data load.
func openAdaptiveCapacity(t *testing.T, p, n int) []net.Conn {
	t.Helper()
	var cs []net.Conn
	t.Cleanup(func() {
		for _, c := range cs {
			c.Close()
		}
	})
	deadline := time.Now().Add(45 * time.Second)
	for i := 0; i < n; i++ {
		for {
			c, err := net.DialTimeout("tcp", addrFor("127.0.0.1", p), time.Second)
			if err == nil {
				err = capacityEcho(c, i)
				if err == nil {
					cs = append(cs, c)
					break
				}
				c.Close()
			}
			if time.Now().After(deadline) {
				t.Fatalf("admission stalled after %d connections: %v", len(cs), err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return cs
}

func TestAdaptiveReal1024(t *testing.T) {
	if os.Getenv("MEKROV_ADAPTIVE_TEST") != "1" {
		t.Skip("set MEKROV_ADAPTIVE_TEST=1")
	}
	n := 1024
	if specified, err := strconv.Atoi(os.Getenv("MEKROV_ADAPTIVE_SESSIONS")); err == nil && specified >= 1024 && specified <= adaptiveHardMax {
		n = specified
	}
	a, b, p := capacityPairMode(t, "mekrov-tcp", 512, "auto")
	time.Sleep(1300 * time.Millisecond) // initialize measured CPU delta
	t.Logf("Initial budgets: server=%+v client=%+v", a.gate.Snapshot(), b.gate.Snapshot())
	cs := openAdaptiveCapacity(t, p, n)
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	t.Logf("Expanded budgets: server=%+v client=%+v", a.gate.Snapshot(), b.gate.Snapshot())
	until := time.Now().Add(60 * time.Second)
	var wg sync.WaitGroup
	errs := make(chan error, len(cs))
	var total atomic.Uint64
	for i, c := range cs {
		wg.Add(1)
		go func(i int, c net.Conn) {
			defer wg.Done()
			block := bytes.Repeat([]byte{byte(i%251 + 1)}, 2048)
			got := make([]byte, len(block))
			for time.Now().Before(until) {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, e := c.Write(block); e != nil {
					errs <- fmt.Errorf("session %d: %w", i, e)
					return
				}
				if _, e := io.ReadFull(c, got); e != nil {
					errs <- fmt.Errorf("session %d: %w", i, e)
					return
				}
				if !bytes.Equal(block, got) {
					errs <- fmt.Errorf("session %d corrupt", i)
					return
				}
				total.Add(uint64(len(block)))
				time.Sleep(250 * time.Millisecond)
			}
		}(i, c)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			sa, sb := capacityAPI(t, a, false), capacityAPI(t, b, false)
			if sa.StreamSlotsUsed < n || sb.StreamSlotsUsed < n || sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB {
				t.Fatalf("route restarted or lost flows: %s %s slots %d/%d", sa.Active, sb.Active, sa.StreamSlotsUsed, sb.StreamSlotsUsed)
			}
		case <-done:
			close(errs)
			for e := range errs {
				t.Error(e)
			}
			sa, sb := capacityAPI(t, a, false), capacityAPI(t, b, false)
			if sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB {
				t.Error("route reconnected")
			}
			t.Logf("%d live sessions retained for 60s from starting quota 512, %d verified bytes per direction, no carrier reconnect; final limits %d/%d", n, total.Load(), sa.StreamLimit, sb.StreamLimit)
			return
		}
	}
}

func TestAdaptiveGateSmallHosts(t *testing.T) {
	for _, size := range []uint64{2, 3} {
		total := size * 1024 * mib
		r := sampleHealthy()
		r.MemoryTotal = total
		r.MemoryAvailable = total * 3 / 4
		r.FDLimit = 16384
		g := newAdaptiveGate(Config{MaxStreams: 512, CapacityMode: "auto"})
		g.Update(r)
		before := g.Snapshot()
		for i := 0; i < before.Budget; i++ {
			if !g.Acquire() {
				t.Fatalf("%d GiB: unexpectedly refused before budget %d", size, i)
			}
		}
		if g.Acquire() {
			t.Fatalf("%d GiB: budget exceeded", size)
		}
		used := g.Snapshot().Used
		r.MemoryAvailable = 64 * mib
		g.Update(r)
		if g.Acquire() || g.Snapshot().Used != used {
			t.Fatalf("%d GiB: pressure did not protect active flows", size)
		}
		t.Logf("%d GiB model: initial admission budget %d with 75%% RAM available; established %d retained under memory pressure", size, before.Budget, used)
	}
}

func TestLegacyCapacityAutoMigration(t *testing.T) {
	g := newAdaptiveGate(Config{MaxStreams: 512})
	g.Update(resourceReading{})
	if v := g.Snapshot(); v.Limit != 512 {
		t.Fatalf("unknown-resource legacy migration expanded quota: %+v", v)
	}
	g.Update(sampleHealthy())
	if v := g.Snapshot(); v.Mode != "auto" || v.Limit != 1024 {
		t.Fatalf("rc3 config not migrated to safe automatic starting target: %+v", v)
	}
}

func TestQuietTunnelSharedHostCPUDoesNotBlackout(t *testing.T) {
	g := newAdaptiveGate(Config{MaxStreams: 1024, CapacityMode: "auto"})
	g.Update(sampleHealthy())
	for i := 0; i < 248; i++ {
		if !g.Acquire() {
			t.Fatal("initial admission")
		}
	}
	hot := sampleHealthy()
	hot.HostCPU, hot.ProcessCPU = 99, 1
	for i := 0; i < 5; i++ {
		g.Update(hot)
	}
	for i := 0; i < 8; i++ {
		if !g.Acquire() {
			t.Fatal("quiet peer was blacked out", i)
		}
	}
	for i := 0; i < 5; i++ {
		g.Update(hot)
	}
	if g.Acquire() {
		t.Fatal("quiet peer expanded during shared host pressure")
	}
	g.Release()
	if !g.Acquire() {
		t.Fatal("replacement flow wrongly blocked")
	}
	hot.ProcessCPU = 99
	g.Update(hot)
	g.Update(hot)
	if g.Acquire() {
		t.Fatal("own CPU saturation not protected")
	}
	g.Update(sampleHealthy())
	if !g.Acquire() {
		t.Fatal("did not recover from pressure")
	}
}
