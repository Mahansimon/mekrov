package main

import "testing"

func TestLatencyPacingMeasuredDemand(t *testing.T) {
	var c latencyController
	if got := c.step(150, 0, 0, 4); got != 0 {
		t.Fatal(got)
	}
	if got := c.step(155, 40, 0, 4); got != 0 {
		t.Fatal("healthy path unexpectedly capped", got)
	}
	if got := c.step(350, 40, 0, 4); got != 0 {
		t.Fatal("single slow sample capped", got)
	}
	limited := c.step(350, 40, 0, 4)
	if limited != 36 {
		t.Fatalf("expected measured 10%% headroom, got %d", limited)
	}
	for i := 0; i < 3; i++ {
		c.step(155, 32, 1, 4)
	}
	if c.capMbps <= limited {
		t.Fatalf("healthy lanes did not recover rate: %d", c.capMbps)
	}
	for i := 0; i < 5; i++ {
		c.step(155, 0, 0, 4)
	}
	if c.capMbps != 0 {
		t.Fatal("idle rate cap not released")
	}
}

func TestLatencyPacingCapacityFallsBelowOldPeak(t *testing.T) {
	var c latencyController
	c.step(100, 50, 0, 4)
	c.step(120, 50, 0, 4)
	// Real reported route dropped from roughly 50 Mbps to ~11 Mbps.
	c.step(700, 11, 0, 4)
	limited := c.step(700, 11, 0, 4)
	if limited != 9 {
		t.Fatalf("historical peak prevents adapting to current throughput: %d", limited)
	}
	c.step(110, 9, 0, 4)
	c.step(110, 9, 0, 4)
	if c.step(110, 9, 0, 4) <= limited {
		t.Fatal("healthy path could not recover")
	}
}

func TestLatencyPacingStalledDemand(t *testing.T) {
	var c latencyController
	c.step(110, 20, 0, 4)
	c.stepWithDemand(0, 0, 4, 4, true)
	if got := c.stepWithDemand(0, 0, 4, 4, true); got <= 0 || got >= 20 {
		t.Fatalf("stalled demand was not backed off: %d", got)
	}
}

func TestLatencyPacingDoesNotRatchetOwnCap(t *testing.T) {
	var c latencyController
	c.step(100, 50, 0, 4)
	c.stepWithDemand(700, 11, 0, 4, true)
	cap := c.stepWithDemand(700, 11, 0, 4, true)
	if cap != 9 {
		t.Fatalf("initial cap %d", cap)
	}
	// Delivered goodput reflects our cap, not a new capacity estimate.
	for i := 0; i < 24; i++ {
		if got := c.stepWithDemand(700, 8.5, 0, 4, true); got != cap {
			t.Fatalf("self-inflicted rate ratchet %d -> %d at step %d", cap, got, i)
		}
	}
	// A genuine second collapse is still handled.
	for i := 0; i < 3; i++ {
		c.stepWithDemand(700, 4, 0, 4, true)
	}
	if got := c.stepWithDemand(700, 4, 0, 4, true); got >= cap || got < 2 {
		t.Fatalf("real shortfall not handled: %d", got)
	}
	got := c.capMbps
	for i := 0; i < 8; i++ {
		if c.stepWithDemand(0, 0, 4, 4, true) != got {
			t.Fatal("unmeasurable stall ratcheted limit again")
		}
	}
}

func TestRateRecoveryUsesFreshMedianProbes(t *testing.T) {
	s := RouteState{RTT: 7000, History: []float64{6000, 100}}
	v, ok := freshProbeRTT(s)
	if !ok || v != 100 {
		t.Fatal("stale smoothed score throttled recovered path")
	}
	s.Error = "timeout"
	if _, ok = freshProbeRTT(s); ok {
		t.Fatal("failed probe counted as success")
	}
	if got := medianProbeRTT([]float64{100, 110, 120, 6000}); got != 115 {
		t.Fatalf("single stalled lane biased aggregate %v", got)
	}
}

func TestEarlyMeasuredQueueStartsPacingWithoutTimeout(t *testing.T) {
	var c latencyController
	c.step(100, 0, 0, 4)
	if got := c.stepObserved(450, 11, 0, 4, true, true); got != 9 {
		t.Fatalf("expected early measured cap, got %d", got)
	}
}

func TestAbruptCollapseLeavesDrainHeadroom(t *testing.T) {
	var c latencyController
	c.step(110, 35, 0, 4)
	c.stepWithDemand(500, 35, 0, 4, true)
	old := c.stepWithDemand(500, 35, 0, 4, true)
	if old != 31 {
		t.Fatal(old)
	}
	c.stepWithDemand(800, 11, 0, 4, true)
	got := c.stepWithDemand(800, 11, 0, 4, true)
	if got != 8 {
		t.Fatalf("expected temporary drain headroom, got %d", got)
	}
	for i := 0; i < 8; i++ {
		if c.stepWithDemand(800, 8, 0, 4, true) != got {
			t.Fatal("drain cap ratcheted")
		}
	}
}
