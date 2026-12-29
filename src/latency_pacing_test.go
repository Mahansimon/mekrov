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
		t.Fatalf("expected measured 10%% headroom, got %g", limited)
	}
	for i := 0; i < 3; i++ {
		c.step(155, 32, 1, 4)
	}
	if c.capMbps <= limited {
		t.Fatalf("healthy lanes did not recover rate: %g", c.capMbps)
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
		t.Fatalf("historical peak prevents adapting to current throughput: %g", limited)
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
		t.Fatalf("stalled demand was not backed off: %g", got)
	}
}

func TestLatencyPacingDoesNotRatchetOwnCap(t *testing.T) {
	var c latencyController
	c.step(100, 50, 0, 4)
	c.stepWithDemand(700, 11, 0, 4, true)
	cap := c.stepWithDemand(700, 11, 0, 4, true)
	if cap != 9 {
		t.Fatalf("initial cap %g", cap)
	}
	// Delivered goodput reflects our cap, not a new capacity estimate.
	for i := 0; i < 24; i++ {
		if got := c.stepWithDemand(700, 8.5, 0, 4, true); got != cap {
			t.Fatalf("self-inflicted rate ratchet %g -> %g at step %d", cap, got, i)
		}
	}
	// A genuine second collapse is still handled.
	for i := 0; i < 3; i++ {
		c.stepWithDemand(700, 4, 0, 4, true)
	}
	if got := c.stepWithDemand(700, 4, 0, 4, true); got >= cap || got < 2 {
		t.Fatalf("real shortfall not handled: %g", got)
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
		t.Fatalf("expected early measured cap, got %g", got)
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
		t.Fatalf("expected temporary drain headroom, got %g", got)
	}
	for i := 0; i < 8; i++ {
		if c.stepWithDemand(800, 8, 0, 4, true) != got {
			t.Fatal("drain cap ratcheted")
		}
	}
}

// Reproduction of the field report: physical transport has headroom, but
// the authenticated mux RTT stays elevated while data hits the applied cap.
func TestFieldPacingRecovery(t *testing.T) {
	c := latencyController{baseline: 90, capMbps: 20, lastDelivered: 20.5}
	for i := 0; i < 80; i++ {
		c.stepPathObserved(315, float64(min(c.capMbps, 45))+0.5, 0, 4, true, false, true)
	}
	if c.capMbps < 35 {
		t.Fatalf("sustained demand stayed trapped at %g Mbps", c.capMbps)
	}
}
func TestRateProbeRollsBackWhenCapacityUnchanged(t *testing.T) {
	c := latencyController{baseline: 90, capMbps: 20, lastDelivered: 20.5}
	for i := 0; i < 80; i++ {
		got := c.stepPathObserved(315, 20.5, 0, 4, true, false, true)
		if got < 20 || got > 22 {
			t.Fatalf("unproven increase ratcheted rate: %g", got)
		}
	}
	for i := 0; i < 5 && c.probeBase > 0; i++ {
		c.stepPathObserved(315, 20.5, 0, 4, true, false, true)
	}
	if c.capMbps != 20 || c.probeBase != 0 {
		t.Fatalf("failed probe did not restore cap: %g", c.capMbps)
	}
}
func TestRateProbeNeedsIndependentEvidenceAndBacksOff(t *testing.T) {
	c := latencyController{baseline: 90, capMbps: 20, lastDelivered: 20}
	for i := 0; i < 30; i++ {
		if c.stepPathObserved(315, 20, 0, 4, true, false, false) != 20 {
			t.Fatal("probe without physical evidence")
		}
	}
	for i := 0; i < 5; i++ {
		c.stepPathObserved(315, 20, 0, 4, true, false, true)
	}
	if c.capMbps != 22 {
		t.Fatalf("expected bounded trial: %g", c.capMbps)
	}
	if got := c.stepPathObserved(620, 20, 0, 4, true, false, false); got != 20 {
		t.Fatalf("worsening queue did not roll back: %g", got)
	}
	for i := 0; i < 4; i++ {
		c.stepPathObserved(800, 8, 2, 4, true, false, false)
	}
	if c.capMbps >= 20 {
		t.Fatalf("real collapse not handled: %g", c.capMbps)
	}
}
func TestClearTCPPathRequiresValidKernelHeadroom(t *testing.T) {
	p := carrierPathReading{rttMs: 89, minRTTMs: 83, wnd: 2852 * 1024}
	if !clearTCPPath(p) {
		t.Fatal("field measurements should permit a bounded experiment")
	}
	p.minRTTMs = 0
	if clearTCPPath(p) {
		t.Fatal("unknown minimum should not authorize probe")
	}
	p.minRTTMs = 83
	p.rttMs = 220
	if clearTCPPath(p) {
		t.Fatal("physical queueing should prevent probe")
	}
	p.rttMs = 89
	p.wnd = 6144
	if clearTCPPath(p) {
		t.Fatal("small advertised window should prevent probe")
	}
}
func TestRateProbeIgnoresOneTransientMissingSample(t *testing.T) {
	c := latencyController{baseline: 90, capMbps: 20, lastDelivered: 20.5}
	for i := 0; i < 5; i++ {
		c.stepPathObserved(315, 20.5, 0, 4, true, false, true)
	}
	if c.capMbps != 22 {
		t.Fatal(c.capMbps)
	}
	if got := c.stepPathObserved(315, 22.5, 1, 4, true, false, false); got != 22 {
		t.Fatalf("one missing sample aborted trial: %g", got)
	}
	for i := 0; i < 4; i++ {
		c.stepPathObserved(315, 22.5, 0, 4, true, false, true)
	}
	if c.probeBase != 0 || c.capMbps != 22 {
		t.Fatalf("confirmed rate did not stick: %g", c.capMbps)
	}
}

func TestImmediateMeasuredCollapseDoesNotRatchet(t *testing.T) {
	c := latencyController{baseline: 150, capMbps: 32, lastDelivered: 32}
	if got := c.stepPathObserved(150, 11, 0, 4, true, true, false); got != 8 {
		t.Fatalf("confirmed early collapse waited for a probe timeout: %g", got)
	}
	for i := 0; i < 8; i++ {
		if got := c.stepPathObserved(800, 8, 0, 4, true, true, false); got != 8 {
			t.Fatalf("early drain ratcheted near-cap delivery: %g", got)
		}
	}
}

func TestFieldBelowTwoMbps(t *testing.T) {
	// Measured four-lane path collapsed to approx 1.5 Mbps with outstanding
	// TCP bytes and delayed probes, while the previous cap was 20 Mbps.
	c := latencyController{baseline: 90, capMbps: 20, lastDelivered: 20}
	if got := c.stepPathObserved(400, 1.5, 0, 4, true, true, false); got != 20 {
		t.Fatalf("single transient low sample capped: %g", got)
	}
	got := c.stepPathObserved(400, 1.5, 0, 4, true, true, false)
	if got < 1 || got > 1.2 {
		t.Fatalf("did not drain low capacity: %g", got)
	}
	for i := 0; i < 20; i++ {
		if cap := c.stepPathObserved(400, got*0.95, 0, 4, true, true, false); cap != got {
			t.Fatalf("self ratchet %g → %g", got, cap)
		}
	}
	// A genuinely recovered path can ramp up without a discrete 2 Mbps jump.
	for i := 0; i < 3; i++ {
		c.stepPathObserved(95, c.capMbps, 0, 4, true, false, false)
	}
	if c.capMbps <= got || c.capMbps >= 2 {
		t.Fatal("invalid fractional recovery", c.capMbps)
	}
}
func TestLowRateRequiresIndependentQueueEvidence(t *testing.T) {
	c := latencyController{baseline: 90}
	for i := 0; i < 8; i++ {
		c.stepPathObserved(400, 1.2, 0, 4, true, false, false)
	}
	if c.capMbps != 0 {
		t.Fatal("low delivery without queue imposed cap", c.capMbps)
	}
	c.stepPathObserved(400, 1.2, 0, 4, true, true, false)
	got := c.stepPathObserved(400, 1.2, 0, 4, true, true, false)
	if got <= 0 || got >= 1.2 {
		t.Fatal("confirmed low rate ignored", got)
	}
	for i := 0; i < 8; i++ {
		if c.stepPathObserved(0, 0, 4, 4, true, false, false) != got {
			t.Fatal("zero ACK ratcheted cap")
		}
	}
}
