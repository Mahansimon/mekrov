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
