package main

import "testing"

func TestResumeCreditRateBound(t *testing.T) {
	for _, x := range []struct {
		rate float64
		want int
	}{{0, 512 * 1024}, {8, 128 * 1024}, {35, 437500}, {1000, 1024 * 1024}} {
		if got := resumeCreditLimit(x.rate); got != x.want {
			t.Fatalf("rate %.1f: %d want %d", x.rate, got, x.want)
		}
	}
}

func TestResumeRegistryFollowsAdaptiveAdmission(t *testing.T) {
	if got := resumeRegistryLimit(Config{CapacityMode: "auto", MaxStreams: 1024}); got != 4096 {
		t.Fatalf("auto registry fixed to initial capacity: %d", got)
	}
	if got := resumeRegistryLimit(Config{CapacityMode: "fixed", MaxStreams: 256}); got != 256 {
		t.Fatalf("fixed quota not respected: %d", got)
	}
}
