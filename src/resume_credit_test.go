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
