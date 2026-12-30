package resumeprototype

import (
	"context"
	"testing"
)

func TestReplayBudgetPressureHysteresis(t *testing.T) {
	b := NewBudget(12 * Block)
	ctx := context.Background()
	if !b.reserve(ctx, 8*Block, false) || b.pressured.Load() {
		t.Fatal("premature pressure")
	}
	if !b.reserve(ctx, Block, false) || !b.pressured.Load() {
		t.Fatal("pressure not entered")
	}
	b.release(Block)
	if b.pressured.Load() {
		t.Fatal("pressure did not clear")
	}
	b.release(8 * Block)
	u, _ := b.Stats()
	if u != 0 {
		t.Fatal("budget not reclaimed", u)
	}
}

func TestReplayPressureDoesNotThrottleIdleScratch(t *testing.T) {
	b := NewBudget(64 * 1024 * 1024)
	if !b.admit(49*1024*1024) || b.pressured.Load() {
		t.Fatal("scratch-only pressure")
	}
	if !b.reserve(context.Background(), 512*1024, false) || b.pressured.Load() {
		t.Fatal("one active flow throttled")
	}
	if !b.reserve(context.Background(), 8*1024*1024, false) || !b.pressured.Load() {
		t.Fatal("many buffered payloads not detected")
	}
	b.release(8 * 1024 * 1024)
	if b.pressured.Load() {
		t.Fatal("pressure retained after replay drained")
	}
	b.release(512 * 1024)
	b.releaseScratch(49 * 1024 * 1024)
	u, _ := b.Stats()
	if u != 0 || b.replay != 0 {
		t.Fatal("accounting leaked", u, b.replay)
	}
}
