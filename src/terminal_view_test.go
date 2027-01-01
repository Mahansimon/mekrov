package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestHomeActionsStableAndUnique(t *testing.T) {
	expected := []string{"Create Server", "Create Client", "Manage Tunnels", "Smart Tunneling", "Gaming Mode", "Benchmark", "TUN Network", "FRP Port Forwarding", "Doctor & Settings", "Live Analytics", "Backup & Restore", "Update Mekrov", "Connection Test", "Mekrov xDiRvs"}
	n := 0
	for _, s := range homeSections {
		for _, o := range s.rows {
			if n >= len(expected) || o.number != n+1 || o.label != expected[n] {
				t.Fatalf("unexpected action %+v at %d", o, n)
			}
			n++
		}
	}
	if n != len(expected) {
		t.Fatalf("missing action count: %d", n)
	}
	out := uiInput(t, "", func() { drawHome(0, 0, nil) })
	for i, label := range expected {
		if strings.Count(out, fmt.Sprintf("  %02d  ", i+1)) != 1 || !strings.Contains(out, " "+label+"\n") {
			t.Errorf("action not displayed once: %s", label)
		}
	}
	if !strings.Contains(out, "  00  × Exit") || !strings.Contains(out, "No core tunnel configured") {
		t.Fatalf("bad empty-state output %q", out)
	}
	if strings.Contains(out, "Connected") {
		t.Fatal("empty state implies active connection")
	}
}

func TestHomeStatusOutputIsMeasuredAndBounded(t *testing.T) {
	out := uiInput(t, "", func() {
		drawHome(4, 2, []homeTunnel{
			{name: "test-tunnel-a", available: true, stats: Stats{PeerState: stateConnected, StreamLimit: 128, StreamSlotsUsed: 25}},
			{name: "test-tunnel-b", available: true, stats: Stats{PeerState: stateWaiting}},
			{name: "test-tunnel-c"},
		})
	})
	for _, want := range []string{"4 core  ·  2 FRP configured", "Connected", "25/128 slots", "Waiting", "Unavailable", "+1 more"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "0/0 slots") {
		t.Fatal("unavailable quota must not be presented as a measurement")
	}
	for _, line := range strings.Split(out, "\n") {
		if runeLen(line) > 48 {
			t.Errorf("overwide output: %q", line)
		}
	}
}

func TestTerminalWrappingNarrow(t *testing.T) {
	text := "a 2001:db8:0:1:abcd:ef12:3456:7890 transport 配置 and route"
	for _, w := range []int{8, 12, 22, 32, 48} {
		for _, line := range terminalWrap(text, w) {
			if runeLen(line) > w {
				t.Errorf("width %d overflow %q", w, line)
			}
		}
	}
	if got := fitLabel("abcdef", 3); got != "ab…" {
		t.Fatalf("fit label %q", got)
	}
}
