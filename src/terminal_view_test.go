package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestHomeActionsStableAndUnique(t *testing.T) {
	expected := []string{"Create Server", "Create Client", "Manage Tunnels", "Smart Tunneling", "Gaming Mode", "Benchmark", "TUN Network", "FRP Port Forwarding", "Doctor & Settings", "Live Analytics", "Backup & Restore", "Update Mekrov", "Connection Test", "Mekrov xDiRvs", "Check Port", "Web Panel"}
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
	out := uiInput(t, "", func() { drawHome(0, 0, 0, nil) })
	for i, label := range expected {
		if strings.Count(out, fmt.Sprintf("  %02d  ", i+1)) != 1 || !strings.Contains(out, " "+label+"\n") {
			t.Errorf("action not displayed once: %s", label)
		}
	}
	if !strings.Contains(out, "  00  × Exit") || !strings.Contains(out, "No tunnel configured") {
		t.Fatalf("bad empty-state output %q", out)
	}
	if strings.Contains(out, "Connected") {
		t.Fatal("empty state implies active connection")
	}
}

func TestHomeStatusOutputIsMeasuredAndBounded(t *testing.T) {
	out := uiInput(t, "", func() {
		drawHome(4, 2, 0, []homeTunnel{
			{name: "test-tunnel-a", available: true, stats: Stats{PeerState: stateConnected, StreamLimit: 128, StreamSlotsUsed: 25}},
			{name: "test-tunnel-b", available: true, stats: Stats{PeerState: stateWaiting}},
			{name: "test-tunnel-c"},
		})
	})
	for _, want := range []string{"4 core · 2 FRP · 0 xDiRvs configured", "Connected", "25/128 slots", "Waiting", "Unavailable", "+1 more"} {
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

func TestHomeResponsiveMenu(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	for _, width := range []int{24, 28, 32, 40, 48, 59, 60, 64, 72, 80} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			out := uiInput(t, "", func() {
				drawHomeWidth(4, 2, 0, []homeTunnel{
					{name: "test-tunnel-a-very-long-name", available: true, stats: Stats{PeerState: stateConnected, StreamLimit: 25000000, StreamSlotsUsed: 20000000}},
					{name: "test", available: true, stats: Stats{PeerState: stateWaiting}},
					{name: "unreachable"},
				}, width)
			})
			for _, line := range strings.Split(out, "\n") {
				if runeLen(line) > width {
					t.Fatalf("home line wider than %d: %q", width, line)
				}
			}
			for _, s := range homeSections {
				for _, a := range s.rows {
					prefix := fmt.Sprintf("  %02d  ", a.number)
					if n := strings.Count(out, prefix); n != 1 {
						t.Errorf("width %d action %d rendered %d times", width, a.number, n)
					}
					content := width - 2
					var restored []string
					for i, line := range homeActionLines(a, content) {
						if line.width != runeLen(line.styled) || line.width > content {
							t.Fatalf("action %d width mismatch: %+v", a.number, line)
						}
						value := strings.TrimSpace(line.styled)
						if i == 0 {
							value = strings.TrimSpace(strings.TrimPrefix(value, fmt.Sprintf("%02d", a.number)))
							if runeLen(value) > 0 && !strings.HasPrefix(a.label, value) {
								// Decorative icon in a fitting row; keep the label.
								value = strings.TrimSpace(strings.Join(strings.Fields(value)[1:], " "))
							}
						}
						restored = append(restored, value)
					}
					if got := strings.Join(restored, " "); got != a.label {
						t.Fatalf("action %d lost label: %q != %q", a.number, got, a.label)
					}
				}
			}
			for _, want := range []string{"TEST & ICMP", "Mekrov xDiRvs", "Connection Test", "Connected", "Waiting", "Unavailable", "+1 more"} {
				if !strings.Contains(out, want) {
					t.Errorf("expected %q in width %d output", want, width)
				}
			}
		})
	}
}

func TestHomeSingleColumnAtEveryWidth(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	// Use the rendered lines rather than only testing the underlying model.
	// Every action starts at the same left margin and owns its own row.
	actionPattern := regexp.MustCompile(`\d{2}  `)
	for width := 24; width <= 80; width++ {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			lines := homeMenuLines(width)
			var want []string
			for _, group := range homeSections {
				want = append(want, "  ▸ "+group.title)
				for _, action := range group.rows {
					want = append(want, fmt.Sprintf("  %02d  ", action.number))
				}
			}
			want = append(want, "  00  ")

			var got []string
			for _, line := range lines {
				if line.width > width || line.width != runeLen(line.styled) {
					t.Fatalf("bad visible width %d: %+v", width, line)
				}
				if strings.HasPrefix(line.styled, "  ▸ ") {
					got = append(got, line.styled)
				}
				matches := actionPattern.FindAllStringIndex(line.styled, -1)
				if len(matches) > 0 {
					if len(matches) != 1 || matches[0][0] != 2 {
						t.Fatalf("menu action not on its own left-aligned row at width %d: %q", width, line.styled)
					}
					got = append(got, line.styled[:matches[0][1]])
				}
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("unexpected menu order at width %d: got %q; want %q", width, got, want)
			}
		})
	}
	for _, group := range homeSections {
		if group.title == "TEST & ICMP" {
			if len(group.rows) != 3 || group.rows[0].number != 13 || group.rows[1].number != 14 || group.rows[2].number != 15 {
				t.Fatal("connection test and independent ICMP menu IDs changed")
			}
			return
		}
	}
	t.Fatal("missing separate test / ICMP menu group")
}
