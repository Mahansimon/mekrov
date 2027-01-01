package main

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"unicode/utf8"
)

// Keep a bounded, read-only snapshot on the home screen. A slow or unreachable
// managed daemon must never block the menu for the full interactive API timeout.
const homeTunnelLimit = 3

type homeTunnel struct {
	name      string
	stats     Stats
	available bool
}

type homeSection struct {
	title string
	rows  []homeAction
}

type homeAction struct {
	number int
	label  string
}

// Old action IDs are deliberately stable; new entries are appended.
var homeSections = []homeSection{
	{"CONNECT", []homeAction{{1, "Create Server"}, {2, "Create Client"}, {3, "Manage Tunnels"}}},
	{"NETWORK", []homeAction{{4, "Smart Tunneling"}, {5, "Gaming Mode"}, {6, "Benchmark"}, {7, "TUN Network"}, {8, "FRP Port Forwarding"}}},
	{"SYSTEM", []homeAction{{9, "Doctor & Settings"}, {10, "Live Analytics"}, {11, "Backup & Restore"}, {12, "Update Mekrov"}}},
	{"TOOLS", []homeAction{{13, "Connection Test"}, {14, "Mekrov xDiRvs"}}},
}

func homeSnapshot(ns []string) []homeTunnel {
	if len(ns) > homeTunnelLimit {
		ns = ns[:homeTunnelLimit]
	}
	result := make([]homeTunnel, len(ns))
	var wg sync.WaitGroup
	for i, n := range ns {
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			s, err := quickStatus(n)
			result[i] = homeTunnel{name: n, stats: s, available: err == nil}
		}(i, n)
	}
	wg.Wait()
	return result
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

// A narrow terminal must still be able to display all visible data. Long words
// (including IPv6 addresses) are hard-wrapped rather than overflowing the pane.
func terminalWrap(s string, width int) []string {
	if width < 1 {
		width = 1
	}
	var out []string
	var line string
	for _, word := range strings.Fields(s) {
		parts := []rune(word)
		if line != "" && runeLen(line)+1+len(parts) > width {
			out = append(out, line)
			line = ""
		}
		for len(parts) > width {
			out = append(out, string(parts[:width]))
			parts = parts[width:]
		}
		if len(parts) == 0 {
			continue
		}
		if line != "" {
			line += " "
		}
		line += string(parts)
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

func fitLabel(s string, width int) string {
	if width < 1 {
		return ""
	}
	rs := []rune(s)
	if len(rs) <= width {
		return s
	}
	if width == 1 {
		return "…"
	}
	return string(rs[:width-1]) + "…"
}

func valueBar(used, limit, width int, accent string) string {
	if width < 1 {
		return ""
	}
	n := 0
	if limit > 0 && used > 0 {
		n = int(math.Round(float64(width) * float64(used) / float64(limit)))
		if n == 0 {
			n = 1
		}
	}
	if n > width {
		n = width
	}
	return color(strings.Repeat("━", n), accent, true) + color(strings.Repeat("━", width-n), "rule", false)
}

func homeBanner() {
	// Avoid block art wider than a mobile pane. The network motif indicates the
	// product, not the current connection state.
	w := columns() - 2
	left := "◈  MEKROV"
	right := "v" + version
	fmt.Println("  " + color(left, "ice", true) + strings.Repeat(" ", max(1, w-runeLen(left)-runeLen(right))) + color(right, "dim", false))
	text("  T U N N E L   E N G I N E", "dim")
	// Keep contrast with normal Termius backgrounds; never force terminal colors.
	fmt.Println("  " + color(strings.Repeat("━", min(10, w)), "blue", true) + color(strings.Repeat("━", max(0, w-10)), "rule", false))
}

func homeRow(n int, label string) {
	icons := []string{"×", "↗", "↙", "◇", "◎", "✦", "▥", "▦", "⇄", "⊕", "≋", "▣", "↻"}
	icon := "◇"
	if n >= 0 && n < len(icons) {
		icon = icons[n]
	}
	prefix := fmt.Sprintf("%02d", n)
	fmt.Println("  " + color(prefix, "blue", true) + "  " + color(icon, "ice", false) + " " + color(label, "white", false))
}

func homeStatusLine(t homeTunnel) {
	state, col, icon := "Unavailable", "dim", "○"
	if t.available {
		state = nativeConnectionView(t.stats).state
		switch state {
		case stateConnected:
			col, icon = "green", "●"
		case stateDisconnected:
			col, icon = "red", "●"
		default:
			col, icon = "gold", "◌"
		}
	}
	space := max(1, columns()-6-runeLen(state))
	fmt.Println("  " + color(icon+" ", col, true) + color(fitLabel(t.name, space), "white", true) + "  " + color(state, col, false))
	if t.available && t.stats.StreamLimit > 0 {
		s := t.stats
		caption := fmt.Sprintf("%d/%d slots", s.StreamSlotsUsed, s.StreamLimit)
		width := max(4, min(20, columns()-7-runeLen(caption)))
		fmt.Println("    " + valueBar(s.StreamSlotsUsed, s.StreamLimit, width, col) + "  " + color(caption, "dim", false))
	}
}

func drawHome(totalNative, totalFRP int, ts []homeTunnel) {
	homeBanner()
	text(fmt.Sprintf("  %d core  ·  %d FRP configured", totalNative, totalFRP), "white")
	if totalNative == 0 {
		text("  ○  No core tunnel configured", "dim")
	} else {
		for _, t := range ts {
			homeStatusLine(t)
		}
		if totalNative > len(ts) {
			text(fmt.Sprintf("  +%d more in Manage Tunnels", totalNative-len(ts)), "dim")
		}
	}
	for _, section := range homeSections {
		fmt.Println()
		fmt.Println("  " + color("▸ "+section.title, "ice", true))
		for _, option := range section.rows {
			homeRow(option.number, option.label)
		}
	}
	homeRow(0, "Exit")
	fmt.Println()
	fmt.Println("  " + color(strings.Repeat("─", columns()-2), "rule", false))
}
