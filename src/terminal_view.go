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
	{"TUNNELS", []homeAction{{1, "Create Server"}, {2, "Create Client"}, {3, "Manage Tunnels"}}},
	{"NETWORK", []homeAction{{4, "Smart Tunneling"}, {5, "Gaming Mode"}, {6, "Benchmark"}, {7, "TUN Network"}, {8, "FRP Port Forwarding"}}},
	{"SYSTEM", []homeAction{{9, "Doctor & Settings"}, {10, "Live Analytics"}, {11, "Backup & Restore"}, {12, "Update Mekrov"}}},
	{"TEST & ICMP", []homeAction{{13, "Connection Test"}, {14, "Mekrov xDiRvs"}}},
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

// A home line tracks its display width independently of ANSI styling.
// The glyphs used here are all single-column terminal symbols, not emoji.
type homeLine struct {
	styled string
	width  int
}

func homeStyled(s, accent string, bold bool) homeLine {
	return homeLine{styled: color(s, accent, bold), width: runeLen(s)}
}

func homeJoin(parts ...homeLine) homeLine {
	var line homeLine
	for _, part := range parts {
		line.styled += part.styled
		line.width += part.width
	}
	return line
}

func homePlain(s string) homeLine {
	return homeLine{styled: s, width: runeLen(s)}
}

func homeSpaces(n int) homeLine {
	return homePlain(strings.Repeat(" ", max(0, n)))
}

func homeBanner(width int) {
	// Preserve the familiar wordmark, version and accent rule. The shorter
	// subtitle avoids a gratuitous wrap in the phone portrait layout.
	w := width - 2
	left := "◈  MEKROV"
	right := "v" + version
	fmt.Println("  " + color(left, "ice", true) + strings.Repeat(" ", max(1, w-runeLen(left)-runeLen(right))) + color(right, "dim", false))
	fmt.Println("  " + color("TUNNEL ENGINE", "dim", false))
	fmt.Println("  " + color(strings.Repeat("━", min(10, w)), "blue", true) + color(strings.Repeat("━", max(0, w-10)), "rule", false))
}

func homeActionLines(a homeAction, width int) []homeLine {
	icons := []string{"×", "↗", "↙", "◇", "◎", "✦", "▥", "▦", "⇄", "⊕", "≋", "▣", "↻", "⊙", "≋"}
	icon := "◇ "
	if a.number >= 0 && a.number < len(icons) {
		icon = icons[a.number] + " "
	}
	prefix := fmt.Sprintf("%02d  ", a.number)
	if runeLen(prefix+icon+a.label) > width {
		// Keep the action number and every character of its name on narrow
		// screens. Only the decorative icon may be omitted.
		icon = ""
	}
	pad := runeLen(prefix + icon)
	var out []homeLine
	for i, label := range terminalWrap(a.label, max(1, width-pad)) {
		if i == 0 {
			out = append(out, homeJoin(homeStyled(prefix, "blue", true), homeStyled(icon, "ice", false), homeStyled(label, "white", false)))
		} else {
			out = append(out, homeJoin(homeSpaces(pad), homeStyled(label, "white", false)))
		}
	}
	return out
}

func homeSectionLines(s homeSection, width int) []homeLine {
	lines := []homeLine{homeStyled("▸ "+s.title, "ice", true)}
	for _, a := range s.rows {
		lines = append(lines, homeActionLines(a, width)...)
	}
	return lines
}

// On landscape/wide terminals the menu is a compact grid of four ordered
// groups. On portrait terminals it is an intact, single-column numbered list.
// IDs and action labels are unchanged in both presentations.
func homeMenuLines(width int) []homeLine {
	content := width - 2
	indent := homeSpaces(2)
	var lines []homeLine
	if width >= 60 {
		const gap = 3
		leftWidth := (content - gap) / 2
		rightWidth := content - gap - leftWidth
		for i := 0; i < len(homeSections); i += 2 {
			if i != 0 {
				lines = append(lines, homePlain(""))
			}
			left := homeSectionLines(homeSections[i], leftWidth)
			right := homeSectionLines(homeSections[i+1], rightWidth)
			for row := 0; row < max(len(left), len(right)); row++ {
				var l, r homeLine
				if row < len(left) {
					l = left[row]
				}
				if row < len(right) {
					r = right[row]
				}
				if r.width == 0 {
					lines = append(lines, homeJoin(indent, l))
				} else {
					lines = append(lines, homeJoin(indent, l, homeSpaces(leftWidth+gap-l.width), r))
				}
			}
		}
	} else {
		for _, section := range homeSections {
			for _, line := range homeSectionLines(section, content) {
				lines = append(lines, homeJoin(indent, line))
			}
		}
	}
	lines = append(lines, homePlain(""))
	for _, line := range homeActionLines(homeAction{0, "Exit"}, content) {
		lines = append(lines, homeJoin(indent, line))
	}
	return lines
}

func homeStatusLine(t homeTunnel, width int) {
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
	space := max(1, width-6-runeLen(state))
	fmt.Println("  " + color(icon+" ", col, true) + color(fitLabel(t.name, space), "white", true) + "  " + color(state, col, false))
	if t.available && t.stats.StreamLimit > 0 {
		s := t.stats
		caption := fmt.Sprintf("%d/%d slots", s.StreamSlotsUsed, s.StreamLimit)
		barWidth := min(16, width-6-runeLen(caption))
		if barWidth >= 4 {
			fmt.Println("    " + valueBar(s.StreamSlotsUsed, s.StreamLimit, barWidth, col) + "  " + color(caption, "dim", false))
		} else {
			for _, line := range terminalWrap(caption, width-4) {
				fmt.Println("    " + color(line, "dim", false))
			}
		}
	}
}

func homeCaption(s string, width int, accent string) {
	if runeLen(s) <= width-2 {
		fmt.Println("  " + color(s, accent, false))
		return
	}
	for _, line := range terminalWrap(s, width-2) {
		fmt.Println("  " + color(line, accent, false))
	}
}

func drawHomeWidth(totalNative, totalFRP int, ts []homeTunnel, width int) {
	homeBanner(width)
	// The counters describe only the engines the existing caller supplies.
	// In particular, do not imply that no independent ICMP tunnel exists.
	homeCaption(fmt.Sprintf("%d core  ·  %d FRP configured", totalNative, totalFRP), width, "white")
	if totalNative == 0 {
		homeCaption("○ No core tunnel configured", width, "dim")
	} else {
		for _, t := range ts {
			homeStatusLine(t, width)
		}
		if totalNative > len(ts) {
			homeCaption(fmt.Sprintf("+%d more in Manage Tunnels", totalNative-len(ts)), width, "dim")
		}
	}
	fmt.Println()
	for _, line := range homeMenuLines(width) {
		fmt.Println(line.styled)
	}
	fmt.Println("  " + color(strings.Repeat("─", width-2), "rule", false))
}

func drawHome(totalNative, totalFRP int, ts []homeTunnel) {
	drawHomeWidth(totalNative, totalFRP, ts, columns())
}
