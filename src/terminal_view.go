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
// Keep up to three instances of EACH engine type visible so that one engine
// cannot crowd every other engine out. The configured counts remain complete.
const homeTunnelLimit = 3

type homeKind uint8

const (
	homeCore homeKind = iota
	homeFRP
	homeXDI
)

type homeTunnel struct {
	name      string
	kind      homeKind
	stats     Stats
	available bool
	view      connectionView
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
	{"TEST & ICMP", []homeAction{{13, "Connection Test"}, {14, "Mekrov xDiRvs"}, {15, "Check Port"}}},
	{"WEB", []homeAction{{16, "Web Panel"}}},
}

// xDiRvs reports its own authenticated control channel. A live process or a
// missing status socket is not evidence that a peer is connected. Keep this
// read-only, using the same bounded service properties and query as the
// independent engine's management menu.
func homeXDIView(props map[string]string, status func() (XDIStatus, error)) connectionView {
	switch props["ActiveState"] {
	case "inactive", "failed", "deactivating":
		return connectionView{state: stateDisconnected}
	case "activating", "reloading":
		return connectionView{state: stateWaiting}
	case "active":
		s, err := status()
		if err != nil {
			return connectionView{state: stateUnknown}
		}
		if s.Connected {
			return connectionView{state: stateConnected}
		}
		// The engine has no reliable "ever connected" flag. Do not claim
		// a disconnect event when it only reports no current peer.
		return connectionView{state: "No peer"}
	default:
		return connectionView{state: stateUnknown}
	}
}

func homeSnapshot(ns, fs, xs []string) []homeTunnel {
	return homeSnapshotReaders(ns, fs, xs, quickStatus,
		func(n string) connectionView { return getConnectionView(n, true) },
		func(n string) connectionView {
			return homeXDIView(serviceProperties(xdiUnit(n)), func() (XDIStatus, error) { return xdiStatus(n) })
		})
}

// Existing quick readers are bounded (management sockets and systemd/journal
// commands). Sample independent families concurrently, without mutating state.
func homeSnapshotReaders(ns, fs, xs []string, core func(string) (Stats, error), frp, xdi func(string) connectionView) []homeTunnel {
	var result []homeTunnel
	for kind, names := range [][]string{ns, fs, xs} {
		for _, n := range names[:min(len(names), homeTunnelLimit)] {
			result = append(result, homeTunnel{name: n, kind: homeKind(kind)})
		}
	}
	var wg sync.WaitGroup
	for i := range result {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			t := &result[i]
			switch t.kind {
			case homeCore:
				s, err := core(t.name)
				t.stats, t.available = s, err == nil
			case homeFRP:
				t.view = frp(t.name)
			case homeXDI:
				t.view = xdi(t.name)
			}
		}(i)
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

// The home menu is always an intact, single-column numbered list, including
// on wide and landscape terminals. Keep the visual order identical to the
// action IDs; avoid moving later actions beside earlier sections.
func homeMenuLines(width int) []homeLine {
	content := width - 2
	indent := homeSpaces(2)
	var lines []homeLine
	for _, section := range homeSections {
		for _, line := range homeSectionLines(section, content) {
			lines = append(lines, homeJoin(indent, line))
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
	if t.kind == homeCore && t.available {
		state = nativeConnectionView(t.stats).state
	} else if t.kind != homeCore && t.view.state != "" && t.view.state != stateUnknown {
		state = t.view.state
		// Journal evidence proves registration, not application reachability.
		if t.kind == homeFRP && state == stateConnected {
			state = "Registered"
		}
	}
	switch state {
	case stateConnected, "Registered":
		col, icon = "green", "●"
	case stateDisconnected:
		col, icon = "red", "●"
	case "Unavailable", stateUnknown:
		col, icon = "dim", "○"
	default:
		col, icon = "gold", "◌"
	}
	space := max(1, width-6-runeLen(state))
	fmt.Println("  " + color(icon+" ", col, true) + color(fitLabel(t.name, space), "white", true) + "  " + color(state, col, false))
	if t.kind == homeCore && t.available && t.stats.StreamLimit > 0 {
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

func drawHomeWidth(totalNative, totalFRP, totalXDI int, ts []homeTunnel, width int) {
	homeBanner(width)
	homeCaption(fmt.Sprintf("%d core · %d FRP · %d xDiRvs configured", totalNative, totalFRP, totalXDI), width, "white")
	if totalNative+totalFRP+totalXDI == 0 {
		homeCaption("○ No tunnel configured", width, "dim")
	}
	for kind, family := range []struct {
		title, manage string
		total         int
	}{
		{"CORE", "Manage Tunnels", totalNative},
		{"FRP", "Manage FRP", totalFRP},
		{"xDiRvs", "Manage xDiRvs", totalXDI},
	} {
		if family.total == 0 {
			continue
		}
		homeCaption("▸ "+family.title, width, "ice")
		shown := 0
		for _, t := range ts {
			if t.kind == homeKind(kind) {
				homeStatusLine(t, width)
				shown++
			}
		}
		if family.total > shown {
			homeCaption(fmt.Sprintf("+%d more in %s", family.total-shown, family.manage), width, "dim")
		}
	}
	if totalFRP > 0 {
		homeCaption("FRP: registered proxy, not a traffic test.", width, "dim")
	}
	if totalXDI > 0 {
		homeCaption("xDiRvs: peer control state, not traffic.", width, "dim")
	}
	fmt.Println()
	for _, line := range homeMenuLines(width) {
		fmt.Println(line.styled)
	}
	fmt.Println("  " + color(strings.Repeat("─", width-2), "rule", false))
}

func drawHome(totalNative, totalFRP, totalXDI int, ts []homeTunnel) {
	drawHomeWidth(totalNative, totalFRP, totalXDI, ts, columns())
}
