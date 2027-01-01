package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/term"
)

// A board row reflects measured events only. Pending, starting and unavailable
// are distinct from a measured failure. Missing rates are shown as dashes.
type connectionBoardRow struct {
	ID             string  `json:"id"`
	TestedPort     string  `json:"tested_port,omitempty"`
	Status         string  `json:"status"`
	Phase          string  `json:"phase,omitempty"`
	Tried          int     `json:"tried,omitempty"`
	Total          int     `json:"total,omitempty"`
	OK             int     `json:"ok,omitempty"`
	RTT            float64 `json:"rtt_ms,omitempty"`
	RTTKnown       bool    `json:"rtt_known,omitempty"`
	Jitter         float64 `json:"jitter_ms,omitempty"`
	Worst          float64 `json:"worst_ms,omitempty"`
	Loss           float64 `json:"loss_pct,omitempty"`
	Down           float64 `json:"down_mbps,omitempty"`
	Up             float64 `json:"up_mbps,omitempty"`
	DownPeak       float64 `json:"down_peak_mbps,omitempty"`
	UpPeak         float64 `json:"up_peak_mbps,omitempty"`
	ConnectSeconds float64 `json:"connect_seconds,omitempty"`
	Detail         string  `json:"detail,omitempty"`
}

type connectionBoardReport struct {
	Rows     []connectionBoardRow `json:"rows"`
	Stage    string               `json:"stage"`
	Final    bool                 `json:"final"`
	Sequence uint64               `json:"seq,omitempty"`
	Retired  []string             `json:"retired,omitempty"`
}

func checkRowName(id string) string {
	c, _, ok := connectionCaseByID(id)
	if !ok {
		return id
	}
	name := checkCarrierName(c)
	return name + " / " + strings.ToUpper(c.Protocol)
}
func checkTestedPort(p connectionPlan, c connectionCase) string {
	if c.XDI {
		return fmt.Sprintf("ICMP ID %d", connectionXDILogicalID(p, c))
	}
	ctrl, pub, _ := connectionPorts(p, c)
	carrier := "TCP"
	if c.Ethernet {
		carrier = "Ethernet"
	} else if c.FRP == "quic" || c.FRP == "kcp" || isUDPTransport(c.Transport) {
		carrier = "UDP"
	}
	return fmt.Sprintf("%s control %d; target %s; loopback %s %d", carrier, ctrl, addrFor(p.Host, ctrl), strings.ToUpper(c.Protocol), pub)
}
func checkCarrierName(c connectionCase) string {
	if c.XDI {
		return "xDiRvs"
	}
	if c.Ethernet {
		return "Ethernet"
	}
	if c.FRP != "" {
		return "FRP " + strings.ToUpper(c.FRP)
	}
	names := map[string]string{"mekrov-tcp": "Mekrov TCP", "tcp-tls": "TCP/TLS", "wss": "WSS", "h2": "HTTP/2", "h3": "HTTP/3", "quic": "QUIC", "quic-datagram": "QUIC Dgram", "dtls": "DTLS", "kcp": "KCP+FEC", "kcp-lite": "KCP Lite"}
	if v, ok := names[c.Transport]; ok {
		return v
	}
	return c.ID
}

// This Mekrov-owned presentation follows the visual organization documented
// by BackPack's Connection Test (status markers, echoes, per-path progress,
// peak/average columns and verdict groups). All values come from the report;
// the renderer never substitutes a benchmark or guesses a measurement.
func checkNum(v float64, limit, decimals int, allowZero bool) string {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || (!allowZero && v == 0) {
		return "—"
	}
	if v == 0 {
		return fmt.Sprintf("%.*f", decimals, v)
	}
	for d := decimals; d >= 0; d-- {
		scaled := fmt.Sprintf("%.*f", d, v)
		if len(scaled) <= limit {
			if f := math.Round(v * math.Pow10(d)); f == 0 {
				// Do not turn a positive sample into an actual zero.
				if d > 0 && limit >= 4 {
					return "<0.1"
				}
				return "<1"
			}
			return scaled
		}
	}
	for _, unit := range []struct {
		scale  float64
		suffix string
	}{{1000, "k"}, {1e6, "M"}, {1e9, "G"}} {
		for d := 1; d >= 0; d-- {
			q := fmt.Sprintf("%.*f%s", d, v/unit.scale, unit.suffix)
			if v >= unit.scale && len(q) <= limit {
				return q
			}
		}
	}
	return ">max"
}

func checkPing(r connectionBoardRow, width int) string {
	if r.OK <= 0 || math.IsNaN(r.RTT) || math.IsInf(r.RTT, 0) || (r.RTT < 0 || (r.RTT == 0 && !r.RTTKnown)) {
		return "—"
	}
	if r.RTT < 1 {
		return "<1"
	}
	return checkNum(r.RTT, width, 0, true)
}

func checkBar(complete, total, width int) string {
	if total <= 0 || width < 1 {
		return ""
	}
	filled := min(width, max(0, width*complete/total))
	return strings.Repeat("▰", filled) + strings.Repeat("▱", width-filled)
}

// All live phases have a separate marker and readable caption. A connecting
// case starts visibly at zero; a queued speed test is not a completed test.
func checkStatus(r connectionBoardRow, width int) string {
	switch r.Phase {
	case "connecting":
		if r.ConnectSeconds > 0 && !math.IsNaN(r.ConnectSeconds) && !math.IsInf(r.ConnectSeconds, 0) {
			secs := int(math.Ceil(r.ConnectSeconds))
			if width >= 12 {
				return fitLabel(fmt.Sprintf("CONNECT %ds", secs), width)
			}
			if width >= 9 {
				return fitLabel(fmt.Sprintf("LINK %ds", secs), width)
			}
			if width >= 7 {
				return fitLabel(fmt.Sprintf("LINK%ds", secs), width)
			}
			return fitLabel(fmt.Sprintf("L%ds", secs), width)
		}
		if width >= 10 {
			return "CONNECTING"
		}
		if width >= 7 {
			return "CONNECT"
		}
		return "LINK"
	case "speed":
		if width >= 10 {
			return "SPEED TEST"
		}
		return "SPD"
	case "speed-down":
		if width >= 7 {
			return "↓ SPEED"
		}
		return "↓SPD"
	case "speed-up":
		if width >= 7 {
			return "↑ SPEED"
		}
		return "↑SPD"
	case "queued", "speed-queued":
		if width >= 6 {
			return "QUEUED"
		}
		return "QUE"
	}
	if r.Status == "testing" && r.Total > 0 {
		if width >= 12 {
			segments := width - 5
			return fmt.Sprintf("%s %3d%%", checkBar(r.Tried, r.Total, segments), 100*min(r.Total, max(r.Tried, 0))/r.Total)
		}
		return checkBar(r.Tried, r.Total, width)
	}
	var full, short string
	switch r.Status {
	case "ok":
		if checkUDP(r) {
			full, short = "ECHO OK", "ECHO"
		} else {
			full, short = "OK", "OK"
		}
	case "down":
		full, short = "DOWN", "DOWN"
	case "unstable":
		full, short = "UNSTABLE", "UNST"
	case "skipped":
		full, short = "SKIPPED", "SKIP"
	case "testing":
		full, short = "TESTING", "TEST"
	case "ready":
		full, short = "READY", "RDY"
	case "starting":
		full, short = "STARTING", "SET"
	default:
		full, short = "WAITING", "WAIT"
	}
	if runeLen(full) <= width {
		return full
	}
	return fitLabel(short, width)
}

func checkMark(r connectionBoardRow) (symbol, tone string) {
	switch r.Status {
	case "ok":
		return "●", "green"
	case "down":
		return "×", "red"
	case "unstable":
		return "◆", "gold"
	case "skipped":
		return "○", "dim"
	case "testing":
		if strings.HasPrefix(r.Phase, "speed") {
			return "◈", "ice"
		}
		return "◉", "gold"
	default:
		return "◌", "dim"
	}
}

func checkField(v string, n int) string {
	v = fitLabel(v, n)
	return v + strings.Repeat(" ", max(0, n-runeLen(v)))
}
func checkRight(v string, n int) string {
	v = fitLabel(v, n)
	return strings.Repeat(" ", max(0, n-runeLen(v))) + v
}
func checkTint(s, k string, colored bool, bold bool) string {
	if colored {
		return color(s, k, bold)
	}
	return s
}

// Abbreviate only when necessary; all IDs remain distinguishable even in
// the smallest supported terminal. The final detail view uses full names.
func checkCompactName(id string, width int) string {
	name := checkRowName(id)
	if runeLen(name) <= width {
		return name
	}
	c, _, ok := connectionCaseByID(id)
	if !ok {
		return fitLabel(name, width)
	}
	proto := strings.ToUpper(c.Protocol)
	full := checkCarrierName(c) + " " + proto
	if runeLen(full) <= width {
		return full
	}
	short := map[string]string{"mekrov-tcp": "MKV", "tcp-tls": "TLS", "wss": "WSS", "h2": "H2", "h3": "H3", "quic": "Q", "quic-datagram": "QD", "dtls": "DTLS", "kcp": "KF", "kcp-lite": "KL"}[c.Transport]
	if c.Ethernet {
		short = "ETH"
	}
	if c.XDI {
		short = "XDI"
	}
	if c.FRP != "" {
		short = map[string]string{"tcp": "FT", "quic": "FQ", "kcp": "FK"}[c.FRP]
	}
	return fitLabel(short+" "+proto, width)
}

func checkUDP(r connectionBoardRow) bool {
	c, _, ok := connectionCaseByID(r.ID)
	return ok && c.Protocol == "udp"
}

// Empty/unverified directions are shown as dashes. A speed-stage interruption
// can leave one direction genuinely measured; do not throw that result away.
func checkRates(r connectionBoardRow) (peakDown, peakUp, avgDown, avgUp float64) {
	if checkUDP(r) || (r.Status != "ok" && r.Status != "unstable" && !(r.Status == "testing" && (r.Phase == "speed" || r.Phase == "speed-down" || r.Phase == "speed-up"))) {
		return
	}
	return r.DownPeak, r.UpPeak, r.Down, r.Up
}

func checkEchoes(r connectionBoardRow) string {
	if r.Total <= 0 {
		return "—"
	}
	// ECHOES counts verified replies, not attempts. The progress bar
	// separately reflects Tried/Total, including missing responses.
	return fmt.Sprintf("%d/%d", r.OK, r.Total)
}

type checkLiveWidths struct{ name, ping, echo, status, rate int }

func checkLiveLayout(width int) checkLiveWidths {
	switch {
	case width >= 64:
		return checkLiveWidths{15, 6, 7, 13, 7}
	case width >= 48:
		return checkLiveWidths{12, 4, 7, 7, 5}
	case width >= 40:
		return checkLiveWidths{8, 4, 7, 5, 4}
	case width >= 32:
		return checkLiveWidths{9, 4, 7, 5, 0}
	default:
		return checkLiveWidths{8, 0, 7, 4, 0}
	}
}
func checkBoardLines(rows []connectionBoardRow, width int, gaming, colored bool) []string {
	c := checkLiveLayout(width)
	var output []string
	line := func(mark, name, ping, echo, status, a, b, tone string, head bool) string {
		s := checkTint(mark, tone, colored, true) + " " + checkField(name, c.name)
		if c.ping > 0 {
			s += " " + checkRight(ping, c.ping)
		}
		s += " " + checkRight(echo, c.echo) + " " + checkTint(checkField(status, c.status), tone, colored, !head)
		if c.rate > 0 {
			s += " " + checkRight(a, c.rate) + " " + checkRight(b, c.rate)
		}
		return strings.TrimRight(s, " ")
	}
	capA, capB := "MAX↓", "MAX↑"
	if gaming {
		capA, capB = "JIT", "LOSS"
	}
	heading := "TRANSPORT"
	if c.name < len(heading) {
		heading = "PATH"
	}
	output = append(output, line(" ", heading, "PING", "ECHOES", "STATUS", capA, capB, "dim", true))
	for _, r := range rows {
		mark, tone := checkMark(r)
		a, b := "—", "—"
		if gaming && r.OK > 0 && r.Status != "testing" {
			a = checkNum(r.Jitter, c.rate, 0, true)
			b = checkNum(r.Loss, max(3, c.rate-1), 1, true) + "%"
		} else if !gaming {
			d, u, _, _ := checkRates(r)
			a, b = checkNum(d, c.rate, 1, false), checkNum(u, c.rate, 1, false)
		}
		output = append(output, line(mark, checkCompactName(r.ID, c.name), checkPing(r, c.ping), checkEchoes(r), checkStatus(r, c.status), a, b, tone, false))
	}
	return output
}

func checkFinalGroup(r connectionBoardRow) int {
	switch r.Status {
	case "ok":
		return 0
	case "unstable":
		return 1
	case "down":
		return 2
	default:
		return 3
	}
}
func checkLatencyScore(r connectionBoardRow) float64 {
	if r.RTT < 0 || (r.RTT == 0 && !r.RTTKnown) || math.IsNaN(r.RTT) || math.IsInf(r.RTT, 0) {
		return math.Inf(1)
	}
	return r.RTT + r.Jitter*2 + r.Loss*10
}
func checkFinalGroups(rows []connectionBoardRow, gaming bool) [4][]connectionBoardRow {
	var groups [4][]connectionBoardRow
	for _, r := range rows {
		n := checkFinalGroup(r)
		groups[n] = append(groups[n], r)
	}
	sort.SliceStable(groups[0], func(i, j int) bool {
		a, b := groups[0][i], groups[0][j]
		if gaming {
			return checkLatencyScore(a) < checkLatencyScore(b)
		}
		_, _, downA, _ := checkRates(a)
		_, _, downB, _ := checkRates(b)
		return downA > downB
	})
	sort.SliceStable(groups[1], func(i, j int) bool { return groups[1][i].OK > groups[1][j].OK })
	return groups
}
func checkGroupTitle(i int) (string, string) {
	switch i {
	case 0:
		return "STEADY", "green"
	case 1:
		return "UNSTABLE", "gold"
	case 2:
		return "DOWN", "red"
	default:
		return "NOT RUN", "dim"
	}
}
func checkWrapNote(s string, width int) []string {
	// All detail received through the authenticated helper is still untrusted
	// terminal text. Normalize control characters and never allow it to draw.
	return terminalWrap(strings.Join(strings.Fields(safeLog(s)), " "), max(1, width))
}
func checkNoSpeedReason(r connectionBoardRow, gaming bool) string {
	if gaming {
		return "Gaming: no speed test"
	}
	if r.Status == "skipped" || checkFinalGroup(r) == 3 {
		return "Not run"
	}
	if checkUDP(r) {
		return "UDP: echo stability only; no bulk speed test"
	}
	pd, pu, ad, au := checkRates(r)
	if ad > 0 && au > 0 && (pd <= 0 || pu <= 0) {
		return "Peak unavailable; verified average shown"
	}
	if pd > 0 && pu > 0 {
		return ""
	}
	if pd > 0 {
		return "Upload not measured"
	}
	if pu > 0 {
		return "Download not measured"
	}
	if r.Status == "down" {
		return "No verified path"
	}
	if r.OK < r.Total {
		return "Echo loss: speed not run"
	}
	if r.Status == "unstable" {
		return "Speed interrupted or failed"
	}
	return "No verified speed sample"
}
func checkShortNote(note string, width int) []string {
	lines := checkWrapNote(note, width)
	// Keep the verdict a table, not a daemon log. The existing detail
	// prompt remains available to reveal the complete diagnostic.
	if len(lines) > 2 {
		lines = lines[:2]
		lines[1] = fitLabel(lines[1]+"…", width)
	}
	return lines
}

// The standalone verdict stays in terminal scrollback as a grouped, readable
// table. Wide terminals show all measurements on one line; narrower ones use
// a compact table or metric continuation lines instead of dropping a value.
func checkVerdictLines(rows []connectionBoardRow, width int, gaming, colored bool) []string {
	groups := checkFinalGroups(rows, gaming)
	t := func(s, k string, bold bool) string { return checkTint(s, k, colored, bold) }
	rule := t(strings.Repeat("─", max(1, width-1)), "rule", false)
	lines := []string{t(fitLabel("◈ MEKROV / CONNECTION TEST", width-1), "ice", true), rule}
	for _, l := range checkWrapNote(fmt.Sprintf("%d steady · %d unstable · %d down · %d not run", len(groups[0]), len(groups[1]), len(groups[2]), len(groups[3])), width-1) {
		lines = append(lines, t(l, "white", false))
	}
	// Table widths for full and compact one-line verdicts. If the screen is
	// too narrow for these real numbers, explicit continuation lines follow.
	nameW, pingW, echoW, metricW := 15, 5, 7, 7
	if width < 64 {
		nameW, pingW, metricW = 8, 4, 5
	}
	table := width >= 48
	format := func(mark, name, ping, echo string, values []string, tone string, header bool) string {
		var b strings.Builder
		b.WriteString(t(mark, tone, true) + " " + checkField(name, nameW) + " " + checkRight(ping, pingW) + " " + checkRight(echo, echoW))
		for _, v := range values {
			b.WriteString(" " + checkRight(v, metricW))
		}
		return strings.TrimRight(b.String(), " ")
	}
	if table {
		if gaming {
			lines = append(lines, format(" ", "PATH", "PING", "ECHOES", []string{"JIT", "WORST", "LOSS"}, "dim", true))
		} else {
			lines = append(lines, t("MAX ↓/↑ · AVG ↓/↑ (Mbps; Iran-side payload)", "dim", false), format(" ", "PATH", "PING", "ECHOES", []string{"MAX↓", "MAX↑", "AVG↓", "AVG↑"}, "dim", true))
		}
	}
	for i, group := range groups {
		if len(group) == 0 {
			continue
		}
		title, tone := checkGroupTitle(i)
		groupLabel := fmt.Sprintf("▰ %s (%d)", title, len(group))
		if i == 2 && !gaming {
			groupLabel += " · no speed run"
		}
		lines = append(lines, t(fitLabel(groupLabel, width-1), tone, true))
		for _, r := range group {
			mark, tone := checkMark(r)
			if i == 3 {
				mark, tone = "○", "dim"
			}
			pd, pu, ad, au := checkRates(r)
			if table {
				var vals []string
				if gaming {
					vals = []string{"—", "—", "—"}
					if r.OK > 0 {
						vals = []string{checkNum(r.Jitter, metricW, 0, true), checkNum(r.Worst, metricW, 0, true), checkNum(r.Loss, metricW-1, 1, true) + "%"}
					}
				} else {
					vals = []string{checkNum(pd, metricW, 1, false), checkNum(pu, metricW, 1, false), checkNum(ad, metricW, 1, false), checkNum(au, metricW, 1, false)}
				}
				lines = append(lines, format(mark, checkCompactName(r.ID, nameW), checkPing(r, pingW), checkEchoes(r), vals, tone, false))
			} else if (i == 2 && r.OK == 0) || i == 3 {
				// A zero-echo DOWN or unattempted row needs no extra card:
				// retain its name and actual echo count on a compact line.
				nameW := max(8, width-12)
				lines = append(lines, t(mark+" "+checkField(checkCompactName(r.ID, nameW), nameW)+" "+checkRight(checkEchoes(r), 7), tone, true))
			} else {
				lines = append(lines, t(mark+" "+checkRowName(r.ID), tone, true))
				for _, l := range checkWrapNote(fmt.Sprintf("Ping %s ms · Echo %s", checkPing(r, 6), checkEchoes(r)), width-3) {
					lines = append(lines, "  "+l)
				}
				if gaming && r.OK > 0 {
					for _, l := range checkWrapNote(fmt.Sprintf("Jit %s · Worst %s ms · Loss %s%%", checkNum(r.Jitter, 6, 0, true), checkNum(r.Worst, 6, 0, true), checkNum(r.Loss, 6, 1, true)), width-3) {
						lines = append(lines, "  "+l)
					}
				} else if !gaming && (pd > 0 || pu > 0) {
					for _, l := range checkWrapNote(fmt.Sprintf("MAX ↓%s ↑%s", checkNum(pd, 7, 1, false), checkNum(pu, 7, 1, false)), width-3) {
						lines = append(lines, "  "+l)
					}
					for _, l := range checkWrapNote(fmt.Sprintf("AVG ↓%s ↑%s Mbps", checkNum(ad, 7, 1, false), checkNum(au, 7, 1, false)), width-3) {
						lines = append(lines, "  "+l)
					}
				}
			}
			// A group with 0/60 replies already explains why no bulk
			// test ran. Avoid repeating that same daemon error thirteen times.
			// The separate diagnostic prompt still includes each full error.
			var note string
			if i != 2 || r.OK > 0 {
				if !gaming {
					note = checkNoSpeedReason(r, gaming)
				}
				if i != 0 && r.Detail != "" || i == 0 && strings.Contains(strings.ToLower(r.Detail), "varied") {
					if note != "" {
						note += " · "
					}
					note += r.Detail
				}
			}
			if note != "" {
				for _, l := range checkShortNote(note, width-3) {
					lines = append(lines, t("  "+l, "dim", false))
				}
			}
		}
	}
	lines = append(lines, t(fitLabel("★ RECOMMENDED · TEST PATH", width-1), "ice", true), rule)
	var chosen *connectionBoardRow
	peakOnly := false
	for _, r := range groups[0] {
		_, _, ad, au := checkRates(r)
		if r.OK > 0 && (gaming && !math.IsInf(checkLatencyScore(r), 0) || !gaming && ad > 0 && au > 0) {
			pick := r
			chosen = &pick
			break
		}
	}
	// Some older reporters provide actual peak figures but no average.
	// Keep those figures visible and select only among complete measured
	// directions, explicitly identifying the weaker comparison.
	if chosen == nil && !gaming {
		for _, r := range groups[0] {
			pd, pu, _, _ := checkRates(r)
			if r.OK > 0 && pd > 0 && pu > 0 {
				best := 0.0
				if chosen != nil {
					best, _, _, _ = checkRates(*chosen)
				}
				if chosen == nil || pd > best {
					pick := r
					chosen = &pick
					peakOnly = true
				}
			}
		}
	}
	found := chosen != nil
	if found {
		r := *chosen
		pd, pu, ad, au := checkRates(r)
		lines = append(lines, t("  "+checkRowName(r.ID), "green", true))
		details := []string{fmt.Sprintf("Ping %s ms · %s replies", checkPing(r, 6), checkEchoes(r))}
		if r.TestedPort != "" {
			details = append(details, r.TestedPort)
		}
		if gaming {
			details = append(details, fmt.Sprintf("Jitter %s · Loss %s%%", checkNum(r.Jitter, 7, 0, true), checkNum(r.Loss, 7, 1, true)))
		} else {
			details = append(details, fmt.Sprintf("MAX ↓%s ↑%s Mbps", checkNum(pd, 9, 1, false), checkNum(pu, 9, 1, false)))
			if ad > 0 || au > 0 {
				details = append(details, fmt.Sprintf("AVG ↓%s ↑%s Mbps", checkNum(ad, 9, 1, false), checkNum(au, 9, 1, false)))
			}
			if peakOnly {
				details = append(details, "Peak-only; avg unavailable")
			}
			if strings.Contains(strings.ToLower(r.Detail), "varied") {
				details = append(details, "Speed varied; repeat to confirm")
			}
		}
		for _, d := range details {
			for _, l := range checkWrapNote(d, width-3) {
				lines = append(lines, "  "+l)
			}
		}
	}

	// UDP has no comparable bulk-speed sample. Keep its tested recommendation
	// separate from TCP and explicitly describe the evidence.
	if !gaming {
		var udpBest *connectionBoardRow
		for _, r := range groups[0] {
			if checkUDP(r) && r.OK == r.Total && r.OK > 0 && !math.IsInf(checkLatencyScore(r), 0) {
				if udpBest == nil || checkLatencyScore(r) < checkLatencyScore(*udpBest) {
					pick := r
					udpBest = &pick
				}
			}
		}
		if udpBest != nil {
			found = true
			lines = append(lines, t(fitLabel("★ UDP · BEST ECHO PATH", width-1), "ice", true))
			for _, l := range checkWrapNote(checkRowName(udpBest.ID)+" · "+checkEchoes(*udpBest)+" echoes · "+checkPing(*udpBest, 6)+" ms · no bulk speed", width-3) {
				lines = append(lines, "  "+l)
			}
			if udpBest.TestedPort != "" {
				for _, l := range checkWrapNote(udpBest.TestedPort, width-3) {
					lines = append(lines, "  "+l)
				}
			}
		}
	}
	if !found {
		for _, l := range checkWrapNote("No verified candidate for this test mode.", width-3) {
			lines = append(lines, "  "+l)
		}
	}
	lines = append(lines, rule)
	units := "Ping/jitter/worst: ms · loss: %"
	if !gaming {
		units = "Ping: ms · speed: Mbps · — not measured"
	}
	for _, l := range checkWrapNote(units+" · Exact host/port only; other ports may fail. UDP echo only; backend/public ingress untested.", width-1) {
		lines = append(lines, t(l, "dim", false))
	}
	return lines
}

type checkBoard struct {
	gaming        bool
	tty           bool
	last          time.Time
	started       time.Time
	out           io.Writer
	previous      []string
	width, height int
}

func newCheckBoard(gaming bool) *checkBoard {
	return &checkBoard{gaming: gaming, tty: term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("TERM") != "dumb", started: time.Now(), out: os.Stdout}
}

// At a normal phone terminal height all cases stay in selection order. In
// much smaller windows rotate explicit pages rather than silently filtering
// active or finished rows by status. Every page displays the global count.
func checkLiveFrame(r connectionBoardReport, w, h int, gaming, colored bool, elapsed time.Duration) []string {
	t := func(s, k string, bold bool) string { return checkTint(s, k, colored, bold) }
	done, checking, queued := 0, 0, 0
	activeSpeed := ""
	for _, row := range r.Rows {
		switch row.Phase {
		case "speed", "speed-down", "speed-up":
			activeSpeed = checkRowName(row.ID)
		case "speed-queued":
			queued++
		default:
			switch row.Status {
			case "ok", "unstable", "down", "skipped":
				done++
			default:
				checking++
			}
		}
	}
	// The phase line is derived from reported states; the completion counter
	// includes only verdicts, not merely successful stability checks.
	phase := strings.Join(strings.Fields(safeLog(r.Stage)), " ")
	if len(phase) == 0 {
		phase = "Testing"
	}
	if activeSpeed != "" {
		phase = "Speed · " + activeSpeed
	}
	if checking > 0 && activeSpeed == "" && strings.Contains(strings.ToLower(phase), "stability") {
		phase = "Stability"
	}
	if queued > 0 && activeSpeed == "" && checking == 0 {
		phase = "Speed queued"
	}
	clock := fmt.Sprintf("%d:%02d", int(elapsed.Minutes()), int(elapsed.Seconds())%60)
	summary := fmt.Sprintf("%d/%d done · %s", done, len(r.Rows), clock)
	title := fitLabel("◈ MEKROV / CONNECTION TEST", w-1)
	if w < 30 {
		title = "◈ CONNECTION TEST"
	}
	if h > 0 && h <= 4 {
		// Space too small even for a single row. Explicitly say so.
		if h <= 2 {
			return []string{fitLabel(fmt.Sprintf("%d paths · expand view", len(r.Rows)), w-1)}
		}
		return []string{fitLabel(summary, w-1), fitLabel("Expand to see every path", w-1)}
	}
	lines := []string{t(title, "ice", true), t(fitLabel(summary+" · "+phase, w-1), "white", false)}
	rows := r.Rows
	room := len(rows)
	// Header (2), table header (1), footer (1), cursor (1).
	if h > 0 {
		room = max(1, h-5)
	}
	showPage := len(rows) > room
	withRules := !showPage && (h <= 0 || h >= len(rows)+7)
	if withRules {
		lines = append(lines, t(strings.Repeat("─", w-1), "rule", false))
	}
	page, pages, first, last := 0, 1, 0, len(rows)
	if showPage {
		pages = (len(rows) + room - 1) / room
		page = int(elapsed/(3*time.Second)) % pages
		first = page * room
		last = min(len(rows), first+room)
		rows = rows[first:last]
	}
	lines = append(lines, checkBoardLines(rows, w, gaming, colored)...)
	if withRules {
		lines = append(lines, t(strings.Repeat("─", w-1), "rule", false))
	}
	if showPage {
		lines = append(lines, t(fitLabel(fmt.Sprintf("PAGE %d/%d · %d–%d of %d", page+1, pages, first+1, last, len(r.Rows)), w-1), "blue", true))
	} else {
		footer := "Ctrl+C stops · ping ms"
		if !gaming {
			footer = "Ctrl+C · ms / Mbps"
		}
		lines = append(lines, t(fitLabel(footer, w-1), "dim", false))
	}
	return lines
}

// Erase and replace only changed lines at fixed positions instead of appending
// output or flashing the entire screen. Force a reset after the peer-link
// prompt or a resize, and leave the final table in normal terminal scrollback.
func checkDrawChanged(out io.Writer, previous, lines []string, reset bool) {
	if reset {
		fmt.Fprint(out, "\033[2J\033[H")
		previous = nil
	}
	for i := 0; i < max(len(previous), len(lines)); i++ {
		line := ""
		if i < len(lines) {
			line = lines[i]
		}
		if !reset && i < len(previous) && previous[i] == line {
			continue
		}
		fmt.Fprintf(out, "\033[%d;1H\033[2K%s", i+1, line)
	}
	fmt.Fprintf(out, "\033[%d;1H", len(lines)+1)
}
func (b *checkBoard) draw(r connectionBoardReport, force bool) {
	if !b.tty && !r.Final {
		return
	}
	if !force && time.Since(b.last) < 200*time.Millisecond {
		return
	}
	b.last = time.Now()
	w := columns()
	_, h, _ := term.GetSize(int(os.Stdout.Fd()))
	if !b.tty || r.Final {
		if b.tty {
			fmt.Fprint(b.out, "\033[2J\033[H")
		}
		for i, line := range checkVerdictLines(r.Rows, w, b.gaming, b.tty) {
			fmt.Fprintln(b.out, line)
			if i == 1 && r.Stage != "" && r.Stage != "Final result" {
				for _, stage := range checkWrapNote(r.Stage, w-1) {
					fmt.Fprintln(b.out, checkTint(stage, "gold", b.tty, true))
				}
			}
		}
		b.previous = nil
		return
	}
	lines := checkLiveFrame(r, w, h, b.gaming, b.tty, time.Since(b.started))
	checkDrawChanged(b.out, b.previous, lines, force || w != b.width || h != b.height || b.previous == nil)
	b.previous = lines
	b.width = w
	b.height = h
}
func checkRowsJSON(r connectionBoardReport) json.RawMessage { b, _ := json.Marshal(r); return b }
