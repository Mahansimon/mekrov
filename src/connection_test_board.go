package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
)

// A board row reflects measured events only. Pending, starting and unavailable
// are distinct from a measured failure. Missing rates are shown as dashes.
type connectionBoardRow struct {
	ID       string  `json:"id"`
	Status   string  `json:"status"`
	Phase    string  `json:"phase,omitempty"`
	Tried    int     `json:"tried,omitempty"`
	Total    int     `json:"total,omitempty"`
	OK       int     `json:"ok,omitempty"`
	RTT      float64 `json:"rtt_ms,omitempty"`
	Jitter   float64 `json:"jitter_ms,omitempty"`
	Worst    float64 `json:"worst_ms,omitempty"`
	Loss     float64 `json:"loss_pct,omitempty"`
	Down     float64 `json:"down_mbps,omitempty"`
	Up       float64 `json:"up_mbps,omitempty"`
	DownPeak float64 `json:"down_peak_mbps,omitempty"`
	UpPeak   float64 `json:"up_peak_mbps,omitempty"`
	Detail   string  `json:"detail,omitempty"`
}

type connectionBoardReport struct {
	Rows  []connectionBoardRow `json:"rows"`
	Stage string               `json:"stage"`
	Final bool                 `json:"final"`
}

func checkRowName(id string) string {
	names := map[string]string{"mekrov-tcp": "Mekrov TCP", "mekrov-ethernet": "Ethernet", "tcp-tls": "TCP/TLS", "wss": "WSS", "h2": "HTTP/2", "h3": "HTTP/3", "quic": "QUIC", "quic-datagram": "QUIC UDP", "dtls": "DTLS UDP", "kcp": "KCP+FEC", "kcp-lite": "KCP Lite", "frp-tcp": "FRP TCP", "frp-quic": "FRP QUIC", "frp-kcp": "FRP KCP", "xdi-rvs": "Mekrov xDiRvs"}
	if v, ok := names[id]; ok {
		return v
	}
	return id
}
func checkRate(v float64) string {
	if v <= 0 {
		return "—"
	}
	if v >= 10000 {
		return fmt.Sprintf("%.1fk", v/1000)
	}
	return fmt.Sprintf("%.1f", v)
}
func checkPing(r connectionBoardRow) string {
	if r.OK == 0 {
		return "—"
	}
	if r.RTT < 1 {
		return "<1"
	}
	if r.RTT >= 10000 {
		return fmt.Sprintf("%.1fk", r.RTT/1000)
	}
	return fmt.Sprintf("%.0f", r.RTT)
}
func checkStatus(r connectionBoardRow, bar bool) string {
	switch r.Phase {
	case "speed":
		return "SPEED"
	case "speed-queued":
		return "QUEUED"
	}
	if r.Status == "testing" && r.Total > 0 {
		if !bar {
			return fmt.Sprintf("%d/%d", r.Tried, r.Total)
		}
		n := min(8, max(0, 8*r.Tried/r.Total))
		return strings.Repeat("▰", n) + strings.Repeat("▱", 8-n)
	}
	switch r.Status {
	case "ok":
		return "OK"
	case "down":
		return "DOWN"
	case "unstable":
		return "UNSTABLE"
	case "skipped":
		return "SKIPPED"
	case "testing":
		return "TESTING"
	case "ready":
		return "READY"
	case "starting":
		return "STARTING"
	default:
		return "WAITING"
	}
}
func checkColor(r connectionBoardRow) string {
	switch r.Status {
	case "ok":
		return "green"
	case "down":
		return "red"
	case "unstable", "testing":
		return "gold"
	case "ready":
		return "ice"
	default:
		return "dim"
	}
}
func checkField(v string, n int) string {
	v = fitLabel(v, n)
	return v + strings.Repeat(" ", max(0, n-runeLen(v)))
}

// Use a single line per transport on ordinary phone and desktop terminals.
// Very narrow terminals retain verdict and ping; final details never scroll
// during the run, and the complete uncolored result remains in scrollback.
func checkBoardLines(rows []connectionBoardRow, width int, gaming, colored bool) []string {
	var lines []string
	tint := func(s, k string) string {
		if colored {
			return color(s, k, false)
		}
		return s
	}
	wide := width >= 64
	if wide {
		a, b := "MAX↓", "MAX↑"
		if gaming {
			a, b = "JITTER", "LOSS"
		}
		lines = append(lines, tint(fmt.Sprintf("  %-15s %6s %7s %-9s %7s %7s", "TRANSPORT", "PING", "ECHOES", "STATUS", a, b), "dim"))
	} else if width >= 41 {
		a, b := "↓", "↑"
		if gaming {
			a, b = "JIT", "LOSS"
		}
		lines = append(lines, tint(fmt.Sprintf("  %-13s %4s %-8s %5s %5s", "TRANSPORT", "PING", "STATUS", a, b), "dim"))
	} else {
		lines = append(lines, tint("  TRANSPORT     STATUS", "dim"))
	}
	for _, r := range rows {
		name := checkRowName(r.ID)
		status := checkStatus(r, wide)
		a, b := checkRate(max(r.Down, r.DownPeak)), checkRate(max(r.Up, r.UpPeak))
		if gaming {
			a, b = "—", "—"
			if r.OK > 0 && (r.Status == "ok" || r.Status == "unstable" || r.Status == "down") {
				a = fmt.Sprintf("%.0f", r.Jitter)
				b = fmt.Sprintf("%.1f%%", r.Loss)
			}
		}
		if wide {
			echo := "—"
			if r.Total > 0 {
				n := r.OK
				if r.Status == "testing" && r.Phase == "" {
					n = r.Tried
				}
				echo = fmt.Sprintf("%d/%d", n, r.Total)
			}
			lines = append(lines, "  "+checkField(name, 15)+fmt.Sprintf(" %6s %7s ", checkPing(r), echo)+tint(checkField(status, 9), checkColor(r))+fmt.Sprintf(" %7s %7s", a, b))
		} else if width >= 41 {
			lines = append(lines, "  "+checkField(name, 13)+fmt.Sprintf(" %4s ", checkPing(r))+tint(checkField(status, 8), checkColor(r))+fmt.Sprintf(" %5s %5s", a, b))
		} else {
			w := max(8, width-13)
			lines = append(lines, "  "+checkField(name, w)+" "+tint(checkField(status, 8), checkColor(r)))
		}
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
	rows := r.Rows
	done, passed := 0, 0
	for _, row := range rows {
		switch row.Status {
		case "ok":
			passed++
			done++
		case "down", "unstable", "skipped":
			done++
		}
	}
	title := "  ◈ MEKROV / CONNECTION TEST"
	lines := []string{color(fitLabel(title, w), "ice", true), fitLabel(fmt.Sprintf("  %s · %d/%d done · %s", strings.Join(strings.Fields(safeLog(r.Stage)), " "), done, len(rows), time.Since(b.started).Round(time.Second)), w), "  " + strings.Repeat("─", max(1, w-2))}
	if b.tty && !r.Final && h > 8 && len(rows) > h-7 {
		room := h - 8
		var keep []connectionBoardRow
		for _, s := range []string{"testing", "starting", "ready", "waiting", "ok", "unstable", "down", "skipped"} {
			for _, row := range rows {
				if row.Status == s && len(keep) < room {
					keep = append(keep, row)
				}
			}
		}
		rows = keep
	}
	lines = append(lines, checkBoardLines(rows, w, b.gaming, b.tty)...)
	if len(rows) < len(r.Rows) {
		lines = append(lines, fmt.Sprintf("  + %d more rows", len(r.Rows)-len(rows)))
	}
	lines = append(lines, "  "+strings.Repeat("─", max(1, w-2)))
	if r.Final {
		lines = append(lines, fmt.Sprintf("  %d/%d verified · %d other", passed, len(r.Rows), len(r.Rows)-passed))
		if b.gaming {
			lines = append(lines, "  Ping/jitter: ms · loss: %")
		} else {
			lines = append(lines, "  Ping: ms · rates: Mb/s (peak)")
		}
	} else {
		lines = append(lines, "  Ctrl+C stops the test")
	}
	// Tiny terminals use only the header, status and stop hint while running.
	if b.tty && !r.Final && h > 0 && len(lines) >= h {
		if h >= 4 {
			lines = []string{lines[0], lines[1], "  Ctrl+C stops"}
		} else {
			lines = []string{fitLabel(lines[1], w)}
		}
	}
	if !b.tty || r.Final {
		if b.tty {
			fmt.Fprint(b.out, "\033[2J\033[H")
		}
		for _, line := range lines {
			fmt.Fprintln(b.out, line)
		}
		b.previous = nil
		return
	}
	checkDrawChanged(b.out, b.previous, lines, force || w != b.width || h != b.height || b.previous == nil)
	b.previous = lines
	b.width = w
	b.height = h
}
func checkRowsJSON(r connectionBoardReport) json.RawMessage { b, _ := json.Marshal(r); return b }
