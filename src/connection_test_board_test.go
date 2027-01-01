package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCheckBoardFitsMobile(t *testing.T) {
	rows := []connectionBoardRow{{ID: "mekrov-tcp", Status: "ok", OK: 60, Tried: 60, Total: 60, RTT: 95, DownPeak: 121.7, UpPeak: 16.1}, {ID: "xdi-rvs", Status: "testing", Tried: 18, OK: 17, Total: 60}, {ID: "mekrov-ethernet", Status: "skipped", Detail: "no raw socket"}, {ID: "quic-datagram", Status: "unstable", OK: 299, Tried: 300, Total: 300, Loss: 0.3, Jitter: 10}}
	for w := 24; w <= 80; w++ {
		for _, gaming := range []bool{false, true} {
			for _, line := range checkBoardLines(rows, w, gaming, false) {
				if runeLen(line) > w {
					t.Errorf("width %d overflow %d: %s", w, runeLen(line), line)
				}
			}
		}
	}
	if got := strings.Join(checkBoardLines(rows, 80, false, false), "\n"); !strings.Contains(got, "121.7") || !strings.Contains(got, "17/60") || strings.Contains(got, "no raw socket") {
		t.Fatal(got)
	}
}
func TestCheckBoardSpeedMerge(t *testing.T) {
	b := connectionBoardRow{ID: "mekrov-tcp", Status: "testing", Phase: "speed-queued", Total: 60, Tried: 60, OK: 60, RTT: 100}
	s := checkMergeSpeed(b, connectionBoardRow{Status: "ok", Down: 20, Up: 10, DownPeak: 30, UpPeak: 15})
	if s.OK != 60 || s.RTT != 100 || s.Status != "ok" || s.DownPeak != 30 || s.Phase != "" {
		t.Fatal(s)
	}
}
func TestCheckReportValidation(t *testing.T) {
	p := connectionPlan{Cases: []string{"mekrov-tcp"}}
	r := connectionBoardReport{Rows: []connectionBoardRow{{ID: "mekrov-tcp", Status: "testing", Tried: 30, OK: 30, Total: 60}}, Stage: "Stability"}
	var a connectionBoardReport
	if err := json.Unmarshal(checkRowsJSON(r), &a); err != nil || !validCheckReport(p, a) {
		t.Fatal(err, a)
	}
	r.Rows[0].OK = 70
	if validCheckReport(p, r) {
		t.Fatal("impossible echo count accepted")
	}
}
func TestCheckHelperEventJSON(t *testing.T) {
	var e checkEvent
	if err := json.Unmarshal([]byte(`{"type":"progress","status":"testing","tried":30,"ok":29,"total":60,"rtt_ms":92,"down_peak_mbps":12.5}`), &e); err != nil || e.Type != "progress" || e.OK != 29 || e.DownPeak != 12.5 || e.RTT != 92 {
		t.Fatal(e, err)
	}
}

func TestCheckBoardRewritesOnlyChangedRows(t *testing.T) {
	var b bytes.Buffer
	checkDrawChanged(&b, []string{"same header", "old row", "same footer"}, []string{"same header", "new row", "same footer"}, false)
	x := b.String()
	if !strings.Contains(x, "new row") || strings.Contains(x, "same header") || strings.Contains(x, "same footer") || strings.Contains(x, "\033[2J") {
		t.Fatal(x)
	}
}

func checkFixtureRows() []connectionBoardRow {
	var rows []connectionBoardRow
	for i, c := range connectionCases {
		r := connectionBoardRow{ID: c.ID, Status: "testing", Total: 60, Tried: 18, OK: 17, RTT: 95}
		switch i % 5 {
		case 0:
			r.Phase = "connecting"
			r.Tried = 0
			r.OK = 0
			r.RTT = 0
		case 1:
			r.Phase = "speed-queued"
			r.Tried = 60
			r.OK = 60
		case 2:
			r.Phase = "speed-down"
			r.Tried = 60
			r.OK = 60
		case 3:
			r.Phase = "speed-up"
			r.Tried = 60
			r.OK = 60
			r.DownPeak = 121.7
			r.Down = 107.7
		}
		rows = append(rows, r)
	}
	return rows
}

func TestCheckBoardEverySelectedRowOnNormalMobile(t *testing.T) {
	r := connectionBoardReport{Rows: checkFixtureRows(), Stage: "Checking stability"}
	for _, w := range []int{24, 32, 40, 48, 64, 80} {
		lines := checkLiveFrame(r, w, len(r.Rows)+6, false, false, 0)
		if len(lines) >= len(r.Rows)+6 {
			t.Fatalf("width %d overflow vertical: %d", w, len(lines))
		}
		s := strings.Join(lines, "\n")
		if strings.Contains(s, "PAGE") {
			t.Fatalf("width %d paged despite sufficient height", w)
		}
		for _, row := range r.Rows {
			n := checkCompactName(row.ID, checkLiveLayout(w).name)
			if !strings.Contains(s, n) {
				t.Errorf("width %d missing %q in %s", w, n, s)
			}
		}
		for _, line := range lines {
			if runeLen(line) >= w {
				t.Errorf("width %d wrapped line: %s", w, line)
			}
		}
		if !strings.Contains(s, "0/60") || !strings.Contains(s, "17/60") || !strings.Contains(s, "60/60") || !strings.Contains(s, "▱") {
			t.Errorf("width %d missing live evidence: %s", w, s)
		}
	}
}

func TestCheckBoardPagesShowAllCasesWithoutHiding(t *testing.T) {
	r := connectionBoardReport{Rows: checkFixtureRows(), Stage: "Checking stability"}
	for _, h := range []int{6, 8, 10, 12, 16, 19} {
		for _, w := range []int{24, 40, 48, 80} {
			room := max(1, h-5)
			pages := (len(r.Rows) + room - 1) / room
			var combined []string
			for i := 0; i < pages; i++ {
				lines := checkLiveFrame(r, w, h, false, false, time.Duration(i)*3*time.Second)
				if len(lines) >= h {
					t.Fatalf("h=%d w=%d overflow: %v", h, w, lines)
				}
				s := strings.Join(lines, "\n")
				if pages > 1 && !strings.Contains(s, fmt.Sprintf("PAGE %d/%d", i+1, pages)) {
					t.Fatalf("h=%d w=%d wrong page: %s", h, w, s)
				}
				for _, line := range lines {
					if runeLen(line) >= w {
						t.Errorf("h=%d w=%d wrap: %s", h, w, line)
					}
				}
				combined = append(combined, s)
			}
			s := strings.Join(combined, "\n")
			for _, r := range r.Rows {
				if !strings.Contains(s, checkCompactName(r.ID, checkLiveLayout(w).name)) {
					t.Fatalf("h=%d w=%d missing %s across pages", h, w, r.ID)
				}
			}
		}
	}
}

func TestCheckBoardLiveSpeedPhasesAndPartialRates(t *testing.T) {
	rows := []connectionBoardRow{
		{ID: "mekrov-tcp", Status: "testing", Phase: "speed-down", Total: 60, Tried: 60, OK: 60, RTT: 80},
		{ID: "xdi-rvs", Status: "testing", Phase: "speed-up", Total: 60, Tried: 60, OK: 60, RTT: 90, Down: 92.1, DownPeak: 121.7},
		{ID: "quic-datagram", Status: "ok", Total: 60, Tried: 60, OK: 60, RTT: 70, DownPeak: 9999, UpPeak: 9999},
	}
	s := strings.Join(checkBoardLines(rows, 80, false, false), "\n")
	for _, expected := range []string{"↓ SPEED", "↑ SPEED", "121.7", "60/60"} {
		if !strings.Contains(s, expected) {
			t.Fatalf("missing %q in %s", expected, s)
		}
	}
	if strings.Contains(s, "9999") {
		t.Fatalf("invented UDP speed: %s", s)
	}
}

func TestCheckBoardFinalGroupingSpeedAndRecommendation(t *testing.T) {
	rows := []connectionBoardRow{
		{ID: "h2", Status: "down", Total: 60, Tried: 60, OK: 0, Detail: "no authenticated reply"},
		{ID: "mekrov-tcp", Status: "ok", Total: 60, Tried: 60, OK: 60, RTT: 94, Down: 101.3, DownPeak: 121.7, Up: 16.5, UpPeak: 20.9},
		{ID: "kcp", Status: "ok", Total: 60, Tried: 60, OK: 60, RTT: 93, Down: 68.7, DownPeak: 160.1, Up: 12.9, UpPeak: 18.3},
		{ID: "xdi-rvs", Status: "skipped", Detail: "fixture unavailable"},
		{ID: "mekrov-ethernet", Status: "unstable", Total: 60, Tried: 60, OK: 60, RTT: 86, Down: 47.9, DownPeak: 53.4, Detail: "Upload interrupted"},
		{ID: "quic-datagram", Status: "ok", Total: 60, Tried: 60, OK: 60, RTT: 82, Down: 999.9, Up: 999.9, DownPeak: 999.9, UpPeak: 999.9},
	}
	for _, w := range []int{24, 40, 48, 80} {
		lines := checkVerdictLines(rows, w, false, false)
		s := strings.Join(lines, "\n")
		normalized := strings.Join(strings.Fields(s), " ")
		for _, line := range lines {
			if runeLen(line) >= w {
				t.Errorf("width %d wrap: %s", w, line)
			}
		}
		for _, expected := range []string{"STEADY (3)", "UNSTABLE (1)", "DOWN (1)", "NOT RUN (1)", "RECOMMENDED", "Mekrov TCP", "121.7", "20.9", "101.3", "16.5", "53.4", "47.9", "Upload interrupted", "fixture unavailable", "UDP:"} {
			if !strings.Contains(normalized, expected) {
				t.Errorf("width %d missing %q in %s", w, expected, s)
			}
		}
		if strings.Contains(s, "999.9") {
			t.Fatalf("width %d fabricated UDP speed", w)
		}
		i := strings.Index(s, "RECOMMENDED")
		if i < 0 || !strings.Contains(s[i:], "Mekrov TCP") {
			t.Errorf("wrong recommendation: %s", s)
		}
	}
}
func TestCheckBoardFinalGamingUsesVerifiedLatency(t *testing.T) {
	rows := []connectionBoardRow{
		{ID: "mekrov-tcp", Status: "ok", Total: 300, Tried: 300, OK: 300, RTT: 95, Jitter: 2, Worst: 125, Loss: 0},
		{ID: "xdi-rvs", Status: "ok", Total: 300, Tried: 300, OK: 300, RTT: 91, Jitter: 4, Worst: 156, Loss: 0},
		{ID: "kcp", Status: "down", Total: 300, Tried: 300, OK: 0, RTT: .1, DownPeak: 124.0},
	}
	s := strings.Join(checkVerdictLines(rows, 48, true, false), "\n")
	if !strings.Contains(s, "WORST") || !strings.Contains(s, "125") || !strings.Contains(s, "0.0%") || strings.Contains(s, "124.0") {
		t.Fatal(s)
	}
	i := strings.Index(s, "RECOMMENDED")
	if i < 0 || !strings.Contains(s[i:], "Mekrov TCP") {
		t.Fatal(s)
	}
}

func TestCheckBoardConnectingElapsedAndSequence(t *testing.T) {
	r := connectionBoardReport{Sequence: 42, Rows: []connectionBoardRow{{ID: "xdi-rvs", Status: "testing", Phase: "connecting", Total: 60, ConnectSeconds: 12.4}}}
	s := strings.Join(checkBoardLines(r.Rows, 80, false, false), "\n")
	if !strings.Contains(s, "CONNECT 13s") || !strings.Contains(s, "0/60") {
		t.Fatal(s)
	}
	var a connectionBoardReport
	if err := json.Unmarshal(checkRowsJSON(r), &a); err != nil || a.Sequence != 42 || a.Rows[0].ConnectSeconds != 12.4 {
		t.Fatal(err, a)
	}
}

// Regression matching the values in the user's reported screenshot. This is
// presentation data only, not a fresh run against any network or server.
func checkReportedVerdictFixture() []connectionBoardRow {
	var rows []connectionBoardRow
	for _, c := range connectionCases {
		r := connectionBoardRow{ID: c.ID, Status: "down", Tried: 60, Total: 60, Detail: "no authenticated reply"}
		switch c.ID {
		case "mekrov-ethernet":
			r.Status = "ok"
			r.OK = 60
			r.RTT = 114
			r.DownPeak = 1.5
			r.UpPeak = 0.5
			r.Detail = "Speed varied during sample"
		case "dtls":
			r.Status = "unstable"
			r.OK = 2
			r.RTT = 104
			r.Detail = "Echo loss"
		case "xdi-rvs":
			r.Status = "skipped"
			r.Tried = 0
			r.Total = 0
			r.Detail = "Logical ID 28042 already configured"
		}
		rows = append(rows, r)
	}
	return rows
}

func TestCheckBoardReportedVerdict(t *testing.T) {
	for _, w := range []int{48, 80} {
		lines := checkVerdictLines(checkReportedVerdictFixture(), w, false, false)
		s := strings.Join(lines, "\n")
		normalized := strings.Join(strings.Fields(s), " ")
		for _, x := range []string{"STEADY (1)", "UNSTABLE (1)", fmt.Sprintf("DOWN (%d)", len(connectionCases)-3), "NOT RUN (1)", "Ethernet", "114", "60/60", "1.5", "0.5", "2/60", "Logical ID 28042", "Peak-only; avg unavailable", "Speed varied; repeat to confirm"} {
			if !strings.Contains(normalized, x) {
				t.Errorf("width %d missing %q in %s", w, x, s)
			}
		}
		if len(lines) > len(connectionCases)+25 || strings.Count(s, "no authenticated reply") > 0 {
			t.Errorf("clutter: %d lines\n%s", len(lines), s)
		}
		for _, line := range lines {
			if runeLen(line) >= w {
				t.Errorf("wrap: %s", line)
			}
		}
	}
}

func TestCheckBoardDistinguishesUnknownFromMeasuredSubMillisecond(t *testing.T) {
	r := connectionBoardRow{OK: 1}
	if checkPing(r, 5) != "—" {
		t.Fatal("unknown incorrectly shown")
	}
	r.RTTKnown = true
	if checkPing(r, 5) != "<1" {
		t.Fatal("verified sub-ms hidden")
	}
}

func TestCheckBoardQueuedAndActualEchoReplies(t *testing.T) {
	r := connectionBoardRow{ID: "tcp-tls", Status: "waiting", Phase: "queued", Total: 60}
	if checkStatus(r, 13) != "QUEUED" || checkEchoes(r) != "0/60" {
		t.Fatal(r)
	}
	r.Status = "testing"
	r.Phase = ""
	r.Tried = 35
	r.OK = 2
	if checkEchoes(r) != "2/60" || !strings.Contains(checkStatus(r, 13), "58%") {
		t.Fatalf("attempts shown as replies: %s %s", checkEchoes(r), checkStatus(r, 13))
	}
}

func TestCheckBoardDoesNotInventMissingSpeedPeak(t *testing.T) {
	r := connectionBoardRow{ID: "mekrov-tcp", Status: "unstable", Down: 12.3, Up: 8.1}
	pd, pu, ad, au := checkRates(r)
	if pd != 0 || pu != 0 || ad != 12.3 || au != 8.1 || !strings.Contains(checkNoSpeedReason(r, false), "Peak unavailable") {
		t.Fatalf("incorrect measured rates: %v %v %v %v", pd, pu, ad, au)
	}
}

func TestCheckBoardExposesActualEndpointAndPortScope(t *testing.T) {
	p := connectionPlan{Host: "193.0.2.10", Base: 2800, Cases: []string{"frp-quic"}}
	c, _, _ := connectionCaseByID("frp-quic")
	v := checkTestedPort(p, c)
	if !strings.Contains(v, "UDP control 2833") || !strings.Contains(v, "193.0.2.10:2833") {
		t.Fatal(v)
	}
	r := connectionBoardRow{ID: c.ID, Status: "ok", OK: 60, Tried: 60, Total: 60, RTT: 90, RTTKnown: true, Down: 20, Up: 8, DownPeak: 21, UpPeak: 9, TestedPort: v}
	s := strings.Join(checkVerdictLines([]connectionBoardRow{r}, 80, false, false), " ")
	if !strings.Contains(s, "other ports may fail") || !strings.Contains(s, "193.0.2.10:2833") {
		t.Fatal(s)
	}
}
