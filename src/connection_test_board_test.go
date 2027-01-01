package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCheckBoardFitsMobile(t *testing.T) {
	rows := []connectionBoardRow{{ID: "mekrov-tcp", Status: "ok", OK: 60, Tried: 60, Total: 60, RTT: 95, DownPeak: 121.7, UpPeak: 16.1}, {ID: "xdi-rvs", Status: "testing", Tried: 18, Total: 60}, {ID: "mekrov-ethernet", Status: "skipped", Detail: "no raw socket"}, {ID: "quic-datagram", Status: "unstable", OK: 299, Tried: 300, Total: 300, Loss: 0.3, Jitter: 10}}
	for w := 24; w <= 80; w++ {
		for _, gaming := range []bool{false, true} {
			for _, line := range checkBoardLines(rows, w, gaming, false) {
				if runeLen(line) > w {
					t.Errorf("width %d overflow %d: %s", w, runeLen(line), line)
				}
			}
		}
	}
	if got := strings.Join(checkBoardLines(rows, 80, false, false), "\n"); !strings.Contains(got, "121.7") || !strings.Contains(got, "18/60") || strings.Contains(got, "no raw socket") {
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
