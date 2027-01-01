package main

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCheckLongStartupDetailDoesNotDiscardWholeReport(t *testing.T) {
	p := connectionPlan{Cases: []string{"mekrov-tcp", "xdi-rvs"}}
	v := strings.Repeat("خطای سرویس ", 300) + " precise terminal cause"
	r := connectionBoardReport{Rows: []connectionBoardRow{{ID: "mekrov-tcp", Status: "ok", OK: 60, Tried: 60, Total: 60, Down: 15, Up: 10, DownPeak: 15, UpPeak: 10, RTTKnown: true, RTT: 95}, {ID: "xdi-rvs", Status: "skipped", Detail: v}}, Stage: "Final result", Final: true, Sequence: 1}
	if validCheckReport(p, r) {
		t.Fatal("fixture did not exceed limit")
	}
	r = checkSanitizeReport(r)
	if !validCheckReport(p, r) || !utf8.ValidString(r.Rows[1].Detail) || !strings.Contains(r.Rows[1].Detail, "precise terminal cause") || r.Rows[0].Down != 15 {
		t.Fatalf("sanitized %+v", r)
	}
}
func TestCheckLatestReportQueueAndPartialSpeed(t *testing.T) {
	ch := make(chan connectionBoardReport, 1)
	checkOfferLatest(ch, connectionBoardReport{Sequence: 1})
	checkOfferLatest(ch, connectionBoardReport{Sequence: 2})
	if got := <-ch; got.Sequence != 2 {
		t.Fatal(got)
	}
	base := connectionBoardRow{ID: "mekrov-tcp", Status: "testing", OK: 60, Tried: 60, Total: 60, RTT: 114}
	base = checkMergeSpeed(base, connectionBoardRow{Status: "testing", Phase: "speed-up", Down: 1.2, DownPeak: 1.5})
	base = checkMergeSpeed(base, connectionBoardRow{Status: "down", Detail: "upload failed"})
	if base.OK != 60 || base.RTT != 114 || base.Status != "unstable" || base.DownPeak != 1.5 || base.Up != 0 {
		t.Fatal(base)
	}
}
