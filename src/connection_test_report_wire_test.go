package main

import (
	"crypto/sha256"
	"fmt"
	"math"
	"reflect"
	"testing"
)

func TestCheckReportFragmentedUDP(t *testing.T) {
	r := connectionBoardReport{Stage: "Final result", Final: true, Sequence: 29}
	for _, c := range connectionCases {
		d := sha256.Sum256([]byte(c.ID))
		r.Rows = append(r.Rows, connectionBoardRow{ID: c.ID, Status: "skipped", Detail: fmt.Sprintf("%x", d)})
	}
	frames, e := checkReportFrames(r, true)
	if e != nil || len(frames) < 2 {
		t.Fatal(e, len(frames))
	}
	a := &checkReportAssembler{}
	for i := len(frames) - 1; i >= 0; i-- {
		if len(frames[i]) > 780 {
			t.Fatal("oversized UDP report", len(frames[i]))
		}
		got, done := a.add(frames[i])
		if done != (i == 0) {
			t.Fatal("partial result accepted", i)
		}
		if done && !reflect.DeepEqual(got, r) {
			t.Fatal("report altered")
		}
	}
	if _, done := a.add(frames[0]); done {
		t.Fatal("duplicate accepted")
	}
	r.Sequence++
	r.Final = false
	next, _ := checkReportFrames(r, true)
	a = &checkReportAssembler{}
	a.add(next[0])
	if _, done := a.add(frames[0]); done {
		t.Fatal("stale part accepted")
	}
	for i := 1; i < len(next); i++ {
		got, done := a.add(next[i])
		if done != (i == len(next)-1) || done && got.Sequence != r.Sequence {
			t.Fatal("mixed report", i)
		}
	}
}
func TestCheckVerdictRejectsFalseGreen(t *testing.T) {
	p := connectionPlan{Cases: []string{"frp-quic", "frp-quic-udp"}}
	c, _, _ := connectionCaseByID("frp-quic")
	udp, _, _ := connectionCaseByID("frp-quic-udp")
	base := connectionBoardRow{ID: c.ID, Status: "ok", Total: 60, Tried: 60, OK: 60, RTT: 90, RTTKnown: true, Down: 10, Up: 12, DownPeak: 13, UpPeak: 15}
	if v := checkVerifyVerdict(p, c, base); v.Status != "ok" {
		t.Fatal(v)
	}
	for _, mutate := range []func(*connectionBoardRow){func(r *connectionBoardRow) { r.OK = 59 }, func(r *connectionBoardRow) { r.Up = 0 }, func(r *connectionBoardRow) { r.Down = math.NaN() }, func(r *connectionBoardRow) { r.RTTKnown = false }, func(r *connectionBoardRow) { r.Loss = 1 }} {
		q := base
		mutate(&q)
		if v := checkVerifyVerdict(p, c, q); v.Status == "ok" {
			t.Fatal("false pass", v)
		}
	}
	q := base
	q.ID = udp.ID
	q.Down = 0
	q.Up = 0
	q.DownPeak = 0
	q.UpPeak = 0
	if v := checkVerifyVerdict(p, udp, q); v.Status != "ok" || checkStatus(v, 12) != "ECHO OK" {
		t.Fatal(v)
	}
}
func TestCheckExactControlAndProtocolLabels(t *testing.T) {
	p, _ := connectionFixture(t, "127.0.0.1", []string{"frp-quic-udp"})
	p.ExactControl = 9010
	c, _, _ := connectionCaseByID(p.Cases[0])
	ctrl, pub, _ := connectionPorts(p, c)
	if ctrl != 9010 || pub == ctrl {
		t.Fatal(ctrl, pub)
	}
	if e := p.validate(); e != nil {
		t.Fatal(e)
	}
	p.ExactControl = pub
	if p.validate() == nil {
		t.Fatal("conflicting control allowed")
	}
	p.ExactControl = 9010
	p.Cases = append(p.Cases, "frp-quic")
	if p.validate() == nil {
		t.Fatal("multi exact port allowed")
	}
	seen := map[string]bool{}
	for _, c := range connectionCases {
		n := checkCompactName(c.ID, 8)
		if seen[n] {
			t.Fatal("ambiguous label", n)
		}
		seen[n] = true
	}
}

func TestCheckReportSkipsCurrentSpeedCarrier(t *testing.T) {
	p := connectionPlan{Cases: []string{"frp-quic", "mekrov-tcp", "xdi-rvs", "xdi-rvs-udp"}}
	r := connectionBoardReport{Rows: []connectionBoardRow{{ID: "frp-quic", Status: "testing", Phase: "speed-down", OK: 60}, {ID: "mekrov-tcp", OK: 60}, {ID: "xdi-rvs", OK: 60}, {ID: "xdi-rvs-udp", OK: 60}}}
	got := checkReportRoutes(p, r, false)
	for _, id := range got {
		if id == "frp-quic" {
			t.Fatal(got)
		}
	}
	r.Rows[0] = connectionBoardRow{ID: "xdi-rvs", Status: "testing", Phase: "speed-down", OK: 60}
	got = checkReportRoutes(p, r, false)
	for _, id := range got {
		if id == "xdi-rvs" || id == "xdi-rvs-udp" {
			t.Fatal(got)
		}
	}
}
