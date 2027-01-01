package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

func TestCheckWaitPeerRoutesDoesNotReturnAfterFirstSuccess(t *testing.T) {
	p := connectionPlan{Cases: []string{"mekrov-tcp", "tcp-tls", "h3"}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var mu sync.Mutex
	calls := map[string]int{}
	probe := func(_ context.Context, _ connectionPlan, c connectionCase) bool {
		mu.Lock()
		defer mu.Unlock()
		calls[c.ID]++
		return c.ID == "mekrov-tcp" || c.ID == "tcp-tls" && calls[c.ID] == 3 || c.ID == "h3" && calls[c.ID] == 5
	}
	got := checkWaitPeerRoutesWithProbe(ctx, p, probe, time.Millisecond)
	if !reflect.DeepEqual(got, p.Cases) || calls["mekrov-tcp"] != 1 || calls["tcp-tls"] != 3 || calls["h3"] != 5 {
		t.Fatalf("readiness returned early or needlessly repeated verified routes: %v %v", got, calls)
	}
}

func TestCheckWaitPeerRoutesRetainsPartialEvidenceAtDeadline(t *testing.T) {
	p := connectionPlan{Cases: []string{"mekrov-tcp", "tcp-tls"}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	got := checkWaitPeerRoutesWithProbe(ctx, p, func(_ context.Context, _ connectionPlan, c connectionCase) bool {
		return c.ID == "tcp-tls"
	}, time.Millisecond)
	if !reflect.DeepEqual(got, []string{"tcp-tls"}) || ctx.Err() == nil {
		t.Fatalf("partial readiness lost or returned before deadline: %v %v", got, ctx.Err())
	}
}

func TestCheckWaitPeerRoutesBoundsConcurrentProbes(t *testing.T) {
	p := connectionPlan{}
	for _, c := range connectionCases {
		p.Cases = append(p.Cases, c.ID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var current, peak atomic.Int32
	got := checkWaitPeerRoutesWithProbe(ctx, p, func(_ context.Context, _ connectionPlan, _ connectionCase) bool {
		n := current.Add(1)
		defer current.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		time.Sleep(10 * time.Millisecond)
		return true
	}, time.Millisecond)
	if len(got) != len(p.Cases) || peak.Load() > checkProbeWorkers || peak.Load() < 2 {
		t.Fatalf("unexpected probe concurrency %d, readiness %d", peak.Load(), len(got))
	}
}

func TestCheckFinalReportRequiresEverySelectedVerdict(t *testing.T) {
	p := connectionPlan{Cases: []string{"mekrov-tcp", "tcp-tls"}}
	r := connectionBoardReport{Rows: []connectionBoardRow{{ID: "mekrov-tcp", Status: "down"}}, Final: true}
	if validCheckReport(p, r) {
		t.Fatal("partial report accepted as final")
	}
	r.Rows = append(r.Rows, connectionBoardRow{ID: "tcp-tls", Status: "testing"})
	if validCheckReport(p, r) {
		t.Fatal("unfinished report accepted as final")
	}
	r.Rows[1].Status = "skipped"
	if !validCheckReport(p, r) {
		t.Fatal("complete explicit verdict rejected")
	}
}

func TestCheckSpeedRetiresOnlyFailedTemporaryCases(t *testing.T) {
	r := connectionBoardReport{Rows: []connectionBoardRow{
		{ID: "mekrov-tcp", Status: "down"},
		{ID: "tcp-tls", Status: "testing", Phase: "speed-queued", OK: 60, Tried: 60, Total: 60},
		{ID: "dtls", Status: "unstable", OK: 2, Tried: 16, Total: 60},
		{ID: "frp-kcp", Status: "skipped"},
	}}
	got := checkRetiredSpeedCases(r)
	if !reflect.DeepEqual(got, []string{"mekrov-tcp", "frp-kcp"}) {
		t.Fatal(got)
	}
	p := connectionPlan{Cases: []string{"mekrov-tcp", "tcp-tls", "dtls", "frp-kcp"}}
	r.Retired = got
	routes := checkReportRoutes(p, r, false, "mekrov-tcp", "tcp-tls")
	if !reflect.DeepEqual(routes, []string{"tcp-tls", "dtls"}) {
		t.Fatal(routes)
	}
	r.Retired = nil
	r.Rows[1].Phase = "connecting"
	if len(checkRetiredSpeedCases(r)) != 0 {
		t.Fatal("retired paths during stability")
	}
}

func TestCheckReportCannotRetireSuccessfulPath(t *testing.T) {
	p := connectionPlan{Cases: []string{"mekrov-tcp", "tcp-tls"}}
	r := connectionBoardReport{Rows: []connectionBoardRow{{ID: "mekrov-tcp", Status: "down"}, {ID: "tcp-tls", Status: "testing", Phase: "speed-queued", Total: 60, Tried: 60, OK: 60}}, Retired: []string{"mekrov-tcp"}}
	if !validCheckReport(p, r) {
		t.Fatal("valid retirement rejected")
	}
	r.Retired = []string{"tcp-tls"}
	if validCheckReport(p, r) {
		t.Fatal("successful path marked retired")
	}
}

func TestCheckHelperCancellationClosesInheritedOutput(t *testing.T) {
	f := filepath.Join(t.TempDir(), "helper")
	if err := os.WriteFile(f, []byte("#!/bin/sh\nsleep 3 &\nwait\n"), 0700); err != nil {
		t.Fatal(err)
	}
	old := checkHelperBinary
	checkHelperBinary = f
	defer func() { checkHelperBinary = old }()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := checkHelper(ctx, checkHelperConfig{Mode: "info"}, nil)
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("helper cancellation not bounded: %v %v", err, time.Since(start))
	}
}

func TestCheckRetirementNeverLosesFailedCleanupOrClosesHealthy(t *testing.T) {
	calls := map[string]int{}
	makeInst := func(id string, fail bool) *connectionInstance {
		return &connectionInstance{externalClose: func() error {
			calls[id]++
			if fail {
				return errors.New("retained cleanup")
			}
			return nil
		}}
	}
	insts := map[string]*connectionInstance{"bad": makeInst("bad", false), "cleanup-error": makeInst("cleanup-error", true), "healthy": makeInst("healthy", false)}
	if e := closeRetiredCheckInstances(insts, []string{"bad", "cleanup-error", "unrelated"}); e == nil {
		t.Fatal("cleanup failure hidden")
	}
	if insts["bad"] != nil || insts["cleanup-error"] == nil || insts["healthy"] == nil || calls["healthy"] != 0 || calls["bad"] != 1 {
		t.Fatal(insts, calls)
	}
}
