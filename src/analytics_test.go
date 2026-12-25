package main

import (
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnalyticsRateUsesRealDeltas(t *testing.T) {
	a := analyticsPoint{At: 10000, API: true, Uptime: 100, UpBytes: 200, DownBytes: 400}
	b := analyticsPoint{At: 12000, API: true, Uptime: 102, UpBytes: 500200, DownBytes: 1000400}
	u, d := analyticsRate(a, b, 5*time.Second)
	if u == nil || d == nil || *u != 2 || *d != 4 {
		t.Fatalf("rate %v %v", u, d)
	}
	test := []analyticsPoint{
		{At: 12000, API: false}, // no API
		{At: 12000, API: true, Uptime: 1, UpBytes: 500200, DownBytes: 1000400},    // restart
		{At: 12000, API: true, Uptime: 90, UpBytes: 600200, DownBytes: 1000400},   // daemon reset even if counters greater
		{At: 12000, API: true, Uptime: 102, UpBytes: 0, DownBytes: 0},             // counters reset
		{At: 10000, API: true, Uptime: 100, UpBytes: 500200, DownBytes: 1000400},  // no time interval
		{At: 100000, API: true, Uptime: 190, UpBytes: 500200, DownBytes: 1000400}, // missing samples
	}
	for _, p := range test {
		if u, d = analyticsRate(a, p, 5*time.Second); u != nil || d != nil {
			t.Errorf("fabricated rate for invalid sample %+v", p)
		}
	}
}
func TestAnalyticsSampleNoSecretsOrFabricatedMetrics(t *testing.T) {
	now := time.Now()
	s := Stats{Name: "lab", Mode: "tcp", PeerState: stateConnected, Active: "mekrov-tcp", Connections: 5, StreamLimit: 128, StreamSlotsUsed: 6, LastFailure: "token=EXAMPLE_SECRET authentication failed", LastFailureAt: now.Format(time.RFC3339), Routes: []RouteState{{Transport: "mekrov-tcp", Address: "198.51.100.42:1234", Online: true, Sent: 0, RTT: 50, Loss: 3}}}
	p := analyticsFromStats(s, now)
	if p.RTT != nil || p.Loss != nil || p.Sessions == nil || *p.Sessions != 5 || p.Slots == nil || *p.Slots != 6 || p.LastIssue != "Authentication failed" {
		t.Fatalf("point %+v", p)
	}
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), "EXAMPLE_SECRET") || strings.Contains(string(raw), "198.51") {
		t.Fatal("sensitive source data persisted")
	}
	s.Routes[0].Sent = 12
	p = analyticsFromStats(s, now)
	if p.RTT == nil || *p.RTT != 50 || p.Loss == nil || *p.Loss != 3 {
		t.Fatal("measured metrics not shown")
	}
	s.Mode = "udp"
	p = analyticsFromStats(s, now)
	if p.Sessions != nil {
		t.Fatal("non-TCP session count mislabeled")
	}
}
func TestAnalyticsHistoryRetentionAndPrivacy(t *testing.T) {
	root := filepath.Join(t.TempDir(), "history")
	if err := ensureAnalyticsDir(root); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Minute)
	prev := now.Add(-26 * time.Hour)
	p := analyticsPoint{At: prev.UnixMilli(), API: true, Uptime: 5, State: stateConnected}
	if err := analyticsHistoryAppend(root, "lab", p); err != nil {
		t.Fatal(err)
	}
	p.At = now.Add(-time.Minute).UnixMilli()
	p.Uptime = 50
	p.UpBytes = 500
	if err := analyticsHistoryAppend(root, "lab", p); err != nil {
		t.Fatal(err)
	}
	p.At = now.UnixMilli()
	p.Uptime = 110
	p.UpBytes = 60000500
	if err := analyticsHistoryAppend(root, "lab", p); err != nil {
		t.Fatal(err)
	}
	path, err := analyticsPath(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	all, err := analyticsHistoryRead(path)
	if err != nil {
		t.Fatal(err)
	}
	points := analyticsRetained(all, now)
	if len(points) != 2 || points[1].UpRate == nil || *points[1].UpRate != 8 {
		t.Fatalf("retention/rate %+v", points)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("unsafe file permissions: %v %v", fi, err)
	}
	if _, err = analyticsPath(root, "../bad"); err == nil {
		t.Fatal("path traversal accepted")
	}
	sym := filepath.Join(root, "symlink.jsonl")
	if err = os.Symlink(path, sym); err != nil {
		t.Fatal(err)
	}
	if _, err = analyticsHistoryRead(sym); err == nil {
		t.Fatal("symlink accepted")
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = analyticsHistoryRead(path); err == nil {
		t.Fatal("insecure file accepted")
	}
}
func TestAnalyticsSummaryAndSparseChart(t *testing.T) {
	now := time.Now()
	pts := []analyticsPoint{
		{At: now.Add(-23 * time.Hour).UnixMilli(), State: stateConnected, DownRate: pointer(10.0), RTT: pointer(50.0)},
		{At: now.Add(-time.Hour).UnixMilli(), State: stateUnknown},
		{At: now.UnixMilli(), State: stateDisconnected, DownRate: pointer(0.0)},
	}
	s := summarizeAnalytics(pts)
	if s.Total != 3 || s.Connected != 1 || s.Unknown != 1 || s.Disconnected != 1 || s.MeanRTT == nil || *s.MeanRTT != 50 || s.PeakDown == nil || *s.PeakDown != 10 {
		t.Fatalf("summary %+v", s)
	}
	bins := analyticsBuckets(pts, now, 8, func(p analyticsPoint) *float64 { return p.DownRate })
	if got := analyticsSpark(bins); got != "█······▁" {
		t.Fatalf("spark %q", got)
	}
	if got := analyticsSpark([]*float64{pointer(math.Inf(1)), nil}); got != "··" {
		t.Fatalf("bad metric shown %q", got)
	}
}
func TestAnalyticsCompactionKeepsBoundedHistory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "h")
	if err := ensureAnalyticsDir(root); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Minute)
	var pts []analyticsPoint
	for i := 0; i < 60; i++ {
		pts = append(pts, analyticsPoint{At: now.Add(-26*time.Hour + time.Duration(i)*time.Minute).UnixMilli(), State: stateUnknown})
	}
	path, _ := analyticsPath(root, "lab")
	if err := analyticsHistoryRewrite(path, pts); err != nil {
		t.Fatal(err)
	}
	if err := analyticsHistoryAppend(root, "lab", analyticsPoint{At: now.UnixMilli(), State: stateUnknown}); err != nil {
		t.Fatal(err)
	}
	got, err := analyticsHistoryRead(path)
	if err != nil || len(got) != 1 {
		t.Fatalf("compaction %v %v", len(got), err)
	}
}

// Exercise the same socket-based collector used by the root timer and dashboard
// against the real native engine, not a synthetic JSON API stub.
func TestAnalyticsRealEngineLocalAPI(t *testing.T) {
	a, b, p := makeEngines(t, "mekrov-tcp", "tcp", "reverse")
	// This sandbox disallows AF_UNIX; net.Pipe uses the same actual
	// management handler and decoder as the installed Unix socket.
	get := func() (Stats, error) {
		c, peer := net.Pipe()
		defer c.Close()
		go func() { defer peer.Close(); a.handleAPI(peer) }()
		return analyticsReadStatus(c)
	}
	before, err := get()
	if err != nil {
		t.Fatal(err)
	}
	first := analyticsFromStats(before, time.Now())
	cs := openCapacity(t, p, 3)
	defer func() {
		for _, c := range cs {
			_ = c.Close()
		}
	}()
	time.Sleep(1100 * time.Millisecond)
	after, err := get()
	if err != nil {
		t.Fatal(err)
	}
	second := analyticsFromStats(after, time.Now())
	up, down := analyticsRate(first, second, 5*time.Second)
	if second.State != stateConnected || second.Slots == nil || *second.Slots < 3 || second.Sessions == nil || *second.Sessions < 3 || up == nil || down == nil || *up <= 0 || *down <= 0 {
		t.Fatalf("unmeasured real data: first=%+v second=%+v up=%v down=%v peer=%s", first, second, up, down, b.Status().PeerState)
	}
}
