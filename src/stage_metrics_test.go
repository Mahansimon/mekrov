package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNativeStageHistogramBoundedAndExpiry(t *testing.T) {
	var h stageHistogram
	start := time.Unix(500, 0)
	for i := 0; i < 19; i++ {
		h.observe(start, 10*time.Millisecond, true)
	}
	h.observe(start, 2*time.Second, true)
	h.observe(start, 10*time.Second, false)
	r := h.read(start)
	if r == nil || r.OK != 20 || r.Failed != 1 || r.P95UpperMs == nil || *r.P95UpperMs != 20 {
		t.Fatalf("unexpected histogram: %+v", r)
	}
	if h.read(start.Add(30*time.Second)) != nil {
		t.Fatal("stale samples remain")
	}
	h.observe(start.Add(30*time.Second), 20*time.Second, true)
	r = h.read(start.Add(30 * time.Second))
	if r.OK != 1 || r.Failed != 0 || r.P95UpperMs != nil || !strings.Contains(stageDisplay("test", r), ">16000 ms") {
		t.Fatalf("overflow bucket: %+v", r)
	}
}

func TestNativeTCPRetransRecentSample(t *testing.T) {
	var r nativeTCPInterval
	start := time.Unix(500, 0)
	l := &link{}
	other := &link{}
	sample := func(at int, link *link, sent, retrans uint64, known bool) (*float64, float64) {
		now := start.Add(time.Duration(at) * time.Second)
		r.observe(now, [tcpLaneCount]nativeTCPSocketReading{{l: link, sent: sent, retrans: retrans}}, known)
		return r.read(now)
	}
	if v, _ := sample(0, l, 10000, 1000, true); v != nil {
		t.Fatal("first sample not a delta")
	}
	if v, d := sample(5, l, 11000, 1020, true); v == nil || *v != 2 || d != 5 {
		t.Fatalf("delta %v/%f", v, d)
	}
	if v, _ := sample(10, other, 13000, 1400, true); v != nil {
		t.Fatal("replacement counted")
	}
	if v, _ := sample(15, other, 100, 10, true); v != nil {
		t.Fatal("reset counted")
	}
	if v, _ := sample(20, other, 200, 20, false); v != nil {
		t.Fatal("unknown counted")
	}
	if v, _ := sample(25, other, 300, 30, true); v != nil {
		t.Fatal("gap counted")
	}
	if v, _ := sample(30, other, 400, 40, true); v == nil || *v != 10 {
		t.Fatal("delta did not recover")
	}
	if v, _ := r.read(start.Add(41 * time.Second)); v != nil {
		t.Fatal("stale interval")
	}
	if v, _ := sample(50, other, 600, 60, true); v != nil {
		t.Fatal("long interval counted")
	}
}

func TestNativeStageDiagnosticsTCPIntegration(t *testing.T) {
	a, b, published := capacityPair(t, "mekrov-tcp", 64)
	_ = openCapacity(t, published, 4)
	sa, sb := a.Status(), b.Status()
	listener, backend := sa.NativeStages, sb.NativeStages
	if listener == nil || listener.Open == nil || listener.Confirm == nil || listener.Open.OK != 4 || listener.Confirm.OK != 4 || listener.Dial != nil {
		t.Fatalf("listener stages: %+v", listener)
	}
	if backend == nil || backend.Dial == nil || backend.Dial.OK != 4 || backend.Open != nil || backend.Confirm != nil {
		t.Fatalf("backend stages: %+v", backend)
	}
	p := analyticsFromStats(sa, time.Now())
	if p.NativeStages == nil || p.NativeStages.Confirm.OK != 4 {
		t.Fatal("missing live stage metrics")
	}
	encoded, err := json.Marshal(p)
	if err != nil || strings.Contains(string(encoded), "backend_confirmation") {
		t.Fatal("transient diagnostics leaked into persisted analytics")
	}
}

func TestNativeStagesMultiLaneBackendResponse(t *testing.T) {
	a, b, published := capacityPair(t, "mekrov-tcp", 256)
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	_ = openCapacity(t, published, 8)
	listener, backend := a.Status().NativeStages, b.Status().NativeStages
	if listener == nil || listener.Open == nil || listener.Open.OK != 8 || listener.Confirm == nil || listener.Confirm.OK != 8 || listener.FirstResponse != nil {
		t.Fatalf("listener stage mismatch %+v", listener)
	}
	if backend == nil || backend.Dial == nil || backend.Dial.OK != 8 || backend.FirstResponse == nil || backend.FirstResponse.OK != 8 {
		t.Fatalf("backend stage mismatch %+v", backend)
	}
}
func TestNativeHostCPUUnknownIsNotZero(t *testing.T) {
	a := analyticsFromStats(Stats{}, time.Now())
	if a.HostCPU != nil {
		t.Fatal("unobserved host CPU reported")
	}
	b := analyticsFromStats(Stats{CapacityHostCPU: pointer(0.0)}, time.Now())
	if b.HostCPU == nil || *b.HostCPU != 0 {
		t.Fatal("observed idle host CPU omitted")
	}
}

func TestNativeFirstBackendBytePassive(t *testing.T) {
	t0 := time.Now()
	h := &stageHistogram{}
	serverFirst := &firstBackendByte{histogram: h}
	serverFirst.readAt(t0)
	serverFirst.writeAt(t0.Add(time.Millisecond))
	serverFirst.readAt(t0.Add(2 * time.Millisecond))
	if r := h.read(t0.Add(time.Second)); r != nil {
		t.Fatal("server first was measured", r)
	}
	f := &firstBackendByte{histogram: h}
	f.writeAt(t0)
	f.writeAt(t0.Add(time.Millisecond))
	f.readAt(t0.Add(18 * time.Millisecond))
	f.readAt(t0.Add(time.Second))
	r := h.read(t0.Add(time.Second))
	if r == nil || r.OK != 1 || r.Failed != 0 || r.P95UpperMs == nil || *r.P95UpperMs != 20 {
		t.Fatalf("incorrect passive result %+v", r)
	}
}

func TestNativeLiveAnalyticsStageLabels(t *testing.T) {
	// Render the same entry point as menu 10 → 1; the values are a fixture,
	// not production measurements. Missing metrics must not print zero.
	p := analyticsPoint{API: true, NativeStages: &nativeStageReadings{
		Open:          &stageReading{OK: 4, P95UpperMs: pointer(100.0)},
		Confirm:       &stageReading{OK: 4, Failed: 1, P95UpperMs: pointer(350.0)},
		Dial:          &stageReading{OK: 4, P95UpperMs: pointer(5.0)},
		FirstResponse: &stageReading{OK: 4, P95UpperMs: pointer(20.0)},
	}, TCPRetransRecentPct: pointer(2.6), TCPRetransRecentSeconds: 5, CPU: pointer(8.0), HostCPU: pointer(60.0)}
	f, err := os.CreateTemp(t.TempDir(), "live-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = f
	func() { defer func() { os.Stdout = old }(); analyticsLiveRender("native", []analyticsPoint{p}) }()
	f.Close()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"TCP retrans bytes (last 5.0s)", "Mux OPEN (+ ACK on multi-lane)", "Peer backend confirmation (round trip)", "Local backend dial", "Backend first byte (passive)", "Host CPU"} {
		if !strings.Contains(string(b), label) {
			t.Fatalf("missing live label %q", label)
		}
	}
}
