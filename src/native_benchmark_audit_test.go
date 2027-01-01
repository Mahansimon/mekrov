package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A connected group representative is not proof that its OPEN succeeds. An
// independent lane accepts the synthetic benchmark operation and verifies bytes.
func TestAuditNativeBenchmarkChoosesUsableLane(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	aSide, bSide := net.Pipe()
	defer aSide.Close()
	defer bSide.Close()
	bad := &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}}
	good := &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}, stream: aSide}
	ep := Endpoint{Transport: "mekrov-tcp"}
	a := &link{s: bad, ep: ep, lane: laneIdentity{Multi: true, Index: 0}, online: true, rtt: 10}
	b := &link{s: good, ep: ep, lane: laneIdentity{Multi: true, Index: 1}, online: true, rtt: 20}
	e := &Engine{ctx: ctx, started: time.Now(), links: map[string]*link{"mekrov-tcp": a}, c: Config{Mode: "tcp", Profile: "balanced"}}
	e.tcpLanes[0], e.tcpLanes[1] = a, b
	done := make(chan error, 1)
	go func() {
		bSide.SetDeadline(time.Now().Add(5 * time.Second))
		var header [5]byte
		_, err := io.ReadFull(bSide, header[:])
		if err == nil && header[0] != opBench {
			err = io.ErrUnexpectedEOF
		}
		n := int64(binary.BigEndian.Uint32(header[1:]))
		if err == nil {
			_, err = io.CopyN(io.Discard, bSide, n)
		}
		if err == nil {
			err = writeAll(bSide, []byte{1})
		}
		if err == nil {
			_, err = io.CopyN(bSide, zeroReader{}, n)
		}
		done <- err
	}()
	r := e.Benchmark()
	if r.Error != "" || r.UploadMbps <= 0 || r.DownloadMbps <= 0 {
		t.Fatalf("healthy alternate lane lost benchmark: %+v (bad %d good %d)", r, bad.calls, good.calls)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if a.openings.Load() != 0 || b.openings.Load() != 0 {
		t.Fatal("lane reservation leaked")
	}
	if e.openRetryRecovered.Load() != 0 {
		t.Fatal("diagnostic retry counted as user stream recovery")
	}
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func auditNativeAPIStatus(t *testing.T, e *Engine) Stats {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(2 * time.Second))
	b.SetDeadline(time.Now().Add(2 * time.Second))
	go e.handleAPI(b)
	if err := json.NewEncoder(a).Encode(map[string]string{"action": "status"}); err != nil {
		t.Fatal(err)
	}
	var s Stats
	if err := json.NewDecoder(a).Decode(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func auditNativeSlots(t *testing.T, a, b *Engine, port int) {
	t.Helper()
	for _, engine := range []*Engine{a, b} {
		s := auditNativeAPIStatus(t, engine)
		if s.PeerState != stateConnected || s.StreamLimit <= 0 || s.StreamSlotsUsed != 0 || s.Connections != 0 {
			t.Fatalf("idle peer status: %+v", s)
		}
	}
	conn, err := net.DialTimeout("tcp", addrFor("127.0.0.1", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = capacityEcho(conn, 1); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		as, bs := auditNativeAPIStatus(t, a), auditNativeAPIStatus(t, b)
		if as.StreamSlotsUsed == 1 && bs.StreamSlotsUsed == 1 && as.Connections == 1 && bs.Connections == 1 && as.Total == 1 && bs.Total == 1 && as.Upload > 0 && as.Download > 0 && bs.Upload > 0 && bs.Download > 0 {
			t.Logf("live data verified: slots %d/%d, sessions %d/%d, bytes %d/%d and %d/%d", as.StreamSlotsUsed, bs.StreamSlotsUsed, as.Connections, bs.Connections, as.Upload, as.Download, bs.Upload, bs.Download)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("active slots not reflected in API: %+v %+v", as, bs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, engine := range []*Engine{a, b} {
		r := engine.Benchmark()
		if r.Error != "" || r.UploadMbps <= 0 || r.DownloadMbps <= 0 {
			t.Fatalf("benchmark: %+v", r)
		}
		t.Logf("single stream benchmark role=%s, upload %.2f download %.2f Mbps", engine.c.Role, r.UploadMbps, r.DownloadMbps)
	}
	if err = capacityEcho(conn, 2); err != nil {
		t.Fatal("existing flow lost during benchmark", err)
	}
	conn.Close()
	deadline = time.Now().Add(3 * time.Second)
	for {
		as, bs := auditNativeAPIStatus(t, a), auditNativeAPIStatus(t, b)
		if as.StreamSlotsUsed == 0 && bs.StreamSlotsUsed == 0 && as.Connections == 0 && bs.Connections == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot leak: %d %d", as.StreamSlotsUsed, bs.StreamSlotsUsed)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAuditNativeSlotsBenchmarkClassicTCP(t *testing.T) {
	a, b, p := makeEngines(t, "mekrov-tcp", "tcp", "reverse")
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	auditNativeSlots(t, a, b, p)
}

func TestAuditNativeSlotsBenchmarkEthernetLab(t *testing.T) {
	n := &packetLabNet{byVirtual: map[string]*net.UDPAddr{}, byActual: map[string]net.IP{}}
	original := nativePacketLabOpen
	nativePacketLabOpen = func(_ Config, local net.IP, port int, peer *net.UDPAddr) (*nativePacketConn, error) {
		return n.open(local, port, peer)
	}
	defer func() { nativePacketLabOpen = original }()
	control, pub, target := freePort(t, false), freePort(t, false), echoTCP(t)
	s, err := newServer("packet-audit", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	s.PacketCarrier = nativePacketLabMode
	s.PacketPeerIPv4 = "127.11.0.2"
	s.ListenHost = "127.0.0.1"
	s.MaxStreams = 1024
	pair, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(pair)
	if err != nil {
		t.Fatal(err)
	}
	c.ListenHost = "127.0.0.1"
	c.MaxStreams = 1024
	a, err := NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEngine(c)
	if err != nil {
		a.Close()
		t.Fatal(err)
	}
	defer func() { a.Close(); b.Close(); a.Wait(); b.Wait() }()
	if err = a.Start(); err != nil {
		t.Fatal(err)
	}
	if err = b.Start(); err != nil {
		t.Fatal(err)
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	auditNativeSlots(t, a, b, pub)
}

func TestAuditNativeBenchmarkPartialUploadPreserved(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	aSide, bSide := net.Pipe()
	defer aSide.Close()
	defer bSide.Close()
	sess := &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}, stream: aSide}
	l := &link{s: sess, ep: Endpoint{Transport: "mekrov-tcp"}, online: true, rtt: 14}
	e := &Engine{ctx: ctx, started: time.Now(), links: map[string]*link{"mekrov-tcp": l}, c: Config{Mode: "tcp", Profile: "balanced"}}
	done := make(chan error, 1)
	go func() {
		defer bSide.Close()
		bSide.SetDeadline(time.Now().Add(time.Second))
		var h [5]byte
		_, err := io.ReadFull(bSide, h[:])
		if err == nil {
			_, err = io.CopyN(io.Discard, bSide, int64(binary.BigEndian.Uint32(h[1:])))
		}
		if err == nil {
			err = writeAll(bSide, []byte{1})
		}
		done <- err
	}()
	r := e.Benchmark()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r.UploadMbps <= 0 || r.DownloadMbps != 0 || r.Error == "" || r.SampleBytes <= 0 {
		t.Fatalf("verified direction lost or invented: %+v", r)
	}
	output := uiInput(t, "", func() { showMeasuredBenchmark(r) })
	if !strings.Contains(output, "↓ — not measured") || !strings.Contains(output, "↑ ") || !strings.Contains(output, "Benchmark download") || strings.Contains(output, "↓ 0.00") {
		t.Fatalf("nontruthful benchmark: %s", output)
	}
}

func TestAuditNativeBenchmarkSampleBounds(t *testing.T) {
	for _, tc := range []struct {
		hint int64
		want int
	}{{0, 512 << 10}, {-1, 512 << 10}, {300, 256 << 10}, {1000, 256 << 10}, {2000, 15 * 32 << 10}, {10000000, 4 << 20}} {
		if got := benchmarkSampleBytes(tc.hint); got != tc.want {
			t.Fatalf("hint %d: %d != %d", tc.hint, got, tc.want)
		}
	}
}

// Authenticated carrier and real benchmark traffic are not proof that the
// user's own backend listens. An unsuccessful backend dial must release slots.
func TestAuditNativeConnectedMissingBackend(t *testing.T) {
	control, pub, target := freePort(t, false), freePort(t, false), freePort(t, false)
	s, err := newServer("missing-backend-audit", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, pub, target)
	if err != nil {
		t.Fatal(err)
	}
	s.ListenHost = "127.0.0.1"
	pair, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(pair)
	if err != nil {
		t.Fatal(err)
	}
	c.ListenHost = "127.0.0.1"
	a, err := NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEngine(c)
	if err != nil {
		a.Close()
		t.Fatal(err)
	}
	defer func() { a.Close(); b.Close(); a.Wait(); b.Wait() }()
	if err = a.Start(); err != nil {
		t.Fatal(err)
	}
	if err = b.Start(); err != nil {
		t.Fatal(err)
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	p, err := net.DialTimeout("tcp", addrFor("127.0.0.1", pub), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = p.Write([]byte("test backend"))
	if n, err := p.Read(make([]byte, 16)); n != 0 || err == nil {
		t.Fatalf("absent backend gave data %d %v", n, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		as, bs := a.Status(), b.Status()
		if as.StreamSlotsUsed == 0 && bs.StreamSlotsUsed == 0 && as.PeerState == stateConnected && bs.PeerState == stateConnected && strings.Contains(strings.ToLower(as.LastFailure), "backend") && strings.Contains(strings.ToLower(bs.LastFailure), "target") {
			t.Logf("connected but backend absent: server=%s; client=%s", as.LastFailure, bs.LastFailure)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("missing backend evidence or leaked slots %+v %+v", as, bs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	r := a.Benchmark()
	if r.Error != "" || r.UploadMbps <= 0 || r.DownloadMbps <= 0 {
		t.Fatalf("peer benchmark unexpectedly failed: %+v", r)
	}
}

// A real throttled pipe with 0.52 Mbps in both directions. The original fixed
// 4MiB transfer cannot complete in 15s here. Only acknowledged bytes count.
func TestAuditNativeBenchmarkLowRate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	aSide, bSide := net.Pipe()
	defer aSide.Close()
	defer bSide.Close()
	sess := &retryOpenSession{failedProbeSession: failedProbeSession{done: make(chan struct{})}, stream: aSide}
	l := &link{s: sess, ep: Endpoint{Transport: "mekrov-tcp"}, online: true, rtt: 100}
	e := &Engine{ctx: ctx, started: time.Now(), links: map[string]*link{"mekrov-tcp": l}, c: Config{Mode: "tcp", Profile: "balanced"}, autoSend: newAutoFairPacer()}
	e.autoSend.measuredKbps.Store(524)
	done := make(chan error, 1)
	go func() {
		defer bSide.Close()
		bSide.SetDeadline(time.Now().Add(20 * time.Second))
		var h [5]byte
		_, err := io.ReadFull(bSide, h[:])
		n := int(binary.BigEndian.Uint32(h[1:]))
		buf := make([]byte, 32<<10)
		for i := 0; i < n && err == nil; i += len(buf) {
			time.Sleep(500 * time.Millisecond)
			_, err = io.ReadFull(bSide, buf)
		}
		if err == nil {
			err = writeAll(bSide, []byte{1})
		}
		for i := 0; i < n && err == nil; i += len(buf) {
			time.Sleep(500 * time.Millisecond)
			err = writeAll(bSide, buf)
		}
		done <- err
	}()
	r := e.Benchmark()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r.Error != "" || r.SampleBytes != 256<<10 || r.UploadMbps < 0.4 || r.UploadMbps > 0.65 || r.DownloadMbps < 0.4 || r.DownloadMbps > 0.65 {
		t.Fatalf("slow measured result: %+v", r)
	}
	t.Logf("0.52Mbps path verified %.3f up %.3f down, %d bytes each way", r.UploadMbps, r.DownloadMbps, r.SampleBytes)
}
