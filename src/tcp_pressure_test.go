package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const sampleSockstat = "sockets: used 5412\nTCP: inuse 2454 orphan 2 tw 2841 alloc 4158 mem 41860\nUDP: inuse 4 mem 1010\n"
const sampleTCPMem = "34338 45785 68676"
const sampleNetstat = "TcpExt: PruneCalled TCPMemoryPressures TCPRcvQDrop\nTcpExt: 516365 78 128864\n"

func TestTCPMemoryBudgetFromReportedHost(t *testing.T) {
	tc := parseTCPMemory(sampleSockstat, sampleTCPMem, sampleNetstat)
	if !tc.Known || !tc.EventsKnown || tc.Used != 41860 || tc.Pressure != 45785 || tc.PressureEvents != 78 {
		t.Fatalf("bad observed sample: %+v", tc)
	}
	used, pressure := tc.megabytes()
	t.Logf("kernel budget fixture: %d / %d MiB", used, pressure)
	g := newAdaptiveGate(Config{Mode: "tcp", CapacityMode: "auto", MaxStreams: 1024})
	g.used = 1400
	g.limit = 3125
	r := resourceReading{Known: true, CPUKnown: true, MemoryTotal: 3 * mib * 1024, MemoryAvailable: 1580 * mib, FDLimit: 65536, FDUsed: 1410, ProcessCPU: 8, TCP: tc}
	g.Update(r)
	v := g.Snapshot()
	if !v.TCPGuard || v.Used != 1400 || v.Limit <= 1400 || v.Limit > 1500 {
		t.Fatalf("growth not bounded by TCP budget: %+v", v)
	}
	r.TCP.Used = 46000
	r.TCP.NewPressure = true
	g.Update(r)
	if g.Acquire() || g.Snapshot().Used != 1400 || !g.Snapshot().TCPGuard {
		t.Fatal("did not preserve established flows and pause growth")
	}
	// A pressure event remains latched until the lower kernel threshold.
	r.TCP.Used = 40000
	r.TCP.NewPressure = false
	g.Update(r)
	if g.Acquire() {
		t.Fatal("premature pressure growth")
	}
	g.Release()
	if !g.Acquire() {
		t.Fatal("completed slot cannot be reused under moderate pressure")
	}
	r.TCP.Used = 65000
	g.Update(r)
	g.Release()
	if g.Acquire() {
		t.Fatal("hard-ceiling guard did not pause replacement")
	}
	r.TCP.Used = 30000
	g.Update(r)
	if !g.Acquire() || g.Snapshot().TCPGuard {
		t.Fatal("growth did not recover when kernel budget released")
	}
	if parseTCPMemory(sampleSockstat, "", sampleNetstat).Known {
		t.Fatal("missing sysctl shown as measured")
	}
}

func TestManagedLoopbackSocketBuffersAndTransfer(t *testing.T) {
	port := echoTCP(t)
	c, err := dialManagedBackend(context.Background(), net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), true)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var send, recv int
	raw.Control(func(fd uintptr) {
		send, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
		recv, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	})
	if send > 2*localBackendBuffer || recv > 2*localBackendBuffer || send == 0 || recv == 0 {
		t.Fatalf("unexpected socket limits %d/%d", send, recv)
	}
	t.Logf("bounded socket buffers %d/%d bytes", send, recv)
	payload := bytes.Repeat([]byte{7}, 1<<20)
	done := make(chan error, 1)
	c.SetDeadline(time.Now().Add(4 * time.Second))
	go func() { done <- writeAll(c, payload) }()
	result := make([]byte, len(payload))
	if _, err = io.ReadFull(c, result); err != nil || !bytes.Equal(payload, result) {
		t.Fatalf("loopback transfer failed: %v", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

type stalledOpenSession struct{ failedProbeSession }

func (s *stalledOpenSession) Open(ctx context.Context) (Stream, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, net.ErrClosed
	}
}
func TestPendingOpenBackpressure(t *testing.T) {
	c, e := newServer("pending", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", freePort(t, false), freePort(t, false), echoTCP(t))
	if e != nil {
		t.Fatal(e)
	}
	c.MaxStreams = 1024
	c.CapacityMode = "fixed"
	engine, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	engine.tcp = ln
	session := &stalledOpenSession{failedProbeSession{done: make(chan struct{})}}
	engine.links["mekrov-tcp"] = &link{s: session, ep: Endpoint{Transport: "mekrov-tcp"}, online: true}
	engine.startTask(engine.tcpLoop)
	t.Cleanup(func() { engine.Close(); engine.Wait() })
	var clients []net.Conn
	t.Cleanup(func() {
		for _, c := range clients {
			c.Close()
		}
	})
	for i := 0; i < 500; i++ {
		c, e := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		clients = append(clients, c)
	}
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) && len(engine.pendingOpen) < cap(engine.pendingOpen) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(engine.pendingOpen); n != 256 || engine.gate.Snapshot().Used > 256 {
		t.Fatalf("unbounded pending setup %d, slots %+v", n, engine.gate.Snapshot())
	}
	t.Log("500 incoming connections; pending setup bounded to 256")
}

// Live engine test with the operator's reported kernel budget injected into
// the gate (the test environment lacks an exposed tcp_mem sysctl). Actual
// local forwarded sockets stay open during the simulated kernel pressure.
func TestTCPPressureKeepsLiveForwarding(t *testing.T) {
	// This test injects deterministic measurements into the admission gate.
	// Fixed mode still starts the resource sampler for adaptive pacing, so
	// disable the optional pacer before starting these two test engines.
	a, b, p := capacityPairModeBeforeStart(t, "mekrov-tcp", 128, "fixed", func(a, b *Engine) {
		a.autoSend = nil
		b.autoSend = nil
	})
	cs := openCapacity(t, p, 80)
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	r := resourceReading{Known: true, CPUKnown: true, MemoryAvailable: 1580 * mib, MemoryTotal: 3 * 1024 * mib, FDLimit: 65536, FDUsed: 1410, ProcessCPU: 8, TCP: parseTCPMemory(sampleSockstat, sampleTCPMem, sampleNetstat)}
	r.TCP.Used = 46000
	r.TCP.NewPressure = true
	// The test-only hook above prevents the live sampler from overwriting
	// injected readings. Real services retain their resource sampler.
	for _, e := range []*Engine{a, b} {
		e.gate.mu.Lock()
		e.gate.mode = "auto"
		e.gate.mu.Unlock()
		e.gate.Update(r)
	}
	for i, c := range cs {
		if err := capacityEcho(c, 400+i); err != nil {
			t.Fatalf("established forwarding failed during pressure: %v", err)
		}
	}
	ceiling := a.gate.Snapshot().Limit
	if ceiling < 80 {
		t.Fatal("existing slots were cut")
	}
	// Moderate pressure permits use of remaining slots up to the captured
	// ceiling. Fill it, then verify additional growth is rejected.
	extra := openCapacity(t, p, ceiling-80)
	for i, c := range extra {
		if err := capacityEcho(c, 700+i); err != nil {
			t.Fatal(err)
		}
	}
	blocked, err := net.DialTimeout("tcp", addrFor("127.0.0.1", p), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = capacityEcho(blocked, 999); err == nil {
		t.Fatal("new flow admitted despite pressure")
	}
	blocked.Close()
	r.TCP.Used = 30000
	r.TCP.NewPressure = false
	a.gate.Update(r)
	b.gate.Update(r)
	recovered := openCapacity(t, p, 10)
	for i, c := range recovered {
		if err = capacityEcho(c, 1200+i); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range cs {
		if err = capacityEcho(c, 1800+i); err != nil {
			t.Fatal(err)
		}
	}
	if a.Status().LastConnectedAt != firstA || b.Status().LastConnectedAt != firstB {
		t.Fatal("whole group reset under pressure")
	}
	t.Log("80 established connections retained; new admission resumed after kernel budget recovered")
}

func TestTCPGuardDoesNotRatchetWithChurn(t *testing.T) {
	g := newAdaptiveGate(Config{Mode: "tcp", CapacityMode: "auto", MaxStreams: 1024})
	g.used = 839
	g.limit = 1024
	r := resourceReading{Known: true, CPUKnown: true, MemoryAvailable: 1700 * mib, MemoryTotal: 3 * 1024 * mib, FDLimit: 65536, FDUsed: 849, ProcessCPU: 8, TCP: parseTCPMemory(sampleSockstat, sampleTCPMem, sampleNetstat)}
	g.Update(r)
	ceiling := g.Snapshot().Limit
	if ceiling < 839 {
		t.Fatal("initial pressure guard evicted capacity")
	}
	r.TCP.Used = 46000
	r.TCP.NewPressure = true
	g.Update(r)
	r.TCP.NewPressure = false
	for i := 0; i < 436; i++ {
		g.Release()
		g.Update(r)
	}
	v := g.Snapshot()
	if v.Used != 403 || v.Limit < ceiling {
		t.Fatalf("ceiling ratcheted: initial=%d current=%+v", ceiling, v)
	}
	if !g.Acquire() {
		t.Fatal("completed slots not reusable")
	}
	// Actual hard ceiling still prevents new connections.
	r.TCP.Used = 66000
	g.Update(r)
	if g.Acquire() {
		t.Fatal("hard limit ignored")
	}
	// A new, larger host budget can recover without a restart.
	r.TCP.Low = 65536
	r.TCP.Pressure = 98304
	r.TCP.Max = 147456
	r.TCP.Used = 46000
	g.Update(r)
	if g.Snapshot().TCPGuard || !g.Acquire() {
		t.Fatal("did not recover after budget relief")
	}
}

func TestTCPPathMetricsSeparateFromTunnelProbe(t *testing.T) {
	a, b, p := capacityPair(t, "mekrov-tcp", 256)
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	cs := openCapacity(t, p, 8)
	for i, c := range cs {
		if err := capacityEcho(c, i+99); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []*Engine{a, b} {
		stats := e.Status()
		for _, route := range stats.Routes {
			if route.Transport != "mekrov-tcp" || !route.Online {
				continue
			}
			point := analyticsFromStats(stats, time.Now())
			if route.TCPPathRTTMs == nil {
				// TCP_INFO may be unavailable in user-mode emulation or
				// older kernels. The fallback must not fabricate a zero.
				if route.TCPNotSentKiB != nil || point.TCPPathRTTMs != nil {
					t.Fatal("unavailable TCP metrics were fabricated")
				}
				t.Log("kernel TCP_INFO unavailable; missing-value fallback verified")
				continue
			}
			if *route.TCPPathRTTMs <= 0 || route.TCPNotSentKiB == nil {
				t.Fatalf("invalid measured TCP metrics: %+v", route)
			}
			if point.TCPPathRTTMs == nil || *point.TCPPathRTTMs != *route.TCPPathRTTMs {
				t.Fatal("physical metrics not preserved")
			}
		}
	}
}
