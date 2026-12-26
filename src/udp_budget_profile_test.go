package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sampleUDPLimits = "8000 10000 12000"
const sampleUDPSnmp = "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\nUdp: 1200 0 0 1200 10 5 0 0 3\n"

func udpSample(used uint64) udpMemoryReading {
	r := parseUDPMemory("UDP: inuse 155 mem 11000\n", sampleUDPLimits, sampleUDPSnmp)
	r.Used = used
	return r
}
func TestUDPBudgetMeasuredPlan(t *testing.T) {
	r := udpSample(11000)
	if !r.Known || !r.high() || r.hard() || !r.BufferErrorsKnown || r.RcvbufErrors != 10 || r.SndbufErrors != 5 || !r.MemErrorsKnown || r.MemErrors != 3 {
		t.Fatalf("bad UDP sample: %+v", r)
	}
	next, e := planUDPBudget(r, r, 1700*mib, 3*1024*mib, 4096)
	if e != nil || next != (tcpBudgetValues{12000, 15000, 18000}) {
		t.Fatalf("plan %+v %v", next, e)
	}
	for _, tc := range []struct {
		first, latest    udpMemoryReading
		available, total uint64
	}{
		{udpSample(100), r, 1700 * mib, 3 * 1024 * mib},
		{r, udpSample(900), 1700 * mib, 3 * 1024 * mib},
		{r, r, 200 * mib, 3 * 1024 * mib},
		{r, r, 600 * mib, 1024 * mib},
		{udpMemoryReading{}, r, 1700 * mib, 3 * 1024 * mib},
	} {
		if _, e = planUDPBudget(tc.first, tc.latest, tc.available, tc.total, 4096); e == nil {
			t.Fatal("unsafe or unwarranted adjustment")
		}
	}
	missing := parseUDPMemory("UDP: inuse 155 mem 11000\n", "", sampleUDPSnmp)
	if missing.Known || !missing.BufferErrorsKnown {
		t.Fatal("missing budget must not become fake zero")
	}
}
func TestUDPBudgetReversibleSeparateState(t *testing.T) {
	r := udpSample(11000)
	d := t.TempDir()
	os.Chmod(d, 0700)
	sys, state := filepath.Join(d, "mock-udp-mem"), filepath.Join(d, "udp-state.json")
	tcp := filepath.Join(d, "tcp-state.json")
	before := r.Limits
	if e := os.WriteFile(sys, []byte(before.str()+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(tcp, []byte("existing independent TCP profile"), 0600); e != nil {
		t.Fatal(e)
	}
	if msg, e := applyAutoUDPProfileAt(sys, state, udpSample(1), r, 1700*mib, 3*1024*mib, 4096); e != nil || !strings.Contains(msg, "skipped") {
		t.Fatalf("idle profile: %q %v", msg, e)
	}
	if _, e := os.Stat(state); !os.IsNotExist(e) {
		t.Fatal("created rollback state without evidence")
	}
	if msg, e := applyAutoUDPProfileAt(sys, state, r, r, 1700*mib, 3*1024*mib, 4096); e != nil || !strings.Contains(msg, "Applied") {
		t.Fatalf("apply: %q %v", msg, e)
	}
	got, e := readBudget(sys)
	if e != nil || got == (tcpBudgetValues{}) || got == before {
		t.Fatal("not adjusted")
	}
	r.Limits = got
	if msg, e := applyAutoUDPProfileAt(sys, state, r, r, 1700*mib, 3*1024*mib, 4096); e != nil || !strings.Contains(msg, "already active") {
		t.Fatalf("idempotent: %q %v", msg, e)
	}
	if e = restoreBudgetProfile(sys, state); e != nil {
		t.Fatal(e)
	}
	if got, e = readBudget(sys); e != nil || got != before {
		t.Fatal("original not restored")
	}
	if b, e := os.ReadFile(tcp); e != nil || string(b) != "existing independent TCP profile" {
		t.Fatal("TCP rollback state changed")
	}
	r.Limits = before
	if _, e = applyAutoUDPProfileAt(sys, state, r, r, 1700*mib, 3*1024*mib, 4096); e != nil {
		t.Fatal(e)
	}
	other := tcpBudgetValues{13000, 16000, 22000}
	if e = writeBudget(sys, other); e != nil {
		t.Fatal(e)
	}
	r.Limits = other
	if _, e = applyAutoUDPProfileAt(sys, state, r, r, 1700*mib, 3*1024*mib, 4096); e == nil {
		t.Fatal("external admin change overwritten")
	}
	if e = restoreBudgetProfile(sys, state); e == nil {
		t.Fatal("restore overwrote external change")
	}
}
func TestUDPEligibilityAndStableGuard(t *testing.T) {
	for _, carrier := range knownTransports {
		c := Config{Role: "client", Direction: "reverse", Mode: "udp", Endpoints: []Endpoint{{Transport: carrier}}}
		if !existingAutoUDPBackend(c) || !watchesUDPAdmission(c) {
			t.Fatalf("UDP service skipped %s", carrier)
		}
		c.Mode = "tcp"
		if existingAutoUDPBackend(c) != isUDPTransport(carrier) || watchesUDPAdmission(c) != isUDPTransport(carrier) {
			t.Fatalf("carrier detection %s", carrier)
		}
		c.Mode = "tun"
		c.TUNForward = "udp"
		if !existingAutoUDPBackend(c) || !watchesUDPAdmission(c) {
			t.Fatal("TUN UDP forwarding skipped")
		}
		c.CapacityMode = "fixed"
		if existingAutoUDPBackend(c) {
			t.Fatal("fixed auto profile eligible")
		}
		c.CapacityMode = ""
		c.Role = "server"
		if existingAutoUDPBackend(c) {
			t.Fatal("publisher eligible")
		}
	}
	c := Config{Mode: "tcp", Endpoints: []Endpoint{{Transport: "tcp-tls"}, {Transport: "quic"}}}
	if watchesUDPAdmission(c) {
		t.Fatal("mixed TCP route unnecessarily blocked by UDP guard")
	}
	for _, carrier := range []string{"tcp", "quic", "kcp"} {
		f := FRPConfig{Role: "client", Protocol: "udp", Carrier: carrier}
		if !frpUDPBackend(f) {
			t.Fatal("FRP UDP skipped")
		}
		f.Protocol = "tcp"
		if frpUDPBackend(f) != (carrier != "tcp") {
			t.Fatal("FRP carrier detection wrong")
		}
		f.Role = "server"
		if frpUDPBackend(f) {
			t.Fatal("FRP publisher eligible")
		}
	}
	g := newAdaptiveGate(Config{Mode: "udp", CapacityMode: "auto", MaxStreams: 128})
	r := sampleHealthy()
	r.UDP = udpSample(100)
	g.Update(r)
	for i := 0; i < 80; i++ {
		if !g.Acquire() {
			t.Fatal("healthy UDP flow blocked")
		}
	}
	r.UDP = udpSample(11000)
	g.Update(r)
	initial := g.Snapshot()
	if !initial.UDPGuard || initial.Used != 80 {
		t.Fatalf("initial guard %+v", initial)
	}
	for i := 0; i < 50; i++ {
		g.Release()
		g.Update(r)
	}
	after := g.Snapshot()
	if initial.Limit != after.Limit || after.Used != 30 {
		t.Fatal("limit ratcheted on churn")
	}
	if !g.Acquire() {
		t.Fatal("mild pressure blocked replacement")
	}
	r.UDP = udpSample(11900)
	g.Update(r)
	if g.Acquire() || g.Snapshot().Used != 31 {
		t.Fatal("hard guard did not preserve existing flows")
	}
	r.UDP = udpSample(100)
	g.Update(r)
	if !g.Acquire() || g.Snapshot().UDPGuard {
		t.Fatal("admission failed to recover")
	}
}
func TestUDPGuardKeepsForwarding(t *testing.T) {
	a, b, p := makeEngines(t, "quic-datagram", "udp", "reverse")
	c, e := net.Dial("udp", addrFor("127.0.0.1", p))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	echo := func(n byte) {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		msg := bytes.Repeat([]byte{n}, 128)
		if _, e = c.Write(msg); e != nil {
			t.Fatal(e)
		}
		out := make([]byte, 256)
		n2, e := c.Read(out)
		if e != nil || !bytes.Equal(msg, out[:n2]) {
			t.Fatalf("UDP echo mismatch %v", e)
		}
	}
	echo(1)
	r := sampleHealthy()
	r.UDP = udpSample(11900)
	a.gate.Update(r)
	b.gate.Update(r)
	if !a.gate.Snapshot().UDPGuard || !b.gate.Snapshot().UDPGuard {
		t.Fatal("UDP pressure guard absent")
	}
	echo(2)
	other, e := net.Dial("udp", addrFor("127.0.0.1", p))
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	other.SetDeadline(time.Now().Add(150 * time.Millisecond))
	if _, e = other.Write([]byte("new flow")); e != nil {
		t.Fatal(e)
	}
	if _, e = other.Read(make([]byte, 128)); e == nil {
		t.Fatal("new flow admitted under hard pressure")
	}
	echo(3)
	r.UDP = udpSample(100)
	a.gate.Update(r)
	b.gate.Update(r)
	echo(4)
}
