package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTCPBudgetProfilePlanAndRollback(t *testing.T) {
	r := parseTCPMemory(sampleSockstat, sampleTCPMem, sampleNetstat)
	next, e := planTCPBudget(r, 1700*mib, 3*1024*mib, 4096)
	if e != nil {
		t.Fatal(e)
	}
	if next != (tcpBudgetValues{65536, 98304, 147456}) {
		t.Fatalf("unexpected profile: %v", next)
	}
	if _, e := planTCPBudget(r, 200*mib, 3*1024*mib, 4096); e == nil {
		t.Fatal("unsafe low-RAM profile")
	}
	d := t.TempDir()
	os.Chmod(d, 0700)
	sys, state := filepath.Join(d, "mock-tcp-mem"), filepath.Join(d, "state.json")
	before := budgetFromReading(r)
	if e = os.WriteFile(sys, []byte(before.str()+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = applyBudgetProfile(sys, state, before, next); e != nil {
		t.Fatal(e)
	}
	got, e := readBudget(sys)
	if e != nil || got != next {
		t.Fatalf("simulated write %v %v", got, e)
	}
	if e = restoreBudgetProfile(sys, state); e != nil {
		t.Fatal(e)
	}
	got, e = readBudget(sys)
	if e != nil || got != before {
		t.Fatalf("rollback %v %v", got, e)
	}
	if e = applyBudgetProfile(sys, state, before, next); e != nil {
		t.Fatal(e)
	}
	changed := tcpBudgetValues{next[0] + 1, next[1] + 1, next[2] + 1}
	if e = writeBudget(sys, changed); e != nil {
		t.Fatal(e)
	}
	if e = restoreBudgetProfile(sys, state); e == nil {
		t.Fatal("overwrote unrelated newer changes")
	}
	got, _ = readBudget(sys)
	if got != changed {
		t.Fatal("changed external values")
	}
}

func TestAutoProfileOnlyEligibleBackendAndIdempotent(t *testing.T) {
	c := Config{Role: "client", Direction: "reverse", Mode: "tcp", CapacityMode: "auto", Endpoints: []Endpoint{{Transport: "mekrov-tcp"}}}
	if !existingAutoReverseBackend(c) {
		t.Fatal("eligible backend skipped")
	}
	c.Role = "server"
	if existingAutoReverseBackend(c) {
		t.Fatal("publishing server eligible")
	}
	c.Role = "client"
	c.CapacityMode = "fixed"
	if existingAutoReverseBackend(c) {
		t.Fatal("fixed operator policy eligible")
	}
	r := parseTCPMemory(sampleSockstat, sampleTCPMem, sampleNetstat)
	d := t.TempDir()
	os.Chmod(d, 0700)
	sys, state := filepath.Join(d, "mock-tcp-mem"), filepath.Join(d, "state.json")
	before := budgetFromReading(r)
	if e := os.WriteFile(sys, []byte(before.str()+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := applyAutoProfileAt(sys, state, r, 1700*mib, 3*1024*mib, 4096); e != nil {
		t.Fatal(e)
	}
	applied, e := readBudget(sys)
	if e != nil || applied == before {
		t.Fatal("profile not applied")
	}
	r.Low, r.Pressure, r.Max = applied[0], applied[1], applied[2]
	if _, e = applyAutoProfileAt(sys, state, r, 1700*mib, 3*1024*mib, 4096); e != nil {
		t.Fatal("idempotent update", e)
	}
	if e = restoreBudgetProfile(sys, state); e != nil {
		t.Fatal(e)
	}
	got, _ := readBudget(sys)
	if got != before {
		t.Fatal("rollback did not restore original")
	}
}

func TestAutoTCPProfileAcrossTransports(t *testing.T) {
	for _, transport := range knownTransports {
		t.Run(transport, func(t *testing.T) {
			c := Config{Role: "client", Direction: "reverse", Mode: "tcp", Endpoints: []Endpoint{{Transport: transport}}}
			if !existingAutoReverseBackend(c) {
				t.Fatal("TCP reverse backend not eligible")
			}
			if !newAdaptiveGate(c).watchTCP {
				t.Fatal("TCP service not monitored")
			}
			c.CapacityMode = "fixed"
			if existingAutoReverseBackend(c) {
				t.Fatal("explicit fixed capacity eligible")
			}
			c.CapacityMode = ""
			c.Mode = "udp"
			if existingAutoReverseBackend(c) || newAdaptiveGate(c).watchTCP {
				t.Fatal("pure UDP wrongly eligible")
			}
			c.Mode = "tun"
			if existingAutoReverseBackend(c) || newAdaptiveGate(c).watchTCP {
				t.Fatal("pure overlay wrongly eligible")
			}
			c.TUNForward = "tcp"
			if !existingAutoReverseBackend(c) || !newAdaptiveGate(c).watchTCP {
				t.Fatal("explicit TCP forwarding skipped")
			}
			c.TUNForward = "udp"
			if existingAutoReverseBackend(c) || newAdaptiveGate(c).watchTCP {
				t.Fatal("UDP forwarding wrongly eligible")
			}
			c.Mode = "tcp"
			c.Role = "server"
			if existingAutoReverseBackend(c) {
				t.Fatal("reverse publishing side eligible")
			}
			c.Role = "client"
			c.Direction = "direct"
			if existingAutoReverseBackend(c) {
				t.Fatal("direct publishing side eligible")
			}
		})
	}
	for _, carrier := range []string{"tcp", "quic", "kcp"} {
		f := FRPConfig{Role: "client", Protocol: "tcp", Carrier: carrier}
		if !frpTCPBackend(f) {
			t.Fatalf("FRP TCP backend skipped for %s", carrier)
		}
		f.Protocol = "udp"
		if frpTCPBackend(f) {
			t.Fatal("FRP UDP wrongly eligible")
		}
		f.Protocol = "tcp"
		f.Role = "server"
		if frpTCPBackend(f) {
			t.Fatal("FRP publisher wrongly eligible")
		}
	}
}
func TestAutoProfileAfterCreationNonFatal(t *testing.T) {
	calls := 0
	run := func() error { calls++; return os.ErrPermission }
	autoProfileAfterCreate(false, run)
	if calls != 0 {
		t.Fatal("ineligible instance triggered profile")
	}
	out := uiInput(t, "", func() { autoProfileAfterCreate(true, run) })
	if calls != 1 || !strings.Contains(out, "Automatic TCP memory profile unchanged") {
		t.Fatalf("calls=%d out=%q", calls, out)
	}
}
