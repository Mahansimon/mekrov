package main

import (
	"os"
	"path/filepath"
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
