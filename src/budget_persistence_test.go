package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const bootA = "01234567-89ab-cdef-0123-456789abcdef"
const bootB = "fedcba98-7654-3210-fedc-ba9876543210"
const bootC = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

func TestBudgetPersistenceFreshMeasuredPlanAndRollback(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	sys, state, persist := filepath.Join(d, "sys"), filepath.Join(d, "profile.json"), filepath.Join(d, "persist")
	r := parseTCPMemory(sampleSockstat, sampleTCPMem, sampleNetstat)
	before := budgetFromReading(r)
	next, e := planTCPBudget(r, 1700*mib, 3*1024*mib, 4096)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(sys, []byte(before.str()+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = applyBudgetProfile(sys, state, before, next); e != nil {
		t.Fatal(e)
	}
	// Opt-in must never be implied by applying the ordinary runtime profile.
	calls := 0
	plan := func(v tcpBudgetValues) (tcpBudgetValues, error) {
		calls++
		if v != before {
			t.Fatal(v)
		}
		return planTCPBudget(r, 1700*mib, 3*1024*mib, 4096)
	}
	if e = writeBudget(sys, before); e != nil {
		t.Fatal(e)
	}
	if msg, e := recheckBudgetAt(sys, state, persist, bootB, true, plan); e != nil || msg != "" || calls != 0 {
		t.Fatalf("disabled: %s %v calls %d", msg, e, calls)
	}
	if e = setBudgetPersistence(persist, bootA, true); e != nil {
		t.Fatal(e)
	}
	if msg, e := recheckBudgetAt(sys, state, persist, bootA, true, plan); e != nil || msg != "" || calls != 0 {
		t.Fatalf("same boot: %s %v calls %d", msg, e, calls)
	}
	if msg, e := recheckBudgetAt(sys, state, persist, bootB, false, plan); e != nil || msg != "" || calls != 0 {
		t.Fatalf("ineligible: %s %v calls %d", msg, e, calls)
	}
	lowRAM := func(v tcpBudgetValues) (tcpBudgetValues, error) { return planTCPBudget(r, 200*mib, 3*1024*mib, 4096) }
	if msg, e := recheckBudgetAt(sys, state, persist, bootB, true, lowRAM); e != nil || msg != "" {
		t.Fatalf("unsafe RAM: %s %v", msg, e)
	}
	if got, _ := readBudget(sys); got != before {
		t.Fatal("low RAM changed host")
	}
	if last, _ := readBudgetPersistence(persist); last != bootA {
		t.Fatal("prematurely consumed optional boot check")
	}
	if msg, e := recheckBudgetAt(sys, state, persist, bootB, true, plan); e != nil || !strings.Contains(msg, "Reapplied") || calls != 1 {
		t.Fatalf("boot recheck: %q %v calls %d", msg, e, calls)
	}
	if got, _ := readBudget(sys); got != next {
		t.Fatal("qualified reapply missing")
	}
	if last, _ := readBudgetPersistence(persist); last != bootB {
		t.Fatal("boot not recorded")
	}
	// Administrator restores original manually this boot; timer must not fight it.
	if e = writeBudget(sys, before); e != nil {
		t.Fatal(e)
	}
	if msg, e := recheckBudgetAt(sys, state, persist, bootB, true, plan); e != nil || msg != "" || calls != 1 {
		t.Fatalf("same boot retry: %s %v calls %d", msg, e, calls)
	}
	if e = restoreBudgetAndDisablePersistence(sys, state, persist); e != nil {
		t.Fatal(e)
	}
	if enabled, e := budgetPersistenceEnabled(persist); e != nil || enabled {
		t.Fatalf("restore kept opt-in %t %v", enabled, e)
	}
	if _, e = os.Stat(state); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("restore did not remove rollback state")
	}
}
func TestBudgetPersistenceExternalPolicyAndUnsafeFiles(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	sys, state, persist := filepath.Join(d, "sys"), filepath.Join(d, "state"), filepath.Join(d, "persist")
	before := tcpBudgetValues{1000, 2000, 3000}
	next := tcpBudgetValues{2000, 4000, 6000}
	if e := os.WriteFile(sys, []byte(before.str()), 0600); e != nil {
		t.Fatal(e)
	}
	if e := applyBudgetProfile(sys, state, before, next); e != nil {
		t.Fatal(e)
	}
	if e := setBudgetPersistence(persist, bootA, true); e != nil {
		t.Fatal(e)
	}
	external := tcpBudgetValues{900, 3000, 6000}
	if e := writeBudget(sys, external); e != nil {
		t.Fatal(e)
	}
	forbidden := func(tcpBudgetValues) (tcpBudgetValues, error) {
		t.Fatal("must not plan on administrator change")
		return next, nil
	}
	if msg, e := recheckBudgetAt(sys, state, persist, bootB, true, forbidden); e != nil || !strings.Contains(msg, "Host policy differs") {
		t.Fatalf("external policy: %s %v", msg, e)
	}
	if got, _ := readBudget(sys); got != external {
		t.Fatal("administrator policy overwritten")
	}
	if last, _ := readBudgetPersistence(persist); last != bootB {
		t.Fatal("external modification did not consume this boot")
	}
	if e := writeBudget(sys, before); e != nil {
		t.Fatal(e)
	}
	if _, e := recheckBudgetAt(sys, state, persist, bootB, true, forbidden); e != nil {
		t.Fatal(e)
	}
	// Fresh plan differs from approved plan; recompute, but don't replace it.
	if _, e := recheckBudgetAt(sys, state, persist, bootC, true, func(v tcpBudgetValues) (tcpBudgetValues, error) { return tcpBudgetValues{1100, 2200, 3300}, nil }); e != nil {
		t.Fatal(e)
	}
	if got, _ := readBudget(sys); got != before {
		t.Fatal("stale plan was written")
	}
	if e := os.Remove(persist); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(sys, persist); e != nil {
		t.Fatal(e)
	}
	if _, e := recheckBudgetAt(sys, state, persist, bootC, true, forbidden); e == nil {
		t.Fatal("symlink accepted")
	}
	if e := setBudgetPersistence(persist, bootA, false); e == nil {
		t.Fatal("removed foreign symlink")
	}
}
func TestUDPPersistenceRequiresTwoFreshHighSamples(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	sys, state, persist := filepath.Join(d, "udp"), filepath.Join(d, "state"), filepath.Join(d, "persist")
	r := udpSample(11000)
	before := r.Limits
	next, e := planUDPBudget(r, r, 1700*mib, 3*1024*mib, 4096)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(sys, []byte(before.str()), 0600); e != nil {
		t.Fatal(e)
	}
	if e = applyBudgetProfile(sys, state, before, next); e != nil {
		t.Fatal(e)
	}
	if e = setBudgetPersistence(persist, bootA, true); e != nil {
		t.Fatal(e)
	}
	if e = writeBudget(sys, before); e != nil {
		t.Fatal(e)
	}
	low := func(tcpBudgetValues) (tcpBudgetValues, error) {
		return planUDPBudget(udpSample(100), r, 1700*mib, 3*1024*mib, 4096)
	}
	if msg, e := recheckBudgetAt(sys, state, persist, bootB, true, low); e != nil || msg != "" {
		t.Fatalf("low usage: %s %v", msg, e)
	}
	if got, _ := readBudget(sys); got != before {
		t.Fatal("reapplied without sustained pressure")
	}
	high := func(tcpBudgetValues) (tcpBudgetValues, error) { return planUDPBudget(r, r, 1700*mib, 3*1024*mib, 4096) }
	if msg, e := recheckBudgetAt(sys, state, persist, bootB, true, high); e != nil || !strings.Contains(msg, "Reapplied") {
		t.Fatalf("high usage: %s %v", msg, e)
	}
	if got, _ := readBudget(sys); got != next {
		t.Fatal("qualified UDP reapply failed")
	}
}

func TestBudgetPersistenceMenuDisplaysOptIn(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	persist := filepath.Join(d, "persist")
	out := uiInput(t, "", func() {
		enabled, e := showBudgetPersistence(persist)
		if e != nil || enabled {
			t.Fatalf("disabled menu %t %v", enabled, e)
		}
	})
	if !strings.Contains(out, "Boot profile: Disabled") || !strings.Contains(out, "Enable boot profile") {
		t.Fatal(out)
	}
	if e := setBudgetPersistence(persist, bootA, true); e != nil {
		t.Fatal(e)
	}
	out = uiInput(t, "", func() {
		enabled, e := showBudgetPersistence(persist)
		if e != nil || !enabled {
			t.Fatalf("enabled menu %t %v", enabled, e)
		}
	})
	if !strings.Contains(out, "Boot profile: Enabled") || !strings.Contains(out, "Disable boot profile") {
		t.Fatal(out)
	}
}
