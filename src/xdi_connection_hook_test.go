package main

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestConnectionXDIAdapterLifecycle(t *testing.T) {
	// This unit test checks delegation and scope, not ICMP connectivity.
	p, _ := connectionFixture(t, "192.0.2.10", []string{"xdi-rvs"})
	p.XDILogicalID = 28044
	c, _, ok := connectionCaseByID("xdi-rvs")
	if !ok {
		t.Fatal("missing xDiRvs Connection Test option")
	}
	oldInstall, oldRemove, oldPID := connectionInstallXDI, connectionRemoveXDI, connectionCurrentXDIPID
	defer func() {
		connectionInstallXDI, connectionRemoveXDI, connectionCurrentXDIPID = oldInstall, oldRemove, oldPID
	}()
	calls, removes := 0, 0
	var installed XDIConfig
	connectionInstallXDI = func(q XDIConfig, temporary bool) error {
		calls++
		installed = q
		if !temporary || q.TargetHost != "127.0.0.1" || q.Role != "server" || q.PublishHost != "127.0.0.1" {
			t.Fatal("unsafe test scope")
		}
		if q.Token != base64.RawURLEncoding.EncodeToString(connectionKey(p, c, "carrier")) {
			t.Fatal("test credentials mismatched")
		}
		return q.validate()
	}
	connectionRemoveXDI = func(name string) error {
		removes++
		if name != installed.Name {
			t.Fatal("cleanup wrong instance")
		}
		return errors.New("retained test instance")
	}
	connectionCurrentXDIPID = func(string) string { return "" }
	inst, err := startConnectionInstance(context.Background(), p, c, "server", "", "")
	if err != nil || calls != 1 || inst == nil {
		t.Fatal("adapter delegation failed", err)
	}
	if inst.failure() == nil {
		t.Fatal("dead engine reported ready")
	}
	if err = inst.close(); err == nil {
		t.Fatal("adapter cleanup error hidden")
	}
	if err = inst.close(); err == nil || removes != 1 {
		t.Fatal("non-idempotent cleanup", removes)
	}
}

func TestConnectionXDISelectedLiteralPeerBothRoles(t *testing.T) {
	p, _ := connectionFixture(t, "relay.example", []string{"xdi-rvs"})
	p.XDILogicalID = 28044
	c, _, ok := connectionCaseByID("xdi-rvs")
	if !ok {
		t.Fatal("missing xDiRvs Connection Test option")
	}
	oldInstall, oldRemove := connectionInstallXDI, connectionRemoveXDI
	defer func() { connectionInstallXDI, connectionRemoveXDI = oldInstall, oldRemove }()
	var installed []XDIConfig
	connectionInstallXDI = func(q XDIConfig, temporary bool) error {
		if !temporary {
			t.Fatal("ordinary tunnel installer invoked")
		}
		installed = append(installed, q)
		return q.validate()
	}
	connectionRemoveXDI = func(name string) error { return nil }
	if _, _, err := startXDIConnectionCase(context.Background(), p, c, "server"); err == nil || len(installed) != 0 {
		t.Fatalf("DNS-only peer silently accepted: %v", err)
	}
	p.XDIPeerIP = "192.0.2.10"
	for _, role := range []string{"server", "client"} {
		closeFn, _, err := startXDIConnectionCase(context.Background(), p, c, role)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if err := closeFn(); err != nil {
			t.Fatal(err)
		}
	}
	a, b := installed[0], installed[1]
	if a.Host != p.XDIPeerIP || b.Host != p.XDIPeerIP || p.Host != "relay.example" ||
		a.Control != p.XDILogicalID || b.Control != p.XDILogicalID || a.Published != b.Published || a.Target != b.Target || a.Token != b.Token ||
		a.TargetHost != "127.0.0.1" || b.TargetHost != "127.0.0.1" ||
		a.PublishHost != "127.0.0.1" || b.PublishHost != "" || a.Role != "server" || b.Role != "client" {
		t.Fatal("temporary role/peer scoping or shared test credentials differ")
	}
}

func TestXDITemporaryLogicalIDSkipsExisting(t *testing.T) {
	occupied := map[int]bool{28042: true, 28043: true, 65535: true, 1024: true}
	id, err := chooseXDITestLogicalID(28042, occupied)
	if err != nil || id != 28044 {
		t.Fatalf("default/old logical IDs not skipped: %d %v", id, err)
	}
	id, err = chooseXDITestLogicalID(65535, occupied)
	if err != nil || id != 1025 {
		t.Fatalf("logical ID wrap failed: %d %v", id, err)
	}
	for i := 1024; i <= 65535; i++ {
		occupied[i] = true
	}
	if _, err := chooseXDITestLogicalID(28042, occupied); err == nil {
		t.Fatal("allocated occupied ID")
	}
}

func TestConnectionXDIUsesPairedLogicalIDWithoutRetry(t *testing.T) {
	p, _ := connectionFixture(t, "192.0.2.10", []string{"xdi-rvs"})
	c, _, _ := connectionCaseByID("xdi-rvs")
	p.XDILogicalID = 28044
	oldInstall, oldRemove := connectionInstallXDI, connectionRemoveXDI
	defer func() { connectionInstallXDI, connectionRemoveXDI = oldInstall, oldRemove }()
	calls, removes := 0, 0
	connectionInstallXDI = func(q XDIConfig, temporary bool) error {
		calls++
		if q.Control != p.XDILogicalID || !temporary {
			t.Fatal("paired logical ID replaced")
		}
		return xdiCheckCollision(q, []XDIConfig{{Control: 28044}})
	}
	connectionRemoveXDI = func(string) error {
		removes++
		return nil
	}
	_, _, err := startXDIConnectionCase(context.Background(), p, c, "client")
	if err == nil || !strings.Contains(err.Error(), "logical ID 28044 is already configured") || calls != 1 || removes != 0 {
		t.Fatalf("foreign collision not reported safely: %v calls=%d removes=%d", err, calls, removes)
	}
}

func TestConnectionXDIUDPIsIndependent(t *testing.T) {
	p, _ := connectionFixture(t, "192.0.2.10", []string{"xdi-rvs", "xdi-rvs-udp"})
	p.XDILogicalID = 28044
	p.XDILogicalUDP = 28045
	p.XDIPreset = "turbo"
	p.XDIGuard = true
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	p.XDILogicalUDP = p.XDILogicalID
	if p.validate() == nil {
		t.Fatal("same logical ID accepted")
	}
	p.XDILogicalUDP = 28045
	oldInstall, oldRemove := connectionInstallXDI, connectionRemoveXDI
	defer func() { connectionInstallXDI = oldInstall; connectionRemoveXDI = oldRemove }()
	var seen []XDIConfig
	connectionInstallXDI = func(q XDIConfig, temp bool) error {
		if !temp {
			t.Fatal("not a temporary instance")
		}
		seen = append(seen, q)
		return q.validate()
	}
	connectionRemoveXDI = func(string) error { return nil }
	for _, id := range p.Cases {
		c, _, _ := connectionCaseByID(id)
		close, _, e := startXDIConnectionCase(context.Background(), p, c, "server")
		if e != nil {
			t.Fatal(e)
		}
		if e = close(); e != nil {
			t.Fatal(e)
		}
	}
	if len(seen) != 2 || seen[0].Control == seen[1].Control || seen[0].Token == seen[1].Token || seen[1].Protocol != "udp" || !seen[1].ICMPGuard {
		t.Fatal("xDiRvs UDP not isolated", len(seen))
	}
	toml, e := xdiTOML(seen[1])
	if e != nil || !strings.Contains(toml, `port_protocol = "udp"`) || !strings.Contains(toml, "accept_udp = true") {
		t.Fatal("invalid UDP xDiRvs profile", e)
	}
}
