package main

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
)

func TestConnectionXDIAdapterLifecycle(t *testing.T) {
	// This unit test checks delegation and scope, not ICMP connectivity.
	p, _ := connectionFixture(t, "192.0.2.10", []string{"xdi-rvs"})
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
