package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestXDIGuardRestrictedEngineAndLocalConsent(t *testing.T) {
	c := xdiTestConfig(t)
	c.ICMPGuard = true
	unit, err := xdiUnitText(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{"ExecStartPre=+/opt/mekrov/mekrov-xdirvs mekrov-xdi-guard install /etc/mekrov-xdirvs/test-xdi/engine.toml", "ExecStopPost=+/opt/mekrov/mekrov-xdirvs mekrov-xdi-guard cleanup /etc/mekrov-xdirvs/test-xdi/engine.toml", "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE\n", "Environment=PATH=/opt/mekrov\n"} {
		if !strings.Contains(unit, x) {
			t.Fatal(x)
		}
	}
	if strings.Contains(unit, "ExecStart=+") || strings.Contains(unit, "CAP_NET_ADMIN") || strings.Contains(unit, c.Token) {
		t.Fatal("guard widened engine permissions or exposed secret")
	}
	link, err := xdiPair(c)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := parseXDIPair(link)
	if err != nil || peer.ICMPGuard {
		t.Fatal("peer got local approval")
	}
	peer.ICMPGuard = true
	b, _ := json.Marshal(peer)
	h := sha256.Sum256(b)
	injected := "mekrov://xdi/" + hex.EncodeToString(h[:8]) + "." + base64.RawURLEncoding.EncodeToString(b)
	if _, err = parseXDIPair(injected); err == nil {
		t.Fatal("imported local guard permission")
	}
	tmp, err := xdiTestUnitText(c)
	if err != nil || !strings.Contains(tmp, "ExecStopPost=+") || !strings.Contains(tmp, "RuntimeMaxSec=30min") || !strings.Contains(tmp, "Restart=no") {
		t.Fatal("temporary guard cleanup absent")
	}
}
func TestXDIGuardTransitionRollbackAndStoppedPreserved(t *testing.T) {
	for _, running := range []bool{false, true} {
		state := map[string]string{"unit": "old unit", "config": "old config"}
		var steps []string
		cmd := func(args ...string) error { steps = append(steps, strings.Join(args, " ")); return nil }
		replace := func(path string, b []byte, mode os.FileMode) error {
			steps = append(steps, "write "+path)
			state[path] = string(b)
			return nil
		}
		check := func() error { return errors.New("guard failed to start") }
		err := xdiGuardTransition("selected.service", "unit", "config", []byte("old unit"), []byte("old config"), []byte("new unit"), []byte("new config"), running, cmd, replace, check, func(bool) error { return nil })
		if !running {
			if err != nil || state["unit"] != "new unit" || state["config"] != "new config" || !reflect.DeepEqual(steps, []string{"stop selected.service", "write unit", "write config", "daemon-reload"}) {
				t.Fatalf("stopped instance: %v %v %v", err, state, steps)
			}
		} else {
			if err == nil || state["unit"] != "old unit" || state["config"] != "old config" || !reflect.DeepEqual(steps, []string{"stop selected.service", "write unit", "write config", "daemon-reload", "start selected.service", "stop selected.service", "write unit", "write config", "daemon-reload", "start selected.service"}) {
				t.Fatalf("rollback: %v %v %v", err, state, steps)
			}
		}
	}
}
func TestXDIReportDoesNotInterruptOwnSpeed(t *testing.T) {
	p := connectionPlan{Cases: []string{"xdi-rvs", "mekrov-tcp"}}
	r := connectionBoardReport{Rows: []connectionBoardRow{{ID: "xdi-rvs", OK: 60, Status: "testing", Phase: "speed-up"}, {ID: "mekrov-tcp", OK: 60, Status: "ok"}}}
	if got := checkReportRoutes(p, r, false, "xdi-rvs"); !reflect.DeepEqual(got, []string{"mekrov-tcp"}) {
		t.Fatal(got)
	}
	p.Cases = []string{"xdi-rvs"}
	if got := checkReportRoutes(p, r, false, "xdi-rvs"); len(got) != 0 {
		t.Fatal(got)
	}
	r.Final = true
	if got := checkReportRoutes(p, r, false, "xdi-rvs"); !reflect.DeepEqual(got, []string{"xdi-rvs"}) {
		t.Fatal(got)
	}
}
func TestCheckSpeedFailureDistinguishedFromEchoFailure(t *testing.T) {
	r := connectionBoardRow{ID: "xdi-rvs", OK: 60, Total: 60, Tried: 60}
	r = checkMergeSpeed(r, connectionBoardRow{Status: "unstable", Detail: "speed timeout"})
	c, _, _ := connectionCaseByID("xdi-rvs")
	r = checkResultReason(connectionPlan{}, r, c, nil, false)
	if r.Status != "unstable" || !strings.Contains(r.Detail, "stability passed") || strings.Contains(r.Detail, "stability did not pass") {
		t.Fatal(r)
	}
}
