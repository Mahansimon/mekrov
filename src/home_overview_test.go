package main

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHomeAllEnginesSnapshotsBoundedAndIndependent(t *testing.T) {
	var coreCalls, frpCalls, xdiCalls atomic.Int32
	ts := homeSnapshotReaders([]string{"same", "core2", "core3", "core4"}, []string{"same", "frp2", "frp3", "frp4"}, []string{"same", "xdi2", "xdi3", "xdi4"},
		func(n string) (Stats, error) { coreCalls.Add(1); return Stats{PeerState: stateConnected}, nil },
		func(n string) connectionView {
			frpCalls.Add(1)
			return frpJournalView("client", "[d2c9601db8becda3] [mekrov-service] start proxy success")
		},
		func(n string) connectionView {
			xdiCalls.Add(1)
			return homeXDIView(map[string]string{"ActiveState": "active"}, func() (XDIStatus, error) { return XDIStatus{Connected: true}, nil })
		},
	)
	if len(ts) != 9 || coreCalls.Load() != 3 || frpCalls.Load() != 3 || xdiCalls.Load() != 3 {
		t.Fatalf("unbounded/missing readers: %+v", ts)
	}
	if ts[0].name != "same" || ts[3].name != "same" || ts[6].name != "same" || ts[0].kind != homeCore || ts[3].kind != homeFRP || ts[6].kind != homeXDI {
		t.Fatal("family/name identity lost", ts)
	}
	for _, w := range []int{24, 32, 40, 48, 80, 120} {
		out := uiInput(t, "", func() { drawHomeWidth(4, 4, 4, ts, w) })
		normalized := strings.Join(strings.Fields(out), " ")
		for _, want := range []string{"▸ CORE", "▸ FRP", "▸ xDiRvs", "Registered", "Connected", "Manage FRP", "Manage xDiRvs"} {
			if !strings.Contains(normalized, want) {
				t.Fatalf("width %d missing %q in %s", w, want, out)
			}
		}
		for _, line := range strings.Split(out, "\n") {
			if runeLen(line) > w {
				t.Fatalf("width %d overflow %q", w, line)
			}
		}
	}
}

func TestHomeOnlyIndependentEnginesAndTruthfulEvidence(t *testing.T) {
	rows := []homeTunnel{
		{name: "frp-ok", kind: homeFRP, view: frpJournalView("client", "[d2c9601db8becda3] [mekrov-service] start proxy success")},
		{name: "frp-wait", kind: homeFRP, view: frpJournalView("client", "login to server success")},
		{name: "icmp-up", kind: homeXDI, view: homeXDIView(map[string]string{"ActiveState": "active"}, func() (XDIStatus, error) { return XDIStatus{Connected: true}, nil })},
		{name: "icmp-none", kind: homeXDI, view: homeXDIView(map[string]string{"ActiveState": "active"}, func() (XDIStatus, error) { return XDIStatus{}, nil })},
		{name: "icmp-unk", kind: homeXDI, view: homeXDIView(map[string]string{"ActiveState": "active"}, func() (XDIStatus, error) { return XDIStatus{}, errors.New("no socket") })},
	}
	out := uiInput(t, "", func() { drawHomeWidth(0, 2, 3, rows, 80) })
	for _, want := range []string{"frp-ok  Registered", "frp-wait  Waiting", "icmp-up  Connected", "icmp-none  No peer", "icmp-unk  Unavailable", "FRP: registered proxy, not a traffic test.", "xDiRvs: peer control state, not traffic."} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "No tunnel configured") || strings.Contains(out, "0/0 slots") || strings.Contains(out, "▸ CORE") {
		t.Fatal("wrong empty/slot state", out)
	}
}

func TestHomeXDINeitherProcessNorFailureImpliesPeer(t *testing.T) {
	for _, tc := range []struct{ active, want string }{
		{"failed", stateDisconnected}, {"inactive", stateDisconnected}, {"deactivating", stateDisconnected}, {"activating", stateWaiting}, {"reloading", stateWaiting}, {"", stateUnknown},
	} {
		t.Run(fmt.Sprintf("%s", tc.active), func(t *testing.T) {
			v := homeXDIView(map[string]string{"ActiveState": tc.active}, func() (XDIStatus, error) { t.Fatal("queried inactive service"); return XDIStatus{Connected: true}, nil })
			if v.state != tc.want {
				t.Fatal(v, tc.want)
			}
		})
	}
}

func TestHomeActualMenuEntry(t *testing.T) {
	// Exit at the actual CLI entrypoint; no action changes any service.
	out := uiInput(t, "0\n", menu)
	if !strings.Contains(out, "FRP") || !strings.Contains(out, "xDiRvs") || !strings.Contains(out, "configured") || !strings.Contains(out, "Select [0–") {
		t.Fatalf("home entrypoint omitted inventory or selector: %s", out)
	}
}
