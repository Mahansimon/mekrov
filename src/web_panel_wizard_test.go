package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Exercise the real authenticated HTTP route and production name guard without
// creating or modifying any service. Unverified client creation is rejected
// immediately after a valid name, before any filesystem or service operation.
func TestWebPanelWizardCLINameParity(t *testing.T) {
	const origin = "https://127.0.0.1:23456"
	p := newPanelHTTP(newProductionPanel("127.0.0.1"), panelTestPassword, origin, false)
	login := panelTestCall(p, "POST", "/api/login", `{"password":"`+panelTestPassword+`"}`, nil, origin, "1")
	if login.Code != 200 {
		t.Fatal(login.Code, login.Body.String())
	}
	cookie := login.Result().Cookies()[0]
	for _, family := range []string{"native", "tun", "frp", "xdi"} {
		for _, name := range []string{"Repoz", "Upper_case-123", strings.Repeat("N", 48), "", "../Repoz", "_name", strings.Repeat("N", 49), "Name\n"} {
			req, _ := json.Marshal(panelRequest{Family: family, Name: name, Role: "client"})
			w := panelTestCall(p, http.MethodPost, "/api/create", string(req), cookie, origin, "1")
			if w.Code != 400 {
				t.Fatalf("unexpected result %s %q: %d %s", family, name, w.Code, w.Body.String())
			}
			detail := "Invalid new tunnel identity"
			if safeName.MatchString(name) {
				detail = "Verify pairing fingerprint independently before creating client"
			}
			if !strings.Contains(w.Body.String(), detail) {
				t.Fatalf("wrong validation %s %q: %s", family, name, w.Body.String())
			}
		}
	}
}

// The demo's in-memory inventory never runs real services. Confirm the
// exact user-entered name survives creation and duplicate checks across engines.
func TestWebPanelWizardRepozRoundTrip(t *testing.T) {
	const origin = "http://127.0.0.1:18881"
	p := newPanelHTTP(newDemoPanel(), panelTestPassword, origin, true)
	login := panelTestCall(p, http.MethodPost, "/api/login", `{"password":"`+panelTestPassword+`"}`, nil, origin, "1")
	if login.Code != 200 {
		t.Fatal(login.Code, login.Body.String())
	}
	c := login.Result().Cookies()[0]
	q := panelRequest{Family: "native", Name: "Repoz", Role: "server", Host: "198.51.100.24", Transport: "mekrov-tcp", Direction: "reverse", Protocol: "tcp", ControlPort: 9010, PublishedPort: 2053, TargetPort: 2053}
	submit := func(code int) {
		data, _ := json.Marshal(q)
		w := panelTestCall(p, http.MethodPost, "/api/create", string(data), c, origin, "1")
		if w.Code != code {
			t.Fatalf("create %s: got %d expected %d: %s", q.Family, w.Code, code, w.Body.String())
		}
	}
	submit(200)
	q.Family = "frp"
	submit(400)
	w := panelTestCall(p, http.MethodGet, "/api/state", "", c, "", "")
	var state panelState
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &state) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	found := false
	for _, v := range state.Tunnels {
		if v.Name == "Repoz" && v.Host == "198.51.100.24" && v.Family == "native" {
			found = true
		}
	}
	if !found {
		t.Fatal("name case and exact server address were not preserved")
	}
}
