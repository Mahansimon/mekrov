package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestWebPanelSelfAuthAndDemoIsolation(t *testing.T) {
	p := newPanelHTTP(newDemoPanel(), "private-test-password", "https://192.0.2.10:54321", true)
	call := func(method, path, body string, c *http.Cookie, status int) string {
		x := panelTestCall(p, method, path, body, c, p.origin, "1")
		if x.Code != status {
			t.Fatalf("%s %s: %d != %d %s", method, path, x.Code, status, x.Body.String())
		}
		return x.Body.String()
	}
	call("GET", "/api/panel-info", "", nil, 401)
	login := panelTestCall(p, "POST", "/api/login", `{"password":"private-test-password"}`, nil, p.origin, "1")
	c := login.Result().Cookies()[0]
	info := call("GET", "/api/panel-info", "", c, 200)
	if strings.Contains(info, "private-test-password") {
		t.Fatal("password leaked")
	}
	call("POST", "/api/panel-action", `{"action":"reveal","currentPassword":"incorrect"}`, c, 403)
	call("POST", "/api/panel-action", `{"action":"reveal","currentPassword":"private-test-password"}`, c, 400)
	call("POST", "/api/panel-action", `{"action":"remove","currentPassword":"private-test-password","confirm":"REMOVE"}`, c, 400)
	call("POST", "/api/panel-action", `{"action":"port","currentPassword":"private-test-password","confirm":"CHANGE PORT","port":82}`, c, 400)
	body := call("POST", "/api/panel-action", `{"action":"remove","currentPassword":"private-test-password","confirm":"REMOVE WEB PANEL"}`, c, 200)
	if !strings.Contains(body, `"simulated":true`) {
		t.Fatal("demo not isolated")
	}
	call("POST", "/api/panel-action", `{"action":"restart","currentPassword":"private-test-password","confirm":"RESTART WEB PANEL","command":"sh"}`, c, 400)
	call("GET", "/api/panel-info", "", c, 200)
	for i := 0; i < 5; i++ {
		call("POST", "/api/panel-action", `{"action":"reveal","currentPassword":"incorrect"}`, c, 403)
	}
	call("POST", "/api/panel-action", `{"action":"reveal","currentPassword":"private-test-password"}`, c, 429)
}

func TestWebPanelPairPreview(t *testing.T) {
	p := newPanelHTTP(newDemoPanel(), "private-test-password", "https://192.0.2.10:54321", true)
	login := panelTestCall(p, "POST", "/api/login", `{"password":"private-test-password"}`, nil, p.origin, "1")
	c := login.Result().Cookies()[0]
	req := `{"family":"native","pairingLink":"mekrov://demo-only/atlas-core"}`
	if x := panelTestCall(p, "POST", "/api/pair-fingerprint", req, nil, p.origin, "1"); x.Code != 401 {
		t.Fatal(x.Code)
	}
	x := panelTestCall(p, "POST", "/api/pair-fingerprint", req, c, p.origin, "1")
	if x.Code != 200 || !strings.Contains(x.Body.String(), pairingFingerprint("mekrov://demo-only/atlas-core")) || strings.Contains(x.Body.String(), "mekrov://") {
		t.Fatalf("invalid pair preview %d %s", x.Code, x.Body.String())
	}
	if x := panelTestCall(p, "POST", "/api/pair-fingerprint", `{"family":"native","pairingLink":"real-private-key"}`, c, p.origin, "1"); x.Code != 400 || strings.Contains(x.Body.String(), "real-private-key") {
		t.Fatal("demo leaked pairing input")
	}
}
