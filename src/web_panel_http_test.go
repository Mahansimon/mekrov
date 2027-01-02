package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func panelTestCall(p *panelHTTP, method, path, body string, c *http.Cookie, origin, request string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, p.origin+path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.3:1234"
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if request != "" {
		r.Header.Set("X-Mekrov-Request", request)
	}
	if method == "POST" {
		r.Header.Set("Content-Type", "application/json")
	}
	if c != nil {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}
func TestWebPanelAuthAndScopedActions(t *testing.T) {
	p := newPanelHTTP(newDemoPanel(), "private-test-password", "https://192.0.2.10:54321", false)
	do := func(m, path, body string, c *http.Cookie, status int) *httptest.ResponseRecorder {
		w := panelTestCall(p, m, path, body, c, p.origin, "1")
		if w.Code != status {
			t.Fatalf("%s %s: %d != %d %s", m, path, w.Code, status, w.Body.String())
		}
		return w
	}
	do("GET", "/api/state", "", nil, 401)
	do("GET", "/api/pair?family=native&name=atlas-core", "", nil, 401)
	do("POST", "/api/login", `{"password":"wrong"}`, nil, 401)
	w := do("POST", "/api/login", `{"password":"private-test-password"}`, nil, 200)
	cs := w.Result().Cookies()
	if len(cs) != 1 || !cs[0].HttpOnly || !cs[0].Secure || cs[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unsafe session cookie")
	}
	c := cs[0]
	if w = panelTestCall(p, "POST", "/api/action", `{"family":"native","name":"atlas-core","action":"stop"}`, c, "https://evil.example", "1"); w.Code != 403 {
		t.Fatalf("cross origin request accepted")
	}
	if w = panelTestCall(p, "POST", "/api/action", `{"family":"native","name":"atlas-core","action":"stop"}`, c, p.origin, ""); w.Code != 403 {
		t.Fatalf("request missing CSRF marker accepted")
	}
	do("POST", "/api/action", `{"family":"native","name":"atlas-core","action":"delete"}`, c, 400)
	do("POST", "/api/action", `{"family":"native","name":"../root","action":"stop"}`, c, 400)
	do("POST", "/api/action", `{"family":"native","name":"atlas-core","action":"stop","x":"ignored"}`, c, 400)
	do("POST", "/api/action", `{"family":"native","name":"atlas-core","action":"stop"}`, c, 200)
	w = do("GET", "/api/state", "", c, 200)
	var s panelState
	if e := json.Unmarshal(w.Body.Bytes(), &s); e != nil || len(s.Tunnels) != 5 || s.Tunnels[0].State != "Stopped" {
		t.Fatalf("state mismatch %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "private-test-password") || strings.Contains(w.Body.String(), "pairingLink") {
		t.Fatal("secret in snapshot")
	}
	do("GET", "/api/history?family=frp&name=nova-edge", "", c, 200)
	do("POST", "/api/checkport", `{"port":2053}`, c, 200)
	do("POST", "/api/create", `{"family":"native","name":"new-example","role":"server","protocol":"tcp","transport":"mekrov-tcp","direction":"reverse","host":"198.51.100.4","controlPort":17171,"publishedPort":443,"targetPort":443}`, c, 200)
	do("POST", "/api/create", `{"family":"native","name":"new-example","role":"server","protocol":"tcp","transport":"mekrov-tcp","direction":"reverse","host":"198.51.100.4","controlPort":17171,"publishedPort":443,"targetPort":443}`, c, 400)
	do("GET", "/api/pair?family=native&name=new-example", "", c, 200)
	do("POST", "/api/action", `{"family":"native","name":"new-example","action":"delete","confirmName":"new-example"}`, c, 200)
	do("POST", "/api/logout", "{}", c, 200)
	do("GET", "/api/state", "", c, 401)
}
func TestWebPanelLoginThrottle(t *testing.T) {
	p := newPanelHTTP(newDemoPanel(), "private-test-password", "https://192.0.2.10:54321", false)
	for i := 0; i < 5; i++ {
		if x := panelTestCall(p, "POST", "/api/login", `{"password":"wrong"}`, nil, p.origin, "1"); x.Code != 401 {
			t.Fatal(x.Code)
		}
	}
	if x := panelTestCall(p, "POST", "/api/login", `{"password":"private-test-password"}`, nil, p.origin, "1"); x.Code != 429 {
		t.Fatal(x.Code)
	}
}
func TestWebPanelHostCheckAndHeaders(t *testing.T) {
	p := newPanelHTTP(newDemoPanel(), "private-test-password", "https://192.0.2.10:54321", false)
	r := httptest.NewRequest("GET", "https://unexpected.example/api/info", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	w = panelTestCall(p, "GET", "/", "", nil, "", "")
	if w.Code != 200 || w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Header())
	}
}

func TestWebPanelEmbeddedFrontendAndProductionState(t *testing.T) {
	b := newProductionPanel("127.0.0.1")
	p := newPanelHTTP(b, "private-test-password", "https://127.0.0.1:23456", false)
	root := panelTestCall(p, "GET", "/", "", nil, "", "")
	if root.Code != 200 || !strings.Contains(root.Body.String(), "Mekrov") {
		t.Fatal("embedded frontend unavailable")
	}
	for _, path := range []string{"/fonts/Dastkhat-Variable.woff2", "/tools/parity.js", "/scenes/cavern-fallback.webp"} {
		w := panelTestCall(p, "GET", path, "", nil, "", "")
		if w.Code != 200 || w.Body.Len() == 0 {
			t.Fatalf("missing asset %s: %d", path, w.Code)
		}
	}
	for _, path := range []string{"/fonts/", "/tools/", "/../etc/passwd"} {
		if w := panelTestCall(p, "GET", path, "", nil, "", ""); w.Code == 200 {
			t.Fatalf("unsafe asset path %s", path)
		}
	}
	w := panelTestCall(p, "POST", "/api/login", `{"password":"private-test-password"}`, nil, p.origin, "1")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	s := panelTestCall(p, "GET", "/api/state", "", w.Result().Cookies()[0], p.origin, "1")
	var state panelState
	if e := json.Unmarshal(s.Body.Bytes(), &state); e != nil || state.Demo || len(state.Tunnels) != 0 || state.Host.CPU != nil {
		t.Fatalf("unexpected production fixture: %s", s.Body.String())
	}
}
