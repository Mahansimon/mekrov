package main

// Opt-in on a disposable GitHub-hosted CI VM only. Never run this privileged
// test on an existing server; the test refuses existing product installation.
import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWebPanelHostedSystemdLifecycle(t *testing.T) {
	if os.Getenv("MEKROV_WEB_SYSTEMD_TEST") != "1" {
		t.Skip("requires disposable GitHub-hosted test VM")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Geteuid() != 0 {
		t.Fatal("requires opt-in root on hosted CI")
	}
	m := defaultWebPanelManager()
	for _, p := range []string{m.dir, m.unitFile, filepath.Dir(installedExe)} {
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			t.Fatalf("refusing existing or unreadable installation %s", p)
		}
	}
	binary := os.Getenv("MEKROV_WEB_SYSTEMD_BINARY")
	if binary == "" {
		t.Fatal("missing test executable")
	}
	data, e := os.ReadFile(binary)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Dir(installedExe), 0755); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.Remove(installedExe); _ = os.Remove(filepath.Dir(installedExe)) })
	if e = os.WriteFile(installedExe, data, 0755); e != nil {
		t.Fatal(e)
	}
	port, e := webPanelRandomPort(m.portFree)
	if e != nil {
		t.Fatal(e)
	}
	const password = "Temporary-Hosted-QA-2345"
	c, e := m.install("127.0.0.1", port, password)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, e := os.Stat(m.dir); e == nil {
			if e = m.remove(); e != nil {
				t.Error(e)
			}
		}
	})
	request := func(cfg webPanelConfig, pw string) {
		t.Helper()
		pem, e := os.ReadFile(cfg.CertPath)
		if e != nil {
			t.Fatal(e)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			t.Fatal("invalid panel TLS cert")
		}
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
		body, _ := json.Marshal(map[string]string{"password": pw})
		req, e := http.NewRequest("POST", cfg.url()+"/api/login", bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", cfg.url())
		req.Header.Set("X-Mekrov-Request", "1")
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 200 || len(res.Cookies()) != 1 {
			t.Fatalf("login status %d", res.StatusCode)
		}
		get, e := http.NewRequest("GET", cfg.url()+"/api/state", nil)
		if e != nil {
			t.Fatal(e)
		}
		get.AddCookie(res.Cookies()[0])
		r, e := client.Do(get)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		var s panelState
		if e = json.NewDecoder(r.Body).Decode(&s); e != nil || r.StatusCode != 200 || s.Demo {
			t.Fatalf("production state invalid: %v", e)
		}
	}
	request(c, password)
	old, e := m.load()
	if e != nil {
		t.Fatal(e)
	}
	if old.Password != "" || !panelVerifyPassword(old.PasswordHash, password) {
		t.Fatal("credential was not one-way")
	}
	next := old
	next.Port, e = webPanelRandomPort(m.portFree)
	if e != nil {
		t.Fatal(e)
	}
	next.Password = "Temporary-Hosted-QA-Changed-789"
	if e = m.change(old, next); e != nil {
		t.Fatal(e)
	}
	request(next, next.Password)
	if e = m.remove(); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(m.unitFile); !os.IsNotExist(e) {
		t.Fatal("panel unit remains")
	}
	if _, e = os.Lstat(m.dir); !os.IsNotExist(e) {
		t.Fatal("panel config remains")
	}
}
