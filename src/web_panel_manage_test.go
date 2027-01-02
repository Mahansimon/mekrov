package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const panelTestPassword = "Strong-Password-example-123"

type fakeWebPanelService struct {
	calls            []string
	running, enabled bool
	failReadyPort    int
	failEnable       bool
	failReload       bool
}

func (f *fakeWebPanelService) command(args ...string) error {
	f.calls = append(f.calls, strings.Join(args, " "))
	for _, a := range args[1:] {
		if a != webPanelUnit && a != "--now" {
			return errors.New("unrelated service requested")
		}
	}
	switch args[0] {
	case "daemon-reload":
		if f.failReload {
			f.failReload = false
			return errors.New("synthetic reload failure")
		}
	case "enable":
		f.enabled = true
		if len(args) == 3 {
			f.running = true
		}
		if f.failEnable {
			f.failEnable = false
			return errors.New("synthetic enable failure")
		}
	case "disable":
		f.enabled = false
		if len(args) == 3 {
			f.running = false
		}
	case "restart", "start":
		f.running = true
	case "stop":
		f.running = false
	default:
		return errors.New("invalid fake service operation")
	}
	return nil
}
func testWebManager(t *testing.T) (webPanelManager, *fakeWebPanelService) {
	t.Helper()
	d := t.TempDir()
	f := &fakeWebPanelService{}
	m := webPanelManager{dir: filepath.Join(d, "web-panel"), unitFile: filepath.Join(d, webPanelUnit), owner: os.Geteuid(), service: f.command, active: func() (bool, error) { return f.running, nil }, enabled: func() (bool, error) { return f.enabled, nil }, portFree: func(int) error { return nil }, ready: func(c webPanelConfig) error {
		if c.Port == f.failReadyPort {
			return errors.New("synthetic readiness failure")
		}
		return nil
	}}
	return m, f
}
func TestWebPanelLifecycleCredentialAndScope(t *testing.T) {
	m, f := testWebManager(t)
	unrelated := filepath.Join(filepath.Dir(m.dir), "unrelated-service")
	if e := os.WriteFile(unrelated, []byte("preserve-me"), 0600); e != nil {
		t.Fatal(e)
	}
	c, e := m.install("203.0.113.42", 25001, panelTestPassword)
	if e != nil {
		t.Fatal(e)
	}
	if !f.running || !f.enabled || c.url() != "https://203.0.113.42:25001" {
		t.Fatal("wrong panel URL or service state")
	}
	unit, _ := os.ReadFile(m.unitFile)
	if !strings.HasPrefix(string(unit), webPanelMarker) || !strings.Contains(string(unit), "ExecStart=/opt/mekrov/mekrov web-panel-serve") || strings.Contains(string(unit), panelTestPassword) {
		t.Fatal("invalid panel-only service unit")
	}
	raw, _ := os.ReadFile(m.configPath())
	if bytes.Contains(raw, []byte(panelTestPassword)) || !bytes.Contains(raw, []byte("passwordHash")) {
		t.Fatal("password was not hashed")
	}
	for _, p := range []string{m.configPath(), m.certPath(), m.keyPath()} {
		s, e := os.Stat(p)
		if e != nil || s.Mode().Perm() != 0600 {
			t.Fatalf("credential file %s permissions incorrect: %v", p, e)
		}
	}
	if x, e := m.load(); e != nil || x.Password != "" || !panelVerifyPassword(x.PasswordHash, panelTestPassword) || x.Port != 25001 {
		t.Fatalf("root-only recovery failed: %v", e)
	}
	certBytes, _ := os.ReadFile(m.certPath())
	block, _ := pem.Decode(certBytes)
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil || cert.VerifyHostname("203.0.113.42") != nil {
		t.Fatal("certificate IP SAN missing")
	}
	if fp, e := webPanelFingerprint(c); e != nil || len(fp) != 64 {
		t.Fatal("fingerprint missing")
	}
	next := c
	next.Password = "Independent-new-password-456"
	if e = m.change(c, next); e != nil {
		t.Fatal(e)
	}
	x, e := m.load()
	if e != nil || !panelVerifyPassword(x.PasswordHash, "Independent-new-password-456") {
		t.Fatal("changed password not recovered")
	}
	next = x
	next.Port = 26002
	if e = m.change(x, next); e != nil {
		t.Fatal(e)
	}
	x, e = m.load()
	if e != nil || x.Port != 26002 || !panelVerifyPassword(x.PasswordHash, "Independent-new-password-456") {
		t.Fatal("new port or retained password missing")
	}
	if e = m.remove(); e != nil {
		t.Fatal(e)
	}
	if f.running || f.enabled {
		t.Fatal("panel still enabled")
	}
	for _, p := range []string{m.dir, m.unitFile} {
		if _, e = os.Lstat(p); !os.IsNotExist(e) {
			t.Fatalf("panel path not removed: %s", p)
		}
	}
	if b, e := os.ReadFile(unrelated); e != nil || string(b) != "preserve-me" {
		t.Fatal("panel removal touched unrelated file")
	}
}
func TestWebPanelPortChangeRollbackAndStoppedState(t *testing.T) {
	m, f := testWebManager(t)
	old, e := m.install("2001:db8::1", 25001, panelTestPassword)
	if e != nil {
		t.Fatal(e)
	}
	if old.url() != "https://[2001:db8::1]:25001" {
		t.Fatal("IPv6 URL must be bracketed")
	}
	raw, _ := os.ReadFile(m.configPath())
	f.failReadyPort = 25002
	n := old
	n.Port = 25002
	n.Password = "Another-good-password-900"
	if e = m.change(old, n); e == nil || !strings.Contains(e.Error(), "previous settings restored") {
		t.Fatal("failed change not rolled back")
	}
	after, _ := os.ReadFile(m.configPath())
	if !bytes.Equal(raw, after) {
		t.Fatal("rollback did not restore exact old encrypted config")
	}
	x, e := m.load()
	if e != nil || x.Port != old.Port || !panelVerifyPassword(x.PasswordHash, panelTestPassword) || !f.running || !f.enabled {
		t.Fatal("rollback failed")
	}
	f.running = false
	calls := append([]string{}, f.calls...)
	f.failReadyPort = 0
	n.Port = 25003
	if e = m.change(old, n); e != nil {
		t.Fatal(e)
	}
	if f.running || !reflect.DeepEqual(calls, f.calls) {
		t.Fatal("changing the stopped panel must preserve stopped state")
	}
}
func TestWebPanelInstallFailureAndRemovalRollback(t *testing.T) {
	m, f := testWebManager(t)
	f.failReadyPort = 25001
	if _, e := m.install("203.0.113.42", 25001, panelTestPassword); e == nil {
		t.Fatal("bad readiness accepted")
	}
	if f.running || f.enabled {
		t.Fatal("failed installer left active service")
	}
	if _, e := os.Stat(m.dir); !os.IsNotExist(e) {
		t.Fatal("failed installer left credentials")
	}
	if _, e := os.Stat(m.unitFile); !os.IsNotExist(e) {
		t.Fatal("failed installer left unit")
	}
	f.failReadyPort = 0
	if _, e := m.install("203.0.113.42", 25001, panelTestPassword); e != nil {
		t.Fatal(e)
	}
	f.failReload = true
	if e := m.remove(); e == nil {
		t.Fatal("reload failure incorrectly reported removal success")
	}
	if !f.running || !f.enabled {
		t.Fatal("failed removal did not restore service state")
	}
	if _, e := m.load(); e != nil {
		t.Fatal("failed removal deleted config")
	}
}
func TestWebPanelProtectsPathsAndTamperedCredential(t *testing.T) {
	m, _ := testWebManager(t)
	if e := os.WriteFile(m.unitFile, []byte("some-other-unit"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := m.install("203.0.113.42", 25001, panelTestPassword); e == nil {
		t.Fatal("overwrote unrelated unit")
	}
	b, _ := os.ReadFile(m.unitFile)
	if string(b) != "some-other-unit" {
		t.Fatal("changed unrelated unit")
	}
	if e := os.Remove(m.unitFile); e != nil {
		t.Fatal(e)
	}
	if _, e := m.install("203.0.113.42", 25001, panelTestPassword); e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(m.configPath())
	if e := os.Chmod(m.configPath(), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := m.load(); e == nil {
		t.Fatal("accepted world-readable config")
	}
	if e := os.Chmod(m.configPath(), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(m.configPath(), bytes.Replace(raw, []byte("$2a$12$"), []byte("$2a$04$"), 1), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := m.load(); e == nil {
		t.Fatal("accepted invalid hash cost")
	}
	if e := os.WriteFile(m.configPath(), raw, 0600); e != nil {
		t.Fatal(e)
	}
}
func TestWebPanelTLSReadinessOnLoopback(t *testing.T) {
	m, _ := testWebManager(t)
	c, e := m.install("127.0.0.1", 25001, panelTestPassword)
	if e != nil {
		t.Fatal(e)
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c.Port = l.Addr().(*net.TCPAddr).Port
	pair, e := tls.LoadX509KeyPair(c.CertPath, c.KeyPath)
	if e != nil {
		t.Fatal(e)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != net.JoinHostPort(c.Host, strings.TrimPrefix(l.Addr().String(), "127.0.0.1:")) {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
	}), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}}}
	defer s.Close()
	go s.ServeTLS(l, "", "")
	if e = webPanelReady(c); e != nil {
		t.Fatal(e)
	}
}

func TestWebPanelPortSelectionAndPasswordRules(t *testing.T) {
	if webPanelPassword("aaaaaaaaaaaaaaaaaaaaaaa1") || webPanelPassword("short-Pass-7") || webPanelPassword("long-With-Character\n123") || !webPanelPassword("An-Independent-password-83") {
		t.Fatal("unexpected password strength validation")
	}
	n := 0
	p, e := webPanelRandomPort(func(p int) error {
		n++
		if p < 20000 || p >= 32000 {
			t.Fatal("port outside non-ephemeral range")
		}
		if n < 3 {
			return errors.New("reserved")
		}
		return nil
	})
	if e != nil || n != 3 || p < 20000 || p >= 32000 {
		t.Fatal("random port selection did not skip reserved ports")
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	if e := webPanelCheckPort(l.Addr().(*net.TCPAddr).Port); e == nil {
		t.Fatal("occupied local TCP port accepted")
	}
	m, _ := testWebManager(t)
	m.unitAvailable = func() error { return errors.New("existing vendor unit") }
	if _, e = m.install("203.0.113.42", 25001, panelTestPassword); e == nil {
		t.Fatal("manager tried to overwrite non-/etc systemd unit")
	}
	if _, e = os.Stat(m.dir); !os.IsNotExist(e) {
		t.Fatal("manager created config before unit conflict check")
	}
}
