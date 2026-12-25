package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func waitPeerState(t *testing.T, e *Engine, target string) Stats {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		s := e.Status()
		if s.PeerState == target && (target != stateDisconnected || s.LastFailure != "") {
			return s
		}
		time.Sleep(25 * time.Millisecond)
	}
	s := e.Status()
	t.Fatalf("want %s, got %+v", target, s)
	return s
}

func TestPeerStateTransitions(t *testing.T) {
	s, err := newServer("statuslab", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", freePort(t, false), freePort(t, false), echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	s.ListenHost = "127.0.0.1"
	a, err := NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { a.Close(); a.Wait() }()
	if st := waitPeerState(t, a, stateWaiting); st.Active != "" {
		t.Fatal("waiting service incorrectly reported active")
	}
	link, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(link)
	if err != nil {
		t.Fatal(err)
	}
	c.ListenHost = "127.0.0.1"
	start := func() *Engine {
		b, err := NewEngine(c)
		if err != nil {
			t.Fatal(err)
		}
		if err = b.Start(); err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := start()
	defer func() { b.Close(); b.Wait() }()
	first := waitPeerState(t, a, stateConnected)
	if first.LastConnectedAt == "" || len(first.Routes) != 1 || first.Routes[0].PeerState != stateConnected {
		t.Fatalf("connection metadata missing: %+v", first)
	}
	b.Close()
	b.Wait()
	lost := waitPeerState(t, a, stateDisconnected)
	if lost.LastFailureAt == "" || !strings.Contains(lost.LastFailure, "peer connection closed") {
		t.Fatalf("lost connection diagnostic missing: %+v", lost)
	}
	b2 := start()
	defer func() { b2.Close(); b2.Wait() }()
	again := waitPeerState(t, a, stateConnected)
	if again.LastFailure == "" || again.LastFailureAt == "" {
		t.Fatalf("previous failure lost after reconnect: %+v", again)
	}
	transferTCP(t, s.ServicePort, 2)
}

func TestFRPJournalPeerStates(t *testing.T) {
	serverConnect := "[I] [server/control.go:769] [d2c9601db8becda3] new proxy [mekrov-service] type [tcp] success"
	serverClose := "[I] [server/control.go:823] [d2c9601db8becda3] close proxy [mekrov-service] success"
	otherClose := "[I] [server/control.go:729] [f1c9601db8becda3] client exit success"
	serverLogin := "[I] [server/service.go:928] [d2c9601db8becda3] client login info"
	clientLogin := "[I] [client/service.go:389] [d2c9601db8becda3] login to server success, get run id [d2c9601db8becda3]"
	clientProxy := "[I] [client/control.go:174] [d2c9601db8becda3] [mekrov-service] start proxy success"
	clientRetry := "[I] [client/service.go:369] try to connect to server..."
	for _, x := range []struct{ role, log, want string }{
		{"server", "frps started successfully", stateWaiting},
		{"server", serverLogin, stateWaiting},
		{"server", serverConnect, stateConnected},
		{"server", serverConnect + "\n" + otherClose, stateConnected},
		{"server", serverConnect + "\n" + serverClose, stateDisconnected},
		{"server", serverConnect + "\n" + serverClose + "\n" + serverConnect, stateConnected},
		{"server", "new proxy [mekrov-service] type [tcp] error: port used", stateWaiting},
		{"client", clientLogin, stateWaiting},
		{"client", clientLogin + "\n" + clientProxy, stateConnected},
		{"client", clientLogin + "\n" + clientProxy + "\n" + clientRetry, stateDisconnected},
		{"client", "connect to server error: dial tcp 127.0.0.1:4: connection refused", stateWaiting},
		{"client", clientLogin + "\n" + clientProxy + "\nfrpc service for config file [/etc/frp/config.toml] stopped", stateDisconnected},
	} {
		s := frpJournalView(x.role, x.log)
		if s.state != x.want {
			t.Errorf("%s %q: got %s want %s", x.role, x.log, s.state, x.want)
		}
	}
}

func TestConnectionLogRedaction(t *testing.T) {
	secret := "abcverylongprivatesecretvalue"
	key := "-----BEGIN PRIVATE KEY-----\nABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890\n-----END PRIVATE KEY-----\n"
	raw := "\x1b[31mfailed: " + secret + "\x1b[0m\nmekrov://private/encoded-link\npassword=\"topsecret\"\n-----BEGIN CERTIFICATE-----\npublic\n-----END CERTIFICATE-----\n" + key
	got := redactConnectionText(raw, secret, key)
	for _, s := range []string{secret, "mekrov://private", "topsecret", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", "\x1b", "BEGIN PRIVATE KEY"} {
		if strings.Contains(got, s) {
			t.Fatalf("secret/control survived: %q", s)
		}
	}
	if !strings.Contains(got, "failed:") {
		t.Fatal("diagnostic removed")
	}
	if !strings.Contains(explainFailure("connection refused"), "destination refused") {
		t.Fatal("missing plain-language reason")
	}
	// Unknown key after an unrelated certificate must still be redacted.
	got = redactConnectionText("-----BEGIN CERTIFICATE-----\npublic\n-----END CERTIFICATE-----\n" + key)
	if strings.Contains(got, "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890") {
		t.Fatal("unknown private key survived")
	}
}

func TestBackendRejectedStillConnected(t *testing.T) {
	s, err := newServer("backendstatus", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", freePort(t, false), freePort(t, false), freePort(t, false))
	if err != nil {
		t.Fatal(err)
	}
	s.ListenHost = "127.0.0.1"
	p, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(p)
	if err != nil {
		t.Fatal(err)
	}
	c.ListenHost = "127.0.0.1"
	a, err := NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEngine(c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { a.Close(); b.Close(); a.Wait(); b.Wait() }()
	if err = a.Start(); err != nil {
		t.Fatal(err)
	}
	if err = b.Start(); err != nil {
		t.Fatal(err)
	}
	waitOnline(t, a, b)
	conn, err := net.DialTimeout("tcp", addrFor("127.0.0.1", s.ServicePort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	conn.Read(make([]byte, 1))
	da, db := a.Status(), b.Status()
	if da.PeerState != stateConnected || db.PeerState != stateConnected {
		t.Fatal("backend failure incorrectly marked peer offline")
	}
	if !strings.Contains(da.LastFailure, "Peer rejected backend connection") || !strings.Contains(db.LastFailure, "Local target TCP connection failed") {
		t.Fatalf("missing backend diagnostics: %+v / %+v", da, db)
	}
}
