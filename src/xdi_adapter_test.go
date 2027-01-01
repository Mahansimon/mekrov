package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func xdiTestConfig(t *testing.T) XDIConfig {
	t.Helper()
	token, e := randomToken()
	if e != nil {
		t.Fatal(e)
	}
	return XDIConfig{Name: "test-xdi", Role: "server", Host: "192.0.2.1", Control: 9010, Published: 2053, Target: 2054, Protocol: "tcp", Token: token, PublishHost: "127.0.0.1"}
}
func TestXDIPairAndConfig(t *testing.T) {
	s := xdiTestConfig(t)
	link, e := xdiPair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parseXDIPair(link)
	if e != nil {
		t.Fatal(e)
	}
	if c.Role != "client" || c.Token != s.Token || c.Host != s.Host || c.Control != s.Control || c.PublishHost != "" {
		t.Fatal("pair mismatch")
	}
	out, e := xdiTOML(s)
	if e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"[server]", "transport = \"xdi\"", "skip_optz = true", "ports = [\"127.0.0.1:2053=127.0.0.1:2054\"]", "kcp_datashards = 10", "kcp_parityshards = 3", "peer_auth = \"required\"", "web_port = 0"} {
		if !strings.Contains(out, part) {
			t.Fatalf("generated TOML missing %q", part)
		}
	}
	out, e = xdiTOML(c)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(out, "[client]\n") || !strings.Contains(out, "remote_addr = \"192.0.2.1:9010\"") || strings.Contains(out, "ports =") {
		t.Fatal("client config has wrong role")
	}
	if _, e = parseXDIPair(link[:len(link)-1] + "!"); e == nil {
		t.Fatal("damaged link accepted")
	}
	if len(xdiRequestedPorts(s)) != 1 || xdiRequestedPorts(s)[0].port != s.Published || len(xdiRequestedPorts(c)) != 0 {
		t.Fatal("logical ID treated as socket bind")
	}
	s.Protocol = "both"
	if len(xdiRequestedPorts(s)) != 2 {
		t.Fatal("both protocols omitted")
	}
}
func TestXDIImportedNonLoopbackRequiresLocalConsent(t *testing.T) {
	s := xdiTestConfig(t)
	s.TargetHost = "192.0.2.22"
	link, e := xdiPair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parseXDIPair(link)
	if e != nil {
		t.Fatal(e)
	}
	if c.AllowRemoteBackend || c.validate() == nil {
		t.Fatal("import silently approved remote backend")
	}
	c.AllowRemoteBackend = true
	if e = c.validate(); e != nil {
		t.Fatal(e)
	}
}
func TestXDIPresetAndCollision(t *testing.T) {
	s := xdiTestConfig(t)
	next := s
	next.Name = "other"
	next.Control++
	if xdiCheckCollision(next, []XDIConfig{s}) == nil {
		t.Fatal("duplicate token allowed")
	}
	next.Token, _ = randomToken()
	next.Control = s.Control
	if xdiCheckCollision(next, []XDIConfig{s}) == nil {
		t.Fatal("duplicate logical ID allowed")
	}
	next.Control++
	if e := xdiCheckCollision(next, []XDIConfig{s}); e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		name           string
		window, parity int
	}{{"balance", 512, 2}, {"turbo", 1024, 3}, {"aggressive", 2048, 4}} {
		s.Preset = x.name
		tune := s.tuning()
		if tune.window != x.window || tune.parity != x.parity {
			t.Fatal("preset mismatch")
		}
	}
}
func TestXDIUnitBounded(t *testing.T) {
	c := xdiTestConfig(t)
	u, e := xdiUnitText(c)
	if e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE\n", "NoNewPrivileges=true", "ProtectSystem=strict", "ProtectKernelTunables=true", "Environment=PATH=/opt/mekrov", "BindPaths=/run/mekrov-xdirvs-test-xdi:/run/backpack", "TemporaryFileSystem=/etc/mekrov-xdirvs:ro", "InaccessiblePaths=-/etc/mekrov -/etc/mekrov-frp -/etc/backpack"} {
		if !strings.Contains(u, part) {
			t.Fatalf("unit missing %q", part)
		}
	}
	if strings.Contains(u, "CAP_NET_ADMIN") || strings.Contains(u, c.Token) {
		t.Fatal("excess privileges or credential in unit")
	}
	c.Name = "../foo"
	if _, e = xdiUnitText(c); e == nil {
		t.Fatal("path traversal")
	}
}
func TestXDIStatusRPC(t *testing.T) {
	// Actual request/response semantics over an isolated in-memory connection;
	// the build sandbox denies AF_UNIX sockets, so do not emulate permission.
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		var req map[string]string
		if e := json.NewDecoder(server).Decode(&req); e != nil || req["op"] != "status" {
			return
		}
		_ = json.NewEncoder(server).Encode(map[string]any{"ok": true, "body": map[string]any{"name": "engine", "role": "server", "transport": "xdi", "generation": 1, "connected": true, "bytesIn": 42}})
	}()
	st, e := xdiQueryConn(client)
	if e != nil || !st.Connected || st.BytesIn != 42 {
		t.Fatalf("actual RPC shape failed: %+v %v", st, e)
	}
}
func TestXDIUpstreamConfigValidation(t *testing.T) {
	binary := os.Getenv("XDI_BACKPACK_TEST_BINARY")
	if binary == "" {
		t.Skip("set XDI_BACKPACK_TEST_BINARY to the separately verified unmodified engine")
	}
	s := xdiTestConfig(t)
	link, e := xdiPair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parseXDIPair(link)
	if e != nil {
		t.Fatal(e)
	}
	// Actual upstream parser, not a local imitation. Non-root QA is expected
	// to refuse xdi only because upstream requires EUID 0 even with CAP_NET_RAW.
	for _, q := range []XDIConfig{s, c} {
		body, e := xdiTOML(q)
		if e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(t.TempDir(), "engine.toml")
		if e = os.WriteFile(path, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		cmd := exec.CommandContext(ctx, binary, "check", "--json", "-c", path)
		stdout, e := cmd.Output()
		cancel()
		var verdict struct {
			OK       bool     `json:"ok"`
			Problems []string `json:"problems"`
		}
		if je := json.Unmarshal(stdout, &verdict); je != nil {
			t.Fatalf("unable to parse upstream verdict: %v (%v)", je, e)
		}
		if os.Geteuid() == 0 {
			if e != nil || !verdict.OK {
				t.Fatal("upstream refused config", verdict.Problems)
			}
		}
		if os.Geteuid() != 0 {
			if len(verdict.Problems) != 1 || !strings.Contains(verdict.Problems[0], "raw ICMP socket") {
				t.Fatalf("unexpected upstream validation result: %v", verdict.Problems)
			}
			t.Log("Generated " + q.Role + " TOML parsed; only the expected non-root raw socket gate was reported.")
		}
	}
}

func TestXDITemporaryRuntimeBound(t *testing.T) {
	c := xdiTestConfig(t)
	u, err := xdiTestUnitText(c)
	if err != nil || !strings.Contains(u, "RuntimeMaxSec=30min") || !strings.Contains(u, "Restart=no") || strings.Contains(u, "Restart=on-failure") {
		t.Fatal("temporary service lacks absolute runtime bound", err)
	}
	ordinary, err := xdiUnitText(c)
	if err != nil || strings.Contains(ordinary, "RuntimeMaxSec") || !strings.Contains(ordinary, "Restart=on-failure") {
		t.Fatal("ordinary service behavior changed", err)
	}
}

func TestXDITemporaryProcessReadiness(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	states := []xdiTestServiceState{
		{active: "activating", sub: "start"},
		{active: "active", sub: "running", pid: 40},
		{active: "active", sub: "running", pid: 41},
		{active: "active", sub: "running", pid: 41},
	}
	i := 0
	if err := waitXDITestProcess(ctx, time.Millisecond, func() (xdiTestServiceState, error) {
		s := states[i]
		i++
		return s, nil
	}); err != nil || i != len(states) {
		t.Fatalf("stable running process required: samples=%d err=%v", i, err)
	}
	err := waitXDITestProcess(ctx, time.Millisecond, func() (xdiTestServiceState, error) {
		return xdiTestServiceState{active: "failed", sub: "failed", result: "exit-code", mainStatus: "1"}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "result=exit-code main-exit=1") {
		t.Fatalf("lost startup failure evidence: %v", err)
	}
	timeoutCtx, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	err = waitXDITestProcess(timeoutCtx, time.Millisecond, func() (xdiTestServiceState, error) {
		return xdiTestServiceState{active: "activating", sub: "start"}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "state=activating/start") {
		t.Fatalf("non-running process accepted: %v", err)
	}
}

func TestXDITemporaryStartupDetailBounded(t *testing.T) {
	token := "sensitive-test-token"
	detail := xdiTestDetail(token, "exit-code "+token+" "+strings.Repeat("علت", 300), strings.Repeat("گزارش", 300)+" latest error "+token)
	if len(detail) > 900 || !utf8.ValidString(detail) ||
		strings.Contains(detail, token) || !strings.Contains(detail, "exit-code") || !strings.Contains(detail, "latest error [REDACTED]") {
		t.Fatalf("invalid bounded detail: length=%d detail=%s", len(detail), detail)
	}
}
