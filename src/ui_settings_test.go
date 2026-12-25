package main

import (
	"bufio"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
)

func uiInput(t *testing.T, input string, action func()) string {
	t.Helper()
	oldReader, oldOut := reader, os.Stdout
	f, e := os.CreateTemp(t.TempDir(), "output")
	if e != nil {
		t.Fatal(e)
	}
	reader = bufio.NewReader(strings.NewReader(input))
	os.Stdout = f
	defer func() { reader, os.Stdout = oldReader, oldOut; f.Close() }()
	action()
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(f)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestUIPairInputVisibleDefault(t *testing.T) {
	s, e := newServer("ui", "192.0.2.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2443, 3000)
	if e != nil {
		t.Fatal(e)
	}
	link, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct{ input, prompt string }{
		{"\n" + link + "\n", "Pairing link: "},
		{"yes\n" + link + "\n", "Pairing link (hidden): "},
	} {
		out := uiInput(t, tc.input, func() {
			got, e := readPairLink("Pairing link")
			if e != nil {
				t.Fatal(e)
			}
			cl, e := parsePair(got)
			if e != nil || cl.Name != s.Name || cl.Token != s.Token {
				t.Fatalf("Pair parsing: %v", e)
			}
		})
		if !strings.Contains(out, "Hide input while pasting (yes/no) [no]") || !strings.Contains(out, tc.prompt) || !strings.Contains(out, "PRIVACY") {
			t.Fatalf("Unexpected pair prompt: %s", out)
		}
		if strings.Contains(out, link) || strings.Contains(out, s.Token) {
			t.Fatal("application printed pairing credential")
		}
	}
}

func TestUIDefaultAdvancedDoesNotChangeConfig(t *testing.T) {
	c, e := newServer("ui", "192.0.2.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2443, 3000)
	if e != nil {
		t.Fatal(e)
	}
	before := c
	out := uiInput(t, "\n", func() {
		if e := configureAdvanced(&c); e != nil {
			t.Fatal(e)
		}
	})
	if !reflect.DeepEqual(before, c) {
		t.Fatal("accepting default advanced settings changed config")
	}
	for _, label := range []string{"ADVANCED SETTINGS", "Connection timeout:", "Keepalive:", "Stream limit:", "Noise suite:"} {
		if !strings.Contains(out, label) {
			t.Fatalf("missing summary %s", label)
		}
	}
	// Editing every local field and pressing Enter must not restart merely
	// because optional effective-default fields have been serialized.
	uiInput(t, strings.Repeat("\n", 10), func() {
		if e := editLocalSettings(&c); e != nil {
			t.Fatal(e)
		}
	})
	if !reflect.DeepEqual(before, c) {
		t.Fatal("local default edit changed config")
	}
}

func TestUILocalClientSettingsPreserveWire(t *testing.T) {
	s, e := newServer("ui", "192.0.2.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2443, 3000)
	if e != nil {
		t.Fatal(e)
	}
	link, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(link)
	if e != nil {
		t.Fatal(e)
	}
	before := c
	uiInput(t, "2\n2\n120\n200\n15\n4\n3\n4\n127.0.0.2\n3001\n", func() {
		if e := editLocalSettings(&c); e != nil {
			t.Fatal(e)
		}
	})
	if c.Profile != "gaming" || c.CapacityMode != "fixed" || c.MaxStreams != 120 || c.FairRateMbps != 200 || c.ConnectTimeoutSec != 15 || c.KeepaliveSec != 4 || c.HealthIntervalSec != 3 || c.HealthTimeoutSec != 4 || c.TargetHost != "127.0.0.2" || c.TargetPort != 3001 {
		t.Fatal("local defaults/customization not applied")
	}
	if c.Token != before.Token || c.NoisePublic != before.NoisePublic || c.NoiseCipher != before.NoiseCipher || !reflect.DeepEqual(c.Endpoints, before.Endpoints) || c.PrivacyPadding != before.PrivacyPadding {
		t.Fatal("client changed paired settings independently")
	}
	if e := validateUIConfig(c); e != nil {
		t.Fatal(e)
	}
}

func TestUIServerAdvancedPairEdit(t *testing.T) {
	c, e := newServer("ui", "192.0.2.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2443, 3000)
	if e != nil {
		t.Fatal(e)
	}
	// Preserve host, direction, protocol, transport; edit endpoint, service
	// port, backend, cipher and padding.
	uiInput(t, "\n\n\n\n8444\n2444\n3001\n2\nno\n", func() {
		if e := editServerConnection(&c); e != nil {
			t.Fatal(e)
		}
	})
	if c.Endpoints[0].Address != "192.0.2.1:8444" || c.ServicePort != 2444 || c.TargetPort != 3001 || c.NoiseCipher != "aes-256-gcm" || c.PrivacyPadding {
		t.Fatal("paired editing did not apply all selected fields")
	}
	link, e := makePair(c)
	if e != nil {
		t.Fatal(e)
	}
	cl, e := parsePair(link)
	if e != nil {
		t.Fatal(e)
	}
	if cl.NoiseCipher != c.NoiseCipher || !reflect.DeepEqual(cl.Endpoints, c.Endpoints) || cl.ServicePort != c.ServicePort || cl.TargetPort != c.TargetPort {
		t.Fatal("edited paired options missing from client")
	}
	c.ServicePort = 8444
	if e := validateUIConfig(c); e == nil {
		t.Fatal("duplicate local port was accepted")
	}
}

func TestUIShowsBothTUNAddresses(t *testing.T) {
	s, e := newServer("ui", "192.0.2.1", "reverse", "tun", "balanced", "mekrov-tcp", 8443, 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	prepareTunForward(&s, "tcp", 2443, 3000)
	s.TunnelMTU = 1350
	link, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(link)
	if e != nil {
		t.Fatal(e)
	}
	for _, node := range []Config{s, c} {
		out := uiInput(t, "", func() { showOverlay(node) })
		for _, required := range []string{node.Overlay4, node.Peer4, node.Overlay6, node.Peer6, "1350", "PRIVATE ADDRESS PAIR"} {
			if !strings.Contains(out, required) {
				t.Fatalf("missing %s from %s review: %s", required, node.Role, out)
			}
		}
		if strings.Contains(out, node.Token) || strings.Contains(out, node.NoisePrivate) && node.NoisePrivate != "" {
			t.Fatal("secret shown in configuration review")
		}
	}
}
