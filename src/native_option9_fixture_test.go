package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The privileged CI test uses the same server creation and private pairing
// code as option 9, then runs the actual daemon binary in two disposable
// network namespaces. This generator never changes host networking.
func TestOption9IsolatedFixtureConfigs(t *testing.T) {
	dir := os.Getenv("MEKROV_OPTION9_FIXTURE_DIR")
	if dir == "" {
		t.Skip("isolated option 9 fixture generation")
	}
	for _, carrier := range []string{"tcp", "ethernet"} {
		dest := filepath.Join(dir, carrier)
		if err := os.MkdirAll(dest, 0700); err != nil {
			t.Fatal(err)
		}
		s, err := newServer("option9-"+carrier, "192.0.2.10", "reverse", "tcp", "balanced", "mekrov-tcp", 19010, 19011, 19012)
		if err != nil {
			t.Fatal(err)
		}
		s.ListenHost = "192.0.2.10"
		s.PublishHost = "127.0.0.1"
		s.CapacityMode = "fixed"
		s.MaxStreams = 256
		if carrier == "ethernet" {
			s.PacketCarrier = nativePacketLabMode
			s.PacketPeerIPv4 = "192.0.2.20"
		}
		pair, err := makePair(s)
		if err != nil {
			t.Fatal(err)
		}
		c, err := parsePair(pair)
		if err != nil {
			t.Fatal(err)
		}
		c.ListenHost = "192.0.2.20"
		c.CapacityMode = "fixed"
		c.MaxStreams = 256
		if err = writeConfig(filepath.Join(dest, "server.json"), s); err != nil {
			t.Fatal(err)
		}
		if err = writeConfig(filepath.Join(dest, "client.json"), c); err != nil {
			t.Fatal(err)
		}
	}
	writeRawConnectionMeasureFixtures(t, dir)
}

// Generate the same xDiRvs TOML and separate TCP/UDP logical IDs as the
// Connection Test hook. The fixture executes the engine directly inside
// disposable namespaces, not as installed systemd services.
func TestRawConnectionMeasureFixtures(t *testing.T) {
	dir := os.Getenv("MEKROV_OPTION9_FIXTURE_DIR")
	if dir == "" {
		t.Skip("privileged raw connection fixture")
	}
	writeRawConnectionMeasureFixtures(t, dir)
}

func writeRawConnectionMeasureFixtures(t *testing.T, dir string) {
	t.Helper()
	for i, mode := range []string{"tcp", "udp"} {
		path := filepath.Join(dir, "xdi-"+mode)
		if e := os.MkdirAll(path, 0700); e != nil {
			t.Fatal(e)
		}
		token, e := randomToken()
		if e != nil {
			t.Fatal(e)
		}
		s := XDIConfig{Name: "raw-measure-" + mode, Role: "server", Host: "192.0.2.10", Control: 19020 + i, Published: 19011, Target: 19012, Protocol: mode, Token: token, PublishHost: "127.0.0.1", TargetHost: "127.0.0.1", Preset: "turbo"}
		link, e := xdiPair(s)
		if e != nil {
			t.Fatal(e)
		}
		c, e := parseXDIPair(link)
		if e != nil {
			t.Fatal(e)
		}
		for _, v := range []XDIConfig{s, c} {
			config, e := xdiTOML(v)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(path, v.Role+".toml"), []byte(config), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
}
