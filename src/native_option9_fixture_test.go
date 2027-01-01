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
}
