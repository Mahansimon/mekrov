package main

// Optional cross-architecture transport check. The ARM64 runner may be
// qemu-aarch64 on an amd64 test host; it is not shipped with Mekrov.
import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestCrossArchitectureForwarding(t *testing.T) {
	amd, arm, runner := os.Getenv("MEKROV_AMD64_BIN"), os.Getenv("MEKROV_ARM64_BIN"), os.Getenv("MEKROV_ARM64_RUNNER")
	if amd == "" || arm == "" || runner == "" {
		t.Skip("explicit amd64 and ARM64 artifacts and ARM runner required")
	}
	for _, spec := range []struct {
		name, transport, mode string
		armServer             bool
	}{
		{"amd64-server-arm64-client", "mekrov-tcp", "tcp", false},
		{"arm64-server-amd64-client", "quic-datagram", "udp", true},
	} {
		t.Run(spec.name, func(t *testing.T) {
			control, published := freePort(t, isUDPTransport(spec.transport)), freePort(t, spec.mode == "udp")
			var target int
			if spec.mode == "tcp" {
				target = echoTCP(t)
			} else {
				target = echoUDP(t)
			}
			s, e := newServer("cross-arch", "127.0.0.1", "reverse", spec.mode, "balanced", spec.transport, control, published, target)
			if e != nil {
				t.Fatal(e)
			}
			s.ListenHost = "127.0.0.1"
			link, e := makePair(s)
			if e != nil {
				t.Fatal(e)
			}
			c, e := parsePair(link)
			if e != nil {
				t.Fatal(e)
			}
			c.ListenHost = "127.0.0.1"
			base, e := os.MkdirTemp("", "mekrov-cross-")
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { os.RemoveAll(base) })
			start := func(name string, cfg Config, isARM bool) {
				t.Helper()
				config := filepath.Join(base, name+".json")
				if e := writeConfig(config, cfg); e != nil {
					t.Fatal(e)
				}
				args := []string{"daemon", "--config", config}
				bin := amd
				if isARM {
					bin = runner
					args = append([]string{arm}, args...)
				}
				cmd := exec.Command(bin, args...)
				out, e := os.Create(filepath.Join(base, name+".log"))
				if e != nil {
					t.Fatal(e)
				}
				cmd.Stdout, cmd.Stderr = out, out
				if e = cmd.Start(); e != nil {
					out.Close()
					t.Fatal(e)
				}
				out.Close()
				t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			}
			start("server", s, spec.armServer)
			start("client", c, !spec.armServer)
			deadline := time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				conn, err := net.DialTimeout(spec.mode, addrFor("127.0.0.1", published), 500*time.Millisecond)
				if err == nil {
					conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
					msg := []byte("cross architecture relay check")
					_, err = conn.Write(msg)
					if err == nil {
						got := make([]byte, len(msg))
						_, err = io.ReadFull(conn, got)
						if err == nil && bytes.Equal(got, msg) {
							conn.Close()
							if spec.mode == "tcp" {
								transferTCP(t, published, 8)
							} else {
								transferUDP(t, published, 8)
							}
							return
						}
					}
					conn.Close()
				}
				time.Sleep(50 * time.Millisecond)
			}
			for _, name := range []string{"server", "client"} {
				b, _ := os.ReadFile(filepath.Join(base, name+".log"))
				t.Logf("%s: %s", name, b)
			}
			t.Fatal("mixed architecture peers did not connect")
		})
	}
}
