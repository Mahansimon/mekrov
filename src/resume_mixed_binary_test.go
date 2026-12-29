package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Actual released 0.2.13 executables and the new candidate (not two copies
// of one codebase) must preserve ordinary forwarding in both upgrade orders.
func TestResumeMixedReleasedBinary(t *testing.T) {
	old, fresh := os.Getenv("MEKROV_OLD_BIN"), os.Getenv("MEKROV_NEW_BIN")
	if old == "" || fresh == "" {
		t.Skip("explicit release and candidate executables required")
	}
	for _, newServerSide := range []bool{false, true} {
		t.Run(fmt.Sprintf("candidate-is-server-%t", newServerSide), func(t *testing.T) {
			control, published, target := freePort(t, false), freePort(t, false), echoTCP(t)
			s, err := newServer("resume-mixed", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
			if err != nil {
				t.Fatal(err)
			}
			s.ListenHost = "127.0.0.1"
			s.MaxStreams = 256
			s.CapacityMode = "fixed"
			pair, err := makePair(s)
			if err != nil {
				t.Fatal(err)
			}
			c, err := parsePair(pair)
			if err != nil {
				t.Fatal(err)
			}
			c.ListenHost = "127.0.0.1"
			c.MaxStreams = 256
			c.CapacityMode = "fixed"
			// Existing configs omit the experimental setting; new binary must
			// negotiate AUTO and fall back against an actual older binary.
			s.ResumeTCP, c.ResumeTCP = nil, nil
			dir := t.TempDir()
			start := func(name string, cfg Config, newer bool) {
				t.Helper()
				bin := old
				if newer {
					bin = fresh
				}
				config := filepath.Join(dir, name+".json")
				if err := writeConfig(config, cfg); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(bin, "daemon", "--config", config)
				out, err := os.Create(filepath.Join(dir, name+".log"))
				if err != nil {
					t.Fatal(err)
				}
				cmd.Stdout = out
				cmd.Stderr = out
				if err := cmd.Start(); err != nil {
					out.Close()
					t.Fatal(err)
				}
				out.Close()
				t.Cleanup(func() {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					if t.Failed() {
						b, _ := os.ReadFile(filepath.Join(dir, name+".log"))
						t.Logf("%s log: %s", name, b)
					}
				})
			}
			start("server", s, newServerSide)
			start("client", c, !newServerSide)
			time.Sleep(2 * time.Second)
			conns := openCapacity(t, published, 16)
			for i, x := range conns {
				if err := capacityEcho(x, 500+i); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
