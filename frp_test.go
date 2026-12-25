package main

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

func TestFRPAdapter(t *testing.T) {
	base := filepath.Join("..", "frp", "frp_0.72.1_linux_amd64")
	if _, e := os.Stat(filepath.Join(base, "frps")); e != nil {
		t.Skip("official component not available")
	}
	for _, carrier := range []string{"quic"} {
		for _, protocol := range []string{"tcp", "udp"} {
			t.Run(carrier+"-"+protocol, func(t *testing.T) {
				dir := t.TempDir()
				ctrl := freePort(t, carrier != "tcp")
				pub := freePort(t, protocol == "udp")
				target := 0
				if protocol == "tcp" {
					target = echoTCP(t)
				} else {
					target = echoUDP(t)
				}
				s, e := newFRP("lab", "127.0.0.1", protocol, carrier, ctrl, pub, target)
				if e != nil {
					t.Fatal(e)
				}
				link, e := frpLink(s)
				if e != nil {
					t.Fatal(e)
				}
				c, e := parseFRPLink(link)
				if e != nil {
					t.Fatal(e)
				}
				sd, cd := filepath.Join(dir, "s"), filepath.Join(dir, "c")
				if e = writeFRPFiles(s, sd, "127.0.0.1"); e != nil {
					t.Fatal(e)
				}
				if e = writeFRPFiles(c, cd, "127.0.0.1"); e != nil {
					t.Fatal(e)
				}
				for _, v := range []struct{ name, dir string }{{"frps", sd}, {"frpc", cd}} {
					cmd := exec.Command(filepath.Join(base, v.name), "verify", "-c", filepath.Join(v.dir, "config.toml"))
					if b, e := cmd.CombinedOutput(); e != nil {
						t.Fatalf("%v %s", e, b)
					}
				}
				var procs []*exec.Cmd
				defer func() {
					for _, p := range procs {
						p.Process.Kill()
						p.Wait()
					}
				}()
				for _, v := range []struct{ name, dir string }{{"frps", sd}, {"frpc", cd}} {
					p := exec.Command(filepath.Join(base, v.name), "-c", filepath.Join(v.dir, "config.toml"))
					f, _ := os.Create(filepath.Join(dir, v.name+".log"))
					p.Stdout = f
					p.Stderr = f
					if e = p.Start(); e != nil {
						t.Fatal(e)
					}
					f.Close()
					procs = append(procs, p)
					time.Sleep(300 * time.Millisecond)
				}
				deadline := time.Now().Add(8 * time.Second)
				for time.Now().Before(deadline) {
					conn, e := net.DialTimeout(protocol, addrFor("127.0.0.1", pub), 500*time.Millisecond)
					if e == nil {
						conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
						b := []byte("FRP verified")
						conn.Write(b)
						g := make([]byte, len(b))
						n, e := io.ReadFull(conn, g)
						conn.Close()
						if e == nil && n == len(b) && bytes.Equal(g, b) {
							return
						}
					}
					time.Sleep(100 * time.Millisecond)
				}
				for _, n := range []string{"frps", "frpc"} {
					b, _ := os.ReadFile(filepath.Join(dir, n+".log"))
					t.Log(string(b))
				}
				t.Fatal("FRP failed to forward")
			})
		}
	}
}
