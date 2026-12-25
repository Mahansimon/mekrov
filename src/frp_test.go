package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func frpTestEnvironment() []string {
	var env []string
	for _, v := range os.Environ() {
		key, _, _ := strings.Cut(v, "=")
		if key == "HTTP_PROXY" || key == "http_proxy" || key == "HTTPS_PROXY" || key == "https_proxy" || key == "ALL_PROXY" || key == "all_proxy" {
			continue
		}
		env = append(env, v)
	}
	return env
}

// FRP listens on TCP even in QUIC/KCP mode. Reserve both protocols and
// the published socket until immediately before starting the subprocesses.
func reserveFRPControl(t *testing.T, carrier string) (int, func()) {
	t.Helper()
	for range 64 {
		tcp, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		port := tcp.Addr().(*net.TCPAddr).Port
		if carrier == "tcp" {
			return port, func() { tcp.Close() }
		}
		udp, e := net.ListenPacket("udp", addrFor("127.0.0.1", port))
		if e == nil {
			return port, func() { udp.Close(); tcp.Close() }
		}
		tcp.Close()
	}
	t.Fatal("no free TCP/UDP control port")
	return 0, func() {}
}
func reserveFRPPublished(t *testing.T, protocol string) (int, func()) {
	t.Helper()
	if protocol == "udp" {
		c, e := net.ListenPacket("udp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		return c.LocalAddr().(*net.UDPAddr).Port, func() { c.Close() }
	}
	c, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	return c.Addr().(*net.TCPAddr).Port, func() { c.Close() }
}
func TestFRPAdapter(t *testing.T) {
	base := os.Getenv("MEKROV_FRP_TEST_DIR")
	if base == "" {
		base = filepath.Join("..", "frp", "frp_0.72.1_linux_amd64")
	}
	if _, e := os.Stat(filepath.Join(base, "frps")); e != nil {
		t.Skip("official component not available")
	}
	for _, carrier := range []string{"tcp", "quic", "kcp"} {
		for _, protocol := range []string{"tcp", "udp"} {
			t.Run(carrier+"-"+protocol, func(t *testing.T) {
				dir := t.TempDir()
				ctrl, releaseCtrl := reserveFRPControl(t, carrier)
				defer releaseCtrl()
				pub, releasePub := reserveFRPPublished(t, protocol)
				defer releasePub()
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
					cmd.Env = frpTestEnvironment()
					if b, e := cmd.CombinedOutput(); e != nil {
						t.Fatalf("%v %s", e, b)
					}
				}
				releaseCtrl()
				releasePub()
				var procs []*exec.Cmd
				defer func() {
					for _, p := range procs {
						p.Process.Kill()
						p.Wait()
					}
				}()
				for _, v := range []struct{ name, dir string }{{"frps", sd}, {"frpc", cd}} {
					p := exec.Command(filepath.Join(base, v.name), "-c", filepath.Join(v.dir, "config.toml"))
					p.Env = frpTestEnvironment()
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

func TestFRPAdvancedPairAndSecurity(t *testing.T) {
	f, e := newFRP("test", "127.0.0.1", "udp", "tcp", 8443, 2053, 2054)
	if e != nil {
		t.Fatal(e)
	}
	f.TargetHost = "192.168.10.2"
	f.BindHost = "127.0.0.1"
	f.PublishHost = "127.0.0.1"
	f.DialTimeout = 20
	f.DialKeepalive = 40
	f.UDPPacketSize = 1250
	link, e := frpLink(f)
	if e != nil {
		t.Fatal(e)
	}
	client, e := parseFRPLink(link)
	if e != nil {
		t.Fatal(e)
	}
	if client.TargetHost != f.TargetHost || client.DialTimeout != f.DialTimeout || client.DialKeepalive != f.DialKeepalive || client.UDPPacketSize != f.UDPPacketSize || client.KeyPEM != "" || client.BindHost != "" || client.PublishHost != "" {
		t.Fatal("advanced fields lost or server-only settings leaked")
	}
	toml := frpToml(client, "/tmp/example", "")
	for _, part := range []string{"transport.tls.enable = true", "transport.tls.trustedCaFile =", "localIP = \"192.168.10.2\"", "udpPacketSize = 1250", "transport.dialServerTimeout = 20", "transport.dialServerKeepalive = 40"} {
		if !strings.Contains(toml, part) {
			t.Fatalf("missing %s", part)
		}
	}
	server := frpToml(f, "/tmp/example", f.bindHost())
	if !strings.Contains(server, "transport.tls.force = true") {
		t.Fatal("server allows unsigned transport")
	}
	if !strings.Contains(frpUnitText(f, "/bin/frps", "/tmp/example"), "UnsetEnvironment=HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy") {
		t.Fatal("direct peer service can unintentionally use inherited proxy")
	}
	client.Host = "192.168.10.3"
	if client.validate() == nil {
		t.Fatal("mismatched pinned identity accepted")
	}
	client.Host = f.Host
	client.UDPPacketSize = 9001
	if client.validate() == nil {
		t.Fatal("unsafe UDP size accepted")
	}
}
