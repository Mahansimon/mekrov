package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/sys/unix"
)

// New Gaming timers must interoperate with the previous Balanced timers. Those
// timers change local scheduling only; TLS credentials, MTU, FEC and window are
// unchanged. Exercise the actual accepted and dialed transport and native
// TCP service, not just the kcpProfile helper.
func TestPerfReviewKCPMixedProfiles(t *testing.T) {
	for _, tr := range []string{"kcp", "kcp-lite"} {
		for _, role := range []string{"server", "client"} {
			t.Run(tr+"/"+role+"Gaming", func(t *testing.T) {
				s, e := newServer("perf-kcp", "127.0.0.1", "reverse", "tcp", "balanced", tr, freePort(t, true), freePort(t, false), echoTCP(t))
				if e != nil {
					t.Fatal(e)
				}
				s.ListenHost = "127.0.0.1"
				if role == "server" {
					s.Profile = "gaming"
				}
				pair, e := makePair(s)
				if e != nil {
					t.Fatal(e)
				}
				c, e := parsePair(pair)
				if e != nil {
					t.Fatal(e)
				}
				c.ListenHost = "127.0.0.1"
				if role == "client" {
					c.Profile = "gaming"
				} else {
					c.Profile = "balanced"
				}
				a, e := NewEngine(s)
				if e != nil {
					t.Fatal(e)
				}
				b, e := NewEngine(c)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
				if e = a.Start(); e != nil {
					t.Fatal(e)
				}
				if e = b.Start(); e != nil {
					t.Fatal(e)
				}
				waitOnline(t, a, b)
				transferTCP(t, s.ServicePort, 8)
				t.Logf("real mixed profiles: server=%s client=%s, 8 simultaneous bidirectional verified flows", s.Profile, c.Profile)
			})
		}
	}
}

// Exercise a held-open response as used by the streaming tunnel. Sending
// headers is not enough: without Flush a small control payload can remain
// buffered until HTTP handler completion. The hypothetical "buffer writes
// until enough bytes arrive" case may never progress when a peer waits for
// that control payload before writing any more. Each response sends one byte
// then waits for the test to permit completion.
func TestPerfReviewHTTPFlushLiveness(t *testing.T) {
	for _, proto := range []string{"h2", "h3"} {
		for _, flush := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/flush=%v", proto, flush), func(t *testing.T) {
				release := make(chan struct{})
				wrote := make(chan error, 1)
				var once sync.Once
				stop := func() { once.Do(func() { close(release) }) }
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(200)
					if e := http.NewResponseController(w).Flush(); e != nil {
						wrote <- e
						return
					}
					var writer io.Writer = w
					if flush {
						writer = flushWriter{w}
					}
					_, e := writer.Write([]byte{0x69})
					wrote <- e
					<-release
				})
				var client *http.Client
				var url string
				if proto == "h2" {
					srv := httptest.NewUnstartedServer(h)
					srv.EnableHTTP2 = true
					srv.StartTLS()
					t.Cleanup(srv.Close)
					client = srv.Client()
					url = srv.URL
				} else {
					cert, key, e := certFor("127.0.0.1")
					if e != nil {
						t.Fatal(e)
					}
					pair, e := tls.X509KeyPair([]byte(cert), []byte(key))
					if e != nil {
						t.Fatal(e)
					}
					roots := x509.NewCertPool()
					if !roots.AppendCertsFromPEM([]byte(cert)) {
						t.Fatal("trust")
					}
					pc, e := net.ListenPacket("udp", "127.0.0.1:0")
					if e != nil {
						t.Fatal(e)
					}
					srv := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Handler: h}
					go srv.Serve(pc)
					t.Cleanup(func() { srv.Close(); pc.Close() })
					tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
					t.Cleanup(func() { tr.Close() })
					client = &http.Client{Transport: tr}
					url = "https://" + pc.LocalAddr().String()
				}
				t.Cleanup(stop)
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				defer cancel()
				req, e := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				if e != nil {
					t.Fatal(e)
				}
				done := make(chan error, 1)
				go func() {
					r, e := client.Do(req)
					if e != nil {
						done <- e
						return
					}
					defer r.Body.Close()
					if (proto == "h2" && r.ProtoMajor != 2) || (proto == "h3" && r.ProtoMajor != 3) {
						done <- fmt.Errorf("wrong protocol %s", r.Proto)
						return
					}
					var b [1]byte
					_, e = io.ReadFull(r.Body, b[:])
					if e == nil && b[0] != 0x69 {
						e = fmt.Errorf("payload mismatch")
					}
					done <- e
				}()
				select {
				case e := <-wrote:
					if e != nil {
						t.Fatal(e)
					}
				case <-ctx.Done():
					t.Fatal("handler did not write")
				}
				if flush || proto == "h3" {
					select {
					case e := <-done:
						if e != nil {
							t.Fatal(e)
						}
					case <-ctx.Done():
						t.Fatal("flushed control byte failed to arrive while handler remains open")
					}
					t.Logf("%s flush=%t: one-byte response was readable before handler completion", proto, flush)
				} else {
					select {
					case e := <-done:
						t.Fatalf("unflushed control unexpectedly delivered while handler held: %v", e)
					case <-time.After(150 * time.Millisecond):
					}
					stop()
					select {
					case e := <-done:
						if e != nil {
							t.Fatal(e)
						}
					case <-ctx.Done():
						t.Fatal("control byte did not arrive even after handler completion")
					}
					t.Log("unflushed control byte remained buffered for 150ms and arrived only after completing response")
				}
			})
		}
	}
}

// No privileged or host-wide settings: every variant uses its own private
// loopback socket with a slow reader. The fixed buffer values below are test
// controls, not proposed production knobs. The metric is local queued
// unsent bytes, not real-world throughput.
func TestPerfReviewTCPNotsentQueue(t *testing.T) {
	for _, lowat := range []int{32 * 1024, 64 * 1024, 0} {
		t.Run(fmt.Sprintf("lowat=%d", lowat), func(t *testing.T) {
			ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if e != nil {
				t.Fatal(e)
			}
			defer ln.Close()
			raw, e := ln.SyscallConn()
			if e != nil {
				t.Fatal(e)
			}
			var errSock error
			if e = raw.Control(func(fd uintptr) { errSock = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 16*1024) }); e != nil || errSock != nil {
				t.Skipf("socket receive limit unavailable: %v %v", e, errSock)
			}
			c, e := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			r, e := ln.AcceptTCP()
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			if e = c.SetWriteBuffer(512 * 1024); e != nil {
				t.Skipf("fixture send buffer unavailable %v", e)
			}
			raw, e = c.SyscallConn()
			if e != nil {
				t.Fatal(e)
			}
			tuneCarrierTCP(c)
			value := 0
			if e = raw.Control(func(fd uintptr) {
				errSock = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, lowat)
				if errSock == nil {
					value, errSock = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
				}
			}); e != nil || errSock != nil {
				t.Skipf("TCP_NOTSENT_LOWAT unavailable: %v %v", e, errSock)
			}
			if value != lowat {
				t.Fatalf("effective lowat %d, want %d", value, lowat)
			}
			c.SetWriteDeadline(time.Now().Add(time.Second))
			done := make(chan struct{})
			go func() {
				defer close(done)
				b := make([]byte, muxFramePayload)
				for i := 0; i < 512; i++ {
					if _, e := c.Write(b); e != nil {
						return
					}
				}
			}()
			time.Sleep(150 * time.Millisecond)
			var info *unix.TCPInfo
			if e = raw.Control(func(fd uintptr) { info, errSock = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) }); e != nil || errSock != nil || info == nil {
				c.Close()
				<-done
				t.Skipf("TCP_INFO unavailable: %v %v", e, errSock)
			}
			t.Logf("effective=%d bytes, notsent=%d bytes, peer receive window=%d bytes, sent=%d", value, info.Notsent_bytes, info.Snd_wnd, info.Bytes_sent)
			c.Close()
			<-done
		})
	}
}

// A short representative local KCP request/response exercise records
// median and tail values, rather than asserting unstable timing thresholds.
func TestPerfReviewKCPInteractiveLocal(t *testing.T) {
	for _, profile := range []string{"balanced", "gaming"} {
		t.Run(profile, func(t *testing.T) {
			s, e := newServer("perf-kcp-lat", "127.0.0.1", "reverse", "tcp", profile, "kcp", freePort(t, true), freePort(t, false), echoTCP(t))
			if e != nil {
				t.Fatal(e)
			}
			s.ListenHost = "127.0.0.1"
			pair, e := makePair(s)
			if e != nil {
				t.Fatal(e)
			}
			c, e := parsePair(pair)
			if e != nil {
				t.Fatal(e)
			}
			c.ListenHost = "127.0.0.1"
			a, e := NewEngine(s)
			if e != nil {
				t.Fatal(e)
			}
			b, e := NewEngine(c)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
			if e = a.Start(); e != nil {
				t.Fatal(e)
			}
			if e = b.Start(); e != nil {
				t.Fatal(e)
			}
			waitOnline(t, a, b)
			conn, e := net.DialTimeout("tcp", addrFor("127.0.0.1", s.ServicePort), 3*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			var samples []float64
			var buf [1]byte
			for i := 0; i < 40; i++ {
				start := time.Now()
				if e = writeAll(conn, []byte{byte(i)}); e != nil {
					t.Fatal(e)
				}
				if _, e = io.ReadFull(conn, buf[:]); e != nil || buf[0] != byte(i) {
					t.Fatalf("echo mismatch %x %v", buf, e)
				}
				if i >= 8 {
					samples = append(samples, float64(time.Since(start).Microseconds())/1000)
				}
			}
			sort.Float64s(samples)
			t.Logf("%s 32 verified loopback round trips p50=%.3fms p95=%.3fms", profile, samples[len(samples)/2], samples[len(samples)*95/100])
		})
	}
}
