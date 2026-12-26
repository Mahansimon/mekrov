package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func freePort(t *testing.T, udp bool) int {
	t.Helper()
	if udp {
		a, e := net.ListenPacket("udp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		p := a.LocalAddr().(*net.UDPAddr).Port
		a.Close()
		return p
	}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}
func echoTCP(t *testing.T) int {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}
func echoUDP(t *testing.T) int {
	t.Helper()
	u, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		b := make([]byte, 65507)
		for {
			n, a, e := u.ReadFromUDP(b)
			if e != nil {
				return
			}
			u.WriteToUDP(b[:n], a)
		}
	}()
	return u.LocalAddr().(*net.UDPAddr).Port
}
func makeEngines(t *testing.T, transport, mode, dir string) (*Engine, *Engine, int) {
	t.Helper()
	control := freePort(t, isUDPTransport(transport))
	published := freePort(t, mode == "udp")
	var target int
	if mode == "udp" {
		target = echoUDP(t)
	} else {
		target = echoTCP(t)
	}
	s, e := newServer("lab", "127.0.0.1", dir, mode, "balanced", transport, control, published, target)
	if e != nil {
		t.Fatal(e)
	}
	s.ListenHost = "127.0.0.1"
	pair, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(pair, "PRIVATE KEY") {
		t.Fatal("private key leaked")
	}
	c, e := parsePair(pair)
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	if c.KeyPEM != "" || c.Token != s.Token || c.TargetPort != target {
		t.Fatal("pair mismatch")
	}
	a, e := NewEngine(s)
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		a.Close()
		b.Close()
		done := make(chan struct{})
		go func() { a.Wait(); b.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("engines did not close in 5s")
		}
	})
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	waitOnline(t, a, b)
	return a, b, published
}
func waitOnline(t *testing.T, a, b *Engine) {
	t.Helper()
	deadline := time.Now().Add(14 * time.Second)
	for time.Now().Before(deadline) {
		if a.Status().Active != "" && b.Status().Active != "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("route unavailable: server=%+v client=%+v", a.Status(), b.Status())
}
func transferTCP(t *testing.T, p, count int) {
	t.Helper()
	var wg sync.WaitGroup
	errCh := make(chan error, count)
	barrier := make(chan struct{})
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-barrier
			c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", p), 5*time.Second)
			if e != nil {
				errCh <- e
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			b := bytes.Repeat([]byte{byte(i%251 + 1)}, 32768)
			for j := 0; j < 3; j++ {
				if _, e = c.Write(b); e != nil {
					errCh <- e
					return
				}
				g := make([]byte, len(b))
				if _, e = io.ReadFull(c, g); e != nil {
					errCh <- e
					return
				}
				if !bytes.Equal(b, g) {
					errCh <- io.ErrUnexpectedEOF
					return
				}
			}
		}(i)
	}
	close(barrier)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Error(e)
	}
}
func transferUDP(t *testing.T, p, count int) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, e := net.Dial("udp", addrFor("127.0.0.1", p))
			if e != nil {
				errs <- e
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(6 * time.Second))
			b := bytes.Repeat([]byte{byte(i + 1)}, 256)
			for j := 0; j < 3; j++ {
				if _, e = c.Write(b); e != nil {
					errs <- e
					return
				}
				g := make([]byte, 1024)
				n, e := c.Read(g)
				if e != nil {
					errs <- e
					return
				}
				if !bytes.Equal(b, g[:n]) {
					errs <- io.ErrUnexpectedEOF
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}
func TestTCPCarriers(t *testing.T) {
	for _, tr := range []string{"mekrov-tcp", "tcp-tls", "wss", "h2", "h3", "quic", "quic-datagram", "kcp", "kcp-lite"} {
		t.Run(tr, func(t *testing.T) {
			a, b, p := makeEngines(t, tr, "tcp", "reverse")
			n := 8
			if tr == "mekrov-tcp" {
				n = 100
			}
			transferTCP(t, p, n)
			r := a.Benchmark()
			if r.Error != "" || r.UploadMbps <= 0 || r.DownloadMbps <= 0 {
				t.Errorf("benchmark failed %+v", r)
			}
			t.Logf("%s %d TCP clients; RTT %.2f up %.1f down %.1f", tr, n, r.RTT, r.UploadMbps, r.DownloadMbps)
			_ = b
		})
	}
}
func TestUDPCarriers(t *testing.T) {
	for _, tr := range []string{"mekrov-tcp", "tcp-tls", "wss", "h2", "h3", "quic", "quic-datagram", "kcp", "kcp-lite", "dtls"} {
		t.Run(tr, func(t *testing.T) { _, _, p := makeEngines(t, tr, "udp", "reverse"); transferUDP(t, p, 8) })
	}
}
func TestDirect(t *testing.T) {
	_, _, p := makeEngines(t, "wss", "tcp", "direct")
	transferTCP(t, p, 8)
}
func TestSmartFailover(t *testing.T) {
	a, b, p := makeEngines(t, "smart", "tcp", "reverse")
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if len(a.Status().Routes) == len(a.c.Endpoints) {
			n := 0
			for _, r := range a.Status().Routes {
				if r.Online {
					n++
				}
			}
			if n == len(a.c.Endpoints) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	transferTCP(t, p, 4)
	primary := a.Status().Active
	a.mu.Lock()
	l := a.links[primary]
	a.mu.Unlock()
	if l == nil {
		t.Fatal("no active route")
	}
	for i, ep := range a.c.Endpoints {
		if ep.Transport == primary {
			a.acceptors[i].Close()
			break
		}
	}
	// A native TCP route can have four independent carriers. Failing a
	// single carrier must not force a full transport failover; fail all
	// currently authenticated carriers for this route instead.
	a.mu.Lock()
	sessions := []Session{l.s}
	if primary == "mekrov-tcp" {
		for _, lane := range a.tcpLanes {
			if lane != nil && lane != l {
				sessions = append(sessions, lane.s)
			}
		}
	}
	a.mu.Unlock()
	for _, session := range sessions {
		session.Close()
	}
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if s := a.Status().Active; s != "" && s != primary {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if a.Status().Active == primary || a.Status().Active == "" {
		t.Fatalf("failover unavailable %+v", a.Status())
	}
	transferTCP(t, p, 8)
	t.Logf("failed %s -> %s", primary, a.Status().Active)
	_ = b
}
func TestPairTamper(t *testing.T) {
	c, e := newServer("lab", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 23455, 23456, 23456)
	if e != nil {
		t.Fatal(e)
	}
	p, e := makePair(c)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = parsePair(p[:len(p)-8]); e == nil {
		t.Fatal("tampered link accepted")
	}
}
func TestWrongToken(t *testing.T) {
	p := freePort(t, false)
	c, e := newServer("lab", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", p, freePort(t, false), echoTCP(t))
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	a, e := listenTransport(c, c.Endpoints[0])
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ch := make(chan error, 1)
	go func() {
		s, e := a.Accept(ctx)
		if e != nil {
			ch <- e
			return
		}
		defer s.Close()
		ch <- authenticate(ctx, s, c.Token, true)
	}()
	pair, _ := makePair(c)
	cc, _ := parsePair(pair)
	cc.Token, _ = randomToken()
	s, e := dialTransport(ctx, cc, cc.Endpoints[0])
	if e == nil {
		defer s.Close()
		if e = authenticate(ctx, s, cc.Token, false); e == nil {
			t.Fatal("wrong token accepted")
		}
	}
	// Noise NKpsk0 rejects before a session is admitted.
	cancel()
	if e = <-ch; e == nil {
		t.Fatal("server accepted wrong token")
	}
}
func TestStalledHandshakeDoesNotBlockPeer(t *testing.T) {
	c, e := newServer("lab", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", freePort(t, false), freePort(t, false), echoTCP(t))
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	a, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { a.Close(); a.Wait() }()
	stalled, e := net.Dial("tcp", c.Endpoints[0].Address)
	if e != nil {
		t.Fatal(e)
	}
	defer stalled.Close()
	p, _ := makePair(c)
	cl, _ := parsePair(p)
	cl.ListenHost = "127.0.0.1"
	b, _ := NewEngine(cl)
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { b.Close(); b.Wait() }()
	start := time.Now()
	waitOnline(t, a, b)
	if time.Since(start) > 3*time.Second {
		t.Fatal("stalled handshake blocked valid peer")
	}
	transferTCP(t, c.ServicePort, 4)
}
func TestLocalRouteAPI(t *testing.T) {
	a, b, _ := makeEngines(t, "smart", "tcp", "reverse")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if onlineCount(a.Status()) == len(a.c.Endpoints) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Exercise the exact local API handler through net.Pipe. The sandbox
	// disallows AF_UNIX sockets; production uses a mode-0600 Unix socket.
	var route string
	for _, r := range a.Status().Routes {
		if r.Online && r.Transport != a.Status().Active {
			route = r.Transport
			break
		}
	}
	if route == "" {
		t.Fatal("no standby")
	}
	call := func(cmd string) Stats {
		c, peer := net.Pipe()
		defer c.Close()
		go func() { defer peer.Close(); a.handleAPI(peer) }()
		if _, e := c.Write([]byte(cmd + "\n")); e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(c)
		if e != nil {
			t.Fatal(e)
		}
		var s Stats
		if e = json.Unmarshal(body, &s); e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := call(`{"action":"route","route":"` + route + `"}`)
	if s.Active != route || s.Forced != route {
		t.Fatalf("manual route not selected %+v", s)
	}
	s = call(`{"action":"route","route":""}`)
	if s.Forced != "" {
		t.Fatal("auto policy did not reset")
	}
	_ = b
}

func onlineCount(s Stats) int {
	n := 0
	for _, r := range s.Routes {
		if r.Online {
			n++
		}
	}
	return n
}
