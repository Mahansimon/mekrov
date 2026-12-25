// Explicit, isolated two-host verification. Run on the user's own VPS pair.
// Every test service has a random name, never enabled at boot; published
// test echo ports bind to localhost. Only authenticated carrier ports listen
// externally. No existing service or firewall rule is changed.
package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type realPlan struct {
	V     int      `json:"v"`
	ID    string   `json:"id"`
	Host  string   `json:"host"`
	Base  int      `json:"base"`
	Token string   `json:"token"`
	Cert  string   `json:"cert"`
	Noise string   `json:"noise"`
	Cases []string `json:"cases"`
}

var realCases = []string{"tcp", "udp", "tun-tcp", "tun-udp", "frp-tcp", "frp-udp", "frp-native-tcp", "frp-native-udp", "frp-kcp-tcp", "frp-kcp-udp", "crypto-tcp", "privileged"}

func realCaseOK(s string) bool {
	for _, v := range realCases {
		if v == s {
			return true
		}
	}
	return false
}
func realPlanValid(p realPlan) error {
	if p.V != 1 || !safeName.MatchString(p.ID) || !strings.HasPrefix(p.ID, "mkvcheck-") || len(p.ID) > 22 || !validHost(p.Host) || p.Base < 1024 || p.Base > 65400 || len(p.Cases) > len(realCases) {
		return errors.New("invalid test plan")
	}
	if len(p.Cert) > 16000 {
		return errors.New("oversize test certificate")
	}
	b, e := base64.RawURLEncoding.DecodeString(p.Token)
	if e != nil || len(b) != 32 {
		return errors.New("invalid test token")
	}
	b, e = base64.RawURLEncoding.DecodeString(p.Noise)
	if e != nil || len(b) != 32 {
		return errors.New("invalid test public key")
	}
	seen := map[string]bool{}
	for _, s := range p.Cases {
		if !realCaseOK(s) || seen[s] {
			return errors.New("invalid test case")
		}
		seen[s] = true
	}
	return nil
}
func encodeRealPlan(p realPlan) (string, error) {
	if e := realPlanValid(p); e != nil {
		return "", e
	}
	b, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(b)
	w.Close()
	h := sha256.Sum256(z.Bytes())
	return "mekrov://test/" + hex.EncodeToString(h[:8]) + "." + base64.RawURLEncoding.EncodeToString(z.Bytes()), nil
}
func decodeRealPlan(s string) (realPlan, error) {
	var p realPlan
	s = strings.Join(strings.Fields(s), "")
	if !strings.HasPrefix(s, "mekrov://test/") || len(s) > 8000 {
		return p, errors.New("invalid test link")
	}
	a := strings.SplitN(strings.TrimPrefix(s, "mekrov://test/"), ".", 2)
	if len(a) != 2 {
		return p, errors.New("incomplete test link")
	}
	b, e := base64.RawURLEncoding.DecodeString(a[1])
	if e != nil {
		return p, e
	}
	h := sha256.Sum256(b)
	if a[0] != hex.EncodeToString(h[:8]) {
		return p, errors.New("test link checksum mismatch")
	}
	r, e := zlib.NewReader(bytes.NewReader(b))
	if e != nil {
		return p, e
	}
	defer r.Close()
	raw, e := io.ReadAll(io.LimitReader(r, 32001))
	if e != nil || len(raw) > 32000 {
		return p, errors.New("oversize test link")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil {
		return p, e
	}
	return p, realPlanValid(p)
}
func caseOffset(kind string) int {
	switch kind {
	case "tcp":
		return 0
	case "udp":
		return 20
	case "tun-tcp":
		return 40
	case "tun-udp":
		return 45
	case "frp-tcp":
		return 55
	case "frp-udp":
		return 65
	case "privileged":
		return 75
	case "frp-native-tcp":
		return 85
	case "frp-native-udp":
		return 90
	case "crypto-tcp":
		return 100
	case "frp-kcp-tcp":
		return 118
	case "frp-kcp-udp":
		return 123
	}
	return 0
}
func casePorts(p realPlan, kind string) (ctrl, pub, target int) {
	off := caseOffset(kind)
	ctrl = p.Base + off
	if kind == "privileged" {
		return 330, ctrl + 1, ctrl + 2
	}
	if kind == "tcp" || kind == "udp" || kind == "crypto-tcp" {
		return ctrl, ctrl + 12, ctrl + 13
	}
	return ctrl, ctrl + 1, ctrl + 2
}
func realCaseConfig(p realPlan, kind, role, key, noisePrivate string) (Config, error) {
	ctrl, pub, target := casePorts(p, kind)
	mode := kind
	if kind == "privileged" || kind == "crypto-tcp" {
		mode = "tcp"
	}
	if strings.HasPrefix(kind, "tun-") {
		mode = "tun"
	}
	bind := "0.0.0.0"
	if a := net.ParseIP(p.Host); a != nil && a.To4() == nil {
		bind = "::"
	}
	transports := []string{"mekrov-tcp", "tcp-tls", "wss", "h2", "h3", "quic", "quic-datagram", "kcp", "kcp-lite"}
	if kind == "udp" {
		transports = append(transports, "dtls")
	}
	if kind == "crypto-tcp" {
		transports = []string{"mekrov-tcp", "wss", "h2", "h3"}
	}
	if mode == "tun" || kind == "privileged" {
		transports = []string{"mekrov-tcp"}
	}
	tcp, udp := ctrl, ctrl
	var eps []Endpoint
	for _, t := range transports {
		port := tcp
		if isUDPTransport(t) {
			port = udp
			udp++
		} else {
			tcp++
		}
		eps = append(eps, Endpoint{t, addrFor(p.Host, port)})
	}
	c := Config{Name: p.ID + "-" + kind, Role: role, Direction: "reverse", Mode: mode, Profile: "balanced", Host: p.Host, Endpoints: eps, ListenHost: bind, PublishHost: "127.0.0.1", ServicePort: pub, TargetHost: "127.0.0.1", TargetPort: target, Token: p.Token, CertPEM: p.Cert, KeyPEM: key, NoisePublic: p.Noise, NoisePrivate: noisePrivate, MaxStreams: defaultMaxStreams, PrivacyPadding: true}
	if kind == "crypto-tcp" {
		c.NoiseCipher = "aes-256-gcm"
		c.NoiseOverWeb = true
		c.TLSHybridOnly = true
	}
	if mode == "tun" {
		prepareTunForward(&c, strings.TrimPrefix(kind, "tun-"), pub, target)
	}
	if role == "client" {
		c.KeyPEM = ""
		c.NoisePrivate = ""
	}
	return c, c.Validate()
}
func realFRPConfig(p realPlan, kind, role, key string) FRPConfig {
	ctrl, pub, target := casePorts(p, kind)
	if role == "client" {
		key = ""
	}
	carrier := "quic"
	if strings.HasPrefix(kind, "frp-native-") {
		carrier = "tcp"
	} else if strings.HasPrefix(kind, "frp-kcp-") {
		carrier = "kcp"
	}
	return FRPConfig{Name: p.ID + "-" + kind, Role: role, Host: p.Host, Control: ctrl, Published: pub, Target: target, Protocol: testCaseProtocol(kind), Carrier: carrier, Token: p.Token, CertPEM: p.Cert, KeyPEM: key, PublishHost: "127.0.0.1"}
}
func removeRealCase(p realPlan, kind string) {
	n := p.ID + "-" + kind
	if !safeName.MatchString(n) || !strings.HasPrefix(n, "mkvcheck-") {
		return
	}
	if strings.HasPrefix(kind, "frp-") {
		sys("disable", "--now", frpUnit(n))
		os.Remove(filepath.Join(unitRoot, frpUnit(n)))
		os.RemoveAll(filepath.Join(frpRoot, n))
	} else {
		sys("disable", "--now", unit(n))
		os.Remove(filepath.Join(unitRoot, unit(n)))
		os.RemoveAll(filepath.Join(configRoot, n))
	}
	sys("daemon-reload")
}
func installRealCase(p realPlan, kind, role, key, noisePrivate string) error {
	if strings.HasPrefix(kind, "frp-") {
		return installFRP(realFRPConfig(p, kind, role, key), true)
	}
	c, e := realCaseConfig(p, kind, role, key, noisePrivate)
	if e != nil {
		return e
	}
	return install(c, true)
}
func echoTestOnce(proto string, port int) error {
	c, e := net.DialTimeout(proto, addrFor("127.0.0.1", port), 4*time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 128)
	if _, e = io.ReadFull(rand.Reader, b); e != nil {
		return e
	}
	if _, e = c.Write(b); e != nil {
		return e
	}
	g := make([]byte, len(b))
	if _, e = io.ReadFull(c, g); e != nil {
		return e
	}
	if !bytes.Equal(b, g) {
		return errors.New("payload mismatch")
	}
	return nil
}
func echoTest100(port int) (int, uint64) {
	var good atomic.Int64
	var size atomic.Uint64
	var wg sync.WaitGroup
	until := time.Now().Add(62 * time.Second)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", port), 5*time.Second)
			if e != nil {
				return
			}
			defer c.Close()
			start := time.Now()
			data := make([]byte, 1024)
			io.ReadFull(rand.Reader, data)
			got := make([]byte, len(data))
			for time.Now().Before(until) {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, e = c.Write(data); e != nil {
					return
				}
				if _, e = io.ReadFull(c, got); e != nil || !bytes.Equal(data, got) {
					return
				}
				size.Add(uint64(len(data)))
				time.Sleep(100 * time.Millisecond)
			}
			if time.Since(start) >= 60*time.Second {
				good.Add(1)
			}
		}()
	}
	wg.Wait()
	return int(good.Load()), size.Load()
}
func testCaseProtocol(kind string) string {
	if strings.HasSuffix(kind, "udp") {
		return "udp"
	}
	return "tcp"
}
func realTestPorts(p realPlan) {
	text("  Carriers only need these inbound control ports:", "gold")
	for _, kind := range p.Cases {
		ctrl, _, _ := casePorts(p, kind)
		if strings.HasPrefix(kind, "frp") {
			fmt.Printf("  %s: %d/tcp and %d/udp\n", kind, ctrl, ctrl)
			continue
		}
		c, e := realCaseConfig(p, kind, "client", "", "")
		if e != nil {
			continue
		}
		fmt.Printf("  %s:", kind)
		for _, ep := range c.Endpoints {
			_, port, _ := net.SplitHostPort(ep.Address)
			proto := "tcp"
			if isUDPTransport(ep.Transport) {
				proto = "udp"
			}
			fmt.Printf(" %s/%s", port, proto)
		}
		fmt.Println()
	}
	text("  Privileged-port case also checks the reported port 330 (only if free).", "dim")
	text("  Published echo ports are localhost-only; no firewall reset.", "dim")
}
func runRealTestServer() error {
	if e := ensureRoot(); e != nil {
		return e
	}
	title("REAL VPS TEST", "Isolated server · Iran")
	host := autoHost()
	var e error
	if host == "" {
		host, e = prompt("Public IP of this server", "")
		if e != nil {
			return e
		}
	}
	base, e := portAsk("Free test port range start", 28000)
	if e != nil {
		return e
	}
	if base < 1024 || base > 65400 {
		return errors.New("choose test range start 1024–65400")
	}
	r := make([]byte, 4)
	if _, e = io.ReadFull(rand.Reader, r); e != nil {
		return e
	}
	id := "mkvcheck-" + hex.EncodeToString(r)
	master, e := newServer(id, host, "reverse", "tcp", "balanced", "mekrov-tcp", base, base+12, base+13)
	if e != nil {
		return e
	}
	p := realPlan{1, id, host, base, master.Token, master.CertPEM, master.NoisePublic, append([]string(nil), realCases...)}
	realTestPorts(p)
	if !confirm("Run isolated verification; no existing services changed") {
		return nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	var started []string
	defer func() {
		for _, kind := range started {
			removeRealCase(p, kind)
		}
		text("Temporary test instances removed.", "green")
	}()
	var failures []string
	for _, kind := range p.Cases {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Printf("Starting actual systemd instance: %s\n", kind)
		if e = installRealCase(p, kind, "server", master.KeyPEM, master.NoisePrivate); e != nil {
			fmt.Printf("FAIL %s: %s\n", kind, e)
			failures = append(failures, kind+" startup")
			continue
		}
		started = append(started, kind)
		fmt.Printf("PASS %s: real service started\n", kind)
	}
	p.Cases = started
	if len(started) == 0 {
		return errors.New("no test service started; startup evidence above")
	}
	code, e := encodeRealPlan(p)
	if e != nil {
		return e
	}
	fmt.Println("\nCopy this private link ONE time into the foreign test client.\n" + code)
	text("  Waiting up to 5 minutes for paired foreign test services.", "gold")
	deadline := time.Now().Add(5 * time.Minute)
	seenPeer := time.Time{}
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		online := 0
		core := 0
		for _, kind := range started {
			if strings.HasPrefix(kind, "frp-") {
				continue
			}
			core++
			s, e := status(p.ID + "-" + kind)
			if e == nil && s.Active != "" {
				online++
			}
		}
		if online > 0 && seenPeer.IsZero() {
			seenPeer = time.Now()
		}
		if core > 0 && online == core {
			time.Sleep(5 * time.Second)
			break
		}
		if !seenPeer.IsZero() && time.Since(seenPeer) > 45*time.Second {
			break
		}
		if core == 0 {
			time.Sleep(20 * time.Second)
			break
		}
		time.Sleep(2 * time.Second)
	}
	heading("REAL WAN RESULTS")
	for _, kind := range started {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, pub, _ := casePorts(p, kind)
		protocol := testCaseProtocol(kind)
		name := p.ID + "-" + kind
		if kind == "tcp" || kind == "udp" || kind == "crypto-tcp" {
			s, e := status(name)
			if e != nil {
				fmt.Printf("FAIL %s status: %v\n", kind, e)
				failures = append(failures, kind+" status")
				continue
			}
			for _, route := range s.Routes {
				if !route.Online {
					fmt.Printf("FAIL %s / %s: peer unavailable (%s)\n", kind, transLabel(route.Transport), route.Error)
					failures = append(failures, kind+" "+route.Transport)
					continue
				}
				selected, e := setRoute(name, route.Transport)
				if e != nil || selected.Active != route.Transport {
					fmt.Printf("FAIL %s / %s: route selection\n", kind, route.Transport)
					failures = append(failures, kind+" "+route.Transport)
					continue
				}
				e = echoTestOnce(protocol, pub)
				after, _ := status(name)
				if e != nil || after.Active != route.Transport {
					fmt.Printf("FAIL %s / %s: %v\n", kind, route.Transport, e)
					failures = append(failures, kind+" "+route.Transport)
				} else {
					fmt.Printf("PASS %s / %s: real peer data, RTT %.1f ms\n", kind, transLabel(route.Transport), route.RTT)
				}
			}
			if kind == "tcp" {
				selected, e := setRoute(name, "mekrov-tcp")
				if e == nil && selected.Active == "mekrov-tcp" {
					count, n := echoTest100(pub)
					after, _ := status(name)
					fmt.Printf("Mekrov TCP WAN 60s soak: %d/100 connections, %d bytes each way\n", count, n)
					if count != 100 || after.Active != "mekrov-tcp" {
						failures = append(failures, "Mekrov TCP WAN soak")
					}
				} else {
					failures = append(failures, "Mekrov TCP WAN soak unavailable")
				}
			}
		} else {
			if strings.HasPrefix(kind, "tun-") {
				c, err := loadConfig(filepath.Join(configRoot, name, "config.json"))
				if err != nil {
					fmt.Printf("FAIL %s overlay config: %v\n", kind, err)
					failures = append(failures, kind+" overlay config")
				} else {
					for _, target := range [][2]string{{c.Overlay4, c.Peer4}, {c.Overlay6, c.Peer6}} {
						src, dst := parsedAddr(target[0]), parsedAddr(target[1])
						if _, err := runCmd("ping", "-n", "-c", "3", "-W", "2", "-I", src.String(), dst.String()); err != nil {
							fmt.Printf("FAIL %s ping %s -> %s: %v\n", kind, src, dst, err)
							failures = append(failures, kind+" private IP ping "+dst.String())
						} else {
							fmt.Printf("PASS %s private IP ping %s -> %s\n", kind, src, dst)
						}
					}
				}
			}
			if e = echoTestOnce(protocol, pub); e != nil {
				fmt.Printf("FAIL %s port forwarding: %v\n", kind, e)
				failures = append(failures, kind+" forwarding")
			} else {
				fmt.Printf("PASS %s actual port forwarding\n", kind)
			}
		}
	}
	heading("RESULT")
	if len(failures) == 0 {
		text("ALL REAL-HOST CASES PASSED", "green")
	} else {
		for _, f := range failures {
			text("  FAIL / NOT VERIFIED: "+f, "red")
		}
	}
	text("Send this result section to the assistant. Foreign client can exit now.", "dim")
	return nil
}

type testEcho struct {
	ln     net.Listener
	udp    *net.UDPConn
	mu     sync.Mutex
	active map[net.Conn]struct{}
}

func newTestEcho(proto string, port int) (*testEcho, error) {
	t := &testEcho{active: map[net.Conn]struct{}{}}
	if proto == "tcp" {
		ln, e := net.Listen("tcp", addrFor("127.0.0.1", port))
		if e != nil {
			return nil, e
		}
		t.ln = ln
		go func() {
			for {
				c, e := ln.Accept()
				if e != nil {
					return
				}
				t.mu.Lock()
				t.active[c] = struct{}{}
				t.mu.Unlock()
				go func() { defer c.Close(); io.Copy(c, c); t.mu.Lock(); delete(t.active, c); t.mu.Unlock() }()
			}
		}()
	} else {
		u, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if e != nil {
			return nil, e
		}
		t.udp = u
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
	}
	return t, nil
}
func (t *testEcho) Close() {
	if t.ln != nil {
		t.ln.Close()
	}
	if t.udp != nil {
		t.udp.Close()
	}
	t.mu.Lock()
	for c := range t.active {
		c.Close()
	}
	t.mu.Unlock()
}
func runRealTestClient() error {
	if e := ensureRoot(); e != nil {
		return e
	}
	title("REAL VPS TEST", "Foreign client · one private test link")
	link, e := readPairLink("Paste Iranian test link")
	if e != nil {
		return e
	}
	p, e := decodeRealPlan(link)
	if e != nil {
		return e
	}
	fmt.Printf("Server %s · %d isolated test cases\n", p.Host, len(p.Cases))
	if !confirm("Run temporary verification client") {
		return nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	var started []string
	var echoes []*testEcho
	defer func() {
		for _, kind := range started {
			removeRealCase(p, kind)
		}
		for _, e := range echoes {
			e.Close()
		}
		text("Temporary test instances removed.", "green")
	}()
	for _, kind := range p.Cases {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, _, target := casePorts(p, kind)
		echo, e := newTestEcho(testCaseProtocol(kind), target)
		if e != nil {
			fmt.Printf("FAIL backend %s: %v\n", kind, e)
			continue
		}
		echoes = append(echoes, echo)
		if e = installRealCase(p, kind, "client", "", ""); e != nil {
			fmt.Printf("FAIL %s: %v\n", kind, e)
			continue
		}
		started = append(started, kind)
		fmt.Printf("PASS %s: actual host service started\n", kind)
	}
	text("Leave this screen running until Iran finishes. Press Enter to clean up.", "gold")
	ready := make(chan struct{})
	go func() { reader.ReadString('\n'); close(ready) }()
	select {
	case <-ready:
	case <-ctx.Done():
	case <-time.After(12 * time.Minute):
	}
	return nil
}
