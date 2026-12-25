package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type tapConn struct {
	net.Conn
	mu   sync.Mutex
	data bytes.Buffer
}

func (t *tapConn) Write(p []byte) (int, error) {
	t.mu.Lock()
	t.data.Write(p)
	t.mu.Unlock()
	return t.Conn.Write(p)
}
func TestMekrovTCPv2Encrypted(t *testing.T) {
	c, e := newServer("lab", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2053, 2053)
	if e != nil {
		t.Fatal(e)
	}
	l, _ := makePair(c)
	client, _ := parsePair(l)
	if client.NoisePrivate != "" || client.NoisePublic != c.NoisePublic {
		t.Fatal("key disclosure or mismatch")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tapped := &tapConn{Conn: b}
	type result struct {
		conn net.Conn
		err  error
	}
	ready := make(chan result, 1)
	go func() { r, err := noiseHandshake(a, c, true); ready <- result{r, err} }()
	cl, e := noiseHandshake(tapped, client, false)
	if e != nil {
		t.Fatal(e)
	}
	defer cl.Close()
	sr := <-ready
	if sr.err != nil {
		t.Fatal(sr.err)
	}
	defer sr.conn.Close()
	m := []byte("MEKROV test plaintext must not be visible on wire")
	done := make(chan error, 1)
	go func() { _, e := cl.Write(m); done <- e }()
	sr.conn.SetDeadline(time.Now().Add(3 * time.Second))
	g := make([]byte, len(m))
	if _, e = io.ReadFull(sr.conn, g); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(m, g) {
		t.Fatal("corrupt payload")
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	tapped.mu.Lock()
	contains := bytes.Contains(tapped.data.Bytes(), m)
	tapped.mu.Unlock()
	if contains {
		t.Fatal("plaintext leaked")
	}
}

func TestNoiseOptionValidation(t *testing.T) {
	s, e := newServer("suite", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2053, 2053)
	if e != nil {
		t.Fatal(e)
	}
	if e = configureNoise(&s, "aes-256-gcm", false); e != nil {
		t.Fatal(e)
	}
	l, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(l)
	if e != nil {
		t.Fatal(e)
	}
	if c.NoiseCipher != "aes-256-gcm" || c.NoisePrivate != "" || c.KeyPEM != "" || c.NoisePublic != s.NoisePublic {
		t.Fatal("pair fields incorrect or private key disclosed")
	}
	c.NoiseCipher = "not-a-suite"
	if c.Validate() == nil {
		t.Fatal("unknown cipher accepted")
	}
	c.NoiseCipher = "aes-256-gcm"
	c.NoisePublic = ""
	if c.Validate() == nil {
		t.Fatal("selected cipher without key accepted")
	}
	if configureNoise(&s, "", true) == nil {
		t.Fatal("web layer accepted on raw-only endpoint")
	}
	if s.NoiseCipher != "aes-256-gcm" {
		t.Fatal("failed selection mutated config")
	}
	if configureNoise(&s, "chacha20-poly1305", false) != nil || s.NoiseCipher != "" {
		t.Fatal("default wire format not preserved")
	}
}

func TestNoiseSuiteMismatchFailsClosed(t *testing.T) {
	s, e := newServer("suite", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2053, 2053)
	if e != nil {
		t.Fatal(e)
	}
	l, _ := makePair(s)
	c, e := parsePair(l)
	if e != nil {
		t.Fatal(e)
	}
	if e = configureNoise(&s, "aes-256-gcm", false); e != nil {
		t.Fatal(e)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	server := make(chan error, 1)
	go func() {
		_, e := noiseHandshake(a, s, true)
		a.Close()
		server <- e
	}()
	if _, e = noiseHandshake(b, c, false); e == nil {
		t.Fatal("client accepted different cipher")
	}
	if e = <-server; e == nil {
		t.Fatal("server accepted different cipher")
	}
}

func TestNoiseLayeredCarrierTCP(t *testing.T) {
	for _, tr := range []string{"mekrov-tcp", "wss", "h2", "h3"} {
		t.Run(tr, func(t *testing.T) {
			control := freePort(t, isUDPTransport(tr))
			published := freePort(t, false)
			target := echoTCP(t)
			s, e := newServer("suite", "127.0.0.1", "reverse", "tcp", "balanced", tr, control, published, target)
			if e != nil {
				t.Fatal(e)
			}
			s.ListenHost = "127.0.0.1"
			s.TLSHybridOnly = tr != "mekrov-tcp"
			if e = configureNoise(&s, "aes-256-gcm", tr != "mekrov-tcp"); e != nil {
				t.Fatal(e)
			}
			l, e := makePair(s)
			if e != nil {
				t.Fatal(e)
			}
			c, e := parsePair(l)
			if e != nil {
				t.Fatal(e)
			}
			c.ListenHost = "127.0.0.1"
			if c.NoiseCipher != s.NoiseCipher || c.NoiseOverWeb != s.NoiseOverWeb || c.TLSHybridOnly != s.TLSHybridOnly || c.NoisePublic != s.NoisePublic || c.NoisePrivate != "" {
				t.Fatal("pair options mismatch")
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
					t.Error("engines did not close")
				}
			})
			if e = a.Start(); e != nil {
				t.Fatal(e)
			}
			if e = b.Start(); e != nil {
				t.Fatal(e)
			}
			waitOnline(t, a, b)
			n := 8
			if tr == "mekrov-tcp" {
				n = 100
			}
			transferTCP(t, published, n)
			r := a.Benchmark()
			if r.Error != "" || r.UploadMbps <= 0 || r.DownloadMbps <= 0 {
				t.Errorf("benchmark failed %+v", r)
			}
		})
	}
}

func TestTLSRequiredHybridNegotiation(t *testing.T) {
	s, e := newServer("hybrid", "127.0.0.1", "reverse", "tcp", "balanced", "wss", 8443, 2053, 2053)
	if e != nil {
		t.Fatal(e)
	}
	s.TLSHybridOnly = true
	l, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(l)
	if e != nil || !c.TLSHybridOnly {
		t.Fatalf("hybrid option not paired: %v", e)
	}
	for _, classicalOnly := range []bool{false, true} {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(4 * time.Second))
		b.SetDeadline(time.Now().Add(4 * time.Second))
		st, e := tlsConfig(s, true)
		if e != nil {
			t.Fatal(e)
		}
		ct, e := tlsConfig(c, false)
		if e != nil {
			t.Fatal(e)
		}
		if classicalOnly {
			ct.CurvePreferences = []tls.CurveID{tls.X25519}
		}
		server, client := tls.Server(a, st), tls.Client(b, ct)
		ch := make(chan error, 1)
		go func() { ch <- server.Handshake() }()
		cerr := client.Handshake()
		serr := <-ch
		if classicalOnly {
			if cerr == nil || serr == nil {
				t.Errorf("classical-only fallback accepted: client=%v server=%v", cerr, serr)
			}
		} else if cerr != nil || serr != nil {
			t.Errorf("hybrid TLS failed: client=%v server=%v", cerr, serr)
		} else if client.ConnectionState().CurveID != tls.X25519MLKEM768 || server.ConnectionState().CurveID != tls.X25519MLKEM768 {
			t.Error("TLS negotiated unexpected key exchange")
		}
		a.Close()
		b.Close()
	}
	raw, e := newServer("raw", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2053, 2053)
	if e != nil {
		t.Fatal(e)
	}
	raw.TLSHybridOnly = true
	if raw.Validate() == nil {
		t.Error("TLS hybrid option accepted for raw Noise only")
	}
}
