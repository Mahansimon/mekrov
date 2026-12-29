package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuditCertificateLeafAndRenewal(t *testing.T) {
	cert, key, err := certFor("127.0.0.1")
	if err != nil || key == "" {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(cert))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if c.IsCA || c.KeyUsage&x509.KeyUsageCertSign != 0 || c.NotAfter.Before(time.Now().AddDate(4, 0, 0)) {
		t.Fatal("certificate is not a long-lived leaf")
	}
	if certificateWarning(cert, time.Now()) != "" || certificateWarning(cert, c.NotAfter.Add(-24*time.Hour)) == "" || certificateWarning(cert, c.NotAfter.Add(time.Second)) == "" {
		t.Fatal("expiry warning incorrect")
	}
	if certificateWarning(cert, c.NotBefore.Add(-time.Second)) == "" {
		t.Fatal("clock warning missing")
	}
}

func TestAuditInvalidSecretsAtUse(t *testing.T) {
	for _, bad := range []string{"", "!", "YQ"} {
		if _, err := pairingSecret(bad); err == nil {
			t.Fatal("bad token accepted")
		}
		if authMAC(bad, []byte("nonce")) != nil || laneMAC(bad, []byte("hello"), []byte("nonce")) != nil {
			t.Fatal("invalid secret produced a MAC")
		}
		if _, err := dtlsConfig(Config{Token: bad}); err == nil {
			t.Fatal("DTLS accepted bad token")
		}
		if _, err := authenticateLane(context.Background(), nil, bad, false, false, laneIdentity{}); err == nil {
			t.Fatal("invalid token reached transport")
		}
	}
}
func TestAuditDTLSDropCounter(t *testing.T) {
	var count atomic.Uint64
	d := &dtlsSession{}
	d.recordDrop()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				d.recordDrop()
			}
		}()
	}
	d.attachDrops(&count)
	wg.Wait()
	d.attachDrops(&count)
	if count.Load() != 8001 {
		t.Fatalf("drop count %d", count.Load())
	}
}
func TestAuditDTLSIdentity(t *testing.T) {
	server, err := newServer("dtls-auth", "127.0.0.1", "reverse", "udp", "balanced", "dtls", freePort(t, true), freePort(t, true), freePort(t, true))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := makePair(server)
	if err != nil {
		t.Fatal(err)
	}
	client, err := parsePair(pair)
	if err != nil || !client.DTLSMutualAuth {
		t.Fatal("mutual mode not paired", err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*Config, *Config)
		valid  bool
	}{
		{"legitimate", func(*Config, *Config) {}, true},
		{"shared-token-impostor", func(s, c *Config) { s.CertPEM, s.KeyPEM, _ = certFor(s.Host) }, false},
		{"wrong-client-secret", func(s, c *Config) { c.Token, _ = randomToken() }, false},
		{"legacy-compatible", func(s, c *Config) { s.DTLSMutualAuth = false; c.DTLSMutualAuth = false }, true},
		{"no-downgrade", func(s, c *Config) { s.DTLSMutualAuth = false }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, c := server, client
			test.mutate(&s, &c)
			s.ListenHost = "127.0.0.1"
			s.Endpoints = []Endpoint{{Transport: "dtls", Address: fmt.Sprintf("127.0.0.1:%d", freePort(t, true))}}
			c.Endpoints = s.Endpoints
			a, err := listenDTLS(s, s.Endpoints[0])
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			peer, err := dialDTLS(ctx, c, c.Endpoints[0])
			if err != nil {
				if test.valid {
					t.Fatal(err)
				}
				return
			}
			defer peer.Close()
			accepted, err := a.Accept(ctx)
			if err != nil {
				if test.valid {
					t.Fatal(err)
				}
				return
			}
			defer accepted.Close()
			if !test.valid {
				t.Fatal("unexpected authenticated DTLS session")
			}
			if err := peer.SendDatagram([]byte("test")); err != nil {
				t.Fatal(err)
			}
			got, err := accepted.RecvDatagram(ctx)
			if err != nil || string(got) != "test" {
				t.Fatal("DTLS payload", err)
			}
		})
	}
}
func TestAuditSignedRelease(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("installer payload")
	rel, sums := releaseFixture("0.2.12", payload)
	sig := ed25519.Sign(priv, sums)
	asset := updateAsset{Name: "SHA256SUMS.ed25519", URL: updateReleaseURL + rel.Tag + "/SHA256SUMS.ed25519", State: "uploaded", Size: int64(len(sig)), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(sig))}
	rel.Assets[2] = asset
	for _, test := range []struct {
		name    string
		forged  bool
		missing bool
		trusted bool
		pass    bool
	}{
		{"valid", false, false, true, true}, {"changed-manifest-and-payload", true, false, true, false}, {"missing-signature", false, true, true, false}, {"wrong-key", false, false, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := rel
			r.Assets = append([]updateAsset{}, rel.Assets...)
			p, m := payload, sums
			key := pub
			if !test.trusted {
				key, _, _ = ed25519.GenerateKey(rand.Reader)
			}
			if test.forged {
				p = []byte("forged payload")
				rr, mm := releaseFixture("0.2.12", p)
				m = mm
				r.Assets[0] = rr.Assets[0]
				r.Assets[1] = rr.Assets[1]
			}
			if test.missing {
				r.Assets = r.Assets[:2]
			}
			mock := updaterMock(r, m, p)
			hc := &http.Client{Transport: updaterTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() == asset.URL {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(sig))), ContentLength: int64(len(sig)), Header: http.Header{}}, nil
				}
				return mock.Transport.RoundTrip(req)
			})}
			s, err := selectStableUpdate(r, "0.2.11")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "installer.sh")
			err = fetchStableBundle(context.Background(), hc, s, path, key)
			if (err == nil) != test.pass {
				t.Fatalf("unexpected verification result %v", err)
			}
			if !test.pass {
				if _, err = os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("untrusted executable left on disk")
				}
			}
		})
	}
}
func BenchmarkAuditPaddingRandom(b *testing.B) {
	p := make([]byte, 1023)
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = rand.Read(p)
	}
}

var benchmarkPaddingBuffer = make([]byte, 1023)

func BenchmarkAuditPaddingZero(b *testing.B) {
	p := benchmarkPaddingBuffer
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		clear(p)
		if i%1024 == 0 {
			p[0] = byte(i)
		}
	}
}

func TestAuditActualDTLSQueueOverflow(t *testing.T) {
	s, err := newServer("dtls-overflow", "127.0.0.1", "reverse", "udp", "balanced", "dtls", freePort(t, true), freePort(t, true), freePort(t, true))
	if err != nil {
		t.Fatal(err)
	}
	s.ListenHost = "127.0.0.1"
	p, _ := makePair(s)
	c, err := parsePair(p)
	if err != nil {
		t.Fatal(err)
	}
	a, err := listenDTLS(s, s.Endpoints[0])
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	peer, err := dialDTLS(ctx, c, c.Endpoints[0])
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	accepted, err := a.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	var drops atomic.Uint64
	accepted.(*dtlsSession).attachDrops(&drops)
	for i := 0; i < 2000 && drops.Load() == 0; i++ {
		if err := peer.SendDatagram([]byte("overflow")); err != nil {
			t.Fatal(err)
		}
		if i%64 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	for drops.Load() == 0 && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if drops.Load() == 0 {
		t.Fatal("actual DTLS queue overflow was not counted")
	}
}
func TestAuditBenchmarkCooldown(t *testing.T) {
	e := &Engine{started: time.Now()}
	if !e.admitBenchmark() || e.admitBenchmark() {
		t.Fatal("benchmark cooldown not enforced")
	}
	e.benchNext.Store(0)
	if !e.admitBenchmark() {
		t.Fatal("benchmark did not recover")
	}
}
func TestAuditKCPGamingProfile(t *testing.T) {
	for _, tr := range []string{"kcp", "kcp-lite"} {
		t.Run(tr, func(t *testing.T) {
			s, err := newServer("gaming", "127.0.0.1", "reverse", "tcp", "gaming", tr, freePort(t, true), freePort(t, false), echoTCP(t))
			if err != nil {
				t.Fatal(err)
			}
			s.ListenHost = "127.0.0.1"
			p, _ := makePair(s)
			c, err := parsePair(p)
			if err != nil {
				t.Fatal(err)
			}
			c.ListenHost = "127.0.0.1"
			a, err := NewEngine(s)
			if err != nil {
				t.Fatal(err)
			}
			b, err := NewEngine(c)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
			if err = a.Start(); err != nil {
				t.Fatal(err)
			}
			if err = b.Start(); err != nil {
				t.Fatal(err)
			}
			waitOnline(t, a, b)
			transferTCP(t, s.ServicePort, 8)
		})
	}
}
func TestAuditPairFingerprint(t *testing.T) {
	if pairingFingerprint("mekrov://pair/abcd.efgh") != pairingFingerprint(" mekrov://pair/abcd.\ne f g h ") {
		t.Fatal("fingerprint changed on line wrapping")
	}
	if pairingFingerprint("original") == pairingFingerprint("altered") {
		t.Fatal("fingerprint collision")
	}
}

func TestAuditSigningTrustFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "update-public-key")
	owner := uint32(os.Getuid())
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readUpdateSigningKey(path, owner); err == nil {
		t.Fatal("missing trust key accepted")
	}
	if err = os.WriteFile(path, []byte(fmt.Sprintf("%x\n", pub)), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readUpdateSigningKey(path, owner)
	if err != nil || !got.Equal(pub) {
		t.Fatal("valid trust key rejected", err)
	}
	if err = os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := readUpdateSigningKey(path, owner); err == nil {
		t.Fatal("world-writable trust key accepted")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "symlink")
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readUpdateSigningKey(link, owner); err == nil {
		t.Fatal("symlink trust key accepted")
	}
}
