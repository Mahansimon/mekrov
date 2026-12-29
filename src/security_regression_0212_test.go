package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSecurityDTLSModeEditExplicitMigration(t *testing.T) {
	s, err := newServer("dtls-mode", "127.0.0.1", "reverse", "udp", "balanced", "dtls", 8443, 2443, 3000)
	if err != nil || !s.DTLSMutualAuth {
		t.Fatal("new DTLS must default to mutual auth", err)
	}
	for _, tt := range []struct {
		name, input        string
		before, want, fail bool
	}{
		{"legacy-default", "\n", false, false, false},
		{"mutual-default", "\n", true, true, false},
		{"decline-upgrade", "yes\n\n", false, false, true},
		{"explicit-upgrade", "yes\ny\n", false, true, false},
		{"decline-downgrade", "no\n\n", true, true, true},
		{"explicit-downgrade", "no\ny\n", true, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := s
			c.DTLSMutualAuth = tt.before
			var e error
			uiInput(t, tt.input, func() { e = editWireAdvanced(&c) })
			if (e != nil) != tt.fail || c.DTLSMutualAuth != tt.want {
				t.Fatalf("unexpected result %v mutual=%t", e, c.DTLSMutualAuth)
			}
		})
	}
}

func TestSecurityFRPImportedBackendRequiresConsent(t *testing.T) {
	s, err := newFRP("frp-client", "127.0.0.1", "tcp", "tcp", 8443, 2443, 3000)
	if err != nil {
		t.Fatal(err)
	}
	s.TargetHost = "192.168.10.2"
	link, err := frpLink(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parseFRPLink(link)
	if err != nil {
		t.Fatal(err)
	}
	var e error
	out := uiInput(t, "\n\n", func() { e = frpAdvanced(&c, true) })
	if e == nil || !strings.Contains(out, "Allow forwarding to non-loopback backend") {
		t.Fatal("imported backend bypassed consent", e, out)
	}
	c, err = parseFRPLink(link)
	if err != nil {
		t.Fatal(err)
	}
	uiInput(t, "\ny\n\n\n\n", func() { e = frpAdvanced(&c, true) })
	if e != nil || c.TargetHost != s.TargetHost {
		t.Fatal("explicitly approved backend not preserved", e)
	}
	// The same already-configured backend is not prompted on routine edits.
	out = uiInput(t, "\n\n\n\n", func() { e = frpAdvanced(&c) })
	if e != nil || strings.Contains(out, "Allow forwarding to non-loopback backend") {
		t.Fatal("routine edit unexpectedly asks again", e, out)
	}
}

func TestSecurityFRPRenewPairKeepsLocalBackend(t *testing.T) {
	s, err := newFRP("frp-peer", "127.0.0.1", "tcp", "tcp", 8443, 2443, 3000)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := frpLink(s)
	c, err := parseFRPLink(l)
	if err != nil {
		t.Fatal(err)
	}
	c.Name = "custom"
	c.TargetHost = "192.168.10.2"
	c.Target = 3100
	c.DialTimeout = 20
	c.DialKeepalive = 40
	oldCert, oldToken := s.CertPEM, s.Token
	s.CertPEM, s.KeyPEM, err = certFor(s.Host)
	if err != nil {
		t.Fatal(err)
	}
	s.Control = 8444
	s.UDPPacketSize = 1250
	s.Target = 4000
	s.TargetHost = "198.51.100.10"
	l, _ = frpLink(s)
	fresh, err := parseFRPLink(l)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := mergeFRPClientPair(c, fresh)
	if err != nil {
		t.Fatal(err)
	}
	if merged.CertPEM == oldCert || merged.CertPEM != s.CertPEM || merged.KeyPEM != "" || merged.Token != oldToken || merged.Control != 8444 || merged.UDPPacketSize != 1250 {
		t.Fatal("paired changes missing")
	}
	if merged.Name != c.Name || merged.TargetHost != c.TargetHost || merged.Target != c.Target || merged.DialTimeout != c.DialTimeout || merged.DialKeepalive != c.DialKeepalive {
		t.Fatal("client-local settings lost")
	}
}

func TestSecurityCanonicalPairingSecret(t *testing.T) {
	token, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	k, err := pairingSecret(token)
	if err != nil || len(k) != 32 {
		t.Fatal(err)
	}
	// Unused bits in the last encoded symbol permit aliases in non-strict base64.
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(chars, token[len(token)-1])
	alternate := token[:len(token)-1] + string(chars[i+1])
	alias, err := base64.RawURLEncoding.DecodeString(alternate)
	if err != nil || string(alias) != string(k) {
		t.Fatal("test alias precondition", err)
	}
	if _, err = pairingSecret(alternate); err == nil {
		t.Fatal("noncanonical alias admitted")
	}
	if _, err = pairingSecret(token[:10] + "\n" + token[10:]); err == nil {
		t.Fatal("embedded newline admitted")
	}
}

func doSecurityTLSHandshake(t *testing.T, server, client *tls.Config) error {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- tls.Server(a, server).HandshakeContext(ctx) }()
	err := tls.Client(b, client).HandshakeContext(ctx)
	b.Close()
	a.Close()
	serverErr := <-done
	if err == nil {
		return serverErr
	}
	return err
}

func TestSecurityLeafRenewAndLegacyExactPin(t *testing.T) {
	s, err := newServer("new-leaf", "127.0.0.1", "reverse", "tcp", "balanced", "tcp-tls", 8443, 2443, 3000)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := makePair(s)
	c, err := parsePair(l)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := tlsConfig(c, false)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := tlsConfig(s, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = doSecurityTLSHandshake(t, serverTLS, clientTLS); err != nil {
		t.Fatal("original pair rejected", err)
	}
	oldToken := s.Token
	s.CertPEM, s.KeyPEM, err = certFor(s.Host)
	if err != nil || s.Token != oldToken {
		t.Fatal("renewal changed token", err)
	}
	serverTLS, err = tlsConfig(s, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = doSecurityTLSHandshake(t, serverTLS, clientTLS); err == nil {
		t.Fatal("old pin accepts renewed cert")
	}
	l, _ = makePair(s)
	c, err = parsePair(l)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err = tlsConfig(c, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = doSecurityTLSHandshake(t, serverTLS, clientTLS); err != nil {
		t.Fatal("renewed pair rejected", err)
	}
	// A previously paired generated CA remains usable but may not authenticate
	// a different leaf carrying the same hostname even if that CA signed it.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: s.Host}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP(s.Host)}}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c.CertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	clientTLS, err = tlsConfig(c, false)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{caDER}, PrivateKey: caKey}}}
	if err = doSecurityTLSHandshake(t, legacy, clientTLS); err != nil {
		t.Fatal("legacy pin rejected", err)
	}
	altKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: ca.Subject, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: ca.ExtKeyUsage, IPAddresses: ca.IPAddresses}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &altKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	alternate := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: altKey}}}
	// Verify the alternate certificate would pass ordinary x509 validation.
	oldTLS := clientTLS.Clone()
	oldTLS.VerifyConnection = nil
	if err = doSecurityTLSHandshake(t, alternate, oldTLS); err != nil {
		t.Fatalf("alternate test precondition: %v", err)
	}
	if err = doSecurityTLSHandshake(t, alternate, clientTLS); err == nil {
		t.Fatal("alternate CA-signed leaf bypassed exact pin")
	}
}
