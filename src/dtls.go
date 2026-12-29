package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"github.com/pion/dtls/v3"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type dtlsSession struct {
	c            *dtls.Conn
	in           chan []byte
	done         chan struct{}
	once         sync.Once
	writeMu      sync.Mutex
	dropMu       sync.Mutex
	pendingDrops uint64
	dropCounter  *atomic.Uint64
}

func newDTLSSession(c *dtls.Conn) *dtlsSession {
	d := &dtlsSession{c: c, in: make(chan []byte, 256), done: make(chan struct{})}
	go func() {
		defer d.Close()
		buf := make([]byte, 1500)
		for {
			n, e := c.Read(buf)
			if e != nil {
				return
			}
			b := append([]byte(nil), buf[:n]...)
			select {
			case d.in <- b:
			case <-d.done:
				return
			default:
				d.recordDrop()
			}
		}
	}()
	return d
}
func (d *dtlsSession) Open(context.Context) (Stream, error) {
	return nil, errors.New("DTLS supports datagrams only")
}
func (d *dtlsSession) Accept(ctx context.Context) (Stream, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.done:
		return nil, net.ErrClosed
	}
}
func (d *dtlsSession) Close() error          { d.once.Do(func() { close(d.done); d.c.Close() }); return nil }
func (d *dtlsSession) Done() <-chan struct{} { return d.done }
func (d *dtlsSession) SendDatagram(b []byte) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	d.c.SetWriteDeadline(time.Now().Add(time.Second))
	_, e := d.c.Write(b)
	return e
}
func (d *dtlsSession) RecvDatagram(ctx context.Context) ([]byte, error) {
	select {
	case b := <-d.in:
		return b, nil
	case <-d.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (d *dtlsSession) Datagrams() bool { return true }

// Account drops before and after the engine attaches the session.
func (d *dtlsSession) recordDrop() {
	d.dropMu.Lock()
	defer d.dropMu.Unlock()
	if d.dropCounter != nil {
		d.dropCounter.Add(1)
	} else {
		d.pendingDrops++
	}
}
func (d *dtlsSession) attachDrops(counter *atomic.Uint64) {
	d.dropMu.Lock()
	defer d.dropMu.Unlock()
	if d.dropCounter == nil {
		counter.Add(d.pendingDrops)
		d.pendingDrops = 0
		d.dropCounter = counter
	}
}

// The client's certificate proves possession of a domain-separated pairing
// credential. It cannot authenticate as the independently pinned server.
func dtlsClientKey(secret []byte) ed25519.PrivateKey {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("Mekrov DTLS mutual authentication client key v1"))
	return ed25519.NewKeyFromSeed(mac.Sum(nil))
}
func dtlsConfig(c Config) (*dtls.Config, error) {
	k, err := pairingSecret(c.Token)
	if err != nil {
		return nil, err
	}
	cfg := &dtls.Config{ExtendedMasterSecret: dtls.RequireExtendedMasterSecret}
	if !c.DTLSMutualAuth {
		cfg.PSK = func(identity []byte) ([]byte, error) {
			if !bytes.Equal(identity, []byte("mekrov")) {
				return nil, errors.New("invalid DTLS peer identity")
			}
			return k, nil
		}
		cfg.PSKIdentityHint = []byte("mekrov")
		cfg.CipherSuites = []dtls.CipherSuiteID{dtls.TLS_PSK_WITH_AES_128_GCM_SHA256}
		return cfg, nil
	}
	cfg.CipherSuites = []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}
	clientKey := dtlsClientKey(k)
	if c.Role == "server" {
		cert, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
		cfg.ClientAuth = dtls.RequireAnyClientCert
		expected := clientKey.Public().(ed25519.PublicKey)
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) != 1 {
				return errors.New("invalid DTLS client certificate chain")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			key, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || !key.Equal(expected) {
				return errors.New("DTLS client credential rejected")
			}
			return nil
		}
	} else {
		block, _ := pem.Decode([]byte(c.CertPEM))
		if block == nil {
			return nil, errors.New("invalid pinned DTLS server certificate")
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM([]byte(c.CertPEM)) {
			return nil, errors.New("invalid DTLS CA")
		}
		cfg.ServerName = c.Host
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 || !bytes.Equal(rawCerts[0], block.Bytes) {
				return errors.New("DTLS server certificate pin mismatch")
			}
			return nil
		}
		now := time.Now()
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, clientKey.Public(), clientKey)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: clientKey}}
	}
	return cfg, nil
}

func newDTLSAcceptor(ln net.Listener) *sessionAcceptor {
	return newSessionAcceptor(ln, func(ctx context.Context, c net.Conn) (Session, error) {
		dc, ok := c.(*dtls.Conn)
		if !ok {
			return nil, errors.New("invalid DTLS connection")
		}
		child, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		if err := dc.HandshakeContext(child); err != nil {
			return nil, err
		}
		return newDTLSSession(dc), nil
	})
}
func listenDTLS(c Config, ep Endpoint) (Acceptor, error) {
	a, e := net.ResolveUDPAddr("udp", endpointBind(c, ep))
	if e != nil {
		return nil, e
	}
	cfg, e := dtlsConfig(c)
	if e != nil {
		return nil, e
	}
	ln, e := dtls.Listen("udp", a, cfg)
	if e != nil {
		return nil, e
	}
	return newDTLSAcceptor(ln), nil
}

// Only enlarge the carrier's receive buffer; preserve larger administrator
// defaults and respect the normal, unprivileged Linux socket limit.
func growDTLSReceiveBuffer(pc *net.UDPConn) {
	const desired = 512 * 1024
	max, ok := readUintFile("/proc/sys/net/core/rmem_max")
	if !ok {
		return
	}
	target := min(max, uint64(desired))
	raw, err := pc.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		current, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		// Linux doubles SO_RCVBUF for internal bookkeeping.
		if err == nil && uint64(current) < target*2 {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, int(target))
		}
	})
}

func dialDTLS(ctx context.Context, c Config, ep Endpoint) (Session, error) {
	a, e := net.ResolveUDPAddr("udp", ep.Address)
	if e != nil {
		return nil, e
	}
	cfg, e := dtlsConfig(c)
	if e != nil {
		return nil, e
	}
	// The dial side owns a single shared UDP receive socket. A normal
	// concurrent fragmented-MTU burst may overflow Linux's default 212 KiB
	// receive queue before DTLS can drain it, even with no engine queue drops.
	// Request a bounded 512 KiB socket buffer (Linux doubles the request for
	// accounting). Leave global limits and send buffering untouched.
	pc, e := net.ListenUDP("udp", nil)
	if e != nil {
		return nil, e
	}
	growDTLSReceiveBuffer(pc)
	dc, e := dtls.Client(pc, a, cfg)
	if e != nil {
		pc.Close()
		return nil, e
	}
	if e = dc.HandshakeContext(ctx); e != nil {
		dc.Close()
		return nil, e
	}
	return newDTLSSession(dc), nil
}
