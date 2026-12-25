package main

import (
	"context"
	"encoding/base64"
	"errors"
	"github.com/pion/dtls/v3"
	"net"
	"sync"
	"time"
)

type dtlsSession struct {
	c       *dtls.Conn
	in      chan []byte
	done    chan struct{}
	once    sync.Once
	writeMu sync.Mutex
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
func dtlsConfig(c Config) *dtls.Config {
	k, _ := base64.RawURLEncoding.DecodeString(c.Token)
	return &dtls.Config{PSK: func([]byte) ([]byte, error) { return k, nil }, PSKIdentityHint: []byte("mekrov"), CipherSuites: []dtls.CipherSuiteID{dtls.TLS_PSK_WITH_AES_128_GCM_SHA256}, ExtendedMasterSecret: dtls.RequireExtendedMasterSecret}
}

type dAcceptor struct{ ln net.Listener }

func (d *dAcceptor) Accept(ctx context.Context) (Session, error) {
	c, e := d.ln.Accept()
	if e != nil {
		return nil, e
	}
	dc, ok := c.(*dtls.Conn)
	if !ok {
		c.Close()
		return nil, errors.New("invalid DTLS connection")
	}
	child, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if e = dc.HandshakeContext(child); e != nil {
		dc.Close()
		return nil, e
	}
	return newDTLSSession(dc), nil
}
func (d *dAcceptor) Close() error { return d.ln.Close() }
func listenDTLS(c Config, ep Endpoint) (Acceptor, error) {
	a, e := net.ResolveUDPAddr("udp", endpointBind(c, ep))
	if e != nil {
		return nil, e
	}
	ln, e := dtls.Listen("udp", a, dtlsConfig(c))
	if e != nil {
		return nil, e
	}
	return &dAcceptor{ln}, nil
}
func dialDTLS(ctx context.Context, c Config, ep Endpoint) (Session, error) {
	a, e := net.ResolveUDPAddr("udp", ep.Address)
	if e != nil {
		return nil, e
	}
	dc, e := dtls.Dial("udp", a, dtlsConfig(c))
	if e != nil {
		return nil, e
	}
	if e = dc.HandshakeContext(ctx); e != nil {
		dc.Close()
		return nil, e
	}
	return newDTLSSession(dc), nil
}
