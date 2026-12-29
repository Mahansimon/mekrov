package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	kcp "github.com/xtaci/kcp-go/v5"
	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"
)

type Stream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}
type Session interface {
	Open(context.Context) (Stream, error)
	Accept(context.Context) (Stream, error)
	Close() error
	Done() <-chan struct{}
	SendDatagram([]byte) error
	RecvDatagram(context.Context) ([]byte, error)
	Datagrams() bool
}
type yamSession struct {
	*yamux.Session
	conn net.Conn
	done chan struct{}
	once sync.Once
}

const muxFramePayload = 16*1024 - 12

// Bound only bytes not yet put on the wire, leaving the kernel's congestion
// window and receive autotuning intact. Applies to Linux TCP carriers only.
func tuneCarrierTCP(tc *net.TCPConn) {
	_ = tc.SetNoDelay(true)
	if raw, err := tc.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 32*1024) })
	}
}

func yamConfig(c Config) *yamux.Config {
	cfg := yamux.DefaultConfig()
	// Engine.probeLoop is the single recovery authority. Upstream's second
	// keepalive loop independently killed healthy sessions when data queued.
	cfg.EnableKeepAlive = false
	cfg.KeepAliveInterval = keepalivePeriod(c)
	cfg.ConnectionWriteTimeout = 20 * time.Second
	cfg.StreamOpenTimeout = 12 * time.Second
	cfg.IsolateStreamOpenTimeout = true
	cfg.SendQueueSize = 12
	// A multi-carrier group must not multiply its aggregate queued bulk frames.
	if c.Mode == "tcp" && c.MaxStreams >= 128 {
		for _, ep := range c.Endpoints {
			if ep.Transport == "mekrov-tcp" {
				cfg.SendQueueSize = 4
				break
			}
		}
	}
	cfg.MaxFramePayload = muxFramePayload
	cfg.PriorityControl = true
	cfg.StreamCloseTimeout = 15 * time.Second
	cfg.AcceptBacklog = min(1024, max(128, c.MaxStreams+64))
	cfg.MaxStreamWindowSize = 512 * 1024
	cfg.LogOutput = io.Discard
	return cfg
}
func wrapYam(conn net.Conn, server bool, configs ...Config) (Session, error) {
	var c Config
	if len(configs) > 0 {
		c = configs[0]
	}
	var s *yamux.Session
	var e error
	cfg := yamConfig(c)
	// Scope native optimizations to Mekrov TCP, including its supported
	// legacy record carrier, not Noise over web transports.
	nativeTCP := false
	switch carrier := conn.(type) {
	case *noiseRecord:
		_, nativeTCP = carrier.Conn.(*net.TCPConn)
	case *recordConn:
		nativeTCP = true
	}
	cfg.ReserveFrameHeadroom = nativeTCP
	cfg.ReleaseClosedSessionResources = nativeTCP
	if server {
		s, e = yamux.Server(conn, cfg)
	} else {
		s, e = yamux.Client(conn, cfg)
	}
	if e != nil {
		conn.Close()
		return nil, e
	}
	return &yamSession{Session: s, conn: conn, done: make(chan struct{})}, nil
}
func (y *yamSession) Open(ctx context.Context) (Stream, error) {
	return y.Session.OpenStreamWithContext(ctx)
}
func (y *yamSession) Accept(ctx context.Context) (Stream, error) {
	return y.Session.AcceptStreamWithContext(ctx)
}
func (y *yamSession) Close() error {
	var e error
	y.once.Do(func() { e = y.Session.Close(); y.conn.Close(); close(y.done) })
	return e
}
func (y *yamSession) Done() <-chan struct{}     { return y.Session.CloseChan() }
func (y *yamSession) SendDatagram([]byte) error { return errors.New("datagrams unsupported") }
func (y *yamSession) RecvDatagram(context.Context) ([]byte, error) {
	return nil, errors.New("datagrams unsupported")
}
func (y *yamSession) Datagrams() bool { return false }

type quicStream struct{ *quic.Stream }

func (s quicStream) Close() error      { s.CancelRead(0); return s.Stream.Close() }
func (s quicStream) CloseWrite() error { return s.Stream.Close() }
func (s quicStream) Reset() error      { s.CancelRead(0); s.CancelWrite(0); return nil }

type quicSession struct {
	conn      *quic.Conn
	datagrams bool
}

func (q *quicSession) Open(ctx context.Context) (Stream, error) {
	s, e := q.conn.OpenStreamSync(ctx)
	if e != nil {
		return nil, e
	}
	return quicStream{s}, nil
}
func (q *quicSession) Accept(ctx context.Context) (Stream, error) {
	s, e := q.conn.AcceptStream(ctx)
	if e != nil {
		return nil, e
	}
	return quicStream{s}, nil
}
func (q *quicSession) Close() error                { return q.conn.CloseWithError(0, "") }
func (q *quicSession) Done() <-chan struct{}       { return q.conn.Context().Done() }
func (q *quicSession) SendDatagram(b []byte) error { return q.conn.SendDatagram(b) }
func (q *quicSession) RecvDatagram(ctx context.Context) ([]byte, error) {
	return q.conn.ReceiveDatagram(ctx)
}
func (q *quicSession) Datagrams() bool { return q.datagrams }

type Acceptor interface {
	Accept(context.Context) (Session, error)
	Close() error
}
type tcpAcceptor struct {
	ln               net.Listener
	tc               *tls.Config
	private, padding bool
	noiseCfg         *Config
	ctx              context.Context
	cancel           context.CancelFunc
	ready            chan Session
	once             sync.Once
}

func newTCPAcceptor(ln net.Listener, t *tls.Config, private, padding bool, noiseCfg *Config) *tcpAcceptor {
	ctx, cancel := context.WithCancel(context.Background())
	a := &tcpAcceptor{ln: ln, tc: t, private: private, padding: padding, noiseCfg: noiseCfg, ctx: ctx, cancel: cancel, ready: make(chan Session, 16)}
	go a.pump()
	return a
}
func (a *tcpAcceptor) pump() {
	slots := make(chan struct{}, 32)
	var wg sync.WaitGroup
	defer func() { a.cancel(); wg.Wait(); close(a.ready) }()
	for {
		raw, e := a.ln.Accept()
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { <-slots }()
				if kc, ok := c.(*kcp.UDPSession); ok {
					tuneKCP(kc)
				}
				if tc, ok := c.(*net.TCPConn); ok {
					tuneCarrierTCP(tc)
					tc.SetKeepAlive(true)
					if a.noiseCfg != nil {
						_ = tc.SetKeepAlivePeriod(keepalivePeriod(*a.noiseCfg))
					}
				}
				var cfg Config
				if a.noiseCfg != nil {
					cfg = *a.noiseCfg
				}
				var r net.Conn
				if a.private && a.noiseCfg != nil && a.noiseCfg.NoisePublic != "" {
					secured, er := noiseHandshake(c, *a.noiseCfg, true)
					if er != nil {
						c.Close()
						return
					}
					r = secured
				} else {
					tlsConn := tls.Server(c, a.tc)
					tlsConn.SetDeadline(time.Now().Add(handshakeTimeout(cfg)))
					if er := tlsConn.HandshakeContext(a.ctx); er != nil {
						c.Close()
						return
					}
					tlsConn.SetDeadline(time.Time{})
					r = tlsConn
					if a.private {
						r = &recordConn{Conn: r, padding: a.padding}
					}
				}
				s, e := wrapYam(r, true, cfg)
				if e != nil {
					c.Close()
					return
				}
				select {
				case a.ready <- s:
				case <-a.ctx.Done():
					s.Close()
				case <-time.After(3 * time.Second):
					s.Close()
				}
			}(raw)
		default:
			raw.Close()
		}
	}
}
func (a *tcpAcceptor) Accept(ctx context.Context) (Session, error) {
	select {
	case s, ok := <-a.ready:
		if !ok {
			return nil, net.ErrClosed
		}
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-a.ctx.Done():
		return nil, net.ErrClosed
	}
}
func (a *tcpAcceptor) Close() error {
	var e error
	a.once.Do(func() {
		a.cancel()
		e = a.ln.Close()
		go func() {
			for s := range a.ready {
				s.Close()
			}
		}()
	})
	return e
}

type qAcceptor struct {
	ln        *quic.Listener
	datagrams bool
}

func (a *qAcceptor) Accept(ctx context.Context) (Session, error) {
	q, e := a.ln.Accept(ctx)
	if e != nil {
		return nil, e
	}
	return &quicSession{q, a.datagrams}, nil
}
func (a *qAcceptor) Close() error { return a.ln.Close() }
func qConfig(datagrams bool, c Config) *quic.Config {
	return &quic.Config{EnableDatagrams: datagrams, MaxIdleTimeout: max(30*time.Second, 3*keepalivePeriod(c)), KeepAlivePeriod: keepalivePeriod(c), HandshakeIdleTimeout: handshakeTimeout(c), MaxIncomingStreams: int64(max(128, transportStreamCeiling(c)+64)), MaxIncomingUniStreams: 0}
}
func tuneKCP(k *kcp.UDPSession) {
	k.SetStreamMode(true)
	k.SetNoDelay(0, 20, 2, 0)
	k.SetWindowSize(128, 128)
	k.SetMtu(1350)
}

// Mekrov TCP: an independent bounded application record format carried inside
// standard TLS 1.3. Optional fixed-size buckets trade bandwidth for less
// precise application-record length disclosure. Not an anonymity guarantee.
type recordConn struct {
	net.Conn
	padding         bool
	readMu, writeMu sync.Mutex
	buf             []byte
}

const maxRecord = 16384

func (r *recordConn) Write(p []byte) (int, error) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxRecord {
			n = maxRecord
		}
		size := n
		if r.padding {
			size = ((n + 1023) / 1024) * 1024
		}
		b := make([]byte, 4+size)
		binary.BigEndian.PutUint16(b, uint16(n))
		binary.BigEndian.PutUint16(b[2:], uint16(size))
		copy(b[4:], p[:n])
		if size > n {
			if _, e := io.ReadFull(rand.Reader, b[4+n:]); e != nil {
				return written, e
			}
		}
		if e := writeAll(r.Conn, b); e != nil {
			return written, e
		}
		written += n
		p = p[n:]
	}
	return written, nil
}
func (r *recordConn) Read(p []byte) (int, error) {
	r.readMu.Lock()
	defer r.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.buf) == 0 {
		var h [4]byte
		if _, e := io.ReadFull(r.Conn, h[:]); e != nil {
			return 0, e
		}
		n, size := int(binary.BigEndian.Uint16(h[:])), int(binary.BigEndian.Uint16(h[2:]))
		if n < 1 || n > size || size > maxRecord {
			return 0, errors.New("invalid record length")
		}
		b := make([]byte, size)
		if _, e := io.ReadFull(r.Conn, b); e != nil {
			return 0, e
		}
		r.buf = b[:n]
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// HTTP stream net.Conn adapter; context cancellation closes blocked I/O.
type httpAddr string

func (a httpAddr) Network() string { return "http" }
func (a httpAddr) String() string  { return string(a) }

type duplexConn struct {
	reader        io.ReadCloser
	writer        io.Writer
	closeFn       func()
	cancel        context.CancelFunc
	done          chan struct{}
	once          sync.Once
	local, remote net.Addr
	writeMu       sync.Mutex
	closing       atomic.Bool
	timerMu       sync.Mutex
	timer         *time.Timer
}

func (d *duplexConn) Read(b []byte) (int, error) { return d.reader.Read(b) }
func (d *duplexConn) Write(b []byte) (int, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if d.closing.Load() {
		return 0, net.ErrClosed
	}
	return d.writer.Write(b)
}
func (d *duplexConn) Close() error {
	d.once.Do(func() {
		d.closing.Store(true)
		d.timerMu.Lock()
		if d.timer != nil {
			d.timer.Stop()
		}
		d.timerMu.Unlock()
		if d.cancel != nil {
			d.cancel()
		}
		d.reader.Close()
		if d.closeFn != nil {
			d.closeFn()
		}
		// ResponseWriter is owned by the handler. Do not let it return while
		// a writer is in flight, and reject any later write.
		d.writeMu.Lock()
		d.writeMu.Unlock()
		close(d.done)
	})
	return nil
}
func (d *duplexConn) LocalAddr() net.Addr  { return d.local }
func (d *duplexConn) RemoteAddr() net.Addr { return d.remote }
func (d *duplexConn) SetDeadline(t time.Time) error {
	d.timerMu.Lock()
	defer d.timerMu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if !t.IsZero() {
		d.timer = time.AfterFunc(time.Until(t), func() { d.Close() })
	}
	return nil
}
func (d *duplexConn) SetReadDeadline(t time.Time) error  { return d.SetDeadline(t) }
func (d *duplexConn) SetWriteDeadline(t time.Time) error { return d.SetDeadline(t) }

type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(b []byte) (int, error) {
	n, e := f.w.Write(b)
	if e == nil {
		e = http.NewResponseController(f.w).Flush()
	}
	return n, e
}

type webAcceptor struct {
	cfg  Config
	srv  *http.Server
	h3   *http3.Server
	ln   io.Closer
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (a *webAcceptor) Accept(ctx context.Context) (Session, error) {
	select {
	case <-a.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case c := <-a.ch:
		return wrapYam(c, true, a.cfg)
	}
}
func (a *webAcceptor) Close() error {
	a.once.Do(func() {
		close(a.done)
		if a.srv != nil {
			a.srv.Close()
		}
		if a.h3 != nil {
			a.h3.Close()
		}
		if a.ln != nil {
			a.ln.Close()
		}
	})
	return nil
}
func newWebAcceptor(c Config, ep Endpoint) (Acceptor, error) {
	t, e := tlsConfig(c, true)
	if e != nil {
		return nil, e
	}
	a := &webAcceptor{cfg: c, ch: make(chan net.Conn, 32), done: make(chan struct{})}
	slots := make(chan struct{}, 64)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mekrov/session" {
			http.NotFound(w, r)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "busy", 503)
			return
		}
		if ep.Transport == "wss" {
			ws, e := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
			if e != nil {
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			raw := websocket.NetConn(ctx, ws, websocket.MessageBinary)
			// Handler return should not cancel accepted connection; wait until it closes.
			d := &duplexConn{reader: raw, writer: raw, closeFn: func() { raw.Close() }, cancel: cancel, done: make(chan struct{}), local: raw.LocalAddr(), remote: raw.RemoteAddr()}
			var conn net.Conn = d
			if c.NoiseOverWeb {
				conn, e = noiseHandshake(d, c, true)
				if e != nil {
					d.Close()
					return
				}
			}
			select {
			case a.ch <- conn:
			case <-a.done:
				d.Close()
				return
			case <-time.After(5 * time.Second):
				d.Close()
				return
			}
			select {
			case <-d.done:
			case <-a.done:
				d.Close()
			case <-r.Context().Done():
				d.Close()
			}
			return
		}
		if r.Method != "POST" || (ep.Transport == "h2" && r.ProtoMajor != 2) || (ep.Transport == "h3" && r.ProtoMajor != 3) {
			http.Error(w, "transport mismatch", 400)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(200)
		if e := http.NewResponseController(w).Flush(); e != nil {
			return
		}
		d := &duplexConn{reader: r.Body, writer: flushWriter{w}, done: make(chan struct{}), local: httpAddr("server"), remote: httpAddr(r.RemoteAddr), closeFn: func() { _ = http.NewResponseController(w).SetWriteDeadline(time.Now()) }}
		var conn net.Conn = d
		if c.NoiseOverWeb {
			var er error
			conn, er = noiseHandshake(d, c, true)
			if er != nil {
				d.Close()
				return
			}
		}
		select {
		case a.ch <- conn:
		case <-a.done:
			d.Close()
			return
		case <-time.After(5 * time.Second):
			d.Close()
			return
		}
		select {
		case <-d.done:
		case <-a.done:
			d.Close()
		case <-r.Context().Done():
			d.Close()
		}
	})
	bind := endpointBind(c, ep)
	if ep.Transport == "h3" {
		conn, e := net.ListenPacket("udp", bind)
		if e != nil {
			return nil, e
		}
		a.ln = conn
		a.h3 = &http3.Server{TLSConfig: t, Handler: handler, QUICConfig: qConfig(false, c)}
		go func() {
			if e := a.h3.Serve(conn); e != nil {
				a.Close()
			}
		}()
	} else {
		ln, e := net.Listen("tcp", bind)
		if e != nil {
			return nil, e
		}
		a.ln = ln
		srv := &http.Server{Handler: handler, TLSConfig: t, ReadHeaderTimeout: 8 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
		if ep.Transport == "h2" {
			if e = http2.ConfigureServer(srv, &http2.Server{MaxConcurrentStreams: 64}); e != nil {
				ln.Close()
				return nil, e
			}
		} else {
			srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
			srv.TLSConfig.NextProtos = []string{"http/1.1"}
		}
		a.srv = srv
		go func() {
			if e := srv.ServeTLS(ln, "", ""); !errors.Is(e, http.ErrServerClosed) && e != nil {
				a.Close()
			}
		}()
	}
	return a, nil
}
func dialWeb(ctx context.Context, c Config, ep Endpoint) (Session, error) {
	t, e := tlsConfig(c, false)
	if e != nil {
		return nil, e
	}
	if ep.Transport == "wss" {
		tr := &http.Transport{TLSClientConfig: t, TLSHandshakeTimeout: handshakeTimeout(c), ForceAttemptHTTP2: false, DisableKeepAlives: true}
		ws, _, e := websocket.Dial(ctx, "wss://"+ep.Address+"/mekrov/session", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			return nil, e
		}
		return wrapWebClient(websocket.NetConn(context.Background(), ws, websocket.MessageBinary), c)
	}
	var tr http.RoundTripper
	var cleanup func()
	if ep.Transport == "h3" {
		h := &http3.Transport{TLSClientConfig: t, QUICConfig: qConfig(false, c)}
		tr = h
		cleanup = func() { h.Close() }
	} else {
		h := &http2.Transport{TLSClientConfig: t}
		tr = h
		cleanup = h.CloseIdleConnections
	}
	// Do not tie established HTTP streams to the dial deadline; a separate
	// lifetime context remains until session close.
	life, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	u := url.URL{Scheme: "https", Host: ep.Address, Path: "/mekrov/session"}
	req, e := http.NewRequestWithContext(life, "POST", u.String(), pr)
	if e != nil {
		cancel()
		cleanup()
		pr.Close()
		pw.Close()
		return nil, e
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	type result struct {
		r *http.Response
		e error
	}
	ch := make(chan result, 1)
	go func() {
		r, e := tr.RoundTrip(req)
		select {
		case ch <- result{r, e}:
		case <-life.Done():
			if r != nil {
				r.Body.Close()
			}
		}
	}()
	select {
	case <-ctx.Done():
		cancel()
		cleanup()
		pr.Close()
		pw.Close()
		return nil, ctx.Err()
	case out := <-ch:
		if out.e != nil {
			cancel()
			cleanup()
			pw.Close()
			return nil, out.e
		}
		if out.r.StatusCode != 200 || (ep.Transport == "h2" && out.r.ProtoMajor != 2) || (ep.Transport == "h3" && out.r.ProtoMajor != 3) {
			out.r.Body.Close()
			cancel()
			cleanup()
			pw.Close()
			return nil, errors.New("HTTP transport failed")
		}
		d := &duplexConn{reader: out.r.Body, writer: pw, cancel: cancel, closeFn: func() { pw.Close(); pr.Close(); cleanup() }, done: make(chan struct{}), local: httpAddr("client"), remote: httpAddr(ep.Address)}
		return wrapWebClient(d, c)
	}
}

// Use the existing authenticated TLS connection as the outer transport, and
// optionally pair the peers with an independent Noise secure channel.
func wrapWebClient(raw net.Conn, c Config) (Session, error) {
	conn := raw
	if c.NoiseOverWeb {
		var e error
		conn, e = noiseHandshake(raw, c, false)
		if e != nil {
			raw.Close()
			return nil, e
		}
	}
	s, e := wrapYam(conn, false, c)
	if e != nil {
		conn.Close()
	}
	return s, e
}
func listenTransport(c Config, ep Endpoint) (Acceptor, error) {
	switch ep.Transport {
	case "wss", "h2", "h3":
		return newWebAcceptor(c, ep)
	case "quic", "quic-datagram":
		t, e := tlsConfig(c, true, "mekrov/1")
		if e != nil {
			return nil, e
		}
		ln, e := quic.ListenAddr(endpointBind(c, ep), t, qConfig(ep.Transport == "quic-datagram", c))
		if e != nil {
			return nil, e
		}
		return &qAcceptor{ln, ep.Transport == "quic-datagram"}, nil
	case "dtls":
		return listenDTLS(c, ep)
	default:
		t, e := tlsConfig(c, true, "mekrov/1")
		if e != nil {
			return nil, e
		}
		var ln net.Listener
		if ep.Transport == "kcp" || ep.Transport == "kcp-lite" {
			ds, ps := 10, 3
			if ep.Transport == "kcp-lite" {
				ds, ps = 0, 0
			}
			ln, e = kcp.ListenWithOptions(endpointBind(c, ep), nil, ds, ps)
		} else {
			ln, e = net.Listen("tcp", endpointBind(c, ep))
		}
		if e != nil {
			return nil, e
		}
		return newTCPAcceptor(ln, t, ep.Transport == "mekrov-tcp", c.PrivacyPadding, &c), nil
	}
}
func dialTransport(ctx context.Context, c Config, ep Endpoint) (session Session, err error) {
	if c.TLSHybridOnly && ep.Transport != "mekrov-tcp" && ep.Transport != "dtls" {
		defer func() {
			if err != nil {
				err = fmt.Errorf("TLS hybrid X25519+ML-KEM-768 required: %w", err)
			}
		}()
	}
	switch ep.Transport {
	case "wss", "h2", "h3":
		return dialWeb(ctx, c, ep)
	case "quic", "quic-datagram":
		t, e := tlsConfig(c, false, "mekrov/1")
		if e != nil {
			return nil, e
		}
		q, e := quic.DialAddr(ctx, ep.Address, t, qConfig(ep.Transport == "quic-datagram", c))
		if e != nil {
			return nil, e
		}
		return &quicSession{q, ep.Transport == "quic-datagram"}, nil
	case "dtls":
		return dialDTLS(ctx, c, ep)
	default:
		t, e := tlsConfig(c, false, "mekrov/1")
		if e != nil {
			return nil, e
		}
		var raw net.Conn
		if ep.Transport == "kcp" || ep.Transport == "kcp-lite" {
			ds, ps := 10, 3
			if ep.Transport == "kcp-lite" {
				ds, ps = 0, 0
			}
			k, er := kcp.DialWithOptions(ep.Address, nil, ds, ps)
			if er != nil {
				return nil, er
			}
			tuneKCP(k)
			raw = k
		} else {
			raw, e = (&net.Dialer{Timeout: connectTimeout(c), KeepAlive: keepalivePeriod(c)}).DialContext(ctx, "tcp", ep.Address)
			if e != nil {
				return nil, e
			}
			if tc, ok := raw.(*net.TCPConn); ok {
				tuneCarrierTCP(tc)
			}
		}
		if ep.Transport == "mekrov-tcp" && c.NoisePublic != "" {
			secured, er := noiseHandshake(raw, c, false)
			if er != nil {
				raw.Close()
				return nil, er
			}
			return wrapYam(secured, false, c)
		}
		tlsConn := tls.Client(raw, t)
		tlsConn.SetDeadline(time.Now().Add(handshakeTimeout(c)))
		if e = tlsConn.HandshakeContext(ctx); e != nil {
			raw.Close()
			return nil, e
		}
		tlsConn.SetDeadline(time.Time{})
		var conn net.Conn = tlsConn
		if ep.Transport == "mekrov-tcp" {
			conn = &recordConn{Conn: conn, padding: c.PrivacyPadding}
		}
		return wrapYam(conn, false, c)
	}
}
func transLabel(t string) string {
	switch t {
	case "mekrov-tcp":
		return "Mekrov TCP"
	case "tcp-tls":
		return "TCP/TLS"
	case "wss":
		return "WSS"
	case "h2":
		return "HTTP/2"
	case "h3":
		return "HTTP/3"
	case "quic":
		return "QUIC Streams"
	case "quic-datagram":
		return "QUIC Datagram"
	case "kcp":
		return "KCP + FEC"
	case "kcp-lite":
		return "KCP (no FEC)"
	case "kcp-auto":
		return "KCP Adaptive FEC"
	case "dtls":
		return "UDP/DTLS"
	}
	return fmt.Sprint(t)
}
