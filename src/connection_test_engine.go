// Connection Test uses fresh, bounded two-host instances, not existing tunnels.
// Native tests are in-process, FRP is a temporary child process, and the optional
// xDiRvs adapter may create its own temporary unit. No existing unit, saved
// configuration, firewall or host tunable is modified.
package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type connectionCase struct {
	ID, Transport, Protocol, FRP string
	Ethernet, XDI                bool
}

// New adapter cases can be added here without changing the measurement protocol.
var connectionCases = []connectionCase{
	{ID: "mekrov-tcp", Transport: "mekrov-tcp", Protocol: "tcp"},
	{ID: "tcp-tls", Transport: "tcp-tls", Protocol: "tcp"},
	{ID: "wss", Transport: "wss", Protocol: "tcp"},
	{ID: "h2", Transport: "h2", Protocol: "tcp"},
	{ID: "h3", Transport: "h3", Protocol: "tcp"},
	{ID: "quic", Transport: "quic", Protocol: "tcp"},
	{ID: "quic-datagram", Transport: "quic-datagram", Protocol: "udp"},
	{ID: "kcp", Transport: "kcp", Protocol: "tcp"},
	{ID: "kcp-lite", Transport: "kcp-lite", Protocol: "tcp"},
	{ID: "dtls", Transport: "dtls", Protocol: "udp"},
	{ID: "frp-tcp", FRP: "tcp", Protocol: "tcp"},
	{ID: "frp-quic", FRP: "quic", Protocol: "tcp"},
	{ID: "frp-kcp", FRP: "kcp", Protocol: "tcp"},
	{ID: "mekrov-ethernet", Transport: "mekrov-tcp", Protocol: "tcp", Ethernet: true},
	{ID: "xdi-rvs", Protocol: "tcp", XDI: true},
}

type connectionPlan struct {
	Version      int      `json:"v"`
	Build        string   `json:"build"`
	ID           string   `json:"id"`
	Host         string   `json:"host"`
	Base         int      `json:"base"`
	Token        string   `json:"token"`
	Cert         string   `json:"cert"`
	Noise        string   `json:"noise"`
	Cases        []string `json:"cases"`
	EthernetPeer string   `json:"ethernetPeer,omitempty"`
}

func connectionCaseByID(id string) (connectionCase, int, bool) {
	for i, c := range connectionCases {
		if c.ID == id {
			return c, i, true
		}
	}
	return connectionCase{}, 0, false
}

func connectionPorts(p connectionPlan, c connectionCase) (int, int, int) {
	_, i, _ := connectionCaseByID(c.ID)
	base := p.Base + i*3
	return base, base + 1, base + 2
}

func (p connectionPlan) validate() error {
	if p.Version != 1 || p.Build != version || !strings.HasPrefix(p.ID, "mkvcheck-") || !safeName.MatchString(p.ID) || len(p.ID) > 22 || !validHost(p.Host) || p.Base < 1024 || p.Base+3*len(connectionCases)-1 > 65535 || len(p.Cases) == 0 || len(p.Cases) > len(connectionCases) {
		return errors.New("invalid or incompatible Connection Test plan (use the same Mekrov build on both hosts)")
	}
	if _, err := pairingSecret(p.Token); err != nil {
		return errors.New("invalid test secret")
	}
	b, err := base64.RawURLEncoding.DecodeString(p.Noise)
	if err != nil || len(b) != 32 {
		return errors.New("invalid test public key")
	}
	if len(p.Cert) == 0 || len(p.Cert) > 16000 {
		return errors.New("invalid test certificate")
	}
	seen := map[string]bool{}
	for _, id := range p.Cases {
		c, _, ok := connectionCaseByID(id)
		if !ok || seen[id] {
			return errors.New("invalid/duplicate test case")
		}
		seen[id] = true
		if c.Ethernet {
			server, other := net.ParseIP(p.Host), net.ParseIP(p.EthernetPeer)
			if server.To4() == nil || other.To4() == nil || server.Equal(other) || server.IsUnspecified() || other.IsUnspecified() || server.IsMulticast() || other.IsMulticast() || server.Equal(net.IPv4bcast) || other.Equal(net.IPv4bcast) {
				return errors.New("Ethernet test requires the two distinct unicast IPv4 host addresses")
			}
		}
	}
	return nil
}

func encodeConnectionPlan(p connectionPlan) (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err = w.Write(data); err != nil {
		return "", err
	}
	if err = w.Close(); err != nil {
		return "", err
	}
	digest := sha256.Sum256(buf.Bytes())
	return "mekrov://check/" + hex.EncodeToString(digest[:8]) + "." + base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}
func decodeConnectionPlan(link string) (connectionPlan, error) {
	var p connectionPlan
	link = strings.Join(strings.Fields(link), "")
	if !strings.HasPrefix(link, "mekrov://check/") || len(link) > 8000 {
		return p, errors.New("invalid Connection Test link")
	}
	parts := strings.SplitN(strings.TrimPrefix(link, "mekrov://check/"), ".", 2)
	if len(parts) != 2 {
		return p, errors.New("incomplete test link")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return p, err
	}
	digest := sha256.Sum256(b)
	if parts[0] != hex.EncodeToString(digest[:8]) {
		return p, errors.New("test link checksum mismatch")
	}
	r, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return p, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, 32001))
	if err != nil || len(data) > 32000 {
		return p, errors.New("oversize test link")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(&p); err != nil {
		return p, err
	}
	if d.Decode(new(any)) != io.EOF {
		return p, errors.New("invalid trailing test link data")
	}
	return p, p.validate()
}

func connectionKey(p connectionPlan, c connectionCase, domain string) []byte {
	token, _ := pairingSecret(p.Token)
	mac := hmac.New(sha256.New, token)
	mac.Write([]byte("mekrov/connection-test/v1/" + domain + "/" + p.ID + "/" + c.ID))
	return mac.Sum(nil)
}
func connectionCoreConfig(p connectionPlan, c connectionCase, role, key, noise string) (Config, error) {
	ctrl, pub, target := connectionPorts(p, c)
	bind := "0.0.0.0"
	if ip := net.ParseIP(p.Host); ip != nil && ip.To4() == nil {
		bind = "::"
	}
	streams := 64
	if c.Transport == "mekrov-tcp" {
		streams = 128
	}
	config := Config{Name: p.ID + "-" + c.ID, Role: role, Direction: "reverse", Mode: c.Protocol, Profile: "balanced", Host: p.Host, Endpoints: []Endpoint{{Transport: c.Transport, Address: addrFor(p.Host, ctrl)}}, ListenHost: bind, PublishHost: "127.0.0.1", ServicePort: pub, TargetHost: "127.0.0.1", TargetPort: target, Token: base64.RawURLEncoding.EncodeToString(connectionKey(p, c, "carrier")), CertPEM: p.Cert, KeyPEM: key, NoisePublic: p.Noise, NoisePrivate: noise, MaxStreams: streams, CapacityMode: "fixed", PrivacyPadding: true}
	if role == "client" {
		config.KeyPEM = ""
		config.NoisePrivate = ""
	}
	if c.Transport == "dtls" {
		config.DTLSMutualAuth = true
	}
	if c.Ethernet {
		config.PacketCarrier = nativePacketLabMode
		if role == "server" {
			config.PacketPeerIPv4 = p.EthernetPeer
		}
	}
	return config, config.Validate()
}
func connectionFRPConfig(p connectionPlan, c connectionCase, role, key string) FRPConfig {
	ctrl, pub, target := connectionPorts(p, c)
	if role == "client" {
		key = ""
	}
	return FRPConfig{Name: p.ID + "-" + c.ID, Role: role, Host: p.Host, Control: ctrl, Published: pub, Target: target, Protocol: c.Protocol, Carrier: c.FRP, Token: base64.RawURLEncoding.EncodeToString(connectionKey(p, c, "carrier")), CertPEM: p.Cert, KeyPEM: key, PublishHost: "127.0.0.1"}
}

type connectionInstance struct {
	engine          *Engine
	process         *exec.Cmd
	cancel          context.CancelFunc
	done            chan struct{}
	processErr      error
	directory       string
	externalClose   func() error
	externalFailure func() error
}

func (i *connectionInstance) close() (cleanup error) {
	if i.externalClose != nil {
		cleanup = errors.Join(cleanup, i.externalClose())
	}
	if i.engine != nil {
		i.engine.Close()
		i.engine.Wait()
	}
	if i.cancel != nil {
		i.cancel()
		<-i.done
	}
	if i.directory != "" {
		cleanup = errors.Join(cleanup, os.RemoveAll(i.directory))
	}
	return cleanup
}
func (i *connectionInstance) failure() error {
	if i.externalFailure != nil {
		return i.externalFailure()
	}
	if i.done != nil {
		select {
		case <-i.done:
			return fmt.Errorf("adapter exited: %v", i.processErr)
		default:
		}
	}
	return nil
}

// Exact external adapter bridge is registered by the xDiRvs implementation.
// Absent bridge is explicit unsupported, never a successful native surrogate.
var connectionFRPBinaryPath = frpBinary
var connectionXDIStarter func(context.Context, connectionPlan, connectionCase, string) (func() error, func() error, error)

func startConnectionInstance(ctx context.Context, p connectionPlan, c connectionCase, role, key, noise string) (*connectionInstance, error) {
	if c.XDI {
		if connectionXDIStarter == nil {
			return nil, errors.New("xDiRvs adapter is unavailable in this build")
		}
		closeFn, failFn, err := connectionXDIStarter(ctx, p, c, role)
		if err != nil {
			return nil, err
		}
		if closeFn == nil {
			return nil, errors.New("adapter did not register a cleanup function")
		}
		return &connectionInstance{externalClose: closeFn, externalFailure: failFn}, nil
	}
	if c.FRP == "" {
		config, err := connectionCoreConfig(p, c, role, key, noise)
		if err != nil {
			return nil, err
		}
		engine, err := NewEngine(config)
		if err != nil {
			return nil, err
		}
		if err = engine.Start(); err != nil {
			engine.Close()
			engine.Wait()
			return nil, err
		}
		return &connectionInstance{engine: engine}, nil
	}
	f := connectionFRPConfig(p, c, role, key)
	binary := connectionFRPBinaryPath(role)
	if _, err := os.Stat(binary); err != nil {
		return nil, errors.New("installed FRP binary is unavailable")
	}
	if err := checkLocalPorts(frpRequestedPorts(f), ""); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "mekrov-connection-test-")
	if err != nil {
		return nil, err
	}
	if err = writeFRPFiles(f, dir, f.bindHost()); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	child, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(child, binary, "-c", filepath.Join(dir, "config.toml"))
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	cmd.Env = []string{}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasSuffix(strings.ToLower(key), "_proxy") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, err
	}
	inst := &connectionInstance{process: cmd, directory: dir, cancel: cancel, done: make(chan struct{})}
	go func() { inst.processErr = cmd.Wait(); close(inst.done) }()
	return inst, nil
}

// Authenticated challenge protocol: requests bind the case, random nonce,
// operation and exact length. Responses also bind the SHA-256 payload digest.
// An unrelated listener, stale reply or corruption cannot be reported PASS.
const (
	connectionPing        byte = 1
	connectionUpload      byte = 2
	connectionDownload    byte = 3
	connectionFinish      byte = 4
	connectionHeaderSize       = 64
	connectionReplySize        = 88
	connectionMaxPayload       = 4 << 20
	connectionMaxDatagram      = 1024
)

var connectionMagic = [8]byte{'M', 'K', 'V', 'C', 'H', 'K', '0', '1'}

func connectionMAC(key, b []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return m.Sum(nil)
}
func connectionRequest(key []byte, op byte, size int) ([]byte, error) {
	if size < 0 || size > connectionMaxPayload {
		return nil, errors.New("invalid transfer size")
	}
	b := make([]byte, connectionHeaderSize)
	copy(b, connectionMagic[:])
	b[8] = op
	binary.BigEndian.PutUint32(b[12:16], uint32(size))
	if _, err := rand.Read(b[16:32]); err != nil {
		return nil, err
	}
	copy(b[32:], connectionMAC(key, b[:32]))
	return b, nil
}
func parseConnectionRequest(key, b []byte, max int) (byte, int, error) {
	if len(b) != connectionHeaderSize || !bytes.Equal(b[:8], connectionMagic[:]) || !hmac.Equal(b[32:], connectionMAC(key, b[:32])) {
		return 0, 0, errors.New("invalid or unauthenticated challenge")
	}
	op, size := b[8], int(binary.BigEndian.Uint32(b[12:16]))
	if size < 0 || size > max || ((op == connectionPing || op == connectionFinish) && size != 0) || ((op == connectionUpload || op == connectionDownload) && size == 0) || (op != connectionPing && op != connectionUpload && op != connectionDownload && op != connectionFinish) {
		return 0, 0, errors.New("invalid challenge operation/length")
	}
	return op, size, nil
}
func connectionReply(key, req []byte, payload []byte) []byte {
	r := make([]byte, connectionReplySize)
	copy(r, connectionMagic[:])
	copy(r[8:24], req[16:32])
	digest := sha256.Sum256(payload)
	copy(r[24:56], digest[:])
	signed := append(append([]byte(nil), req[:32]...), r[:56]...)
	copy(r[56:], connectionMAC(key, signed))
	return r
}
func verifyConnectionReply(key, req, reply, payload []byte) error {
	if len(reply) != connectionReplySize || !hmac.Equal(connectionReply(key, req, payload), reply) {
		return errors.New("authenticated response or payload digest mismatch")
	}
	return nil
}
func writeConnectionBytes(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func connectionTCPAnswer(c net.Conn, key []byte) bool {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	req := make([]byte, connectionHeaderSize)
	if _, err := io.ReadFull(c, req); err != nil {
		return false
	}
	op, size, err := parseConnectionRequest(key, req, connectionMaxPayload)
	if err != nil {
		return false
	}
	data := make([]byte, size)
	if op == connectionUpload {
		if _, err = io.ReadFull(c, data); err != nil {
			return false
		}
	}
	if op == connectionDownload {
		if _, err = rand.Read(data); err != nil {
			return false
		}
	}
	if err = writeConnectionBytes(c, connectionReply(key, req, data)); err != nil {
		return false
	}
	if op == connectionDownload {
		_ = writeConnectionBytes(c, data)
	}
	return op == connectionFinish
}
func connectionUDPAnswer(key, packet []byte) ([]byte, bool) {
	if len(packet) < connectionHeaderSize {
		return nil, false
	}
	req := packet[:connectionHeaderSize]
	op, size, err := parseConnectionRequest(key, req, connectionMaxDatagram)
	if err != nil {
		return nil, false
	}
	data := make([]byte, size)
	if op == connectionUpload {
		if len(packet) != connectionHeaderSize+size {
			return nil, false
		}
		copy(data, packet[connectionHeaderSize:])
	} else {
		if len(packet) != connectionHeaderSize {
			return nil, false
		}
		if op == connectionDownload {
			if _, err = rand.Read(data); err != nil {
				return nil, false
			}
		}
	}
	r := connectionReply(key, req, data)
	if op == connectionDownload {
		r = append(r, data...)
	}
	return r, op == connectionFinish
}

type connectionBackend struct {
	ln         net.Listener
	udp        *net.UDPConn
	mu         sync.Mutex
	closed     bool
	active     map[net.Conn]struct{}
	wg         sync.WaitGroup
	finished   chan struct{}
	finishOnce sync.Once
}

func startConnectionBackend(protocol string, port int, key []byte) (*connectionBackend, error) {
	b := &connectionBackend{active: map[net.Conn]struct{}{}, finished: make(chan struct{})}
	if protocol == "tcp" {
		ln, err := net.Listen("tcp", addrFor("127.0.0.1", port))
		if err != nil {
			return nil, err
		}
		b.ln = ln
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				b.mu.Lock()
				if b.closed || len(b.active) >= 16 {
					b.mu.Unlock()
					c.Close()
					continue
				}
				b.active[c] = struct{}{}
				b.wg.Add(1)
				b.mu.Unlock()
				go func() {
					defer b.wg.Done()
					if connectionTCPAnswer(c, key) {
						b.finishOnce.Do(func() { close(b.finished) })
					}
					b.mu.Lock()
					delete(b.active, c)
					b.mu.Unlock()
				}()
			}
		}()
	} else {
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			return nil, err
		}
		b.udp = u
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			buf := make([]byte, 2048)
			for {
				n, from, err := u.ReadFromUDP(buf)
				if err != nil {
					return
				}
				r, finish := connectionUDPAnswer(key, buf[:n])
				if r != nil {
					_ = u.SetWriteDeadline(time.Now().Add(time.Second))
					if _, err := u.WriteToUDP(r, from); err == nil && finish {
						b.finishOnce.Do(func() { close(b.finished) })
					}
				}
			}
		}()
	}
	return b, nil
}
func (b *connectionBackend) close() {
	b.mu.Lock()
	b.closed = true
	if b.ln != nil {
		b.ln.Close()
	}
	if b.udp != nil {
		b.udp.Close()
	}
	for c := range b.active {
		_ = c.Close()
	}
	b.mu.Unlock()
	b.wg.Wait()
}

func connectionTransfer(ctx context.Context, protocol, address string, key []byte, op byte, size int) (time.Duration, error) {
	req, err := connectionRequest(key, op, size)
	if err != nil {
		return 0, err
	}
	data := make([]byte, size)
	if op == connectionUpload {
		if _, err = rand.Read(data); err != nil {
			return 0, err
		}
	}
	// Transfer timing begins before connection establishment: conservative,
	// application-visible goodput includes setup and the final integrity proof.
	start := time.Now()
	c, err := (&net.Dialer{}).DialContext(ctx, protocol, address)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(6 * time.Second)
	}
	_ = c.SetDeadline(deadline)
	if protocol == "udp" {
		if size > connectionMaxDatagram {
			return 0, errors.New("datagram too large")
		}
		if op == connectionUpload {
			reqAndData := append(append([]byte(nil), req...), data...)
			_, err = c.Write(reqAndData)
		} else {
			_, err = c.Write(req)
		}
		if err != nil {
			return 0, err
		}
		reply := make([]byte, connectionReplySize+connectionMaxDatagram+1)
		n, err := c.Read(reply)
		if err != nil {
			return 0, err
		}
		expected := connectionReplySize
		if op == connectionDownload {
			expected += size
		}
		if n != expected {
			return 0, errors.New("datagram response length mismatch")
		}
		if op == connectionDownload {
			copy(data, reply[connectionReplySize:n])
		}
		err = verifyConnectionReply(key, req, reply[:connectionReplySize], data)
	} else {
		if err = writeConnectionBytes(c, req); err != nil {
			return 0, err
		}
		if op == connectionUpload {
			if err = writeConnectionBytes(c, data); err != nil {
				return 0, err
			}
		}
		reply := make([]byte, connectionReplySize)
		if _, err = io.ReadFull(c, reply); err != nil {
			return 0, err
		}
		if op == connectionDownload {
			if _, err = io.ReadFull(c, data); err != nil {
				return 0, err
			}
		}
		err = verifyConnectionReply(key, req, reply, data)
	}
	return time.Since(start), err
}

type connectionMeasure struct {
	RTTms                float64
	Received, Attempts   int
	Up, Down             float64
	UpBytes, DownBytes   int
	UploadOK, DownloadOK bool
	Error                string
}

func boundedConnectionTransfer(ctx context.Context, protocol, address string, key []byte, op byte, size int, limit time.Duration) (time.Duration, error) {
	c, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return connectionTransfer(c, protocol, address, key, op, size)
}
func connectionDirection(ctx context.Context, protocol, address string, key []byte, op byte) (float64, int, error) {
	// Datagram results measure verified datagram payload goodput, not stream bandwidth.
	if protocol == "udp" {
		start := time.Now()
		const samples = 16
		successes := 0
		var mu sync.Mutex
		var last error
		var wg sync.WaitGroup
		for i := 0; i < samples; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := boundedConnectionTransfer(ctx, protocol, address, key, op, connectionMaxDatagram, 3*time.Second)
				mu.Lock()
				if err == nil {
					successes++
				} else {
					last = err
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
		verified := successes * connectionMaxDatagram
		if successes != samples {
			return float64(verified*8) / time.Since(start).Seconds() / 1e6, verified, fmt.Errorf("%d/%d datagrams verified: %v", successes, samples, last)
		}
		return float64(verified*8) / time.Since(start).Seconds() / 1e6, verified, nil
	}
	// Ramp conservatively, stop after a sufficiently long sample, at most
	// 6.6 MiB per direction and one verified stream at any time.
	var speed float64
	total := 0
	for _, size := range []int{64 << 10, 512 << 10, 2 << 20, 4 << 20} {
		d, err := boundedConnectionTransfer(ctx, protocol, address, key, op, size, 5*time.Second)
		if err != nil {
			return speed, total, err
		}
		total += size
		speed = float64(size*8) / d.Seconds() / 1e6
		if d >= 1500*time.Millisecond {
			break
		}
	}
	return speed, total, nil
}
func measureConnection(ctx context.Context, protocol, address string, key []byte) connectionMeasure {
	var r connectionMeasure
	var durations []float64
	for i := 0; i < 5; i++ {
		r.Attempts++
		d, err := boundedConnectionTransfer(ctx, protocol, address, key, connectionPing, 0, 1500*time.Millisecond)
		if err == nil {
			durations = append(durations, float64(d.Microseconds())/1000)
			r.Received++
		} else {
			r.Error = err.Error()
		}
	}
	if len(durations) == 0 {
		return r
	}
	sort.Float64s(durations)
	r.RTTms = durations[len(durations)/2]
	var upErr, downErr error
	r.Up, r.UpBytes, upErr = connectionDirection(ctx, protocol, address, key, connectionUpload)
	r.Down, r.DownBytes, downErr = connectionDirection(ctx, protocol, address, key, connectionDownload)
	r.UploadOK = upErr == nil
	r.DownloadOK = downErr == nil
	if joined := errors.Join(upErr, downErr); joined != nil {
		r.Error = joined.Error()
	}
	return r
}
func connectionCaseLabel(c connectionCase) string {
	if c.XDI {
		return "Mekrov xDiRvs"
	}
	return c.ID
}
func printConnectionMeasure(c connectionCase, r connectionMeasure) {
	label := connectionCaseLabel(c)
	if c.Protocol == "udp" {
		label += " (UDP)"
	}
	if r.Received == 0 {
		fmt.Printf("  %-22s FAIL  %d/%d probes · %s\n", label, r.Received, r.Attempts, safeLog(r.Error))
		return
	}
	state := "PASS"
	if r.Received != r.Attempts || !r.UploadOK || !r.DownloadOK {
		state = "PARTIAL/FAIL"
	}
	up, down := "—", "—"
	if r.UploadOK {
		up = fmt.Sprintf("%.2f", r.Up)
	}
	if r.DownloadOK {
		down = fmt.Sprintf("%.2f", r.Down)
	}
	fmt.Printf("  %-22s %-12s  RTT %.1f ms · %d/%d probes · UP %s / DOWN %s Mbps\n", label, state, r.RTTms, r.Received, r.Attempts, up, down)
	if state != "PASS" {
		fmt.Printf("    verified payload up=%d down=%d bytes · %s\n", r.UpBytes, r.DownBytes, safeLog(r.Error))
	}
}

func connectionTestReady(ctx context.Context, p connectionPlan, started map[string]*connectionInstance) bool {
	// Look for an authenticated application reply, not just "Connected".
	var wg sync.WaitGroup
	var mu sync.Mutex
	ready := false
	for _, id := range p.Cases {
		c, _, _ := connectionCaseByID(id)
		inst := started[id]
		if inst == nil || inst.failure() != nil {
			continue
		}
		_, pub, _ := connectionPorts(p, c)
		key := connectionKey(p, c, "payload")
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := boundedConnectionTransfer(ctx, c.Protocol, addrFor("127.0.0.1", pub), key, connectionPing, 0, 750*time.Millisecond); err == nil {
				mu.Lock()
				ready = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return ready
}

func runConnectionTestServer() (retErr error) {
	title("CONNECTION TEST", "Iran / listening host · isolated actual network measurement")
	host, err := promptHost("Public IP or domain of this server", autoHost())
	if err != nil {
		return err
	}
	base, err := promptInt("Free test port range start", 28000, 1024, 65535-3*len(connectionCases)+1)
	if err != nil {
		return err
	}
	heading("TEST SELECTION")
	text("  1  All regular transports (includes installed FRP carriers)", "dim")
	for i, c := range connectionCases {
		fmt.Printf("  %d  %s\n", i+2, connectionCaseLabel(c))
	}
	selection, err := promptInt("Choose test", 1, 1, len(connectionCases)+1)
	if err != nil {
		return err
	}
	var ids []string
	if selection == 1 {
		for _, c := range connectionCases {
			if !c.Ethernet && !c.XDI {
				ids = append(ids, c.ID)
			}
		}
		if net.ParseIP(host).To4() != nil {
			yes, e := promptBool("Also test experimental Ethernet carrier (requires exact peer IPv4)", false)
			if e != nil {
				return e
			}
			if yes {
				ids = append(ids, "mekrov-ethernet")
			}
		}
		if connectionXDIStarter != nil {
			yes, e := promptBool("Also test xDiRvs (ICMP Echo, separate raw-socket adapter)", false)
			if e != nil {
				return e
			}
			if yes {
				ids = append(ids, "xdi-rvs")
			}
		}
	} else {
		ids = []string{connectionCases[selection-2].ID}
	}
	peer := ""
	for _, id := range ids {
		if id == "mekrov-ethernet" {
			peer, err = promptHost("Foreign server IPv4 address", peer)
			if err != nil {
				return err
			}
		}
	}
	idbytes := make([]byte, 4)
	if _, err = rand.Read(idbytes); err != nil {
		return err
	}
	id := "mkvcheck-" + hex.EncodeToString(idbytes)
	master, err := newServer(id, host, "reverse", "tcp", "balanced", "mekrov-tcp", base, base+1, base+2)
	if err != nil {
		return err
	}
	p := connectionPlan{Version: 1, Build: version, ID: id, Host: host, Base: base, Token: master.Token, Cert: master.CertPEM, Noise: master.NoisePublic, Cases: ids, EthernetPeer: peer}
	if err = p.validate(); err != nil {
		return err
	}
	heading("CONTROL PORTS")
	for _, id := range ids {
		c, _, _ := connectionCaseByID(id)
		ctrl, _, _ := connectionPorts(p, c)
		if c.XDI {
			fmt.Printf("  %-22s ICMP Echo (no TCP/UDP control port)\n", connectionCaseLabel(c))
			continue
		}
		proto := "tcp"
		if isUDPTransport(c.Transport) {
			proto = "udp"
		}
		if c.FRP == "kcp" || c.FRP == "quic" {
			proto = "tcp + udp"
		}
		fmt.Printf("  %-22s %d/%s\n", id, ctrl, proto)
	}
	text("  Temporary control listeners only. Test service/backend ports bind to localhost.", "dim")
	text("  Stream tests use up to 6.6 MiB in each direction per case; test one transport to reduce traffic.", "gold")
	text("  No existing service, firewall or host network settings are changed. Raw modes require permission.", "dim")
	text("  xDiRvs uses its own temporary adapter unit. Smart/KCP Auto are policies over tested carriers; extended TUN tests remain separate.", "dim")
	if !confirm("Run isolated Connection Test") {
		return nil
	}
	sig, cancelSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancelSig()
	ctx, cancel := context.WithTimeout(sig, 12*time.Minute)
	defer cancel()
	started := map[string]*connectionInstance{}
	defer func() {
		var cleanup error
		for _, inst := range started {
			cleanup = errors.Join(cleanup, inst.close())
		}
		if cleanup != nil {
			text("  Temporary listener cleanup incomplete; check the reported instance.", "gold")
			retErr = errors.Join(retErr, cleanup)
		} else {
			text("  Temporary test listeners removed.", "green")
		}
	}()
	var active []string
	failures := 0
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c, _, _ := connectionCaseByID(id)
		inst, err := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
		if err != nil {
			fmt.Printf("  %-22s FAIL START: %s\n", id, safeLog(err.Error()))
			failures++
			continue
		}
		started[id] = inst
		active = append(active, id)
	}
	if len(active) == 0 {
		return errors.New("no test transport could start")
	}
	p.Cases = active
	link, err := encodeConnectionPlan(p)
	if err != nil {
		return err
	}
	fmt.Println("\nCopy this private link ONE time into Connection Test on the foreign server.\n" + link)
	text("  Waiting up to 3 minutes for a verified test backend on the other host...", "gold")
	waitCtx, waitCancel := context.WithTimeout(ctx, 3*time.Minute)
	for waitCtx.Err() == nil {
		if connectionTestReady(waitCtx, p, started) {
			break
		}
		select {
		case <-waitCtx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	firstReady := waitCtx.Err() == nil
	waitCancel()
	if firstReady {
		select {
		case <-ctx.Done():
		case <-time.After(8 * time.Second):
		}
	}
	heading("ACTUAL CONNECTION RESULTS")
	text("  RTT = median authenticated application probe (includes stream setup).", "dim")
	text("  UP = Iran → foreign; DOWN = foreign → Iran. Rates are verified application payload, not line capacity.", "dim")
	text("  UDP rates use a small parallel datagram burst; not directly comparable with stream goodput.", "dim")
	var reachable []connectionCase
	for _, id := range active {
		if ctx.Err() != nil {
			fmt.Printf("  %-22s NOT TESTED (test deadline or cancellation)\n", id)
			failures++
			continue
		}
		c, _, _ := connectionCaseByID(id)
		inst := started[id]
		if err := inst.failure(); err != nil {
			fmt.Printf("  %-22s FAIL: %s\n", id, safeLog(err.Error()))
			failures++
			continue
		}
		_, pub, _ := connectionPorts(p, c)
		routeCtx, routeCancel := context.WithTimeout(ctx, 35*time.Second)
		result := measureConnection(routeCtx, c.Protocol, addrFor("127.0.0.1", pub), connectionKey(p, c, "payload"))
		routeCancel()
		printConnectionMeasure(c, result)
		if result.Received > 0 {
			reachable = append(reachable, c)
		}
		if result.Received != result.Attempts || !result.UploadOK || !result.DownloadOK {
			failures++
		}
	}
	heading("SUMMARY")
	fmt.Printf("  %d/%d selected transports verified completely. %d failed, partial or not tested.\n", len(ids)-failures, len(ids), failures)
	finishAcknowledged := false
	for _, c := range reachable {
		_, pub, _ := connectionPorts(p, c)
		if _, err := boundedConnectionTransfer(ctx, c.Protocol, addrFor("127.0.0.1", pub), connectionKey(p, c, "payload"), connectionFinish, 0, time.Second); err == nil {
			finishAcknowledged = true
			break
		}
	}
	if finishAcknowledged {
		text("  Foreign accepted the cleanup request.", "green")
	} else {
		text("  Foreign cleanup not acknowledged. Stop the foreign test with Ctrl+C (automatic deadline also applies).", "gold")
	}
	text("  No result is a guarantee of future uptime.", "dim")
	return nil
}

func runConnectionTestClient() (retErr error) {
	title("CONNECTION TEST", "Foreign / connecting host · private test link")
	link, err := readPairLink("Paste Connection Test link")
	if err != nil {
		return err
	}
	p, err := decodeConnectionPlan(link)
	if err != nil {
		return err
	}
	fmt.Printf("  Peer %s · %d selected transports · no permanent config changes\n", p.Host, len(p.Cases))
	if !confirm("Run temporary Connection Test client") {
		return nil
	}
	sig, cancelSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancelSig()
	ctx, cancel := context.WithTimeout(sig, 14*time.Minute)
	defer cancel()
	started := []*connectionInstance{}
	backends := []*connectionBackend{}
	defer func() {
		var cleanup error
		for _, inst := range started {
			cleanup = errors.Join(cleanup, inst.close())
		}
		for _, b := range backends {
			b.close()
		}
		if cleanup != nil {
			text("  Temporary instance cleanup incomplete; check the reported instance.", "gold")
			retErr = errors.Join(retErr, cleanup)
		} else {
			text("  Temporary test instances removed.", "green")
		}
	}()
	for _, id := range p.Cases {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c, _, _ := connectionCaseByID(id)
		_, _, target := connectionPorts(p, c)
		backend, err := startConnectionBackend(c.Protocol, target, connectionKey(p, c, "payload"))
		if err != nil {
			fmt.Printf("  %-22s FAIL BACKEND: %s\n", id, safeLog(err.Error()))
			continue
		}
		inst, err := startConnectionInstance(ctx, p, c, "client", "", "")
		if err != nil {
			backend.close()
			fmt.Printf("  %-22s FAIL START: %s\n", id, safeLog(err.Error()))
			continue
		}
		backends = append(backends, backend)
		started = append(started, inst)
		fmt.Printf("  %-22s started (await verified server test)\n", id)
	}
	if len(started) == 0 {
		return errors.New("no Connection Test client instance started")
	}
	text("  Leave this terminal open until Iran finishes. Ctrl+C stops the test (automatic cleanup within 14 minutes).", "gold")
	done := make(chan struct{})
	var once sync.Once
	for _, b := range backends {
		go func() {
			select {
			case <-b.finished:
				once.Do(func() { close(done) })
			case <-ctx.Done():
			}
		}()
	}
	select {
	case <-done:
		// Allow the authenticated finish acknowledgement to traverse the carrier before closing it.
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
		}
	case <-ctx.Done():
	}
	return nil
}
