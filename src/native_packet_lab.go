// Experimental, explicitly gated native packet carrier. No firewall or system
// settings are modified. Not a production transport or Paqet wire protocol.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"golang.org/x/sys/unix"
)

const nativePacketLabMode = "raw-ethernet-lab"
const nativePacketMTU = 1200
const nativePacketHeader = 20

// IPv4 pseudo-header checksum, including TCP segment and data. A nonzero
// result when validating a received segment means it must be discarded.
func nativePacketChecksum(src, dst net.IP, segment []byte) uint16 {
	a, b := src.To4(), dst.To4()
	if a == nil || b == nil {
		return 1
	}
	sum := uint32(6 + len(segment))
	add := func(p []byte) {
		for len(p) >= 2 {
			sum += uint32(binary.BigEndian.Uint16(p))
			p = p[2:]
		}
		if len(p) == 1 {
			sum += uint32(p[0]) << 8
		}
	}
	add(a)
	add(b)
	add(segment)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// The address handed to KCP is the source IPv4 address and TCP port. The
// underlying Ethernet adapter returns only validated TCP segments, not a TCP byte stream.
type nativePacketConn struct {
	wire      net.PacketConn
	local     *net.UDPAddr
	peer      *net.UDPAddr // non-nil on the dialer
	seq       atomic.Uint32
	readMu    sync.Mutex
	readBuf   [65535]byte
	closeOnce sync.Once
	reserveFD int
}

func (p *nativePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: append(net.IP(nil), p.local.IP...), Port: p.local.Port}
}
func (p *nativePacketConn) SetDeadline(t time.Time) error      { return p.wire.SetDeadline(t) }
func (p *nativePacketConn) SetReadDeadline(t time.Time) error  { return p.wire.SetReadDeadline(t) }
func (p *nativePacketConn) SetWriteDeadline(t time.Time) error { return p.wire.SetWriteDeadline(t) }
func (p *nativePacketConn) Close() (err error) {
	p.closeOnce.Do(func() {
		err = p.wire.Close()
		if p.reserveFD >= 0 {
			_ = unix.Close(p.reserveFD)
		}
	})
	return err
}

func (p *nativePacketConn) ReadFrom(dst []byte) (int, net.Addr, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()
	for {
		n, a, err := p.wire.ReadFrom(p.readBuf[:])
		if err != nil {
			return 0, nil, err
		}
		ip, ok := a.(*net.IPAddr)
		if !ok || ip == nil || ip.IP.To4() == nil || n < nativePacketHeader || n > nativePacketHeader+nativePacketMTU {
			continue
		}
		h := p.readBuf[:n]
		sport, dport := int(binary.BigEndian.Uint16(h)), int(binary.BigEndian.Uint16(h[2:]))
		// Reject options, handshake/close/control segments and unrelated traffic.
		if sport == 0 || dport != p.local.Port || h[12] != 5<<4 || h[13] != 0x18 || n == nativePacketHeader {
			continue
		}
		if p.peer != nil && (sport != p.peer.Port || !ip.IP.Equal(p.peer.IP)) {
			continue
		}
		if nativePacketChecksum(ip.IP, p.local.IP, h) != 0 {
			continue
		}
		if n-nativePacketHeader > len(dst) {
			continue
		}
		return copy(dst, h[nativePacketHeader:]), &net.UDPAddr{IP: append(net.IP(nil), ip.IP.To4()...), Port: sport}, nil
	}
}

func (p *nativePacketConn) WriteTo(src []byte, addr net.Addr) (int, error) {
	a, ok := addr.(*net.UDPAddr)
	if !ok || a == nil || a.IP.To4() == nil || !validPort(a.Port) {
		return 0, net.InvalidAddrError("native packet carrier requires IPv4 and port")
	}
	if p.peer != nil && (a.Port != p.peer.Port || !a.IP.Equal(p.peer.IP)) {
		return 0, net.InvalidAddrError("unexpected packet peer")
	}
	if len(src) == 0 || len(src) > nativePacketMTU {
		return 0, errors.New("native packet exceeds lab MTU")
	}
	var buf [nativePacketHeader + nativePacketMTU]byte
	s := buf[:nativePacketHeader+len(src)]
	binary.BigEndian.PutUint16(s, uint16(p.local.Port))
	binary.BigEndian.PutUint16(s[2:], uint16(a.Port))
	binary.BigEndian.PutUint32(s[4:], p.seq.Add(uint32(len(src)))-uint32(len(src)))
	s[12], s[13] = 5<<4, 0x18
	binary.BigEndian.PutUint16(s[14:], 65535)
	copy(s[nativePacketHeader:], src)
	binary.BigEndian.PutUint16(s[16:], nativePacketChecksum(p.local.IP, a.IP, s))
	n, err := p.wire.WriteTo(s, &net.IPAddr{IP: a.IP})
	if err != nil {
		return 0, err
	}
	if n != len(s) {
		return 0, errors.New("short raw packet write")
	}
	return len(src), nil
}

// Reserve the local TCP number without listening. This avoids collisions with
// ordinary listening services. A privileged, isolated network fixture is still
// required to evaluate kernel-generated resets, ingress filtering and routing.
func openNativePacket(c Config, local net.IP, port int, peer *net.UDPAddr) (*nativePacketConn, error) {
	ip := local.To4()
	if ip == nil || ip.IsUnspecified() {
		return nil, errors.New("native packet lab requires concrete local IPv4")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, err
	}
	closeFD := true
	defer func() {
		if closeFD {
			_ = unix.Close(fd)
		}
	}()
	sa := &unix.SockaddrInet4{Port: port}
	copy(sa.Addr[:], ip)
	if err = unix.Bind(fd, sa); err != nil {
		return nil, fmt.Errorf("reserve native packet port: %w", err)
	}
	bound, err := unix.Getsockname(fd)
	if err != nil {
		return nil, err
	}
	port = bound.(*unix.SockaddrInet4).Port
	wire, err := openNativeEthernet(c, ip, port, peer)
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET Ethernet socket (requires CAP_NET_RAW): %w", err)
	}
	p := &nativePacketConn{wire: wire, local: &net.UDPAddr{IP: append(net.IP(nil), ip...), Port: port}, peer: peer, reserveFD: fd}
	var seed [4]byte
	if _, err = rand.Read(seed[:]); err != nil {
		_ = wire.Close()
		return nil, err
	}
	p.seq.Store(binary.BigEndian.Uint32(seed[:]))
	closeFD = false
	return p, nil
}

func checkNativePacketMode(c Config) error {
	if c.PacketCarrier == "" {
		if c.PacketPeerIPv4 != "" {
			return errors.New("Ethernet peer requires Ethernet carrier")
		}
		return nil
	}
	if c.PacketCarrier != nativePacketLabMode {
		return errors.New("unknown native packet carrier")
	}
	if c.Mode != "tcp" || len(c.Endpoints) != 1 || c.Endpoints[0].Transport != "mekrov-tcp" || c.NoisePublic == "" {
		return errors.New("packet carrier lab supports a single Noise-enabled Mekrov TCP route")
	}
	h, _, err := net.SplitHostPort(c.Endpoints[0].Address)
	if err != nil || net.ParseIP(h).To4() == nil {
		return errors.New("packet carrier lab requires a literal IPv4 peer")
	}
	if c.ListenHost != "" && net.ParseIP(c.ListenHost).To4() == nil {
		return errors.New("Ethernet carrier requires IPv4 bind")
	}
	host := net.ParseIP(h)
	if host.IsUnspecified() || host.IsMulticast() || host.Equal(net.IPv4bcast) {
		return errors.New("Ethernet carrier requires concrete unicast IPv4")
	}
	if c.Role == "server" {
		remote := net.ParseIP(c.PacketPeerIPv4)
		if remote.To4() == nil || remote.IsUnspecified() || remote.IsMulticast() || remote.Equal(net.IPv4bcast) || remote.Equal(host) {
			return errors.New("Ethernet carrier requires the connecting server IPv4")
		}
		bind := net.ParseIP(c.ListenHost)
		if bind != nil && !bind.IsUnspecified() && !bind.Equal(host) {
			return errors.New("Ethernet carrier requires local bind matching the advertised address")
		}
	} else if c.PacketPeerIPv4 != "" {
		return errors.New("client Ethernet peer comes from the pairing link")
	}
	return nil
}

// An independent AEAD key protects KCP datagrams before state allocation.
// The normal Noise handshake and authenticated Mekrov lane remain mandatory.
func nativePacketCrypt(c Config) (kcp.BlockCrypt, error) {
	key, err := pairingSecret(c.Token)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("Mekrov native packet lab v1 KCP datagrams"))
	return kcp.NewAESGCMCrypt(mac.Sum(nil))
}

type nativePacketListener struct {
	*kcp.Listener
	pc   net.PacketConn
	once sync.Once
}

func (l *nativePacketListener) Close() (err error) {
	l.once.Do(func() { err = errors.Join(l.Listener.Close(), l.pc.Close()) })
	return err
}
func (l *nativePacketListener) Accept() (net.Conn, error) {
	s, err := l.AcceptKCP()
	if err != nil {
		return nil, err
	}
	return &nativePacketStream{UDPSession: s}, nil
}

// Do not apply native TCP kernel-window policy to this carrier; KCP has its
// own congestion control and reliable stream. Explicit lab tuning is bounded.
type nativePacketStream struct{ *kcp.UDPSession }

func tuneNativePacket(s *kcp.UDPSession) {
	s.SetStreamMode(true)
	s.SetNoDelay(1, 20, 2, 0)
	s.SetWindowSize(128, 128)
	s.SetMtu(nativePacketMTU)
}
func acceptNativePacket(c Config, pc net.PacketConn) (Acceptor, error) {
	block, err := nativePacketCrypt(c)
	if err != nil {
		pc.Close()
		return nil, err
	}
	l, err := kcp.ServeConn(block, 0, 0, pc)
	if err != nil {
		pc.Close()
		return nil, err
	}
	ln := &nativePacketListener{Listener: l, pc: pc}
	return newSessionAcceptor(ln, func(ctx context.Context, raw net.Conn) (Session, error) {
		tuneNativePacket(raw.(*nativePacketStream).UDPSession)
		secured, err := noiseHandshake(raw, c, true)
		if err != nil {
			return nil, err
		}
		return wrapYam(secured, true, c)
	}), nil
}
func dialNativePacket(ctx context.Context, c Config, pc net.PacketConn, peer net.Addr) (Session, error) {
	block, err := nativePacketCrypt(c)
	if err != nil {
		pc.Close()
		return nil, err
	}
	var id [4]byte
	if _, err = rand.Read(id[:]); err != nil {
		pc.Close()
		return nil, err
	}
	raw, err := kcp.NewConn4(binary.LittleEndian.Uint32(id[:]), peer, block, 0, 0, true, pc)
	if err != nil {
		pc.Close()
		return nil, err
	}
	tuneNativePacket(raw)
	cancel := context.AfterFunc(ctx, func() { raw.Close() })
	defer cancel()
	secured, err := noiseHandshake(raw, c, false)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if ctx.Err() != nil {
		raw.Close()
		return nil, ctx.Err()
	}
	return wrapYam(secured, false, c)
}

var nativePacketLabOpen = openNativePacket

func listenNativePacketEndpoint(c Config, ep Endpoint) (Acceptor, error) {
	peer, err := net.ResolveUDPAddr("udp4", ep.Address)
	if err != nil {
		return nil, err
	}
	local := net.ParseIP(c.ListenHost)
	if local == nil || local.IsUnspecified() {
		local = peer.IP
	}
	pc, err := nativePacketLabOpen(c, local, peer.Port, nil)
	if err != nil {
		return nil, err
	}
	return acceptNativePacket(c, pc)
}
func dialNativePacketEndpoint(ctx context.Context, c Config, ep Endpoint) (Session, error) {
	peer, err := net.ResolveUDPAddr("udp4", ep.Address)
	if err != nil {
		return nil, err
	}
	// Determine route-selected source without sending traffic.
	route, err := net.DialUDP("udp4", nil, peer)
	if err != nil {
		return nil, err
	}
	local := route.LocalAddr().(*net.UDPAddr).IP
	route.Close()
	pc, err := nativePacketLabOpen(c, local, 0, peer)
	if err != nil {
		return nil, err
	}
	return dialNativePacket(ctx, c, pc, peer)
}
