// Linux-only, opt-in Ethernet laboratory backend. No host configuration edits.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const ethHeader = 14
const ipv4Header = 20

type ethernetFrameIO interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

type nativeEthernet struct {
	frame  ethernetFrameIO
	local  net.IP
	remote net.IP
	mac    net.HardwareAddr
	next   net.HardwareAddr
	// Only read by the nativePacketConn serialized receiver.
	buf [65536]byte
}

func validEtherMAC(m net.HardwareAddr) bool {
	return len(m) == 6 && m[0]&1 == 0 && !bytes.Equal(m, make([]byte, 6))
}
func ipv4Checksum(p []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(p); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	if len(p)%2 != 0 {
		sum += uint32(p[len(p)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}
func (e *nativeEthernet) LocalAddr() net.Addr                { return &net.IPAddr{IP: e.local} }
func (e *nativeEthernet) Close() error                       { return e.frame.Close() }
func (e *nativeEthernet) SetDeadline(t time.Time) error      { return e.frame.SetDeadline(t) }
func (e *nativeEthernet) SetReadDeadline(t time.Time) error  { return e.frame.SetReadDeadline(t) }
func (e *nativeEthernet) SetWriteDeadline(t time.Time) error { return e.frame.SetWriteDeadline(t) }

func (e *nativeEthernet) WriteTo(segment []byte, a net.Addr) (int, error) {
	peer, ok := a.(*net.IPAddr)
	if !ok || peer == nil || peer.IP.To4() == nil || (e.remote != nil && !e.remote.Equal(peer.IP)) {
		return 0, net.InvalidAddrError("unexpected Ethernet lab peer")
	}
	if len(segment) < nativePacketHeader || len(segment) > nativePacketHeader+nativePacketMTU {
		return 0, errors.New("invalid lab TCP segment")
	}
	var buf [ethHeader + ipv4Header + nativePacketHeader + nativePacketMTU]byte
	f := buf[:ethHeader+ipv4Header+len(segment)]
	copy(f[:6], e.next)
	copy(f[6:12], e.mac)
	binary.BigEndian.PutUint16(f[12:14], unix.ETH_P_IP)
	ip := f[ethHeader : ethHeader+ipv4Header]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipv4Header+len(segment)))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // DF: never fragment lab frames
	ip[8] = 64
	ip[9] = unix.IPPROTO_TCP
	copy(ip[12:16], e.local.To4())
	copy(ip[16:20], peer.IP.To4())
	binary.BigEndian.PutUint16(ip[10:12], ipv4Checksum(ip))
	copy(f[ethHeader+ipv4Header:], segment)
	n, err := e.frame.Write(f)
	if err != nil {
		return 0, err
	}
	if n != len(f) {
		return 0, io.ErrShortWrite
	}
	return len(segment), nil
}
func (e *nativeEthernet) ReadFrom(dst []byte) (int, net.Addr, error) {
	for {
		n, err := e.frame.Read(e.buf[:])
		if err != nil {
			return 0, nil, err
		}
		if n < ethHeader+ipv4Header+nativePacketHeader || n > len(e.buf) {
			continue
		}
		f := e.buf[:n]
		if !bytes.Equal(f[:6], e.mac) || binary.BigEndian.Uint16(f[12:14]) != unix.ETH_P_IP {
			continue
		}
		ip := f[ethHeader : ethHeader+ipv4Header]
		if ip[0] != 0x45 || ip[9] != unix.IPPROTO_TCP || ip[8] == 0 || ipv4Checksum(ip) != 0 || binary.BigEndian.Uint16(ip[6:8])&0xbfff != 0 {
			continue
		}
		if !e.local.Equal(net.IP(ip[16:20])) || (e.remote != nil && !e.remote.Equal(net.IP(ip[12:16]))) {
			continue
		}
		size := int(binary.BigEndian.Uint16(ip[2:4])) - ipv4Header
		if size < nativePacketHeader || size > nativePacketHeader+nativePacketMTU || size > len(dst) || ethHeader+ipv4Header+size > n {
			continue
		}
		return copy(dst, f[ethHeader+ipv4Header:ethHeader+ipv4Header+size]), &net.IPAddr{IP: append(net.IP(nil), ip[12:16]...)}, nil
	}
}

type packetFrameSocket struct {
	*os.File
	raw  syscall.RawConn
	dest *unix.SockaddrLinklayer
}

func (s *packetFrameSocket) Write(p []byte) (int, error) {
	var sendErr error
	err := s.raw.Write(func(fd uintptr) bool {
		for {
			sendErr = unix.Sendto(int(fd), p, unix.MSG_DONTWAIT, s.dest)
			if sendErr == unix.EINTR {
				continue
			}
			return sendErr != unix.EAGAIN && sendErr != unix.EWOULDBLOCK
		}
	})
	if err != nil {
		return 0, err
	}
	if sendErr != nil {
		return 0, sendErr
	}
	return len(p), nil
}

func packetNetworkOrder(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

// Limit the socket to the exact two endpoints and the reserved local port.
// This is a private socket filter, not an iptables/nftables rule.
func ethernetLabFilter(local, remote net.IP, port int) ([]unix.SockFilter, error) {
	a := binary.BigEndian.Uint32(local.To4())
	b := binary.BigEndian.Uint32(remote.To4())
	raw, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.ETH_P_IP, SkipFalse: 10},
		bpf.LoadAbsolute{Off: 14, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x45, SkipFalse: 8},
		bpf.LoadAbsolute{Off: 23, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.IPPROTO_TCP, SkipFalse: 6},
		bpf.LoadAbsolute{Off: 26, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: b, SkipFalse: 4},
		bpf.LoadAbsolute{Off: 30, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: a, SkipFalse: 2},
		bpf.LoadAbsolute{Off: 36, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(port), SkipTrue: 1},
		bpf.RetConstant{Val: 0},
		bpf.RetConstant{Val: 65535},
	})
	if err != nil {
		return nil, err
	}
	out := make([]unix.SockFilter, len(raw))
	for i, x := range raw {
		out[i] = unix.SockFilter{Code: x.Op, Jt: x.Jt, Jf: x.Jf, K: x.K}
	}
	return out, nil
}

// Only inspect the kernel routing and neighbor tables; never change them.
type ethernetRoute struct {
	Device          string `json:"dev"`
	Gateway         string `json:"gateway"`
	PreferredSource string `json:"prefsrc"`
	Source          string `json:"src"`
}
type ethernetNeighbor struct {
	Device      string   `json:"dev"`
	Destination string   `json:"dst"`
	MAC         string   `json:"lladdr"`
	State       []string `json:"state"`
}

func parseEthernetRoute(routes []ethernetRoute, local, remote net.IP) (string, string, error) {
	if len(routes) != 1 {
		return "", "", errors.New("Ethernet carrier requires one selected IPv4 route")
	}
	r := routes[0]
	source := r.PreferredSource
	if source == "" {
		source = r.Source
	}
	if !local.Equal(net.ParseIP(source)) || r.Device == "" || r.Device == "lo" {
		return "", "", errors.New("Ethernet route source does not match local IPv4/interface")
	}
	next := r.Gateway
	if next == "" {
		next = remote.String()
	}
	if net.ParseIP(next).To4() == nil {
		return "", "", errors.New("Ethernet route has no IPv4 next hop")
	}
	return r.Device, next, nil
}

var errEthernetNeighborUnresolved = errors.New("Ethernet next-hop MAC not resolved in kernel neighbor table")

func parseEthernetNeighbor(entries []ethernetNeighbor, dev, hop string) (net.HardwareAddr, error) {
	var result net.HardwareAddr
	for _, n := range entries {
		if n.Device != dev || n.Destination != hop {
			continue
		}
		bad := false
		for _, state := range n.State {
			if state == "INCOMPLETE" || state == "FAILED" || state == "NOARP" {
				bad = true
			}
		}
		if bad {
			continue
		}
		mac, err := net.ParseMAC(n.MAC)
		if err != nil || !validEtherMAC(mac) {
			continue
		}
		if result != nil && !bytes.Equal(result, mac) {
			return nil, errors.New("Ethernet route has conflicting neighbor MAC addresses")
		}
		result = mac
	}
	if result == nil {
		return nil, errEthernetNeighborUnresolved
	}
	return result, nil
}
func ethernetPeer(c Config) net.IP {
	if c.Role == "server" {
		return net.ParseIP(c.PacketPeerIPv4).To4()
	}
	if len(c.Endpoints) != 1 {
		return nil
	}
	host, _, err := net.SplitHostPort(c.Endpoints[0].Address)
	if err != nil {
		return nil
	}
	return net.ParseIP(host).To4()
}

// Consult the cache first; only an unresolved next hop permits a bounded
// local-link ARP query. Never probe arbitrary IPs or install neighbor entries.
func resolveEthernetNeighbor(ctx context.Context, entries []ethernetNeighbor, dev, hop string, local net.IP, probe func(context.Context, string, net.IP, net.IP) (net.HardwareAddr, error)) (net.HardwareAddr, error) {
	mac, err := parseEthernetNeighbor(entries, dev, hop)
	if !errors.Is(err, errEthernetNeighborUnresolved) {
		return mac, err
	}
	mac, err = probe(ctx, dev, local, net.ParseIP(hop).To4())
	if err != nil {
		return nil, fmt.Errorf("Ethernet next-hop discovery on %s for %s: %w", dev, hop, err)
	}
	if !validEtherMAC(mac) {
		return nil, errors.New("Ethernet discovery did not return valid unicast MAC")
	}
	return mac, nil
}
func resolveEthernetRoute(local, remote net.IP) (string, net.HardwareAddr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "get", remote.String()).Output()
	if err != nil {
		return "", nil, fmt.Errorf("read Ethernet route: %w", err)
	}
	var routes []ethernetRoute
	if err = json.Unmarshal(output, &routes); err != nil {
		return "", nil, err
	}
	dev, hop, err := parseEthernetRoute(routes, local, remote)
	if err != nil {
		return "", nil, err
	}
	output, err = exec.CommandContext(ctx, "ip", "-j", "-4", "neigh", "show", "to", hop, "dev", dev).Output()
	if err != nil {
		return "", nil, fmt.Errorf("read Ethernet neighbor: %w", err)
	}
	var entries []ethernetNeighbor
	if err = json.Unmarshal(output, &entries); err != nil {
		return "", nil, err
	}
	mac, err := resolveEthernetNeighbor(ctx, entries, dev, hop, local, discoverEthernetMAC)
	return dev, mac, err
}

func openNativeEthernet(c Config, local net.IP, port int, peer *net.UDPAddr) (net.PacketConn, error) {
	remote := ethernetPeer(c)
	if remote == nil || remote.IsUnspecified() || remote.IsMulticast() || remote.Equal(local) || (peer != nil && !remote.Equal(peer.IP)) {
		return nil, errors.New("Ethernet requires the exact remote IPv4 address")
	}
	dev, next, err := resolveEthernetRoute(local, remote)
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, fmt.Errorf("Ethernet interface: %w", err)
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || !validEtherMAC(iface.HardwareAddr) || iface.MTU < ipv4Header+nativePacketHeader+nativePacketMTU {
		return nil, errors.New("Ethernet requires an active Ethernet interface with sufficient MTU")
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	found := false
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(local) {
			found = true
		}
	}
	if !found {
		return nil, errors.New("local IPv4 address is not assigned to the selected interface")
	}
	protocol := packetNetworkOrder(unix.ETH_P_IP)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		return nil, err
	}
	owned := true
	defer func() {
		if owned {
			_ = unix.Close(fd)
		}
	}()
	filters, err := ethernetLabFilter(local, remote, port)
	if err != nil {
		return nil, err
	}
	prog := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	if err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		return nil, err
	}
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: iface.Index}); err != nil {
		return nil, err
	}
	dest := &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: iface.Index, Halen: 6}
	copy(dest.Addr[:], next)
	file := os.NewFile(uintptr(fd), "mekrov-ethernet-lab")
	if file == nil {
		return nil, errors.New("cannot wrap Ethernet socket")
	}
	owned = false
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		return nil, err
	}
	// Fail closed rather than use a descriptor lacking cancellable I/O.
	if err = file.SetDeadline(time.Time{}); err != nil {
		file.Close()
		return nil, err
	}
	return &nativeEthernet{frame: &packetFrameSocket{File: file, raw: raw, dest: dest}, local: append(net.IP(nil), local.To4()...), remote: remote, mac: append(net.HardwareAddr(nil), iface.HardwareAddr...), next: next}, nil
}
