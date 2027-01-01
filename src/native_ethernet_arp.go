package main

// Bounded RFC 826 IPv4 next-hop resolution for a cold kernel neighbor cache.
// This code sends at most three local-link ARP requests to the single kernel-
// selected next-hop address. It never writes neighbor, firewall or route state.
import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const arpFrameSize = 42

var errEthernetARPTimeout = errors.New("no valid ARP reply from the selected next hop")

func ethernetARPRequest(mac net.HardwareAddr, local, target net.IP) ([]byte, error) {
	if !validEtherMAC(mac) || local.To4() == nil || target.To4() == nil || local.Equal(target) || target.IsUnspecified() || target.IsMulticast() || target.Equal(net.IPv4bcast) {
		return nil, errors.New("invalid IPv4 ARP discovery endpoint")
	}
	f := make([]byte, arpFrameSize)
	copy(f[:6], []byte{255, 255, 255, 255, 255, 255})
	copy(f[6:12], mac)
	binary.BigEndian.PutUint16(f[12:14], unix.ETH_P_ARP)
	binary.BigEndian.PutUint16(f[14:16], 1) // Ethernet
	binary.BigEndian.PutUint16(f[16:18], unix.ETH_P_IP)
	f[18], f[19] = 6, 4
	binary.BigEndian.PutUint16(f[20:22], 1) // ARP request
	copy(f[22:28], mac)
	copy(f[28:32], local.To4())
	copy(f[38:42], target.To4())
	return f, nil
}

func ethernetARPReplyMAC(f []byte, own net.HardwareAddr, local, target net.IP) net.HardwareAddr {
	if len(f) < arpFrameSize || !bytes.Equal(f[:6], own) ||
		binary.BigEndian.Uint16(f[12:14]) != unix.ETH_P_ARP ||
		binary.BigEndian.Uint16(f[14:16]) != 1 ||
		binary.BigEndian.Uint16(f[16:18]) != unix.ETH_P_IP ||
		f[18] != 6 || f[19] != 4 || binary.BigEndian.Uint16(f[20:22]) != 2 {
		return nil
	}
	sender := net.HardwareAddr(f[22:28])
	if !validEtherMAC(sender) || bytes.Equal(sender, own) || !bytes.Equal(f[6:12], sender) ||
		!target.Equal(net.IP(f[28:32])) || !local.Equal(net.IP(f[38:42])) ||
		!bytes.Equal(f[32:38], own) {
		return nil
	}
	return append(net.HardwareAddr(nil), sender...)
}

func requestEthernetMAC(ctx context.Context, wire ethernetFrameIO, own net.HardwareAddr, local, target net.IP) (net.HardwareAddr, error) {
	request, err := ethernetARPRequest(own, local, target)
	if err != nil {
		return nil, err
	}
	var buf [2048]byte
	for i := 0; i < 3; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(700 * time.Millisecond)
		if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
			deadline = end
		}
		if err = wire.SetDeadline(deadline); err != nil {
			return nil, err
		}
		n, err := wire.Write(request)
		if err != nil {
			return nil, err
		}
		if n != len(request) {
			return nil, io.ErrShortWrite
		}
		for time.Now().Before(deadline) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			n, err = wire.Read(buf[:])
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
				return nil, err
			}
			if n < 0 || n > len(buf) {
				continue
			}
			if mac := ethernetARPReplyMAC(buf[:n], own, local, target); mac != nil {
				return mac, nil
			}
		}
	}
	return nil, errEthernetARPTimeout
}

func discoverEthernetMAC(ctx context.Context, dev string, local, target net.IP) (net.HardwareAddr, error) {
	iface, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 || iface.Flags&net.FlagLoopback != 0 || !validEtherMAC(iface.HardwareAddr) {
		return nil, errors.New("automatic IPv4 ARP discovery requires an active broadcast Ethernet interface")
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
		return nil, errors.New("local IPv4 is not assigned to the selected Ethernet interface")
	}
	protocol := packetNetworkOrder(unix.ETH_P_ARP)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		return nil, fmt.Errorf("ARP AF_PACKET socket (requires CAP_NET_RAW): %w", err)
	}
	owned := true
	defer func() {
		if owned {
			_ = unix.Close(fd)
		}
	}()
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: iface.Index}); err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "mekrov-ethernet-arp")
	if file == nil {
		return nil, errors.New("cannot wrap ARP socket")
	}
	owned = false
	defer file.Close()
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	dest := &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: iface.Index, Halen: 6}
	copy(dest.Addr[:], []byte{255, 255, 255, 255, 255, 255})
	wire := &packetFrameSocket{File: file, raw: raw, dest: dest}
	return requestEthernetMAC(ctx, wire, iface.HardwareAddr, local, target)
}
