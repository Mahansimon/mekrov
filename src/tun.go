// Linux point-to-point private IP overlay. No default route or IP forwarding.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"time"
)

const tunMTU = 1400
const opTUN byte = 5

func effectiveTUNMTU(c Config) int {
	if c.TunnelMTU == 0 {
		return tunMTU
	}
	return c.TunnelMTU
}

func overlayFor(role string) (local4, peer4, local6, peer6 string) {
	if role == "server" {
		return "10.77.0.1/30", "10.77.0.2/30", "fd77:4d45:4b52::1/126", "fd77:4d45:4b52::2/126"
	}
	return "10.77.0.2/30", "10.77.0.1/30", "fd77:4d45:4b52::2/126", "fd77:4d45:4b52::1/126"
}
func validOverlay(c Config) error {
	if mtu := effectiveTUNMTU(c); mtu < 1280 || mtu > 1500 {
		return errors.New("TUN MTU must be between 1280 and 1500 (IPv6 requires 1280)")
	}
	for i, v := range [][2]string{{c.Overlay4, c.Peer4}, {c.Overlay6, c.Peer6}} {
		a, e := netip.ParsePrefix(v[0])
		if e != nil {
			return errors.New("invalid local overlay prefix")
		}
		b, e := netip.ParsePrefix(v[1])
		if e != nil {
			return errors.New("invalid peer overlay prefix")
		}
		if a.Addr().Is4() != (i == 0) || b.Addr().Is4() != (i == 0) || !a.Addr().IsPrivate() || !b.Addr().IsPrivate() || a.Addr() == b.Addr() || a.Bits() != b.Bits() || a.Masked() != b.Masked() {
			return errors.New("overlay peers must be distinct private addresses on same subnet")
		}
	}
	return nil
}
func parsedAddr(s string) netip.Addr { p, _ := netip.ParsePrefix(s); return p.Addr() }
func packetAllowed(b []byte, src4, dst4, src6, dst6 netip.Addr, mtu int) bool {
	if len(b) < 20 || len(b) > mtu {
		return false
	}
	switch b[0] >> 4 {
	case 4:
		h := int(b[0]&15) * 4
		if h < 20 || h > len(b) || int(binary.BigEndian.Uint16(b[2:4])) != len(b) {
			return false
		}
		a := netip.AddrFrom4([4]byte(b[12:16]))
		d := netip.AddrFrom4([4]byte(b[16:20]))
		return a == src4 && d == dst4
	case 6:
		if len(b) < 40 || int(binary.BigEndian.Uint16(b[4:6]))+40 != len(b) {
			return false
		}
		a := netip.AddrFrom16([16]byte(b[8:24]))
		d := netip.AddrFrom16([16]byte(b[24:40]))
		return a == src6 && d == dst6
	}
	return false
}
func (e *Engine) allowPacket(b []byte, incoming bool) bool {
	s4, d4, s6, d6 := parsedAddr(e.c.Overlay4), parsedAddr(e.c.Peer4), parsedAddr(e.c.Overlay6), parsedAddr(e.c.Peer6)
	if incoming {
		s4, d4 = d4, s4
		s6, d6 = d6, s6
	}
	return packetAllowed(b, s4, d4, s6, d6, effectiveTUNMTU(e.c))
}
func openTunnelDevice(c Config) (io.ReadWriteCloser, error) {
	if e := validOverlay(c); e != nil {
		return nil, e
	}
	// Do not install an overlapping private subnet on an existing interface.
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		aa, _ := i.Addrs()
		for _, a := range aa {
			p, e := netip.ParsePrefix(a.String())
			if e != nil {
				continue
			}
			for _, local := range []string{c.Overlay4, c.Overlay6} {
				q, _ := netip.ParsePrefix(local)
				if p.Addr().BitLen() == q.Addr().BitLen() && (p.Contains(q.Addr()) || q.Contains(p.Addr())) {
					return nil, fmt.Errorf("overlay subnet conflicts with interface %s", i.Name)
				}
			}
		}
	}
	// O_NONBLOCK at open lets the Go poller interrupt pending reads on Close.
	f, e := os.OpenFile("/dev/net/tun", os.O_RDWR|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, fmt.Errorf("Linux TUN unavailable: %w", e)
	}
	h := sha256.Sum256([]byte(c.Name))
	name := fmt.Sprintf("mkv%x", h[:4])
	if _, e := net.InterfaceByName(name); e == nil {
		f.Close()
		return nil, errors.New("overlay interface name already exists")
	}
	ifr, e := unix.NewIfreq(name)
	if e != nil {
		f.Close()
		return nil, e
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if e = unix.IoctlIfreq(int(f.Fd()), unix.TUNSETIFF, ifr); e != nil {
		f.Close()
		return nil, e
	}
	name = ifr.Name()
	for _, args := range tunnelDeviceCommands(c, name) {
		if _, e = runCmd(args...); e != nil {
			f.Close()
			return nil, e
		}
	}
	log.Printf("TUN interface %s ready: IPv4 local=%s peer=%s IPv6 local=%s peer=%s MTU=%d", name, c.Overlay4, c.Peer4, c.Overlay6, c.Peer6, effectiveTUNMTU(c))
	return f, nil
}

// Install only two host routes. In particular, never advertise a default route.
// Explicit preferred source addresses prevent unrelated addresses from being
// selected for outgoing ping and forwarded sockets. IPv6 duplicate-address
// detection cannot be carried across this authenticated point-to-point link,
// which deliberately accepts only peer unicast; use nodad for its private ULA.
func tunnelDeviceCommands(c Config, name string) [][]string {
	local4, peer4 := parsedAddr(c.Overlay4).String(), parsedAddr(c.Peer4).String()
	local6, peer6 := parsedAddr(c.Overlay6).String(), parsedAddr(c.Peer6).String()
	return [][]string{
		{"ip", "link", "set", "dev", name, "mtu", fmt.Sprint(effectiveTUNMTU(c)), "up"},
		{"ip", "-4", "addr", "add", local4 + "/32", "dev", name},
		{"ip", "-4", "route", "add", peer4 + "/32", "dev", name, "src", local4},
		{"ip", "-6", "addr", "add", local6 + "/128", "dev", name, "nodad"},
		{"ip", "-6", "route", "add", peer6 + "/128", "dev", name, "src", local6},
	}
}
func (e *Engine) tunLoop() {
	b := make([]byte, effectiveTUNMTU(e.c)+1)
	var stream Stream
	var active *link
	defer func() {
		if stream != nil {
			stream.Close()
		}
	}()
	for {
		n, err := e.tun.Read(b)
		if err != nil {
			if e.ctx.Err() == nil {
				log.Printf("TUN read failed: %v", err)
			}
			return
		}
		if !e.allowPacket(b[:n], false) {
			e.drops.Add(1)
			continue
		}
		l := e.choose()
		if l == nil {
			e.drops.Add(1)
			continue
		}
		if active != l && stream != nil {
			stream.Close()
			stream = nil
		}
		active = l
		if stream == nil {
			st, er := l.s.Open(e.ctx)
			if er != nil {
				e.drops.Add(1)
				continue
			}
			st.SetDeadline(time.Now().Add(5 * time.Second))
			var ack [1]byte
			er = writeAll(st, []byte{opTUN})
			if er == nil {
				_, er = io.ReadFull(st, ack[:])
			}
			if er != nil || ack[0] != 1 {
				st.Close()
				e.drops.Add(1)
				continue
			}
			st.SetDeadline(time.Time{})
			stream = st
		}
		stream.SetDeadline(time.Now().Add(5 * time.Second))
		if err = writePacket(stream, b[:n]); err != nil {
			stream.Close()
			stream = nil
			e.drops.Add(1)
			continue
		}
		stream.SetDeadline(time.Time{})
		e.up.Add(uint64(n))
	}
}
func (e *Engine) handleTUN(s Stream) {
	if e.c.Mode != "tun" || e.tun == nil {
		writeAll(s, []byte{0})
		return
	}
	if writeAll(s, []byte{1}) != nil {
		return
	}
	s.SetDeadline(time.Time{})
	for {
		b, err := readPacket(s)
		if err != nil {
			return
		}
		if !e.allowPacket(b, true) {
			e.drops.Add(1)
			continue
		}
		e.tunWrite.Lock()
		_, err = e.tun.Write(b)
		e.tunWrite.Unlock()
		if err != nil {
			return
		}
		e.down.Add(uint64(len(b)))
	}
}
