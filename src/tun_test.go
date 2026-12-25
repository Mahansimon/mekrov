package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"
)

type packetDevice struct {
	in, out chan []byte
	done    chan struct{}
	once    sync.Once
}

func fakeTun() *packetDevice {
	return &packetDevice{make(chan []byte, 8), make(chan []byte, 8), make(chan struct{}), sync.Once{}}
}
func (t *packetDevice) Read(b []byte) (int, error) {
	select {
	case p := <-t.in:
		return copy(b, p), nil
	case <-t.done:
		return 0, io.EOF
	}
}
func (t *packetDevice) Write(b []byte) (int, error) {
	select {
	case t.out <- append([]byte(nil), b...):
		return len(b), nil
	case <-t.done:
		return 0, io.ErrClosedPipe
	}
}
func (t *packetDevice) Close() error { t.once.Do(func() { close(t.done) }); return nil }
func ipv4Packet(src, dst string) []byte {
	b := make([]byte, 40)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = 17
	copy(b[12:16], netip.MustParseAddr(src).AsSlice())
	copy(b[16:20], netip.MustParseAddr(dst).AsSlice())
	copy(b[20:], []byte("overlay test packet"))
	return b
}
func ipv6Packet(src, dst string) []byte {
	b := make([]byte, 60)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
	b[6] = 17
	b[7] = 64
	copy(b[8:24], netip.MustParseAddr(src).AsSlice())
	copy(b[24:40], netip.MustParseAddr(dst).AsSlice())
	copy(b[40:], []byte("overlay v6 test"))
	return b
}
func TestPrivateOverlayPacketEngine(t *testing.T) {
	c, e := newServer("lab", "127.0.0.1", "reverse", "tun", "stability", "mekrov-tcp", freePort(t, false), 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	p, _ := makePair(c)
	cl, e := parsePair(p)
	if e != nil {
		t.Fatal(e)
	}
	cl.ListenHost = "127.0.0.1"
	a, _ := NewEngine(c)
	b, _ := NewEngine(cl)
	ad, bd := fakeTun(), fakeTun()
	a.tun = ad
	b.tun = bd
	defer func() { a.Close(); b.Close(); a.Wait(); b.Wait() }()
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	waitOnline(t, a, b)
	v4 := ipv4Packet("10.77.0.1", "10.77.0.2")
	ad.in <- v4
	select {
	case got := <-bd.out:
		if !bytes.Equal(v4, got) {
			t.Fatal("IPv4 mismatch")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("IPv4 not forwarded")
	}
	v6 := ipv6Packet("fd77:4d45:4b52::2", "fd77:4d45:4b52::1")
	bd.in <- v6
	select {
	case got := <-ad.out:
		if !bytes.Equal(v6, got) {
			t.Fatal("IPv6 mismatch")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("IPv6 not forwarded")
	}
	spoof := ipv4Packet("192.0.2.100", "10.77.0.2")
	ad.in <- spoof
	select {
	case <-bd.out:
		t.Fatal("unassigned source address was forwarded")
	case <-time.After(200 * time.Millisecond):
	}
	if a.drops.Load() != 1 {
		t.Fatal("invalid packet not counted")
	}
}

func TestTUNPeerRoutesAndMTUPair(t *testing.T) {
	c, e := newServer("route-test", "127.0.0.1", "reverse", "tun", "stability", "mekrov-tcp", 8443, 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	c.TunnelMTU = 1280
	if e = c.Validate(); e != nil {
		t.Fatal(e)
	}
	link, e := makePair(c)
	if e != nil {
		t.Fatal(e)
	}
	other, e := parsePair(link)
	if e != nil {
		t.Fatal(e)
	}
	if effectiveTUNMTU(other) != 1280 || other.Peer4 != c.Overlay4 || other.Peer6 != c.Overlay6 {
		t.Fatal("MTU or peer pairing lost")
	}
	cmds := tunnelDeviceCommands(c, "testtun")
	if len(cmds) != 5 || !reflect.DeepEqual(cmds[2], []string{"ip", "-4", "route", "add", "10.77.0.2/32", "dev", "testtun", "src", "10.77.0.1"}) || !reflect.DeepEqual(cmds[4], []string{"ip", "-6", "route", "add", "fd77:4d45:4b52::2/128", "dev", "testtun", "src", "fd77:4d45:4b52::1"}) {
		t.Fatalf("incorrect peer routes: %#v", cmds)
	}
	if cmds[3][len(cmds[3])-1] != "nodad" {
		t.Fatal("private IPv6 DAD not disabled")
	}
	b := make([]byte, 1280)
	copy(b, ipv4Packet("10.77.0.1", "10.77.0.2"))
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	engine, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	defer engine.Close()
	if !engine.allowPacket(b, false) {
		t.Fatal("valid MTU packet rejected")
	}
	b = append(b, 0)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	if engine.allowPacket(b, false) {
		t.Fatal("oversize packet accepted")
	}
	c.TunnelMTU = 1279
	if c.Validate() == nil {
		t.Fatal("invalid IPv6 MTU accepted")
	}
	c.TunnelMTU = 1501
	if c.Validate() == nil {
		t.Fatal("unsupported MTU accepted")
	}
	c.TunnelMTU = 0
	if effectiveTUNMTU(c) != 1400 || c.Validate() != nil {
		t.Fatal("legacy MTU default changed")
	}
}
