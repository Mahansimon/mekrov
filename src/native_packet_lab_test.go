package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A real local UDP socket transports complete Ethernet frames between
// virtual addresses. This deliberately does NOT exercise the host AF_PACKET raw
// socket or external network. It verifies codec, KCP, Noise, lanes, and mux.
type packetLabNet struct {
	mu        sync.Mutex
	byVirtual map[string]*net.UDPAddr
	byActual  map[string]net.IP
	next      int
	count     atomic.Uint64
	dropEvery atomic.Uint64
	dropped   atomic.Uint64
	muted     atomic.Bool
}
type packetLabWire struct {
	*net.UDPConn
	network *packetLabNet
	virtual net.IP
}

func (w *packetLabWire) WriteTo(p []byte, a net.Addr) (int, error) {
	ip := a.(*net.IPAddr).IP
	w.network.mu.Lock()
	dest := w.network.byVirtual[ip.String()]
	w.network.mu.Unlock()
	if dest == nil {
		return 0, fmt.Errorf("no virtual peer %s", ip)
	}
	n := w.network.count.Add(1)
	m := w.network.dropEvery.Load()
	if w.network.muted.Load() || (m != 0 && n%m == 0) {
		w.network.dropped.Add(1)
		return len(p), nil
	}
	return w.UDPConn.WriteToUDP(p, dest)
}
func (w *packetLabWire) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, e := w.UDPConn.ReadFromUDP(p)
	if e != nil {
		return 0, nil, e
	}
	w.network.mu.Lock()
	ip := w.network.byActual[a.String()]
	w.network.mu.Unlock()
	return n, &net.IPAddr{IP: ip}, nil
}
func (w *packetLabWire) Close() error {
	w.network.mu.Lock()
	delete(w.network.byVirtual, w.virtual.String())
	delete(w.network.byActual, w.UDPConn.LocalAddr().String())
	w.network.mu.Unlock()
	return w.UDPConn.Close()
}
func (n *packetLabNet) open(_ net.IP, port int, peer *net.UDPAddr) (*nativePacketConn, error) {
	u, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		return nil, e
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	ip := net.IPv4(127, 0, 0, 1)
	if peer != nil {
		n.next++
		ip = net.IPv4(127, 11, byte(n.next/250), byte(n.next%250+1))
		port = 30000 + n.next
	}
	n.byVirtual[ip.String()] = u.LocalAddr().(*net.UDPAddr)
	n.byActual[u.LocalAddr().String()] = ip
	labMAC, nextMAC := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}
	if peer != nil {
		labMAC, nextMAC = nextMAC, labMAC
	}
	wire := &nativeEthernet{frame: &packetLabFrame{&packetLabWire{u, n, ip}}, local: ip, mac: labMAC, next: nextMAC}
	return &nativePacketConn{wire: wire, local: &net.UDPAddr{IP: ip, Port: port}, peer: peer, reserveFD: -1}, nil
}

func TestNativePacketLabPairGate(t *testing.T) {
	s, e := newServer("packet-lab", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", freePort(t, false), freePort(t, false), freePort(t, false))
	if e != nil {
		t.Fatal(e)
	}
	s.PacketCarrier = nativePacketLabMode
	s.PacketPeerIPv4 = "127.11.0.2"
	bad := s
	bad.PacketPeerIPv4 = ""
	if bad.Validate() == nil {
		t.Fatal("Ethernet accepted without explicit peer")
	}
	bad = s
	bad.PacketCarrier = ""
	if bad.Validate() == nil {
		t.Fatal("classic mode accepted stale Ethernet peer")
	}
	if e = s.Validate(); e != nil {
		t.Fatal(e)
	}
	link, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(link)
	if e != nil || c.PacketCarrier != s.PacketCarrier || c.NoisePublic != s.NoisePublic || c.NoisePrivate != "" {
		t.Fatalf("pair mismatch: %v", e)
	}
	c.PacketCarrier = "bogus"
	if c.Validate() == nil {
		t.Fatal("unknown carrier accepted")
	}
}

func TestNativePacketLabCodec(t *testing.T) {
	n := &packetLabNet{byVirtual: map[string]*net.UDPAddr{}, byActual: map[string]net.IP{}}
	a, e := n.open(nil, 9010, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := n.open(nil, 0, a.local)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	a.SetReadDeadline(time.Now().Add(time.Second))
	b.SetReadDeadline(time.Now().Add(time.Second))
	data := []byte{1, 2, 3, 4, 5, 6, 7}
	if _, e = b.WriteTo(data, a.local); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 1500)
	k, addr, e := a.ReadFrom(buf)
	if e != nil || !bytes.Equal(buf[:k], data) || addr.String() != b.local.String() {
		t.Fatalf("decoded %d %v %v", k, addr, e)
	}
	if _, e = a.WriteTo(buf[:k], addr); e != nil {
		t.Fatal(e)
	}
	k, _, e = b.ReadFrom(buf)
	if e != nil || !bytes.Equal(buf[:k], data) {
		t.Fatalf("reverse %v", e)
	}
	if _, e = b.WriteTo(make([]byte, 1201), a.local); e == nil {
		t.Fatal("oversize accepted")
	}
}

func TestNativePacketLabEngine(t *testing.T) {

	n := &packetLabNet{byVirtual: map[string]*net.UDPAddr{}, byActual: map[string]net.IP{}}
	original := nativePacketLabOpen
	nativePacketLabOpen = func(_ Config, local net.IP, port int, peer *net.UDPAddr) (*nativePacketConn, error) {
		return n.open(local, port, peer)
	}
	defer func() { nativePacketLabOpen = original }()
	control, published, target := freePort(t, false), freePort(t, false), echoTCP(t)
	s, e := newServer("packet-lab", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
	if e != nil {
		t.Fatal(e)
	}
	s.PacketCarrier = nativePacketLabMode
	s.PacketPeerIPv4 = "127.11.0.2"
	s.ListenHost = "127.0.0.1"
	s.MaxStreams = 1024
	// Carrier establishment must not depend on conventional TCP connectivity.
	// Block ordinary TCP dial by ensuring no listener exists on control port.
	link, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(link)
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	c.MaxStreams = 1024
	a, e := NewEngine(s)
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewEngine(c)
	if e != nil {
		a.Close()
		t.Fatal(e)
	}
	defer func() { a.Close(); b.Close(); a.Wait(); b.Wait() }()
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	if ordinary, e := net.DialTimeout("tcp", addrFor("127.0.0.1", control), 200*time.Millisecond); e == nil {
		ordinary.Close()
		t.Fatal("ordinary TCP unexpectedly connected")
	}
	if a.resume == nil || b.resume == nil {
		t.Fatal("native Resume not initialized")
	}
	// Concurrent application data under injected packet loss. This is not a WAN
	// performance measurement, and the loss is deterministic on the lab wire.
	n.dropEvery.Store(11)
	flows := 160
	if os.Getenv("MEKROV_PACKET_LAB_STRESS") == "1" {
		flows = 400
		n.dropEvery.Store(5)
	}
	const size = 32768
	var wg sync.WaitGroup
	errs := make(chan error, flows)
	start := time.Now()
	for i := 0; i < flows; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, e := net.DialTimeout("tcp", addrFor("127.0.0.1", published), 3*time.Second)
			if e != nil {
				errs <- e
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(45 * time.Second))
			payload := bytes.Repeat([]byte{byte(i), byte(i >> 8), 0x39, 0x71}, size/4)
			recv := make([]byte, size)
			if e = writeAll(conn, payload); e == nil {
				_, e = io.ReadFull(conn, recv)
			}
			if e != nil || !bytes.Equal(recv, payload) {
				errs <- fmt.Errorf("flow %d: %v integrity %v", i, e, bytes.Equal(recv, payload))
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if t.Failed() {
		return
	}
	t.Logf("%d streams, %d verified bidirectional bytes, %d discarded frames, %s", flows, 2*flows*size, n.dropped.Load(), time.Since(start))
	n.dropEvery.Store(0)
	// Close one authenticated carrier, preserve the native group, reconnect.
	before := a.Status().LastConnectedAt
	a.mu.Lock()
	oldA := a.tcpLanes[0]
	a.mu.Unlock()
	b.mu.Lock()
	oldB := b.tcpLanes[0]
	b.mu.Unlock()
	oldB.s.Close()
	deadline := time.Now().Add(20 * time.Second)
	for {
		a.mu.Lock()
		nextA := a.tcpLanes[0]
		a.mu.Unlock()
		b.mu.Lock()
		nextB := b.tcpLanes[0]
		b.mu.Unlock()
		if nextA != nil && nextB != nil && nextA != oldA && nextB != oldB {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lane was not replaced on both peers")
		}
		time.Sleep(25 * time.Millisecond)
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	if a.Status().LastConnectedAt != before {
		t.Fatal("single lane reset entire group")
	}
	transferTCP(t, published, 24)
	// A short total packet blackout: preserve a live logical connection and
	// verify exact echo after the simulated path returns.
	conn, e := net.DialTimeout("tcp", addrFor("127.0.0.1", published), 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if e = capacityEcho(conn, 1); e != nil {
		t.Fatal(e)
	}
	n.muted.Store(true)
	time.AfterFunc(900*time.Millisecond, func() { n.muted.Store(false) })
	if e = capacityEcho(conn, 2); e != nil {
		t.Fatal("blackout recovery:", e)
	}
	t.Log("lane replaced on both peers; same application connection survived 900 ms simulated blackout")
}

func TestNativePacketLabRejectWrongKey(t *testing.T) {
	n := &packetLabNet{byVirtual: map[string]*net.UDPAddr{}, byActual: map[string]net.IP{}}
	s, e := newServer("packet-auth", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 9010, 2053, 2053)
	if e != nil {
		t.Fatal(e)
	}
	s.PacketCarrier = nativePacketLabMode
	s.PacketPeerIPv4 = "127.11.0.2"

	link, _ := makePair(s)
	c, e := parsePair(link)
	if e != nil {
		t.Fatal(e)
	}
	c.Token, _ = randomToken()
	p, e := n.open(nil, 9010, nil)
	if e != nil {
		t.Fatal(e)
	}
	a, e := acceptNativePacket(s, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	q, e := n.open(nil, 0, p.local)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if session, e := dialNativePacket(ctx, c, q, p.local); e == nil {
		session.Close()
		t.Fatal("wrong key accepted")
	}
	check, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	if session, e := a.Accept(check); e == nil {
		session.Close()
		t.Fatal("unauthenticated peer accepted")
	}
}

// Full Ethernet frames traverse the in-process virtual link.
type packetLabFrame struct{ *packetLabWire }

func (w *packetLabFrame) Read(p []byte) (int, error) { n, _, e := w.ReadFrom(p); return n, e }
func (w *packetLabFrame) Write(p []byte) (int, error) {
	return w.WriteTo(p, &net.IPAddr{IP: net.IP(p[30:34])})
}

func TestNativePacketLabEthernetFilter(t *testing.T) {
	a, b := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
	filters, e := ethernetLabFilter(a, b, 9010)
	if e != nil {
		t.Fatal(e)
	}
	raw := make([]bpf.RawInstruction, len(filters))
	for i, x := range filters {
		raw[i] = bpf.RawInstruction{Op: x.Code, Jt: x.Jt, Jf: x.Jf, K: x.K}
	}
	ins, all := bpf.Disassemble(raw)
	if !all {
		t.Fatal("filter decode")
	}
	vm, e := bpf.NewVM(ins)
	if e != nil {
		t.Fatal(e)
	}
	frame := make([]byte, 54)
	binary.BigEndian.PutUint16(frame[12:], unix.ETH_P_IP)
	frame[14] = 0x45
	frame[23] = unix.IPPROTO_TCP
	copy(frame[26:30], b.To4())
	copy(frame[30:34], a.To4())
	binary.BigEndian.PutUint16(frame[36:], 9010)
	for _, i := range []int{-1, 12, 14, 23, 26, 30, 36} {
		f := append([]byte(nil), frame...)
		if i >= 0 {
			f[i] ^= 1
		}
		n, e := vm.Run(f)
		if e != nil || ((i == -1) != (n > 0)) {
			t.Fatalf("filter byte %d: %d %v", i, n, e)
		}
	}
}
