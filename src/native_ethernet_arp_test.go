package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

type arpTimeout struct{}

func (arpTimeout) Error() string   { return "timeout" }
func (arpTimeout) Timeout() bool   { return true }
func (arpTimeout) Temporary() bool { return true }

type arpFixture struct {
	frames    [][]byte
	writes    [][]byte
	deadlines []time.Time
}

func (a *arpFixture) Read(b []byte) (int, error) {
	if len(a.frames) == 0 {
		return 0, arpTimeout{}
	}
	p := a.frames[0]
	a.frames = a.frames[1:]
	return copy(b, p), nil
}
func (a *arpFixture) Write(b []byte) (int, error) {
	a.writes = append(a.writes, append([]byte(nil), b...))
	return len(b), nil
}
func (a *arpFixture) Close() error                     { return nil }
func (a *arpFixture) SetDeadline(t time.Time) error    { a.deadlines = append(a.deadlines, t); return nil }
func (a *arpFixture) SetReadDeadline(time.Time) error  { return nil }
func (a *arpFixture) SetWriteDeadline(time.Time) error { return nil }
func arpReplyFixture(own, hop net.HardwareAddr, local, target net.IP) []byte {
	f, _ := ethernetARPRequest(hop, target, local)
	copy(f[:6], own)
	binary.BigEndian.PutUint16(f[20:22], 2)
	copy(f[32:38], own)
	return f
}
func TestEthernetARPColdCache(t *testing.T) {
	own, hop := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}
	local, target := net.IPv4(192, 0, 2, 10), net.IPv4(192, 0, 2, 1)
	request, err := ethernetARPRequest(own, local, target)
	if err != nil {
		t.Fatal(err)
	}
	if len(request) != arpFrameSize || !bytes.Equal(request[0:6], []byte{255, 255, 255, 255, 255, 255}) || !bytes.Equal(request[6:12], own) || !bytes.Equal(request[38:42], target.To4()) || binary.BigEndian.Uint16(request[20:22]) != 1 {
		t.Fatal("incorrect ARP request")
	}
	reply := arpReplyFixture(own, hop, local, target)
	invalid := []int{0, 6, 12, 14, 16, 18, 19, 20, 22, 28, 32, 38}
	frames := [][]byte{request, reply[:25]}
	for _, i := range invalid {
		p := append([]byte(nil), reply...)
		p[i] ^= 1
		frames = append(frames, p)
	}
	frames = append(frames, reply)
	wire := &arpFixture{frames: frames}
	mac, err := requestEthernetMAC(context.Background(), wire, own, local, target)
	if err != nil || !bytes.Equal(mac, hop) || len(wire.writes) != 1 || len(wire.frames) != 0 {
		t.Fatal(mac, err, len(wire.writes), len(wire.frames))
	}
	if !bytes.Equal(wire.writes[0], request) {
		t.Fatal("wrong wire request")
	}
}
func TestEthernetARPBoundedRetry(t *testing.T) {
	own := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	local, target := net.IPv4(192, 0, 2, 10), net.IPv4(192, 0, 2, 1)
	wire := &arpFixture{}
	if _, err := requestEthernetMAC(context.Background(), wire, own, local, target); !errors.Is(err, errEthernetARPTimeout) || len(wire.writes) != 3 || len(wire.deadlines) != 3 {
		t.Fatal("retry not bounded", err, len(wire.writes))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wire = &arpFixture{}
	if _, err := requestEthernetMAC(ctx, wire, own, local, target); !errors.Is(err, context.Canceled) || len(wire.writes) != 0 {
		t.Fatal("cancelled ARP sent traffic", err)
	}
}
func TestEthernetNeighborDiscoveryOnlyOnMiss(t *testing.T) {
	local := net.IPv4(192, 0, 2, 10)
	hop := "192.0.2.1"
	expected := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	called := 0
	probe := func(_ context.Context, dev string, source, target net.IP) (net.HardwareAddr, error) {
		called++
		if dev != "eth0" || !source.Equal(local) || !target.Equal(net.ParseIP(hop)) {
			t.Fatal("probe scope changed")
		}
		return expected, nil
	}
	entries := []ethernetNeighbor{{Device: "eth0", Destination: hop, MAC: expected.String(), State: []string{"STALE"}}}
	if mac, err := resolveEthernetNeighbor(context.Background(), entries, "eth0", hop, local, probe); err != nil || !bytes.Equal(mac, expected) || called != 0 {
		t.Fatal("cache hit probed", err)
	}
	if mac, err := resolveEthernetNeighbor(context.Background(), nil, "eth0", hop, local, probe); err != nil || !bytes.Equal(mac, expected) || called != 1 {
		t.Fatal("cache miss failed", err)
	}
	entries = append(entries, ethernetNeighbor{Device: "eth0", Destination: hop, MAC: "02:00:00:00:00:03", State: []string{"STALE"}})
	if _, err := resolveEthernetNeighbor(context.Background(), entries, "eth0", hop, local, probe); err == nil || called != 1 {
		t.Fatal("conflict probed", err)
	}
}
