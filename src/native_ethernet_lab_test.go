package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

type memoryFrameIO struct {
	frames    [][]byte
	written   []byte
	truncated bool
}

func (m *memoryFrameIO) Read(p []byte) (int, error) {
	if len(m.frames) == 0 {
		return 0, io.EOF
	}
	f := m.frames[0]
	m.frames = m.frames[1:]
	return copy(p, f), nil
}
func (m *memoryFrameIO) Write(p []byte) (int, error) {
	m.written = append([]byte(nil), p...)
	if m.truncated {
		return len(p) - 1, nil
	}
	return len(p), nil
}
func (m *memoryFrameIO) Close() error                     { return nil }
func (m *memoryFrameIO) SetDeadline(time.Time) error      { return nil }
func (m *memoryFrameIO) SetReadDeadline(time.Time) error  { return nil }
func (m *memoryFrameIO) SetWriteDeadline(time.Time) error { return nil }

func TestNativePacketLabEthernetValidation(t *testing.T) {
	a, b := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
	am, bm := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}
	w := &memoryFrameIO{}
	sender := &nativeEthernet{frame: w, local: a, remote: b, mac: am, next: bm}
	payload := bytes.Repeat([]byte{0x42}, 1200+nativePacketHeader)
	if n, err := sender.WriteTo(payload, &net.IPAddr{IP: b}); err != nil || n != len(payload) {
		t.Fatalf("write: %d %v", n, err)
	}
	good := w.written
	if !bytes.Equal(good[:6], bm) || !bytes.Equal(good[6:12], am) || ipv4Checksum(good[14:34]) != 0 || len(good) != 14+20+len(payload) {
		t.Fatal("invalid outgoing frame")
	}
	if _, err := sender.WriteTo(payload, &net.IPAddr{IP: net.IPv4(192, 0, 2, 9)}); err == nil {
		t.Fatal("unexpected peer accepted")
	}
	w.truncated = true
	if _, err := sender.WriteTo(payload, &net.IPAddr{IP: b}); err != io.ErrShortWrite {
		t.Fatal("short write not reported")
	}
	clone := func() []byte { return append([]byte(nil), good...) }
	recheck := func(p []byte) { p[24] = 0; p[25] = 0; binary.BigEndian.PutUint16(p[24:26], ipv4Checksum(p[14:34])) }
	badMAC := clone()
	badMAC[5] ^= 1
	badCRC := clone()
	badCRC[24] ^= 1
	wrongIP := clone()
	wrongIP[29] ^= 1
	recheck(wrongIP)
	frag := clone()
	frag[20] = 0x20
	recheck(frag)
	tooBig := clone()
	binary.BigEndian.PutUint16(tooBig[16:18], 65535)
	recheck(tooBig)
	w.frames = [][]byte{badMAC, badCRC, wrongIP, frag, tooBig, good[:len(good)-1], good}
	receiver := &nativeEthernet{frame: w, local: b, remote: a, mac: bm, next: am}
	dest := make([]byte, len(payload))
	n, from, err := receiver.ReadFrom(dest)
	if err != nil || n != len(payload) || !bytes.Equal(dest, payload) || from.String() != a.String() || len(w.frames) != 0 {
		t.Fatalf("receive validation: %d %v %v", n, from, err)
	}
}
