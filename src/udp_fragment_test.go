package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

type fragmentCapture struct {
	*failedProbeSession
	frames [][]byte
	failAt int
}

func (s *fragmentCapture) SendDatagram(b []byte) error {
	if s.failAt > 0 && len(s.frames) >= s.failAt {
		return errors.New("test send failed")
	}
	s.frames = append(s.frames, append([]byte(nil), b...))
	return nil
}
func TestUDPFragmentReassemblyBoundsAndCompatibility(t *testing.T) {
	e := &Engine{}
	s := &fragmentCapture{failedProbeSession: &failedProbeSession{done: make(chan struct{})}}
	l := &link{s: s}
	now := time.Now()
	tiny := bytes.Repeat([]byte{7}, 1100)
	if err := e.sendUDPDatagram(context.Background(), s, dgData, 19, tiny); err != nil || len(s.frames) != 1 || !bytes.Equal(s.frames[0], hdr(dgData, 19, tiny)) {
		t.Fatal("legacy small datagram changed")
	}
	for _, kind := range []byte{dgData, dgReply} {
		for _, size := range []int{1101, 1420, 8192, 65507} {
			s.frames = nil
			want := make([]byte, size)
			for i := range want {
				want[i] = byte(i * 37)
			}
			if err := e.sendUDPDatagram(context.Background(), s, kind, 19, want); err != nil {
				t.Fatal(err)
			}
			var r udpReassembler
			var complete []byte
			for i := len(s.frames) - 1; i >= 0; i-- {
				typ, id, p, ok := datagram(s.frames[i])
				if !ok || originalDatagramKind(typ) != kind || id != 19 || len(s.frames[i]) > maxDatagram+9 {
					t.Fatal("invalid fragment framing")
				}
				got, accepted, drops := r.push(now, l, typ, id, p)
				if !accepted || drops != 0 {
					t.Fatal("fragment rejected")
				}
				if i == len(s.frames)-1 && i > 0 {
					again, ok, _ := r.push(now, l, typ, id, p)
					if !ok || again != nil {
						t.Fatal("duplicate mishandled")
					}
				}
				if got != nil {
					complete = got
				}
			}
			if !bytes.Equal(complete, want) || len(r.pending) != 0 || r.bytes != 0 {
				t.Fatalf("reassembly failed kind=%d size=%d", kind, size)
			}
		}
	}
	// Malformed offset, impossible length, duplicate conflicting content, and
	// cross-link fragments cannot be combined. Timeout must discard state.
	s.frames = nil
	payload := bytes.Repeat([]byte{0x5a}, 1420)
	_ = e.sendUDPDatagram(context.Background(), s, dgData, 7, payload)
	typ, id, p, _ := datagram(s.frames[0])
	r := udpReassembler{}
	bad := append([]byte(nil), p...)
	binary.BigEndian.PutUint16(bad[10:12], 1)
	if _, ok, _ := r.push(now, l, typ, id, bad); ok || r.bytes != 0 {
		t.Fatal("invalid offset allocated")
	}
	if _, ok, _ := r.push(now, l, typ, id, p); !ok {
		t.Fatal("valid first fragment rejected")
	}
	bad = append([]byte(nil), p...)
	bad[12] ^= 1
	if _, ok, _ := r.push(now, l, typ, id, bad); ok || r.bytes != 0 {
		t.Fatal("conflicting duplicate retained")
	}
	_, _, _ = r.push(now, l, typ, id, p)
	typ2, id2, p2, _ := datagram(s.frames[1])
	other := &link{s: s}
	if got, ok, _ := r.push(now, other, typ2, id2, p2); !ok || got != nil {
		t.Fatal("mixed links")
	}
	if n := r.expire(now.Add(udpFragmentTTL)); n != 2 || r.bytes != 0 || len(r.pending) != 0 {
		t.Fatal("expired partials retained")
	}
	// Saturate bounded global and per-flow state without unbounded allocation.
	s.frames = nil
	_ = e.sendUDPDatagram(context.Background(), s, dgReply, 8, bytes.Repeat([]byte{1}, 65507))
	typ, id, p, _ = datagram(s.frames[0])
	for i := 0; i < udpReassemblyMaxPerFlow+1; i++ {
		mut := append([]byte(nil), p...)
		binary.BigEndian.PutUint64(mut[:8], uint64(i+1))
		_, ok, _ := r.push(now, l, typ, id, mut)
		if ok != (i < udpReassemblyMaxPerFlow) {
			t.Fatal("per-flow bound")
		}
	}
	for i := 0; i < udpReassemblyMaxEntries*2; i++ {
		mut := append([]byte(nil), p...)
		binary.BigEndian.PutUint64(mut[:8], uint64(i+100))
		_, _, _ = r.push(now, l, typ, uint64(i+100), mut)
	}
	if len(r.pending) > udpReassemblyMaxEntries || r.bytes > udpReassemblyMaxBytes {
		t.Fatal("global budget exceeded")
	}
	r.discardLink(l)
	if r.bytes != 0 || len(r.pending) != 0 {
		t.Fatal("closed link retained fragments")
	}
	// A failed send must not claim success for the complete logical packet.
	s.frames = nil
	s.failAt = 1
	if err := e.sendUDPDatagram(context.Background(), s, dgData, 1, payload); err == nil {
		t.Fatal("partial send reported success")
	}
}
func TestUDPFragmentRealCarriers(t *testing.T) {
	for _, tr := range []string{"quic-datagram", "dtls"} {
		t.Run(tr, func(t *testing.T) {
			_, _, port := makeEngines(t, tr, "udp", "reverse")
			c, err := net.Dial("udp", addrFor("127.0.0.1", port))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			for _, n := range []int{1, 1100, 1101, 1420, 8192, 65507, 1100} {
				want := make([]byte, n)
				for i := range want {
					want[i] = byte(i*47 + n)
				}
				got := make([]byte, n+1)
				c.SetDeadline(time.Now().Add(4 * time.Second))
				if _, err = c.Write(want); err != nil {
					t.Fatal(err)
				}
				m, err := c.Read(got)
				if err != nil || !bytes.Equal(want, got[:m]) {
					t.Fatalf("%s %d-byte UDP echo failed: got=%d err=%v", tr, n, m, err)
				}
				t.Logf("%s: %d bytes byte-exact round trip", tr, n)
			}
		})
	}
}

// A burst of ordinary MTU-sized datagrams from independent clients must not
// hit the per-packet reassembly bound just because 90 flows are active.
func TestUDPFragmentConcurrentMTU(t *testing.T) {
	for _, tr := range []string{"quic-datagram", "dtls"} {
		t.Run(tr, func(t *testing.T) {
			_, _, port := makeEngines(t, tr, "udp", "reverse")
			const users = 90
			errs := make(chan error, users)
			start := make(chan struct{})
			for i := 0; i < users; i++ {
				go func(i int) {
					c, err := net.Dial("udp", addrFor("127.0.0.1", port))
					if err != nil {
						errs <- err
						return
					}
					defer c.Close()
					<-start
					want := bytes.Repeat([]byte{byte(i + 1)}, 1420)
					got := make([]byte, len(want)+1)
					for j := 0; j < 4; j++ {
						want[0] = byte(j)
						c.SetDeadline(time.Now().Add(4 * time.Second))
						if _, err = c.Write(want); err != nil {
							errs <- err
							return
						}
						n, err := c.Read(got)
						if err != nil || !bytes.Equal(want, got[:n]) {
							errs <- fmt.Errorf("client %d packet %d read=%d error=%v", i, j, n, err)
							return
						}
						time.Sleep(2 * time.Millisecond)
					}
					errs <- nil
				}(i)
			}
			close(start)
			for i := 0; i < users; i++ {
				if err := <-errs; err != nil {
					t.Error(err)
				}
			}
		})
	}
}
