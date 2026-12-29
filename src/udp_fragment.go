package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// Only the two authenticated datagram transports use this extension. The
// existing small datagram wire format remains identical; older peers ignore
// unknown fragment kinds (large packets require both endpoints updated).
const (
	dgDataFragment          byte = 5
	dgReplyFragment         byte = 6
	udpMaxPayload                = 65507
	udpFragmentHeader            = 12 // packet ID (8), total (2), offset (2)
	udpFragmentChunk             = maxDatagram - udpFragmentHeader
	udpFragmentTTL               = 5 * time.Second
	udpReassemblyMaxEntries      = 256
	udpReassemblyMaxBytes        = 4 * 1024 * 1024
	udpReassemblyMaxPerFlow      = 4
)

func fragmentKind(kind byte) byte {
	if kind == dgData {
		return dgDataFragment
	}
	if kind == dgReply {
		return dgReplyFragment
	}
	return 0
}
func originalDatagramKind(kind byte) byte {
	if kind == dgDataFragment {
		return dgData
	}
	if kind == dgReplyFragment {
		return dgReply
	}
	return 0
}

// Keep exactly the previous framing for every previously supported datagram.
// A logical UDP packet is counted only if all of its bounded fragments were
// accepted by the carrier. Underlying datagram delivery is still unreliable.
func (e *Engine) sendUDPDatagram(ctx context.Context, s Session, kind byte, flow uint64, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(payload) <= maxDatagram {
		return s.SendDatagram(hdr(kind, flow, payload))
	}
	fkind := fragmentKind(kind)
	if fkind == 0 || len(payload) > udpMaxPayload {
		return errors.New("invalid UDP fragment payload")
	}
	packet := e.udpFragmentID.Add(1)
	if packet == 0 {
		return errors.New("UDP packet ID exhausted")
	}
	for off := 0; off < len(payload); off += udpFragmentChunk {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := min(len(payload), off+udpFragmentChunk)
		// One bounded frame: do not grow the underlying path packet size.
		frame := make([]byte, 9+udpFragmentHeader+end-off)
		frame[0] = fkind
		binary.BigEndian.PutUint64(frame[1:9], flow)
		binary.BigEndian.PutUint64(frame[9:17], packet)
		binary.BigEndian.PutUint16(frame[17:19], uint16(len(payload)))
		binary.BigEndian.PutUint16(frame[19:21], uint16(off))
		copy(frame[21:], payload[off:end])
		if err := s.SendDatagram(frame); err != nil {
			return err
		}
	}
	return nil
}

type udpFragmentKey struct {
	link         *link
	kind         byte
	flow, packet uint64
}
type udpFragmentAssembly struct {
	buf      []byte
	received uint64
	expires  time.Time
}
type udpReassembler struct {
	mu      sync.Mutex
	pending map[udpFragmentKey]*udpFragmentAssembly
	bytes   int
}

func (r *udpReassembler) removeLocked(k udpFragmentKey) {
	if a := r.pending[k]; a != nil {
		r.bytes -= len(a.buf)
		delete(r.pending, k)
	}
}
func (r *udpReassembler) expireLocked(now time.Time) uint64 {
	var count uint64
	for k, a := range r.pending {
		if !now.Before(a.expires) {
			r.removeLocked(k)
			count++
		}
	}
	return count
}
func (r *udpReassembler) expire(now time.Time) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.expireLocked(now)
}
func (r *udpReassembler) discardLink(l *link) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var count uint64
	for k := range r.pending {
		if k.link == l {
			r.removeLocked(k)
			count++
		}
	}
	return count
}

// Returns completed data, whether the fragment was accepted, and the number
// of prior incomplete packets evicted by expiry. Validate shape before any
// allocation, bound global and per-flow state, and never extend expiry on a
// duplicate. A non-overlapping fixed-offset layout keeps assembly bounded.
func (r *udpReassembler) push(now time.Time, l *link, kind byte, flow uint64, p []byte) ([]byte, bool, uint64) {
	if originalDatagramKind(kind) == 0 || len(p) < udpFragmentHeader || len(p) > maxDatagram || l == nil {
		return nil, false, 0
	}
	packet := binary.BigEndian.Uint64(p[:8])
	total := int(binary.BigEndian.Uint16(p[8:10]))
	off := int(binary.BigEndian.Uint16(p[10:12]))
	data := p[12:]
	if packet == 0 || total <= maxDatagram || total > udpMaxPayload || off >= total || off%udpFragmentChunk != 0 || len(data) != min(udpFragmentChunk, total-off) {
		return nil, false, 0
	}
	count := (total + udpFragmentChunk - 1) / udpFragmentChunk
	if count <= 0 || count >= 64 {
		return nil, false, 0
	}
	k := udpFragmentKey{l, kind, flow, packet}
	bit := uint64(1) << uint(off/udpFragmentChunk)
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.pending[k]
	var expired uint64
	if a != nil && !now.Before(a.expires) {
		r.removeLocked(k)
		a = nil
		expired++
	}
	if a == nil {
		if len(r.pending) >= udpReassemblyMaxEntries || r.bytes+total > udpReassemblyMaxBytes {
			expired += r.expireLocked(now)
		}
		if len(r.pending) >= udpReassemblyMaxEntries || r.bytes+total > udpReassemblyMaxBytes {
			return nil, false, expired
		}
		same := 0
		for other := range r.pending {
			if other.link == l && other.kind == kind && other.flow == flow {
				same++
			}
		}
		if same >= udpReassemblyMaxPerFlow {
			return nil, false, expired
		}
		if r.pending == nil {
			r.pending = make(map[udpFragmentKey]*udpFragmentAssembly)
		}
		a = &udpFragmentAssembly{buf: make([]byte, total), expires: now.Add(udpFragmentTTL)}
		r.pending[k] = a
		r.bytes += total
	} else if len(a.buf) != total {
		r.removeLocked(k)
		return nil, false, expired
	}
	if a.received&bit != 0 {
		if !bytes.Equal(a.buf[off:off+len(data)], data) {
			r.removeLocked(k)
			return nil, false, expired
		}
		return nil, true, expired
	}
	copy(a.buf[off:off+len(data)], data)
	a.received |= bit
	if a.received != (uint64(1)<<uint(count))-1 {
		return nil, true, expired
	}
	complete := a.buf
	r.removeLocked(k)
	return complete, true, expired
}
