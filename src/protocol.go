package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const (
	opTCP   byte = 1
	opUDP   byte = 2
	opPing  byte = 3
	opBench byte = 4
)
const (
	dgData  byte = 1
	dgReply byte = 2
	dgPing  byte = 3
	dgPong  byte = 4
)
const maxDatagram = 1100

func pairingSecret(token string) ([]byte, error) {
	k, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(k) != 32 || base64.RawURLEncoding.EncodeToString(k) != token {
		return nil, errors.New("invalid pairing secret")
	}
	return k, nil
}

func authMAC(token string, nonce []byte) []byte {
	k, err := pairingSecret(token)
	if err != nil {
		return nil
	}
	m := hmac.New(sha256.New, k)
	m.Write([]byte("Mekrov-v1-peer-auth"))
	m.Write(nonce)
	return m.Sum(nil)
}

const tcpLaneCount = 4

// The group and lane are bound into the authenticated transcript. A zero
// identity is the legacy one-carrier protocol, including DTLS.
type laneIdentity struct {
	Group [16]byte
	Index byte
	Multi bool
}

func laneMAC(token string, hello, nonce []byte) []byte {
	k, err := pairingSecret(token)
	if err != nil {
		return nil
	}
	m := hmac.New(sha256.New, k)
	m.Write([]byte("Mekrov-v2-peer-auth"))
	m.Write(hello)
	m.Write(nonce)
	return m.Sum(nil)
}

func authenticate(ctx context.Context, s Session, token string, server bool) error {
	_, err := authenticateLane(ctx, s, token, server, false, laneIdentity{})
	return err
}

func authenticateLane(ctx context.Context, s Session, token string, server, allowMulti bool, want laneIdentity) (laneIdentity, error) {
	var result laneIdentity
	if _, err := pairingSecret(token); err != nil {
		return result, err
	}
	if _, ok := s.(*dtlsSession); ok {
		return result, nil
	}
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var st Stream
	var e error
	if server {
		st, e = s.Accept(c)
	} else {
		st, e = s.Open(c)
	}
	if e != nil {
		return result, e
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(8 * time.Second))
	nonce := make([]byte, 32)
	hello := []byte{1}
	if server {
		if _, e = io.ReadFull(st, hello); e != nil {
			return result, e
		}
		if hello[0] == 2 && allowMulti {
			extra := make([]byte, 17)
			if _, e = io.ReadFull(st, extra); e != nil {
				return result, e
			}
			copy(result.Group[:], extra[:16])
			result.Index = extra[16]
			result.Multi = true
			if result.Index >= tcpLaneCount || result.Group == ([16]byte{}) {
				return result, errors.New("invalid peer lane identity")
			}
			hello = append(hello, extra...)
		} else if hello[0] != 1 {
			return result, errors.New("invalid peer protocol version")
		}
		if _, e = io.ReadFull(rand.Reader, nonce); e != nil {
			return result, e
		}
		if e = writeAll(st, nonce); e != nil {
			return result, e
		}
		b := make([]byte, 32)
		if _, e = io.ReadFull(st, b); e != nil {
			return result, e
		}
		expected := authMAC(token, nonce)
		if result.Multi {
			expected = laneMAC(token, hello, nonce)
		}
		if !hmac.Equal(b, expected) {
			_ = writeAll(st, []byte{0})
			return result, errors.New("peer authentication failed")
		}
		return result, writeAll(st, []byte{1})
	}
	if want.Multi {
		hello = []byte{2}
		hello = append(hello, want.Group[:]...)
		hello = append(hello, want.Index)
	}
	if e = writeAll(st, hello); e != nil {
		return result, e
	}
	if _, e = io.ReadFull(st, nonce); e != nil {
		return result, e
	}
	mac := authMAC(token, nonce)
	if want.Multi {
		mac = laneMAC(token, hello, nonce)
	}
	if e = writeAll(st, mac); e != nil {
		return result, e
	}
	var ok [1]byte
	if _, e = io.ReadFull(st, ok[:]); e != nil {
		return result, e
	}
	if ok[0] != 1 {
		return result, errors.New("peer authentication rejected")
	}
	return want, nil
}

func hdr(kind byte, id uint64, p []byte) []byte {
	b := make([]byte, 9+len(p))
	b[0] = kind
	binary.BigEndian.PutUint64(b[1:9], id)
	copy(b[9:], p)
	return b
}
func datagram(b []byte) (byte, uint64, []byte, bool) {
	if len(b) < 9 || len(b) > maxDatagram+9 {
		return 0, 0, nil, false
	}
	return b[0], binary.BigEndian.Uint64(b[1:9]), b[9:], true
}
func writePacket(w io.Writer, b []byte) error {
	if len(b) > 65507 {
		return errors.New("UDP packet too large")
	}
	var h [2]byte
	binary.BigEndian.PutUint16(h[:], uint16(len(b)))
	if e := writeAll(w, h[:]); e != nil {
		return e
	}
	return writeAll(w, b)
}
func readPacket(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return nil, e
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n > 65507 {
		return nil, errors.New("UDP packet too large")
	}
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	return b, e
}
