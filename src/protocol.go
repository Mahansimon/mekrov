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

func authMAC(token string, nonce []byte) []byte {
	k, _ := base64.RawURLEncoding.DecodeString(token)
	m := hmac.New(sha256.New, k)
	m.Write([]byte("Mekrov-v1-peer-auth"))
	m.Write(nonce)
	return m.Sum(nil)
}
func authenticate(ctx context.Context, s Session, token string, server bool) error {
	if _, ok := s.(*dtlsSession); ok {
		return nil
	} // DTLS PSK authenticates both peers.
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
		return e
	}
	defer st.Close()
	st.SetDeadline(time.Now().Add(8 * time.Second))
	nonce := make([]byte, 32)
	if server {
		var hello [1]byte
		if _, e = io.ReadFull(st, hello[:]); e != nil {
			return e
		}
		if hello[0] != 1 {
			return errors.New("invalid peer protocol version")
		}
		if _, e = io.ReadFull(rand.Reader, nonce); e != nil {
			return e
		}
		if e = writeAll(st, nonce); e != nil {
			return e
		}
		b := make([]byte, 32)
		if _, e = io.ReadFull(st, b); e != nil {
			return e
		}
		if !hmac.Equal(b, authMAC(token, nonce)) {
			writeAll(st, []byte{0})
			return errors.New("peer authentication failed")
		}
		return writeAll(st, []byte{1})
	}
	if e = writeAll(st, []byte{1}); e != nil {
		return e
	}
	if _, e = io.ReadFull(st, nonce); e != nil {
		return e
	}
	if e = writeAll(st, authMAC(token, nonce)); e != nil {
		return e
	}
	var ok [1]byte
	if _, e = io.ReadFull(st, ok[:]); e != nil {
		return e
	}
	if ok[0] != 1 {
		return errors.New("peer authentication rejected")
	}
	return nil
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
