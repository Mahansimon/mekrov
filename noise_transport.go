// Mekrov TCP v2 uses Noise NKpsk0 with X25519, ChaChaPoly and BLAKE2s.
// Standard cryptographic construction; application records and multiplexing
// are independent of TLS/HTTP. Privacy padding is optional, not an assurance
// against traffic analysis or network policy.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"github.com/flynn/noise"
	"io"
	"net"
	"sync"
	"time"
)

const noiseRecordMax = 16384
const noiseRekeyEvery = 1 << 20

func noiseKeyPair() (string, string, error) {
	k, e := noise.DH25519.GenerateKeypair(rand.Reader)
	if e != nil {
		return "", "", e
	}
	return base64.RawURLEncoding.EncodeToString(k.Public), base64.RawURLEncoding.EncodeToString(k.Private), nil
}
func checkNoise(c Config) error {
	if c.NoisePublic == "" && c.NoisePrivate == "" {
		return nil
	} // v0.1.0 backwards compatibility
	pub, e := base64.RawURLEncoding.DecodeString(c.NoisePublic)
	if e != nil || len(pub) != 32 {
		return errors.New("invalid Noise public key")
	}
	if c.Role == "server" {
		priv, e := base64.RawURLEncoding.DecodeString(c.NoisePrivate)
		if e != nil || len(priv) != 32 {
			return errors.New("invalid Noise private key")
		}
		k, e := ecdh.X25519().NewPrivateKey(priv)
		if e != nil {
			return e
		}
		if !k.PublicKey().Equal(mustNoisePublic(pub)) {
			return errors.New("Noise key pair mismatch")
		}
	} else if c.NoisePrivate != "" {
		return errors.New("client must not contain server Noise private key")
	}
	return nil
}
func mustNoisePublic(b []byte) *ecdh.PublicKey { k, _ := ecdh.X25519().NewPublicKey(b); return k }
func nkPattern() noise.HandshakePattern {
	p := noise.HandshakeNK
	p.Messages = make([][]noise.MessagePattern, len(noise.HandshakeNK.Messages))
	for i, x := range noise.HandshakeNK.Messages {
		p.Messages[i] = append([]noise.MessagePattern(nil), x...)
	}
	return p
}
func noiseSendHandshake(c net.Conn, b []byte) error {
	if len(b) == 0 || len(b) > 1024 {
		return errors.New("invalid Noise handshake length")
	}
	h := make([]byte, 2)
	binary.BigEndian.PutUint16(h, uint16(len(b)))
	if e := writeAll(c, h); e != nil {
		return e
	}
	return writeAll(c, b)
}
func noiseRecvHandshake(c net.Conn) ([]byte, error) {
	var h [2]byte
	if _, e := io.ReadFull(c, h[:]); e != nil {
		return nil, e
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n < 16 || n > 1024 {
		return nil, errors.New("invalid Noise handshake length")
	}
	b := make([]byte, n)
	_, e := io.ReadFull(c, b)
	return b, e
}
func noiseHandshake(raw net.Conn, c Config, server bool) (net.Conn, error) {
	if e := checkNoise(c); e != nil {
		return nil, e
	}
	pub, e := base64.RawURLEncoding.DecodeString(c.NoisePublic)
	if e != nil {
		return nil, e
	}
	psk, e := base64.RawURLEncoding.DecodeString(c.Token)
	if e != nil {
		return nil, e
	}
	cfg := noise.Config{CipherSuite: noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s), Pattern: nkPattern(), Initiator: !server, Prologue: []byte("Mekrov-v2"), PresharedKey: psk, PresharedKeyPlacement: 0}
	if server {
		priv, e := base64.RawURLEncoding.DecodeString(c.NoisePrivate)
		if e != nil {
			return nil, e
		}
		cfg.StaticKeypair = noise.DHKey{Public: pub, Private: priv}
	} else {
		cfg.PeerStatic = pub
	}
	hs, e := noise.NewHandshakeState(cfg)
	if e != nil {
		return nil, e
	}
	raw.SetDeadline(time.Now().Add(8 * time.Second))
	var tx, rx *noise.CipherState
	if server {
		b, e := noiseRecvHandshake(raw)
		if e != nil {
			return nil, e
		}
		if _, _, _, e = hs.ReadMessage(nil, b); e != nil {
			return nil, errors.New("Noise peer authentication rejected")
		}
		msg, a, b2, e := hs.WriteMessage(nil, nil)
		if e != nil {
			return nil, e
		}
		if e = noiseSendHandshake(raw, msg); e != nil {
			return nil, e
		}
		rx, tx = a, b2
	} else {
		msg, _, _, e := hs.WriteMessage(nil, nil)
		if e != nil {
			return nil, e
		}
		if e = noiseSendHandshake(raw, msg); e != nil {
			return nil, e
		}
		b, e := noiseRecvHandshake(raw)
		if e != nil {
			return nil, e
		}
		_, a, b2, e := hs.ReadMessage(nil, b)
		if e != nil {
			return nil, errors.New("Noise server authentication rejected")
		}
		tx, rx = a, b2
	}
	if tx == nil || rx == nil {
		return nil, errors.New("incomplete Noise handshake")
	}
	raw.SetDeadline(time.Time{})
	return &noiseRecord{Conn: raw, tx: tx, rx: rx, padding: c.PrivacyPadding}, nil
}

type noiseRecord struct {
	net.Conn
	tx, rx          *noise.CipherState
	padding         bool
	readMu, writeMu sync.Mutex
	readN, writeN   uint64
	buf             []byte
}

func (n *noiseRecord) Write(p []byte) (int, error) {
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	w := 0
	for len(p) > 0 {
		count := len(p)
		if count > noiseRecordMax {
			count = noiseRecordMax
		}
		size := count + 2
		if n.padding {
			size = ((size + 1023) / 1024) * 1024
		}
		if size > noiseRecordMax+2 {
			size = noiseRecordMax + 2
		}
		plain := make([]byte, size)
		binary.BigEndian.PutUint16(plain, uint16(count))
		copy(plain[2:], p[:count])
		if size > count+2 {
			if _, e := io.ReadFull(rand.Reader, plain[count+2:]); e != nil {
				return w, e
			}
		}
		var h [2]byte
		binary.BigEndian.PutUint16(h[:], uint16(size+16))
		b, e := n.tx.Encrypt(nil, h[:], plain)
		if e != nil {
			n.Conn.Close()
			return w, e
		}
		if e = writeAll(n.Conn, h[:]); e == nil {
			e = writeAll(n.Conn, b)
		}
		if e != nil {
			n.Conn.Close()
			return w, e
		}
		n.writeN++
		if n.writeN%noiseRekeyEvery == 0 {
			n.tx.Rekey()
		}
		p = p[count:]
		w += count
	}
	return w, nil
}
func (n *noiseRecord) Read(p []byte) (int, error) {
	n.readMu.Lock()
	defer n.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(n.buf) == 0 {
		var h [2]byte
		if _, e := io.ReadFull(n.Conn, h[:]); e != nil {
			return 0, e
		}
		size := int(binary.BigEndian.Uint16(h[:]))
		if size < 19 || size > noiseRecordMax+18 {
			n.Conn.Close()
			return 0, errors.New("invalid encrypted record length")
		}
		b := make([]byte, size)
		if _, e := io.ReadFull(n.Conn, b); e != nil {
			return 0, e
		}
		data, e := n.rx.Decrypt(nil, h[:], b)
		if e != nil {
			n.Conn.Close()
			return 0, errors.New("record authentication failed")
		}
		count := int(binary.BigEndian.Uint16(data[:2]))
		if count < 1 || count > noiseRecordMax || count > len(data)-2 {
			n.Conn.Close()
			return 0, errors.New("invalid protected record")
		}
		n.readN++
		if n.readN%noiseRekeyEvery == 0 {
			n.rx.Rekey()
		}
		n.buf = data[2 : 2+count]
	}
	count := copy(p, n.buf)
	n.buf = n.buf[count:]
	return count, nil
}
