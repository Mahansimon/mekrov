// Mekrov TCP v2 uses Noise NKpsk0 with X25519, ChaChaPoly or AES256-GCM, and BLAKE2s.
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
	"fmt"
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

// The suite is explicitly paired and authenticated by Noise itself. There is
// no negotiation or automatic fallback, so an attacker cannot force a weaker
// or incompatible suite. An omitted cipher preserves the original wire format.
func noiseCipher(cipher string) (noise.CipherFunc, error) {
	switch cipher {
	case "", "chacha20-poly1305":
		return noise.CipherChaChaPoly, nil
	case "aes-256-gcm":
		return noise.CipherAESGCM, nil
	default:
		return nil, errors.New("unsupported Noise cipher")
	}
}

func noiseCipherLabel(c Config) string {
	switch c.NoiseCipher {
	case "", "chacha20-poly1305":
		return "ChaCha20-Poly1305"
	case "aes-256-gcm":
		return "AES-256-GCM"
	default:
		return "Unsupported"
	}
}

func noiseWebEndpoint(t string) bool { return t == "wss" || t == "h2" || t == "h3" }

// configureNoise is used only on the server. Existing key material is kept
// when changing the cipher or enabling the inner web layer. A new link must
// be exported and imported by the peer whenever the selected suite changes.
func configureNoise(c *Config, cipher string, overWeb bool) error {
	if c.Role != "server" {
		return errors.New("Noise settings are selected on the server and shared via pairing")
	}
	if _, e := noiseCipher(cipher); e != nil {
		return e
	}
	raw, web := false, false
	for _, ep := range c.Endpoints {
		raw = raw || ep.Transport == "mekrov-tcp"
		web = web || noiseWebEndpoint(ep.Transport)
	}
	if overWeb && !web {
		return errors.New("Noise web layer requires WSS, HTTP/2 or HTTP/3")
	}
	if cipher != "" && !raw && !overWeb {
		return errors.New("Noise cipher requires Mekrov TCP or the Noise web layer")
	}
	next := *c
	if cipher == "chacha20-poly1305" {
		cipher = "" // original pairing links remain compatible for default
	}
	next.NoiseCipher, next.NoiseOverWeb = cipher, overWeb
	if !raw && !overWeb {
		next.NoisePublic, next.NoisePrivate = "", ""
	}
	if (raw || overWeb) && next.NoisePublic == "" {
		var e error
		next.NoisePublic, next.NoisePrivate, e = noiseKeyPair()
		if e != nil {
			return e
		}
	}
	if e := checkNoise(next); e != nil {
		return e
	}
	*c = next
	return nil
}

func checkNoise(c Config) error {
	if _, e := noiseCipher(c.NoiseCipher); e != nil {
		return e
	}
	raw, web := false, false
	for _, ep := range c.Endpoints {
		raw = raw || ep.Transport == "mekrov-tcp"
		web = web || noiseWebEndpoint(ep.Transport)
	}
	if c.NoiseOverWeb && !web {
		return errors.New("Noise web layer requires WSS, HTTP/2 or HTTP/3")
	}
	if c.NoiseCipher != "" && !raw && !c.NoiseOverWeb {
		return errors.New("Noise cipher has no applicable endpoint")
	}
	if c.NoisePublic == "" && c.NoisePrivate == "" {
		if c.NoiseCipher != "" || c.NoiseOverWeb {
			return errors.New("selected Noise options require pairing keys")
		}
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
	psk, e := pairingSecret(c.Token)
	if e != nil {
		return nil, e
	}
	cipher, e := noiseCipher(c.NoiseCipher)
	if e != nil {
		return nil, e
	}
	cfg := noise.Config{CipherSuite: noise.NewCipherSuite(noise.DH25519, cipher, noise.HashBLAKE2s), Pattern: nkPattern(), Initiator: !server, Prologue: []byte("Mekrov-v2"), PresharedKey: psk, PresharedKeyPlacement: 0}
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
	raw.SetDeadline(time.Now().Add(handshakeTimeout(c)))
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
			return nil, fmt.Errorf("Noise handshake incomplete (verify peer, paired cipher and credentials): %w", e)
		}
		_, a, b2, e := hs.ReadMessage(nil, b)
		if e != nil {
			return nil, errors.New("Noise server authentication rejected (verify the paired cipher and server identity)")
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
	tx, rx                *noise.CipherState
	padding               bool
	readMu, writeMu       sync.Mutex
	readN, writeN         uint64
	buf                   []byte
	writePlain, writeWire []byte
	readCipher, readPlain []byte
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
		// Reuse bounded per-carrier scratch space under the write lock.
		if cap(n.writePlain) < size {
			n.writePlain = make([]byte, noiseRecordMax+2)
		}
		plain := n.writePlain[:size]
		binary.BigEndian.PutUint16(plain, uint16(count))
		copy(plain[2:], p[:count])
		if size > count+2 {
			// Length padding is inside AEAD; zeros are indistinguishable on wire.
			// Clear reused plaintext to avoid accidentally encrypting stale data.
			clear(plain[count+2:])
		}
		var h [2]byte
		binary.BigEndian.PutUint16(h[:], uint16(size+16))
		if cap(n.writeWire) < size+18 {
			n.writeWire = make([]byte, 2, noiseRecordMax+20)
		}
		wire := n.writeWire[:2]
		copy(wire, h[:])
		b, e := n.tx.Encrypt(wire, h[:], plain)
		if e != nil {
			n.Conn.Close()
			return w, e
		}
		// Prefix and ciphertext are the identical authenticated wire record,
		// written together rather than as two tiny socket syscalls.
		n.writeWire = b
		e = writeAll(n.Conn, b)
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
		if cap(n.readCipher) < size {
			n.readCipher = make([]byte, noiseRecordMax+18)
		}
		b := n.readCipher[:size]
		if _, e := io.ReadFull(n.Conn, b); e != nil {
			return 0, e
		}
		if cap(n.readPlain) < size-16 {
			n.readPlain = make([]byte, 0, noiseRecordMax+2)
		}
		data, e := n.rx.Decrypt(n.readPlain[:0], h[:], b)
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
		n.readPlain = data
		n.buf = data[2 : 2+count]
	}
	count := copy(p, n.buf)
	n.buf = n.buf[count:]
	return count, nil
}
