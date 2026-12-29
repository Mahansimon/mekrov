package main

import (
	"bytes"
	"crypto/hmac"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
)

// A named tunnel has exactly one remote peer. Use independent named tunnels
// for independently revocable clients; do not share or clone a pairing token.
// Compare the decoded secret: equivalent noncanonical base64 encodings must
// not evade the local duplicate-peer check.
func samePairingSecret(a, b string) bool {
	ka, ea := pairingSecret(a)
	kb, eb := pairingSecret(b)
	return ea == nil && eb == nil && hmac.Equal(ka, kb)
}

// A local instance name and server address are not proof of peer identity.
// A different tunnel on the same host may use both. Compare actual pinned
// credentials before treating a re-import as an ordinary settings refresh.
func samePairedCredentials(old, next Config) bool {
	if old.Role != "client" || next.Role != "client" || !samePairingSecret(old.Token, next.Token) {
		return false
	}
	oldCert, _ := pem.Decode([]byte(old.CertPEM))
	newCert, _ := pem.Decode([]byte(next.CertPEM))
	if oldCert == nil || newCert == nil || !bytes.Equal(oldCert.Bytes, newCert.Bytes) {
		return false
	}
	oldNoise, err := base64.RawURLEncoding.DecodeString(old.NoisePublic)
	if err != nil {
		return false
	}
	newNoise, err := base64.RawURLEncoding.DecodeString(next.NoisePublic)
	return err == nil && bytes.Equal(oldNoise, newNoise)
}

func confirmPairReplacement(old, next Config) bool {
	if samePairedCredentials(old, next) {
		return true
	}
	text("  The pairing secret or pinned server identity has changed.", "gold")
	text("  A matching host or name is not proof this is the same peer.", "gold")
	return confirm("Replace credentials for selected client " + old.Name + " after verifying the new fingerprint?")
}

// The token is used for peer HMAC, Noise PSK, legacy record/DTLS PSK and
// the token-derived mutual DTLS client key. Rotating it revokes old links
// after the selected service is restarted. The server pins can stay intact;
// rotate all identity keys explicitly if server private keys were exposed.
// This helper is transactional on errors and never mutates other configs.
func rotatePeerCredential(c Config, rotateIdentity bool) (Config, error) {
	if c.Role != "server" {
		return c, errors.New("only the server can issue a new client credential")
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	next := c
	var err error
	next.Token, err = randomToken()
	if err != nil {
		return c, err
	}
	if rotateIdentity {
		next.CertPEM, next.KeyPEM, err = certFor(c.Host)
		if err != nil {
			return c, err
		}
		if next.NoisePublic != "" {
			next.NoisePublic, next.NoisePrivate, err = noiseKeyPair()
			if err != nil {
				return c, err
			}
		}
	}
	if err = next.Validate(); err != nil {
		return c, err
	}
	return next, nil
}

// A client may have customized its listening or backend port locally. Re-import
// of a renewed certificate or token must not silently overwrite it. A changed
// mode/direction has different port semantics; leave the new paired defaults.
func preserveLocalClientPort(old Config, next *Config) {
	if old.Role != "client" || next.Role != "client" || old.Mode != next.Mode || old.Direction != next.Direction || old.TUNForward != next.TUNForward || (next.Mode == "tun" && next.TUNForward == "") {
		return
	}
	label := "backend"
	port := &next.TargetPort
	local := old.TargetPort
	if corePublishes(*next) {
		label, port, local = "published", &next.ServicePort, old.ServicePort
	}
	if validPort(local) && *port != local {
		if !confirm(fmt.Sprintf("Use paired %s port %d instead of local port %d", label, *port, local)) {
			*port = local
			text(fmt.Sprintf("  Local %s port %d retained.", label, local), "dim")
		}
	}
}
