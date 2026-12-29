package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

func localBackend(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}
func certificateWarning(certPEM string, now time.Time) string {
	p, _ := pem.Decode([]byte(certPEM))
	if p == nil {
		return "invalid certificate"
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		return "invalid certificate"
	}
	if now.Before(c.NotBefore) {
		return "certificate not yet valid; check both server clocks"
	}
	if !now.Before(c.NotAfter) {
		return "certificate expired; renew on server and re-import pairing"
	}
	if c.NotAfter.Sub(now) <= 30*24*time.Hour {
		return fmt.Sprintf("certificate expires %s; renew before expiry", c.NotAfter.UTC().Format("2006-01-02"))
	}
	return ""
}
func showCertificateWarnings() {
	now := time.Now()
	for _, n := range names() {
		c, e := loadConfig(confPath(n))
		if e != nil {
			continue
		}
		if !hasTLSCarrier(c) && !(hasRoute(c, "mekrov-tcp") && c.NoisePublic == "") && !c.DTLSMutualAuth {
			continue
		}
		if w := certificateWarning(c.CertPEM, now); w != "" {
			text("  Native "+n+": "+w, "gold")
		}
	}
	for _, n := range frpNames() {
		c, e := loadFRP(n)
		if e != nil {
			continue
		}
		if w := certificateWarning(c.CertPEM, now); w != "" {
			text("  FRP "+n+": "+w, "gold")
		}
	}
}

func pairingFingerprint(link string) string {
	h := sha256.Sum256([]byte(strings.Join(strings.Fields(link), "")))
	return fmt.Sprintf("%x", h[:])
}
func showPairFingerprint(link string) {
	fmt.Printf("  Pairing SHA-256 fingerprint: %s\n", pairingFingerprint(link))
	text("  Compare it over a separate trusted channel; the link checksum is not a signature.", "gold")
}
