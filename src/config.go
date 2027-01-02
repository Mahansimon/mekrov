package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const version = "0.2.26-rc1"
const maxStreams = 2048
const defaultMaxStreams = 1024

var knownTransports = []string{"mekrov-tcp", "tcp-tls", "wss", "h2", "h3", "quic", "quic-datagram", "kcp", "kcp-lite", "dtls"}
var safeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)

type Endpoint struct {
	Transport string `json:"transport"`
	Address   string `json:"address"`
}
type Config struct {
	PacketCarrier     string     `json:"packetCarrier,omitempty"`
	PacketPeerIPv4    string     `json:"packetPeerIPv4,omitempty"`
	ResumeTCP         *bool      `json:"resumeTCP,omitempty"`
	Name              string     `json:"name"`
	Role              string     `json:"role"`
	Direction         string     `json:"direction"`
	Mode              string     `json:"mode"`
	Profile           string     `json:"profile"`
	Host              string     `json:"host"`
	Endpoints         []Endpoint `json:"endpoints"`
	ListenHost        string     `json:"listenHost,omitempty"`
	PublishHost       string     `json:"publishHost,omitempty"`
	ServicePort       int        `json:"servicePort"`
	TargetHost        string     `json:"targetHost"`
	TargetPort        int        `json:"targetPort"`
	Token             string     `json:"token"`
	CertPEM           string     `json:"certPEM"`
	KeyPEM            string     `json:"keyPEM,omitempty"`
	MaxStreams        int        `json:"maxStreams"`
	CapacityMode      string     `json:"capacityMode,omitempty"`
	FairRateMbps      int        `json:"fairRateMbps,omitempty"`
	ConnectTimeoutSec int        `json:"connectTimeoutSec,omitempty"`
	HealthIntervalSec int        `json:"healthIntervalSec,omitempty"`
	HealthTimeoutSec  int        `json:"healthTimeoutSec,omitempty"`
	KeepaliveSec      int        `json:"keepaliveSec,omitempty"`
	PrivacyPadding    bool       `json:"privacyPadding"`
	NoisePublic       string     `json:"noisePublic,omitempty"`
	NoiseCipher       string     `json:"noiseCipher,omitempty"`
	NoiseOverWeb      bool       `json:"noiseOverWeb,omitempty"`
	TLSHybridOnly     bool       `json:"tlsHybridOnly,omitempty"`
	DTLSMutualAuth    bool       `json:"dtlsMutualAuth,omitempty"`
	NoisePrivate      string     `json:"noisePrivate,omitempty"`
	Overlay4          string     `json:"overlay4,omitempty"`
	Peer4             string     `json:"peer4,omitempty"`
	Overlay6          string     `json:"overlay6,omitempty"`
	Peer6             string     `json:"peer6,omitempty"`
	TUNForward        string     `json:"tunForward,omitempty"`
	TUNRelayPort      int        `json:"tunRelayPort,omitempty"`
	TunnelMTU         int        `json:"tunMTU,omitempty"`
}
type Pair struct {
	PacketCarrier  string     `json:"packetCarrier,omitempty"`
	ResumeTCP      *bool      `json:"resumeTCP,omitempty"`
	V              int        `json:"v"`
	Name           string     `json:"name"`
	Direction      string     `json:"direction"`
	Mode           string     `json:"mode"`
	Profile        string     `json:"profile"`
	Host           string     `json:"host"`
	Endpoints      []Endpoint `json:"endpoints"`
	ServicePort    int        `json:"servicePort"`
	TargetPort     int        `json:"targetPort"`
	Token          string     `json:"token"`
	CertPEM        string     `json:"certPEM"`
	PrivacyPadding bool       `json:"privacyPadding"`
	NoisePublic    string     `json:"noisePublic,omitempty"`
	NoiseCipher    string     `json:"noiseCipher,omitempty"`
	NoiseOverWeb   bool       `json:"noiseOverWeb,omitempty"`
	TLSHybridOnly  bool       `json:"tlsHybridOnly,omitempty"`
	DTLSMutualAuth bool       `json:"dtlsMutualAuth,omitempty"`
	Overlay4       string     `json:"overlay4,omitempty"`
	Peer4          string     `json:"peer4,omitempty"`
	Overlay6       string     `json:"overlay6,omitempty"`
	Peer6          string     `json:"peer6,omitempty"`
	TUNForward     string     `json:"tunForward,omitempty"`
	TUNRelayPort   int        `json:"tunRelayPort,omitempty"`
	TunnelMTU      int        `json:"tunMTU,omitempty"`
}

func validPort(n int) bool { return n > 0 && n <= 65535 }
func transportOK(t string) bool {
	for _, d := range knownTransports {
		if d == t {
			return true
		}
	}
	return false
}
func isUDPTransport(t string) bool {
	return t == "quic" || t == "quic-datagram" || t == "h3" || t == "kcp" || t == "kcp-lite" || t == "dtls"
}
func validHost(h string) bool {
	if h == "" || len(h) > 253 || strings.ContainsAny(h, "/\\"+string(rune(0))) {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for _, l := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func (c Config) Validate() error {
	if !safeName.MatchString(c.Name) {
		return errors.New("invalid tunnel name")
	}
	if c.Role != "server" && c.Role != "client" {
		return errors.New("invalid role")
	}
	if c.Direction != "reverse" && c.Direction != "direct" {
		return errors.New("invalid direction")
	}
	if c.Mode != "tcp" && c.Mode != "udp" && c.Mode != "tun" {
		return errors.New("invalid service mode")
	}
	if c.Profile != "balanced" && c.Profile != "gaming" && c.Profile != "stability" {
		return errors.New("invalid profile")
	}
	if !validHost(c.Host) || !validHost(c.TargetHost) || !validPort(c.ServicePort) || !validPort(c.TargetPort) {
		return errors.New("invalid address or port")
	}
	if c.PublishHost != "" {
		if _, e := netip.ParseAddr(c.PublishHost); e != nil {
			return errors.New("invalid published bind address")
		}
	}
	if c.ListenHost != "" {
		if _, e := netip.ParseAddr(c.ListenHost); e != nil {
			return errors.New("invalid local bind address")
		}
	}
	if _, e := pairingSecret(c.Token); e != nil {
		return errors.New("invalid pairing secret")
	}
	if len(c.Endpoints) == 0 || len(c.Endpoints) > 10 {
		return errors.New("no or too many endpoints")
	}
	seen := map[string]bool{}
	for _, ep := range c.Endpoints {
		h, p, e := net.SplitHostPort(ep.Address)
		n, x := strconv.Atoi(p)
		if !transportOK(ep.Transport) || e != nil || x != nil || !validPort(n) || !validHost(h) || seen[ep.Transport] {
			return errors.New("invalid endpoint")
		}
		if ep.Transport == "dtls" && c.Mode != "udp" {
			return errors.New("DTLS supports UDP service mode only")
		}
		seen[ep.Transport] = true
	}
	if e := checkNativePacketMode(c); e != nil {
		return e
	}
	if e := validateRuntimeSettings(c); e != nil {
		return e
	}
	if c.DTLSMutualAuth && !hasRoute(c, "dtls") {
		return errors.New("mutual DTLS requires a DTLS endpoint")
	}
	if c.TLSHybridOnly && !hasTLSCarrier(c) {
		return errors.New("TLS hybrid key exchange requires a TLS carrier")
	}
	if c.FairRateMbps < 0 || c.FairRateMbps > 100000 || (c.FairRateMbps > 0 && c.Mode != "tcp") {
		return errors.New("fair traffic rate must be 0 (unlimited) or 1–100000 Mbps for TCP")
	}
	if c.CapacityMode != "" && c.CapacityMode != "auto" && c.CapacityMode != "fixed" {
		return errors.New("invalid capacity mode")
	}
	if c.MaxStreams < 1 || c.MaxStreams > maxStreams {
		return errors.New("invalid stream limit")
	}
	if len(c.CertPEM) > 16000 || len(c.KeyPEM) > 16000 {
		return errors.New("oversize certificate")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(c.CertPEM)) {
		return errors.New("invalid certificate")
	}
	if e := checkNoise(c); e != nil {
		return e
	}
	if c.Mode == "tun" {
		if c.TUNForward != "" {
			if c.TUNForward != "tcp" && c.TUNForward != "udp" {
				return errors.New("invalid TUN forwarding protocol")
			}
			if !validPort(c.TUNRelayPort) || c.TUNRelayPort == c.TargetPort {
				return errors.New("invalid TUN internal relay port")
			}
			if tunPublishedSide(c) && c.Role == "server" {
				for _, ep := range c.Endpoints {
					_, ps, _ := net.SplitHostPort(ep.Address)
					p, _ := strconv.Atoi(ps)
					if p == c.ServicePort && isUDPTransport(ep.Transport) == (c.TUNForward == "udp") {
						return errors.New("TUN published port conflicts with carrier")
					}
				}
			}
		}
		if e := validOverlay(c); e != nil {
			return e
		}
	}
	if c.Role == "server" {
		if _, e := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM)); e != nil {
			return errors.New("invalid server identity")
		}
	}
	return nil
}
func randomToken() (string, error) {
	b := make([]byte, 32)
	_, e := io.ReadFull(rand.Reader, b)
	return base64.RawURLEncoding.EncodeToString(b), e
}
func certFor(host string) (string, string, error) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", e
	}
	n, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return "", "", e
	}
	cert := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: host}, NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().AddDate(5, 0, 0), BasicConstraintsValid: true, IsCA: false, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		cert.IPAddresses = []net.IP{ip}
	} else {
		cert.DNSNames = []string{host}
	}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &k.PublicKey, k)
	if e != nil {
		return "", "", e
	}
	key, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return "", "", e
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})), nil
}
func hasTLSCarrier(c Config) bool {
	for _, ep := range c.Endpoints {
		switch ep.Transport {
		case "tcp-tls", "wss", "h2", "h3", "quic", "quic-datagram", "kcp", "kcp-lite":
			return true
		}
	}
	return false
}

func tlsConfig(c Config, server bool, alpn ...string) (*tls.Config, error) {
	t := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: alpn}
	if c.TLSHybridOnly {
		// The standard TLS implementation provides this hybrid key exchange.
		// No classical-only fallback on TLS carriers when explicitly selected.
		// The pinned certificate still uses classical ECDSA authentication.
		t.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if server {
		key, e := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
		if e != nil {
			return nil, e
		}
		t.Certificates = []tls.Certificate{key}
	} else {
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM([]byte(c.CertPEM)) {
			return nil, errors.New("bad certificate")
		}
		t.RootCAs = p
		t.ServerName = c.Host
		block, _ := pem.Decode([]byte(c.CertPEM))
		if block == nil {
			return nil, errors.New("invalid pinned TLS certificate")
		}
		// In addition to normal hostname and validity checks, require the exact
		// paired certificate; a legacy CA certificate must not sign alternatives.
		t.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, block.Bytes) {
				return errors.New("TLS server certificate pin mismatch")
			}
			return nil
		}
	}
	return t, nil
}
func autoHost() string {
	ifaces, e := net.Interfaces()
	if e != nil {
		return ""
	}
	var v4, v6 []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, raw := range addrs {
			p, e := netip.ParsePrefix(raw.String())
			if e != nil {
				continue
			}
			ip := p.Addr()
			if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if ip.Is4() {

				if netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
					continue
				}
				v4 = append(v4, ip.String())
			} else {
				v6 = append(v6, ip.String())
			}
		}
	}
	if len(v4) == 1 {
		return v4[0]
	}
	if len(v4) == 0 && len(v6) == 1 {
		return v6[0]
	}
	return ""
}
func makeEndpoints(host, mode, transport string, port int) ([]Endpoint, error) {
	if !validHost(host) || !validPort(port) {
		return nil, errors.New("invalid host or port")
	}
	ts := []string{transport}
	if transport == "kcp-auto" {
		ts = []string{"kcp-lite", "kcp"}
	}
	if transport == "smart" {
		if mode == "udp" {
			ts = []string{"quic-datagram", "dtls", "mekrov-tcp", "wss", "kcp-lite", "kcp"}
		} else {
			ts = []string{"mekrov-tcp", "quic", "wss", "kcp-lite", "kcp"}
		}
	}
	tcp, udp := port, port
	var eps []Endpoint
	for _, t := range ts {
		if !transportOK(t) {
			return nil, errors.New("unsupported transport")
		}
		p := tcp
		if isUDPTransport(t) {
			p = udp
			udp++
		} else {
			tcp++
		}
		if !validPort(p) {
			return nil, errors.New("not enough port range")
		}
		eps = append(eps, Endpoint{t, net.JoinHostPort(host, strconv.Itoa(p))})
	}
	return eps, nil
}
func newServer(name, host, dir, mode, profile, t string, control, service, target int) (Config, error) {
	eps, e := makeEndpoints(host, mode, t, control)
	if e != nil {
		return Config{}, e
	}
	// Listening service and carrier must not collide on the same network protocol.
	if dir == "reverse" {
		for _, ep := range eps {
			_, ps, _ := net.SplitHostPort(ep.Address)
			p, _ := strconv.Atoi(ps)
			if service == p && (isUDPTransport(ep.Transport) == (mode == "udp")) {
				return Config{}, errors.New("service port conflicts with transport port")
			}
		}
	}
	token, e := randomToken()
	if e != nil {
		return Config{}, e
	}
	cert, key, e := certFor(host)
	if e != nil {
		return Config{}, e
	}
	bind := "0.0.0.0"
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		bind = "::"
	}
	c := Config{Name: name, Role: "server", Direction: dir, Mode: mode, Profile: profile, Host: host, Endpoints: eps, ListenHost: bind, ServicePort: service, TargetHost: "127.0.0.1", TargetPort: target, Token: token, CertPEM: cert, KeyPEM: key, MaxStreams: defaultMaxStreams, PrivacyPadding: profile != "gaming"}
	c.DTLSMutualAuth = hasRoute(c, "dtls")
	for _, ep := range c.Endpoints {
		if ep.Transport == "mekrov-tcp" {
			c.NoisePublic, c.NoisePrivate, e = noiseKeyPair()
			if e != nil {
				return Config{}, e
			}
			break
		}
	}
	if mode == "tun" {
		c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = overlayFor("server")
	}
	return c, c.Validate()
}
func makePair(c Config) (string, error) {
	if c.Role != "server" {
		return "", errors.New("only server can export pair")
	}
	p := Pair{PacketCarrier: c.PacketCarrier, V: 1, Name: c.Name, Direction: c.Direction, Mode: c.Mode, Profile: c.Profile, Host: c.Host, Endpoints: c.Endpoints, ServicePort: c.ServicePort, TargetPort: c.TargetPort, Token: c.Token, CertPEM: c.CertPEM, PrivacyPadding: c.PrivacyPadding, NoisePublic: c.NoisePublic, NoiseCipher: c.NoiseCipher, NoiseOverWeb: c.NoiseOverWeb, TLSHybridOnly: c.TLSHybridOnly, DTLSMutualAuth: c.DTLSMutualAuth, Overlay4: c.Overlay4, Peer4: c.Peer4, Overlay6: c.Overlay6, Peer6: c.Peer6, TUNForward: c.TUNForward, TUNRelayPort: c.TUNRelayPort, TunnelMTU: c.TunnelMTU}
	b, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	hash := sha256.Sum256(b)
	return "mekrov://pair/" + hex.EncodeToString(hash[:8]) + "." + base64.RawURLEncoding.EncodeToString(b), nil
}
func parsePair(link string) (Config, error) {
	link = strings.Join(strings.Fields(link), "")
	if !strings.HasPrefix(link, "mekrov://pair/") || len(link) > 30000 {
		return Config{}, errors.New("invalid pairing link")
	}
	ss := strings.SplitN(strings.TrimPrefix(link, "mekrov://pair/"), ".", 2)
	if len(ss) != 2 {
		return Config{}, errors.New("pairing link incomplete")
	}
	b, e := base64.RawURLEncoding.DecodeString(ss[1])
	if e != nil {
		return Config{}, errors.New("pairing link malformed")
	}
	h := sha256.Sum256(b)
	if ss[0] != hex.EncodeToString(h[:8]) {
		return Config{}, errors.New("pairing link checksum mismatch")
	}
	var p Pair
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil || p.V != 1 {
		return Config{}, errors.New("unsupported pairing version")
	}
	bind := "0.0.0.0"
	if ip, e := netip.ParseAddr(p.Host); e == nil && ip.Is6() {
		bind = "::"
	}
	c := Config{PacketCarrier: p.PacketCarrier, ResumeTCP: p.ResumeTCP, Name: p.Name, Role: "client", Direction: p.Direction, Mode: p.Mode, Profile: p.Profile, Host: p.Host, Endpoints: p.Endpoints, ListenHost: bind, ServicePort: p.ServicePort, TargetHost: "127.0.0.1", TargetPort: p.TargetPort, Token: p.Token, CertPEM: p.CertPEM, MaxStreams: defaultMaxStreams, PrivacyPadding: p.PrivacyPadding, NoisePublic: p.NoisePublic, NoiseCipher: p.NoiseCipher, NoiseOverWeb: p.NoiseOverWeb, TLSHybridOnly: p.TLSHybridOnly, DTLSMutualAuth: p.DTLSMutualAuth, TUNForward: p.TUNForward, TUNRelayPort: p.TUNRelayPort, TunnelMTU: p.TunnelMTU}
	if c.Mode == "tun" {
		c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = p.Peer4, p.Overlay4, p.Peer6, p.Overlay6
	}
	return c, c.Validate()
}
func loadConfig(path string) (Config, error) {
	f, e := os.Open(path)
	if e != nil {
		return Config{}, e
	}
	defer f.Close()
	var c Config
	d := json.NewDecoder(io.LimitReader(f, 65536))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return c, e
	}
	return c, c.Validate()
}
func writeConfig(path string, c Config) error {
	if e := c.Validate(); e != nil {
		return e
	}
	b, e := json.MarshalIndent(c, "", "  ")
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(path), 0750); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".config-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if e = f.Chmod(0600); e != nil {
		f.Close()
		return e
	}
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
func endpointBind(c Config, ep Endpoint) string {
	_, p, _ := net.SplitHostPort(ep.Address)
	return net.JoinHostPort(c.ListenHost, p)
}
func addrFor(host string, p int) string { return net.JoinHostPort(host, fmt.Sprint(p)) }

func publishedHost(c Config) string {
	if c.PublishHost != "" {
		return c.PublishHost
	}
	return c.ListenHost
}
