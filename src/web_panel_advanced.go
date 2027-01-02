package main

// Non-interactive counterparts of the CLI's paired/local edit workflows.
// Every shared change is explicit, validated by the same config validators,
// and applied through the existing backup-aware installEdited/FRP manager.
import (
	"errors"
	"net"
	"strconv"
	"strings"
)

func panelWireSettings(c *Config, q panelRequest) error {
	if c.Role != "server" {
		return errors.New("Paired settings are chosen on the server")
	}
	if q.DTLSMutualAuth != nil {
		if *q.DTLSMutualAuth && !hasRoute(*c, "dtls") {
			return errors.New("Mutual DTLS requires a DTLS route")
		}
		if hasRoute(*c, "dtls") && c.DTLSMutualAuth && !*q.DTLSMutualAuth && !q.AllowLegacyDTLS {
			return errors.New("Explicit approval of weaker legacy DTLS is required")
		}
		c.DTLSMutualAuth = *q.DTLSMutualAuth
	} else if !hasRoute(*c, "dtls") {
		c.DTLSMutualAuth = false
	}
	if q.TLSHybridOnly != nil {
		c.TLSHybridOnly = *q.TLSHybridOnly
	}
	if !hasTLSCarrier(*c) && c.TLSHybridOnly {
		return errors.New("Hybrid TLS requires a TLS carrier")
	}
	if q.PrivacyPadding != nil {
		c.PrivacyPadding = *q.PrivacyPadding
	}
	cipher, web := c.NoiseCipher, c.NoiseOverWeb
	if q.NoiseOverWeb != nil {
		web = *q.NoiseOverWeb
	}
	if q.NoiseCipher != "" {
		cipher = q.NoiseCipher
	}
	if !hasRoute(*c, "wss", "h3", "h2") && web {
		return errors.New("Noise web layer requires a compatible web transport")
	}
	if !hasRoute(*c, "mekrov-tcp") && !web {
		cipher = ""
	}
	if e := configureNoise(c, cipher, web); e != nil {
		return e
	}
	if q.PacketCarrier != "" {
		switch q.PacketCarrier {
		case "tcp":
			c.PacketCarrier, c.PacketPeerIPv4 = "", ""
		case "ethernet", nativePacketLabMode:
			if !q.AllowEthernet {
				return errors.New("Explicit approval of experimental Ethernet is required")
			}
			c.PacketCarrier = nativePacketLabMode
			c.PacketPeerIPv4 = q.PacketPeerIPv4
		default:
			return errors.New("Invalid packet carrier")
		}
	}
	if c.PacketCarrier == nativePacketLabMode && q.PacketPeerIPv4 != "" {
		c.PacketPeerIPv4 = q.PacketPeerIPv4
	}
	if c.Mode == "tun" {
		if q.Overlay4 != "" {
			c.Overlay4 = q.Overlay4
		}
		if q.Peer4 != "" {
			c.Peer4 = q.Peer4
		}
		if q.Overlay6 != "" {
			c.Overlay6 = q.Overlay6
		}
		if q.Peer6 != "" {
			c.Peer6 = q.Peer6
		}
		if q.TunRelayPort != 0 {
			c.TUNRelayPort = q.TunRelayPort
		}
		if q.TunMTU != 0 {
			c.TunnelMTU = q.TunMTU
		}
	}
	for k, v := range q.EndpointPorts {
		if !validPort(v) {
			return errors.New("Invalid custom control port")
		}
		found := false
		for i, ep := range c.Endpoints {
			if ep.Transport == k {
				c.Endpoints[i].Address = addrFor(c.Host, v)
				found = true
				break
			}
		}
		if !found {
			return errors.New("Port provided for an unconfigured endpoint")
		}
	}
	return validateUIConfig(*c)
}

func panelNativePairedEdit(old Config, q panelRequest) (Config, error) {
	c := old
	c.Endpoints = append([]Endpoint(nil), old.Endpoints...)
	if q.ConfirmName != old.Name {
		return old, errors.New("Confirm the exact name before editing paired settings or credentials")
	}
	if q.Action == "import-pair" {
		if old.Role != "client" || !q.VerifiedFingerprint {
			return old, errors.New("Client and independently verified fingerprint required")
		}
		next, e := parsePair(q.PairingLink)
		if e != nil {
			return old, e
		}
		if !samePairedCredentials(old, next) && !q.ReplaceCredentials {
			return old, errors.New("Explicit replacement of peer credentials required")
		}
		next.Name = old.Name
		next.Profile, next.MaxStreams, next.CapacityMode = old.Profile, old.MaxStreams, old.CapacityMode
		if next.Mode == "tcp" {
			next.FairRateMbps = old.FairRateMbps
		}
		next.ConnectTimeoutSec, next.KeepaliveSec = old.ConnectTimeoutSec, old.KeepaliveSec
		next.HealthIntervalSec, next.HealthTimeoutSec = old.HealthIntervalSec, old.HealthTimeoutSec
		next.PublishHost, next.TargetHost = old.PublishHost, old.TargetHost
		if !q.UsePairedPort && old.Mode == next.Mode && old.Direction == next.Direction && old.TUNForward == next.TUNForward && (next.Mode != "tun" || next.TUNForward != "") {
			if corePublishes(next) {
				next.ServicePort = old.ServicePort
			} else {
				next.TargetPort = old.TargetPort
			}
		}
		return next, validateUIConfig(next)
	}
	if old.Role != "server" {
		return old, errors.New("Only a server can edit shared settings or issue credentials")
	}
	switch q.Action {
	case "rotate", "revoke":
		return rotatePeerCredential(old, q.Action == "rotate")
	case "renew-cert":
		var e error
		c.CertPEM, c.KeyPEM, e = certFor(c.Host)
		return c, e
	case "paired":
	default:
		return old, errors.New("Unsupported paired action")
	}
	prevDTLS := hasRoute(c, "dtls")
	if q.Host != "" {
		c.Host = q.Host
	}
	if q.Direction != "" {
		c.Direction = q.Direction
	}
	if q.Protocol != "" {
		c.Mode = q.Protocol
	}
	if q.Transport != "" {
		port := q.ControlPort
		if port == 0 {
			_, ps, _ := net.SplitHostPort(c.Endpoints[0].Address)
			port, _ = strconv.Atoi(ps)
		}
		eps, e := makeEndpoints(c.Host, c.Mode, q.Transport, port)
		if e != nil {
			return old, e
		}
		c.Endpoints = eps
		if q.PacketCarrier == "" && (len(eps) != 1 || eps[0].Transport != "mekrov-tcp" || c.Mode != "tcp") {
			c.PacketCarrier, c.PacketPeerIPv4 = "", ""
		}
	} else {
		if c.Mode != old.Mode {
			return old, errors.New("Changing mode requires selecting a compatible transport")
		}
		for i, ep := range c.Endpoints {
			_, ps, _ := net.SplitHostPort(ep.Address)
			port, _ := strconv.Atoi(ps)
			if q.ControlPort > 0 && len(c.Endpoints) == 1 {
				port = q.ControlPort
			}
			c.Endpoints[i].Address = addrFor(c.Host, port)
		}
	}
	if c.Mode != "tcp" {
		c.FairRateMbps = 0
	}
	if c.Mode == "tun" {
		fwd := q.TunForward
		if fwd == "" {
			fwd = c.TUNForward
		}
		if fwd == "none" {
			c.TUNForward = ""
			c.TUNRelayPort = 0
		} else if fwd == "tcp" || fwd == "udp" {
			pub, target := c.ServicePort, c.TargetPort
			if q.PublishedPort > 0 {
				pub = q.PublishedPort
			}
			if q.TargetPort > 0 {
				target = q.TargetPort
			}
			if old.Mode != "tun" || c.TUNRelayPort == 0 {
				a, b, d, f := c.Overlay4, c.Peer4, c.Overlay6, c.Peer6
				prepareTunForward(&c, fwd, pub, target)
				if old.Mode == "tun" && a != "" {
					c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = a, b, d, f
				}
			} else {
				c.TUNForward, c.ServicePort, c.TargetPort = fwd, pub, target
			}
		} else if fwd != "" {
			return old, errors.New("Choose TUN forwarded service")
		}
		if c.Overlay4 == "" {
			c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = overlayFor("server")
		}
	} else {
		c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = "", "", "", ""
		c.TUNForward, c.TUNRelayPort, c.TunnelMTU = "", 0, 0
		if q.PublishedPort > 0 {
			c.ServicePort = q.PublishedPort
		}
		if q.TargetPort > 0 {
			c.TargetPort = q.TargetPort
		}
	}
	if c.Host != old.Host {
		var e error
		c.CertPEM, c.KeyPEM, e = certFor(c.Host)
		if e != nil {
			return old, e
		}
		if c.ListenHost == "::" || c.ListenHost == "0.0.0.0" {
			c.ListenHost = "0.0.0.0"
			if strings.Contains(c.Host, ":") {
				c.ListenHost = "::"
			}
		}
	}
	if !prevDTLS && hasRoute(c, "dtls") {
		c.DTLSMutualAuth = true
	}
	if !hasRoute(c, "wss", "h2", "h3") && q.NoiseOverWeb == nil {
		c.NoiseOverWeb = false
	}
	if !hasTLSCarrier(c) && q.TLSHybridOnly == nil {
		c.TLSHybridOnly = false
	}
	if !hasRoute(c, "mekrov-tcp") && !c.NoiseOverWeb && q.NoiseCipher == "" {
		c.NoiseCipher = ""
	}
	if e := panelWireSettings(&c, q); e != nil {
		return old, e
	}
	return c, nil
}

func panelFRPSettings(c *FRPConfig, q panelRequest, creating bool) error {
	if q.TargetHost != "" {
		if (creating || q.TargetHost != c.targetHost()) && !localBackend(q.TargetHost) && !q.AllowRemoteBackend {
			return errors.New("Explicit non-loopback backend approval required")
		}
		c.TargetHost = q.TargetHost
	}
	if c.Role == "server" {
		if q.ListenHost != "" {
			c.BindHost = q.ListenHost
			if c.BindHost == "auto" {
				c.BindHost = ""
			}
		}
		if q.PublishHost != "" {
			c.PublishHost = q.PublishHost
			if c.PublishHost == "auto" || c.PublishHost == "inherit" {
				c.PublishHost = ""
			}
		}
	}
	if q.ConnectTimeoutSec != nil {
		c.DialTimeout = *q.ConnectTimeoutSec
	}
	if q.KeepaliveSec != nil {
		c.DialKeepalive = *q.KeepaliveSec
	}
	if q.UDPPacketSize != nil {
		if creating && c.Role == "client" && *q.UDPPacketSize != c.udpPacketSize() {
			return errors.New("UDP packet size is paired; change it on the server")
		}
		c.UDPPacketSize = *q.UDPPacketSize
	}
	return c.validate()
}
func panelFRPEdit(old FRPConfig, q panelRequest) (FRPConfig, error) {
	c := old
	if q.Action == "import-pair" {
		if old.Role != "client" || !q.VerifiedFingerprint || q.ConfirmName != old.Name {
			return old, errors.New("Confirm selected client and independently verify pairing fingerprint")
		}
		pair, e := parseFRPLink(q.PairingLink)
		if e != nil {
			return old, e
		}
		if (pair.Token != old.Token || pair.CertPEM != old.CertPEM) && !q.ReplaceCredentials {
			return old, errors.New("Explicit credential replacement required")
		}
		return mergeFRPClientPair(old, pair)
	}
	if q.Action != "" && q.Action != "local" && q.Action != "paired" && q.Action != "rotate" && q.Action != "renew-cert" {
		return old, errors.New("Unsupported FRP edit")
	}
	paired := q.Action == "paired" || q.Action == "rotate" || q.Action == "renew-cert"
	if paired {
		if q.ConfirmName != old.Name {
			return old, errors.New("Confirm selected FRP tunnel name")
		}
		if q.Host != "" {
			c.Host = q.Host
		}
		if q.Transport != "" {
			c.Carrier = q.Transport
		}
		if q.Protocol != "" {
			c.Protocol = q.Protocol
		}
		if q.ControlPort > 0 {
			c.Control = q.ControlPort
		}
		if q.PublishedPort > 0 {
			c.Published = q.PublishedPort
		}
		if (q.Action == "rotate" || q.Action == "renew-cert") && c.Role != "server" {
			return old, errors.New("Only the FRP server can renew or rotate identity")
		}
		if c.Role == "server" && (c.Host != old.Host || q.Action == "rotate" || q.Action == "renew-cert") {
			var e error
			c.CertPEM, c.KeyPEM, e = certFor(c.Host)
			if e != nil {
				return old, e
			}
			if q.Action == "rotate" {
				c.Token, e = randomToken()
				if e != nil {
					return old, e
				}
			}
		}
	} else if c.Role != "client" && q.TargetHost != "" {
		return old, errors.New("Use paired edit for server settings")
	}
	if q.TargetPort > 0 {
		c.Target = q.TargetPort
	}
	if e := panelFRPSettings(&c, q, false); e != nil {
		return old, e
	}
	return c, nil
}

func panelBindValue(value, host string, inherit bool) string {
	switch strings.ToLower(value) {
	case "auto":
		if strings.Contains(host, ":") {
			return "::"
		}
		return "0.0.0.0"
	case "loopback":
		if strings.Contains(host, ":") {
			return "::1"
		}
		return "127.0.0.1"
	case "inherit":
		if inherit {
			return ""
		}
	}
	return value
}
