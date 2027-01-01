package main

// Configuration screens share the same native terminal prompts. A client
// can edit its local settings; wire settings stay identical to the pair
// exported by the server.
import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"
)

func promptBool(label string, def bool) (bool, error) {
	d := "no"
	if def {
		d = "yes"
	}
	for {
		s, err := prompt(label+" (yes/no)", d)
		if err != nil {
			return def, err
		}
		switch strings.ToLower(s) {
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		text("  Choose yes or no.", "red")
	}
}

func promptInt(label string, def, min, max int) (int, error) {
	for {
		s, e := prompt(label, strconv.Itoa(def))
		if e != nil {
			return def, e
		}
		v, e := strconv.Atoi(s)
		if e == nil && v >= min && v <= max {
			return v, nil
		}
		text(fmt.Sprintf("  Enter a value from %d to %d.", min, max), "red")
	}
}

func promptHost(label, def string) (string, error) {
	for {
		v, e := prompt(label, def)
		if e != nil {
			return "", e
		}
		if validHost(v) {
			return v, nil
		}
		text("  Enter a valid IP address or DNS name.", "red")
	}
}

// Visible input is the default, using ordinary terminal echo rather than
// printing a credential ourselves. Hidden input remains available.
func readPairLink(label string) (string, error) {
	text("  PRIVACY: This link contains the pairing secret.", "gold")
	text("  Keep it off screenshots, logs and public chats.", "dim")
	hidden, e := promptBool("Hide input while pasting", false)
	if e != nil {
		return "", e
	}
	if hidden {
		return readSecret(label)
	}
	return prompt(label, "")
}

func seconds(d time.Duration) int { return int(d / time.Second) }

func corePublishes(c Config) bool {
	return c.Role == "server" && c.Direction == "reverse" || c.Role == "client" && c.Direction == "direct"
}

func showOverlay(c Config) {
	if c.Mode != "tun" {
		return
	}
	heading("PRIVATE ADDRESS PAIR")
	fmt.Printf("  Local (%s) IPv4: %s\n", c.Role, c.Overlay4)
	fmt.Printf("  Peer IPv4:           %s\n", c.Peer4)
	fmt.Printf("  Local (%s) IPv6: %s\n", c.Role, c.Overlay6)
	fmt.Printf("  Peer IPv6:           %s\n", c.Peer6)
	fmt.Printf("  MTU: %d bytes", effectiveTUNMTU(c))
	if c.TUNForward != "" {
		fmt.Printf(" · relay %d/%s", c.TUNRelayPort, c.TUNForward)
	}
	fmt.Println()
}

func customAddress(label, value, auto string, inherit ...bool) (string, error) {
	// Do not force users to enter wildcard addresses; AUTO is the default.
	d := value
	allowInherit := len(inherit) > 0 && inherit[0]
	if value == "" || value == auto {
		d = "auto"
	}
	if allowInherit && value == "" {
		d = "inherit"
	}
	for {
		choices := " (auto / loopback / IP)"
		if allowInherit {
			choices = " (inherit / auto / loopback / IP)"
		}
		v, e := prompt(label+choices, d)
		if e != nil {
			return "", e
		}
		switch strings.ToLower(v) {
		case "inherit":
			if allowInherit {
				return "", nil
			}
		case "auto":
			if d == "auto" && value == "" && !allowInherit {
				return "", nil
			}
			return auto, nil
		case "loopback":
			if strings.Contains(auto, ":") {
				return "::1", nil
			}
			return "127.0.0.1", nil
		}
		if net.ParseIP(v) != nil {
			return v, nil
		}
		text("  Choose auto, loopback or a numeric IP.", "red")
	}
}

func bindLabel(v string) string {
	switch v {
	case "", "0.0.0.0", "::":
		return "automatic / all interfaces"
	default:
		return v
	}
}

func hasRoute(c Config, names ...string) bool {
	for _, ep := range c.Endpoints {
		for _, t := range names {
			if ep.Transport == t {
				return true
			}
		}
	}
	return false
}

func showAdvancedSummary(c Config) {
	heading("ADVANCED SETTINGS")
	fmt.Printf("  Profile: %s · Capacity: %s · Stream limit: %d (starting value in auto mode)\n", c.Profile, capacityMode(c), c.MaxStreams)
	if c.Mode == "tcp" {
		if c.FairRateMbps == 0 {
			if hasRoute(c, "mekrov-tcp") && c.MaxStreams >= 128 {
				text("  Fair traffic: adaptive latency pacing (parallel TCP); manual limit off", "dim")
			} else {
				text("  Fair traffic: off (uncapped)", "dim")
			}
		} else {
			fmt.Printf("  Fair traffic: %d Mbps per direction (local shared limit)\n", c.FairRateMbps)
		}
	}
	fmt.Printf("  Connection timeout: %ds · Keepalive: %ds\n", seconds(connectTimeout(c)), seconds(keepalivePeriod(c)))
	fmt.Printf("  Health interval / timeout: %ds / %ds\n", seconds(healthInterval(c)), seconds(healthTimeout(c)))
	if c.Role == "server" {
		fmt.Printf("  Carrier bind: %s\n", bindLabel(c.ListenHost))
	}
	if corePublishes(c) {
		fmt.Printf("  Published bind: %s\n", bindLabel(publishedHost(c)))
	} else {
		fmt.Printf("  Backend host: %s\n", c.TargetHost)
	}
	if hasTLSCarrier(c) {
		fmt.Printf("  TLS hybrid-only key exchange: %t\n", c.TLSHybridOnly)
	}
	if hasRoute(c, "dtls") {
		if c.DTLSMutualAuth {
			text("  DTLS: pinned server + authenticated client certificate", "green")
		} else {
			text("  Legacy DTLS: shared PSK; upgrade paired settings on both hosts", "gold")
		}
	}
	if c.NoisePublic != "" {
		fmt.Printf("  Noise suite: %s · Web layer: %t\n", noiseCipherLabel(c), c.NoiseOverWeb)
		fmt.Printf("  Encrypted record padding: %t\n", c.PrivacyPadding)
	} else if hasRoute(c, "mekrov-tcp") {
		text("  Existing legacy Mekrov TCP / TLS config.", "gold")
	} else {
		text("  Transport uses its negotiated security protocol.", "dim")
	}
	if c.Mode == "tun" {
		fmt.Printf("  TUN MTU: %d bytes\n", effectiveTUNMTU(c))
	}
}

// Local-only knobs can safely differ between paired nodes.
func editLocalSettings(c *Config) error {
	var e error
	heading("LOCAL SERVICE SETTINGS")
	c.Profile, e = choose("Profile", c.Profile, "balanced", "gaming", "stability")
	if e != nil {
		return e
	}
	mode, e := choose("Capacity policy", capacityMode(*c), "auto", "fixed")
	if e != nil {
		return e
	}
	if mode != capacityMode(*c) {
		c.CapacityMode = mode
	}
	label := "Maximum concurrent streams"
	if mode == "auto" {
		label = "Starting stream capacity"
		text("  Automatic growth only when RAM, CPU and FD headroom allow.", "dim")
	}
	c.MaxStreams, e = promptInt(label, c.MaxStreams, 1, maxStreams)
	if e != nil {
		return e
	}
	if c.Mode == "tcp" {
		text("  Optional shared TCP bandwidth limit per direction.", "dim")
		text("  Backlogged connections share it; 0 = uncapped.", "dim")
		c.FairRateMbps, e = promptInt("Fair traffic limit (Mbps)", c.FairRateMbps, 0, 100000)
		if e != nil {
			return e
		}
	}
	for _, setting := range []struct {
		label               string
		field               *int
		effective, min, max int
	}{
		{"Connection timeout (seconds)", &c.ConnectTimeoutSec, seconds(connectTimeout(*c)), 3, 120},
		{"Keepalive interval (seconds)", &c.KeepaliveSec, seconds(keepalivePeriod(*c)), 2, 60},
		{"Health-check interval (seconds)", &c.HealthIntervalSec, seconds(healthInterval(*c)), 1, 60},
		{"Health-check timeout (seconds)", &c.HealthTimeoutSec, seconds(healthTimeout(*c)), 1, 60},
	} {
		got, er := promptInt(setting.label, setting.effective, setting.min, setting.max)
		if er != nil {
			return er
		}
		if got != setting.effective {
			*setting.field = got
		}
	}
	auto := "0.0.0.0"
	if strings.Contains(c.Host, ":") {
		auto = "::"
	}
	if c.Role == "server" {
		c.ListenHost, e = customAddress("Control listener bind", c.ListenHost, auto)
		if e != nil {
			return e
		}
	}
	if corePublishes(*c) {
		if c.Mode != "tun" || c.TUNForward != "" {
			if c.Role == "client" {
				c.ServicePort, e = portAsk("Local published port", c.ServicePort)
				if e != nil {
					return e
				}
			}
			c.PublishHost, e = customAddress("Published port bind", c.PublishHost, auto, true)
			if e != nil {
				return e
			}
		}
	} else if c.Mode != "tun" || c.TUNForward != "" {
		oldBackend := c.TargetHost
		c.TargetHost, e = promptHost("Local backend IP or domain", c.TargetHost)
		if e != nil {
			return e
		}
		if c.TargetHost != oldBackend && !localBackend(c.TargetHost) && !confirm("Allow forwarding to non-loopback backend "+c.TargetHost+"?") {
			return errors.New("backend change cancelled")
		}
		c.TargetPort, e = portAsk("Local backend port", c.TargetPort)
		if e != nil {
			return e
		}
	}
	return nil
}

func editWireAdvanced(c *Config) error {
	// This is an explicit server-only choice. Changing a wire parameter
	// requires new pairing data on the foreign client.
	if c.Role != "server" {
		return errors.New("shared settings must be exported by the server")
	}
	heading("PAIRED ENCRYPTION")
	if hasRoute(*c, "dtls") {
		// Existing legacy configurations remain unchanged when Enter is used.
		// New DTLS endpoints begin in mutual mode; transitions are deliberate.
		mutual, err := promptBool("Require mutual DTLS authentication (both peers must support it)", c.DTLSMutualAuth)
		if err != nil {
			return err
		}
		if mutual != c.DTLSMutualAuth {
			if mutual {
				if !confirm("Switch to mutual DTLS? Upgrade both peers and import the renewed pairing before resuming traffic") {
					return errors.New("DTLS authentication change cancelled")
				}
			} else {
				text("  Legacy shared-PSK DTLS allows a credential holder to impersonate the server.", "gold")
				if !confirm("Explicitly allow weaker legacy DTLS authentication?") {
					return errors.New("DTLS downgrade cancelled")
				}
			}
		}
		c.DTLSMutualAuth = mutual
		if !c.DTLSMutualAuth {
			text("  Legacy shared-PSK DTLS allows a credential holder to impersonate the server.", "gold")
		}
	} else {
		c.DTLSMutualAuth = false
	}
	if hasTLSCarrier(*c) {
		var e error
		text("  Hybrid TLS uses the standard X25519+ML-KEM-768 key exchange.", "dim")
		c.TLSHybridOnly, e = promptBool("Require hybrid TLS for supported routes", c.TLSHybridOnly)
		if e != nil {
			return e
		}
	} else {
		c.TLSHybridOnly = false
	}
	if hasRoute(*c, "mekrov-tcp", "wss", "h2", "h3") {
		web := false
		var e error
		if hasRoute(*c, "wss", "h2", "h3") {
			text("  Optional inner Noise encryption on selected web transports.", "dim")
			web, e = promptBool("Noise inside authenticated web transport", c.NoiseOverWeb)
			if e != nil {
				return e
			}
		}
		cipher := c.NoiseCipher
		if cipher == "" {
			cipher = "chacha20-poly1305"
		}
		if hasRoute(*c, "mekrov-tcp") || web {
			cipher, e = choose("Noise cipher", cipher, "chacha20-poly1305", "aes-256-gcm")
			if e != nil {
				return e
			}
			c.PrivacyPadding, e = promptBool("Encrypted record padding", c.PrivacyPadding)
			if e != nil {
				return e
			}
		} else {
			cipher = ""
		}
		if e = configureNoise(c, cipher, web); e != nil {
			return e
		}
	} else if e := configureNoise(c, "", false); e != nil {
		return e
	}
	if c.Mode == "tun" {
		var e error
		heading("PAIRED PRIVATE NETWORK")
		mtu := effectiveTUNMTU(*c)
		got, e := promptInt("MTU (bytes)", mtu, 1280, 1500)
		if e != nil {
			return e
		}
		if got != mtu {
			c.TunnelMTU = got
		}
		c.Overlay4, e = prompt("Server private IPv4 / prefix", c.Overlay4)
		if e != nil {
			return e
		}
		c.Peer4, e = prompt("Client private IPv4 / prefix", c.Peer4)
		if e != nil {
			return e
		}
		c.Overlay6, e = prompt("Server private IPv6 / prefix", c.Overlay6)
		if e != nil {
			return e
		}
		c.Peer6, e = prompt("Client private IPv6 / prefix", c.Peer6)
		if e != nil {
			return e
		}
		if c.TUNForward != "" {
			c.TUNRelayPort, e = portAsk("Private peer relay port", c.TUNRelayPort)
			if e != nil {
				return e
			}
		}
	}
	return nil
}

// Option 9 keeps the conventional TCP default. Ethernet mode is explicit,
// shared in the pairing link, and grants raw-socket capability only to that unit.
func configurePacketCarrier(c *Config) error {
	if c.Role != "server" {
		return nil
	}
	if c.Mode != "tcp" || len(c.Endpoints) != 1 || c.Endpoints[0].Transport != "mekrov-tcp" {
		c.PacketCarrier, c.PacketPeerIPv4 = "", ""
		return nil
	}
	heading("MEKROV TCP CARRIER")
	text("  tcp = ordinary TCP (recommended). ethernet = optional experimental IPv4 Layer 2.", "dim")
	current := "tcp"
	if c.PacketCarrier == nativePacketLabMode {
		current = "ethernet"
	}
	selected, err := choose("Carrier", current, "tcp", "ethernet")
	if err != nil {
		return err
	}
	if selected == "tcp" {
		c.PacketCarrier, c.PacketPeerIPv4 = "", ""
		return nil
	}
	if current != "ethernet" && !confirm("Enable experimental Ethernet carrier on a dedicated test tunnel? Both peers need 0.2.19.") {
		return errors.New("Ethernet selection cancelled")
	}
	for {
		ip, err := promptHost("Connecting server IPv4 (foreign)", c.PacketPeerIPv4)
		if err != nil {
			return err
		}
		remote := net.ParseIP(ip)
		own := net.ParseIP(c.Host)
		if remote.To4() != nil && !remote.IsUnspecified() && !remote.IsMulticast() && !remote.Equal(net.IPv4bcast) && own.To4() != nil && !remote.Equal(own) {
			c.PacketCarrier, c.PacketPeerIPv4 = nativePacketLabMode, remote.String()
			return nil
		}
		text("  Enter distinct literal IPv4 addresses for both servers.", "red")
		if own.To4() == nil {
			return errors.New("Ethernet mode needs a literal IPv4 server endpoint")
		}
	}
}

func configureAdvanced(c *Config) error {
	showAdvancedSummary(*c)
	ok, e := promptBool("Customize advanced settings", false)
	if e != nil || !ok {
		return e
	}
	title("ADVANCED SETTINGS", "Enter keeps each displayed value · q cancels")
	if e = editLocalSettings(c); e != nil {
		return e
	}
	if c.Role == "server" {
		heading("CONTROL ENDPOINTS")
		for _, ep := range c.Endpoints {
			fmt.Printf("  %s · %s\n", transLabel(ep.Transport), ep.Address)
		}
		custom, er := promptBool("Customize individual control ports", false)
		if er != nil {
			return er
		}
		if custom {
			for i, ep := range c.Endpoints {
				_, ps, _ := net.SplitHostPort(ep.Address)
				p, _ := strconv.Atoi(ps)
				p, er = portAsk(transLabel(ep.Transport)+" control port", p)
				if er != nil {
					return er
				}
				c.Endpoints[i].Address = addrFor(c.Host, p)
			}
		}
		if e = editWireAdvanced(c); e != nil {
			return e
		}
	} else {
		text("  Paired transport / cipher / MTU only change with a fresh server link.", "dim")
	}
	return validateUIConfig(*c)
}

func showConfigReview(c Config) {
	heading("TUNNEL REVIEW")
	fmt.Printf("  %s · %s / %s / %s\n", c.Name, c.Role, c.Direction, strings.ToUpper(c.Mode))
	for _, ep := range c.Endpoints {
		fmt.Printf("  %-15s %s\n", transLabel(ep.Transport), ep.Address)
	}
	if c.PacketCarrier == nativePacketLabMode {
		text("  Carrier: Ethernet / AF_PACKET (experimental)", "gold")
		if c.Role == "server" {
			fmt.Printf("  Exact IPv4 peer: %s\n", c.PacketPeerIPv4)
		}
	}
	if c.Mode != "tun" || c.TUNForward != "" {
		protocol := c.Mode
		if c.Mode == "tun" {
			protocol = c.TUNForward
		}
		fmt.Printf("  Published %d/%s → backend %d\n", c.ServicePort, strings.ToUpper(protocol), c.TargetPort)
		if corePublishes(c) {
			text("  This node listens on the published port.", "dim")
		} else {
			fmt.Printf("  This node forwards to %s\n", addrFor(c.TargetHost, c.TargetPort))
		}
	}
	showOverlay(c)
	showAdvancedSummary(c)
}

func validateUIConfig(c Config) error {
	if e := c.Validate(); e != nil {
		return e
	}
	seen := map[localPort]bool{}
	for _, p := range requestedPorts(c) {
		if seen[p] {
			return fmt.Errorf("local port %d/%s is assigned more than once", p.port, p.proto)
		}
		seen[p] = true
	}
	return nil
}

// Paired endpoint addresses/ports may be customized without deleting and
// recreating the service. Maintaining the credential when possible allows
// unchanged peers to continue; an updated link is explicitly offered.
func editServerConnection(c *Config) error {
	if c.Role != "server" {
		return errors.New("server-only settings; import a fresh pairing link")
	}
	var e error
	prevHost, prevMode := c.Host, c.Mode
	prevDTLS := hasRoute(*c, "dtls")
	c.Host, e = promptHost("Public IP or domain", c.Host)
	if e != nil {
		return e
	}
	c.Direction, e = choose("Connection mode", c.Direction, "reverse", "direct")
	if e != nil {
		return e
	}
	c.Mode, e = choose("Service protocol", c.Mode, "tcp", "udp", "tun")
	if e != nil {
		return e
	}
	if c.Mode != prevMode {
		text("  Mode changed: select a new compatible transport.", "gold")
		if c.Mode != "tcp" && c.FairRateMbps != 0 {
			c.FairRateMbps = 0
			text("  TCP fair traffic limit does not apply to this mode.", "dim")
		}
	}
	replace := c.Mode != prevMode
	if !replace {
		replace, e = promptBool("Replace current transport selection", false)
		if e != nil {
			return e
		}
	}
	if replace {
		t, e := transportSelect(c.Mode)
		if e != nil {
			return e
		}
		_, ps, _ := net.SplitHostPort(c.Endpoints[0].Address)
		base, _ := strconv.Atoi(ps)
		control, e := portAsk("Control port", base)
		if e != nil {
			return e
		}
		c.Endpoints, e = makeEndpoints(c.Host, c.Mode, t, control)
		if e != nil {
			return e
		}
	} else {
		heading("CONTROL ENDPOINTS")
		for i, ep := range c.Endpoints {
			_, ps, _ := net.SplitHostPort(ep.Address)
			p, _ := strconv.Atoi(ps)
			p, e = portAsk(transLabel(ep.Transport)+" control port", p)
			if e != nil {
				return e
			}
			c.Endpoints[i].Address = addrFor(c.Host, p)
		}
	}
	if c.Mode == "tun" {
		fwd := c.TUNForward
		if fwd == "" {
			fwd = "none"
		}
		fwd, e = choose("Forwarded service", fwd, "tcp", "udp", "none")
		if e != nil {
			return e
		}
		if fwd == "none" {
			c.TUNForward, c.TUNRelayPort = "", 0
		} else {
			pub, e := portAsk("Published port", c.ServicePort)
			if e != nil {
				return e
			}
			target, e := portAsk("Backend port", c.TargetPort)
			if e != nil {
				return e
			}
			if prevMode != "tun" || c.TUNRelayPort == 0 {
				// Generate only when forwarding is newly added. Keep an
				// existing customized private address pair otherwise.
				a, b, d, f := c.Overlay4, c.Peer4, c.Overlay6, c.Peer6
				prepareTunForward(c, fwd, pub, target)
				if prevMode == "tun" && a != "" {
					c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = a, b, d, f
				}
			} else {
				c.TUNForward, c.ServicePort, c.TargetPort = fwd, pub, target
			}
		}
		if c.Overlay4 == "" {
			c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = overlayFor("server")
		}
	} else {
		c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = "", "", "", ""
		c.TUNForward, c.TUNRelayPort, c.TunnelMTU = "", 0, 0
		c.ServicePort, e = portAsk("Published port", c.ServicePort)
		if e != nil {
			return e
		}
		c.TargetPort, e = portAsk("Backend port", c.TargetPort)
		if e != nil {
			return e
		}
	}
	// The TLS certificate includes the advertised IP/domain. A fresh
	// certificate and link are mandatory if that value changes.
	if c.Host != prevHost {
		c.CertPEM, c.KeyPEM, e = certFor(c.Host)
		if e != nil {
			return e
		}
		if c.ListenHost == "::" || c.ListenHost == "0.0.0.0" {
			c.ListenHost = "0.0.0.0"
			if strings.Contains(c.Host, ":") {
				c.ListenHost = "::"
			}
		}
	}
	if !prevDTLS && hasRoute(*c, "dtls") {
		c.DTLSMutualAuth = true
	}
	if replace || c.PacketCarrier != "" {
		if e = configurePacketCarrier(c); e != nil {
			return e
		}
	}
	if e = editWireAdvanced(c); e != nil {
		return e
	}
	return validateUIConfig(*c)
}

func editCoreTunnel(n string) error {
	old, e := loadConfig(confPath(n))
	if e != nil {
		return e
	}
	c := old
	c.Endpoints = append([]Endpoint(nil), old.Endpoints...)
	title("EDIT TUNNEL", n+" · "+old.Role)
	showConfigReview(old)
	opt(1, "◇", "Local settings", "Profile, limits, timeout, keepalive, backend or bind")
	if c.Role == "server" {
		opt(2, "⇄", "Paired settings", "Direction, protocol, transport, ports, addresses, encryption, MTU")
		opt(3, "◇", "Rotate pairing credentials", "Issue new secret and peer identity")
		opt(4, "◇", "Renew TLS certificate", "Keep token and Noise key; re-import pairing on client")
		opt(5, "◇", "Revoke and reissue client credential", "Keep server identity; old pairing stops working")
	} else {
		opt(2, "⇄", "Import new pairing link", "Update shared settings from server")
	}
	opt(0, "×", "Back", "")
	choices := []string{"0", "1", "2"}
	if c.Role == "server" {
		choices = append(choices, "3", "4", "5")
	}
	v, e := choose("Select", "0", choices...)
	if e != nil || v == "0" {
		return e
	}
	title("EDIT TUNNEL", "Enter retains the displayed value · q cancels")
	switch v {
	case "1":
		e = editLocalSettings(&c)
	case "2":
		if c.Role == "server" {
			text("  Changed paired settings require a fresh link on the client.", "gold")
			e = editServerConnection(&c)
		} else {
			var p string
			p, e = readPairLink("Paste updated server link")
			if e != nil {
				return e
			}
			c, e = parsePair(p)
			if e != nil {
				return e
			}
			showPairFingerprint(p)
			if !confirm("Apply pairing after comparing fingerprint with the server over a separate trusted channel?") {
				return nil
			}
			// Names and addresses are not credentials. A deliberate rotation or
			// migration is supported, but cannot silently replace this peer.
			if !confirmPairReplacement(old, c) {
				return nil
			}
			if e = checkPairReuse(c, old.Name, names(), func(n string) (Config, error) { return loadConfig(confPath(n)) }); e != nil {
				return e
			}
			c.Name = old.Name
			c.Profile, c.MaxStreams, c.CapacityMode = old.Profile, old.MaxStreams, old.CapacityMode
			if c.Mode == "tcp" {
				c.FairRateMbps = old.FairRateMbps
			}
			c.ConnectTimeoutSec, c.KeepaliveSec = old.ConnectTimeoutSec, old.KeepaliveSec
			c.HealthIntervalSec, c.HealthTimeoutSec = old.HealthIntervalSec, old.HealthTimeoutSec
			c.PublishHost, c.TargetHost = old.PublishHost, old.TargetHost
			preserveLocalClientPort(old, &c)
			if !corePublishes(c) && old.TargetHost != "" {
				text("  Existing backend host retained.", "dim")
			}
		}
	case "4":
		if !confirm("Renew certificate? Update the paired client before resuming TLS traffic") {
			return nil
		}
		c.CertPEM, c.KeyPEM, e = certFor(c.Host)
	case "3", "5":
		question := "Rotate secret and server keys? Existing peer must pair again"
		if v == "5" {
			question = "Revoke old client pairing? This selected tunnel restarts; re-import the new link on its client"
		}
		if !confirm(question) {
			return nil
		}
		c, e = rotatePeerCredential(old, v == "3")
		if e == nil {
			e = checkPairReuse(c, old.Name, names(), func(n string) (Config, error) { return loadConfig(confPath(n)) })
		}
	}
	if e != nil {
		return e
	}
	if e = validateUIConfig(c); e != nil {
		return e
	}
	if reflect.DeepEqual(c, old) {
		text("  No settings changed.", "green")
		pause()
		return nil
	}
	title("SAVE TUNNEL", "Validated settings · backup before applying")
	showConfigReview(c)
	if c.Role == "server" && v != "1" {
		text("  Re-import the new link on the client after saving.", "gold")
	}
	if e = installEdited(c); e != nil {
		return e
	}
	text("  Configuration saved.", "green")
	if c.Role == "server" && v != "1" {
		showLink(c)
	}
	pause()
	return nil
}
