package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const frpRoot = "/etc/mekrov-frp"
const frpVersion = "0.72.1"

type FRPConfig struct {
	Name          string `json:"name"`
	Role          string `json:"role"`
	Host          string `json:"host"`
	Control       int    `json:"control"`
	Published     int    `json:"published"`
	Target        int    `json:"target"`
	Protocol      string `json:"protocol"`
	Carrier       string `json:"carrier"`
	Token         string `json:"token"`
	CertPEM       string `json:"certPEM"`
	KeyPEM        string `json:"keyPEM,omitempty"`
	PublishHost   string `json:"publishHost,omitempty"`
	BindHost      string `json:"bindHost,omitempty"`
	TargetHost    string `json:"targetHost,omitempty"`
	DialTimeout   int    `json:"dialTimeout,omitempty"`
	DialKeepalive int    `json:"dialKeepalive,omitempty"`
	UDPPacketSize int    `json:"udpPacketSize,omitempty"`
}

func (f FRPConfig) targetHost() string {
	if f.TargetHost == "" {
		return "127.0.0.1"
	}
	return f.TargetHost
}
func (f FRPConfig) bindHost() string {
	if f.BindHost != "" {
		return f.BindHost
	}
	if addr, e := netip.ParseAddr(f.Host); e == nil && addr.Is6() {
		return "::"
	}
	return "0.0.0.0"
}
func (f FRPConfig) publishedHost() string {
	if f.PublishHost != "" {
		return f.PublishHost
	}
	return f.bindHost()
}
func (f FRPConfig) dialTimeout() int {
	if f.DialTimeout == 0 {
		return 10
	}
	return f.DialTimeout
}
func (f FRPConfig) dialKeepalive() int {
	if f.DialKeepalive == 0 {
		return 30
	}
	return f.DialKeepalive
}
func (f FRPConfig) udpPacketSize() int {
	if f.UDPPacketSize == 0 {
		return 1500
	}
	return f.UDPPacketSize
}
func (f FRPConfig) validate() error {
	if !safeName.MatchString(f.Name) || !validHost(f.Host) || !validPort(f.Control) || !validPort(f.Published) || !validPort(f.Target) {
		return errors.New("invalid FRP pairing")
	}
	if !validHost(f.targetHost()) {
		return errors.New("invalid backend host")
	}
	for _, h := range []string{f.BindHost, f.PublishHost} {
		if h != "" {
			if _, e := netip.ParseAddr(h); e != nil {
				return errors.New("FRP bind and published addresses must be IP addresses")
			}
		}
	}
	if f.dialTimeout() < 1 || f.dialTimeout() > 120 || f.dialKeepalive() < 1 || f.dialKeepalive() > 600 || f.udpPacketSize() < 512 || f.udpPacketSize() > 9000 {
		return errors.New("FRP advanced settings outside allowed range")
	}
	if f.Role != "server" && f.Role != "client" {
		return errors.New("invalid FRP role")
	}
	if f.Protocol != "tcp" && f.Protocol != "udp" {
		return errors.New("invalid FRP proxy protocol")
	}
	if f.Carrier != "quic" && f.Carrier != "tcp" && f.Carrier != "kcp" {
		return errors.New("FRP carrier must be TCP, QUIC or KCP")
	}
	if f.Control == f.Published {
		return errors.New("FRP control and published ports must differ")
	}
	if _, e := pairingSecret(f.Token); e != nil {
		return errors.New("invalid token")
	}
	if len(f.CertPEM) > 16000 || len(f.KeyPEM) > 16000 || !x509.NewCertPool().AppendCertsFromPEM([]byte(f.CertPEM)) {
		return errors.New("invalid public certificate")
	}
	block, _ := pem.Decode([]byte(f.CertPEM))
	if block == nil {
		return errors.New("invalid FRP certificate")
	}
	cert, er := x509.ParseCertificate(block.Bytes)
	if er != nil {
		return errors.New("invalid FRP certificate")
	}
	if er = cert.VerifyHostname(f.Host); er != nil {
		return errors.New("FRP certificate does not cover this server address; obtain a fresh pairing link")
	}
	if f.Role == "server" {
		if _, e := tls.X509KeyPair([]byte(f.CertPEM), []byte(f.KeyPEM)); e != nil {
			return errors.New("invalid FRP TLS identity")
		}
	} else if f.KeyPEM != "" {
		return errors.New("client must not store server private key")
	}
	return nil
}
func newFRP(name, host, protocol, carrier string, control, published, target int) (FRPConfig, error) {
	token, e := randomToken()
	if e != nil {
		return FRPConfig{}, e
	}
	cert, key, e := certFor(host)
	if e != nil {
		return FRPConfig{}, e
	}
	f := FRPConfig{Name: name, Role: "server", Host: host, Control: control, Published: published, Target: target, Protocol: protocol, Carrier: carrier, Token: token, CertPEM: cert, KeyPEM: key}
	return f, f.validate()
}
func frpLink(f FRPConfig) (string, error) {
	if f.Role != "server" {
		return "", errors.New("only server can export pairing link")
	}
	if e := f.validate(); e != nil {
		return "", e
	}
	f.Role = "client"
	f.KeyPEM = ""
	f.BindHost, f.PublishHost = "", "" // local server binds are not client configuration
	b, e := json.Marshal(f)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return "mekrov://frp/" + hex.EncodeToString(h[:8]) + "." + base64.RawURLEncoding.EncodeToString(b), nil
}
func parseFRPLink(link string) (FRPConfig, error) {
	var f FRPConfig
	link = strings.Join(strings.Fields(link), "")
	if !strings.HasPrefix(link, "mekrov://frp/") || len(link) > 30000 {
		return f, errors.New("invalid FRP pairing link")
	}
	ss := strings.SplitN(strings.TrimPrefix(link, "mekrov://frp/"), ".", 2)
	if len(ss) != 2 {
		return f, errors.New("incomplete FRP pairing link")
	}
	b, e := base64.RawURLEncoding.DecodeString(ss[1])
	if e != nil {
		return f, e
	}
	h := sha256.Sum256(b)
	if ss[0] != hex.EncodeToString(h[:8]) {
		return f, errors.New("pairing checksum mismatch")
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(&f); e != nil {
		return f, e
	}
	if f.Role != "client" || f.KeyPEM != "" {
		return f, errors.New("invalid client link")
	}
	return f, f.validate()
}
func frpToml(f FRPConfig, dir, listen string) string {
	q := strconv.Quote
	if f.Role == "server" {
		publish := listen
		if f.PublishHost != "" {
			publish = f.PublishHost
		}
		out := fmt.Sprintf("bindAddr = %s\nbindPort = %d\nproxyBindAddr = %s\nudpPacketSize = %d\nlog.disablePrintColor = true\n", q(listen), f.Control, q(publish), f.udpPacketSize())
		if f.Carrier == "quic" {
			out += fmt.Sprintf("quicBindPort = %d\n", f.Control)
		}
		if f.Carrier == "kcp" {
			out += fmt.Sprintf("kcpBindPort = %d\n", f.Control)
		}
		out += fmt.Sprintf("auth.method = \"token\"\nauth.token = %s\ntransport.tls.force = true\ntransport.tls.certFile = %s\ntransport.tls.keyFile = %s\n", q(f.Token), q(filepath.Join(dir, "cert.pem")), q(filepath.Join(dir, "key.pem")))
		out += fmt.Sprintf("[[allowPorts]]\nsingle = %d\n", f.Published)
		return out
	}
	return fmt.Sprintf("serverAddr = %s\nserverPort = %d\nloginFailExit = false\nudpPacketSize = %d\nlog.disablePrintColor = true\nauth.method = \"token\"\nauth.token = %s\ntransport.protocol = %s\ntransport.dialServerTimeout = %d\ntransport.dialServerKeepalive = %d\ntransport.tls.enable = true\ntransport.tls.trustedCaFile = %s\ntransport.tls.serverName = %s\n[[proxies]]\nname = \"mekrov-service\"\ntype = %s\nlocalIP = %s\nlocalPort = %d\nremotePort = %d\n", q(f.Host), f.Control, f.udpPacketSize(), q(f.Token), q(f.Carrier), f.dialTimeout(), f.dialKeepalive(), q(filepath.Join(dir, "cert.pem")), q(f.Host), q(f.Protocol), q(f.targetHost()), f.Target, f.Published)
}
func writeFRPFiles(f FRPConfig, dir, listen string) error {
	if e := f.validate(); e != nil {
		return e
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	m := map[string][]byte{"config.toml": []byte(frpToml(f, dir, listen)), "cert.pem": []byte(f.CertPEM)}
	if f.Role == "server" {
		m["key.pem"] = []byte(f.KeyPEM)
	}
	b, e := json.MarshalIndent(f, "", "  ")
	if e != nil {
		return e
	}
	m["config.json"] = b
	for n, b := range m {
		p := filepath.Join(dir, n)
		tmp, er := os.CreateTemp(dir, ".frp-*")
		if er != nil {
			return er
		}
		t := tmp.Name()
		if _, er = tmp.Write(b); er == nil {
			er = tmp.Sync()
		}
		if x := tmp.Close(); er == nil {
			er = x
		}
		if er == nil {
			er = os.Rename(t, p)
		}
		os.Remove(t)
		if er != nil {
			return er
		}
	}
	return nil
}
func frpBinary(role string) string {
	if role == "server" {
		return "/opt/mekrov/frps"
	}
	return "/opt/mekrov/frpc"
}
func frpNames() []string {
	dirs, _ := os.ReadDir(frpRoot)
	var n []string
	for _, d := range dirs {
		if d.IsDir() && safeName.MatchString(d.Name()) {
			if _, e := os.Stat(filepath.Join(frpRoot, d.Name(), "config.json")); e == nil {
				n = append(n, d.Name())
			}
		}
	}
	return n
}
func frpUnit(n string) string { return "mekrov-frp@" + n + ".service" }
func loadFRP(n string) (FRPConfig, error) {
	var f FRPConfig
	b, e := os.ReadFile(filepath.Join(frpRoot, n, "config.json"))
	if e != nil {
		return f, e
	}
	if e = json.Unmarshal(b, &f); e != nil {
		return f, e
	}
	return f, f.validate()
}
func frpCurrentPID(name string) string {
	out, e := runCmd("systemctl", "show", frpUnit(name), "--property=MainPID", "--value")
	if e != nil {
		return ""
	}
	v := strings.TrimSpace(out)
	if v == "0" {
		return ""
	}
	return v
}
func frpRequestedPorts(f FRPConfig) []localPort {
	if f.Role != "server" {
		return nil
	}
	ports := []localPort{{f.Control, "tcp"}, {f.Published, f.Protocol}}
	if f.Carrier == "quic" || f.Carrier == "kcp" {
		ports = append(ports, localPort{f.Control, "udp"})
	}
	return ports
}
func frpUnitText(f FRPConfig, binary, dir string) string {
	// FRP is a direct authenticated peer. Do not silently use a proxy inherited
	// by systemd: that led TCP carriers to dial a proxy instead of local peers.
	return fmt.Sprintf("[Unit]\nDescription=Mekrov FRP adapter %s\nAfter=network-online.target\nWants=network-online.target\nStartLimitIntervalSec=60\nStartLimitBurst=5\n[Service]\nType=simple\nUser=mekrovd\nGroup=mekrovd\nExecStart=%s -c %s\nRestart=on-failure\nRestartSec=3\nLimitNOFILE=65536\nUMask=0077\nNoNewPrivileges=true\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nUnsetEnvironment=HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\n[Install]\nWantedBy=multi-user.target\n", f.Name, binary, filepath.Join(dir, "config.toml"))
}
func frpJournal(f FRPConfig) string {
	// Scope startup evidence to the current process invocation, not stale
	// successes or failures from a previous configuration.
	inv, _ := runCmd("systemctl", "show", frpUnit(f.Name), "--property=InvocationID", "--value")
	inv = strings.TrimSpace(inv)
	args := []string{"journalctl", "-u", frpUnit(f.Name), "-n", "60", "--no-pager", "-o", "short-iso"}
	if len(inv) == 32 && inv != "00000000000000000000000000000000" {
		args = append(args, "_SYSTEMD_INVOCATION_ID="+inv)
	}
	out, _ := runCmd(args...)
	return safeLog(strings.ReplaceAll(out, f.Token, "[REDACTED]"))
}
func waitFRPStartup(f FRPConfig) error {
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		_, e := runCmd("systemctl", "is-active", frpUnit(f.Name))
		if e == nil && frpCurrentPID(f.Name) != "" {
			logs := strings.ToLower(frpJournal(f))
			if f.Role == "server" && strings.Contains(logs, "frps started successfully") {
				return nil
			}
			// A client can be created before its server. The retry loop is
			// ready here, but the CLI must not claim that it is connected.
			if f.Role == "client" && (strings.Contains(logs, "try to connect to server") || strings.Contains(logs, "login to server success")) {
				return nil
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("FRP did not reach actual listener/retry-loop readiness")
}
func frpPermissions(dir string, gid int) error {
	for _, d := range []string{frpRoot, dir} {
		if e := os.Chown(d, 0, gid); e != nil {
			return e
		}
		if e := os.Chmod(d, 0750); e != nil {
			return e
		}
	}
	files, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, a := range files {
		p := filepath.Join(dir, a.Name())
		if !a.Type().IsRegular() {
			return fmt.Errorf("unexpected FRP configuration file %s", a.Name())
		}
		if e = os.Chown(p, 0, gid); e != nil {
			return e
		}
		if e = os.Chmod(p, 0640); e != nil {
			return e
		}
	}
	return nil
}
func installFRP(f FRPConfig, ephemeral ...bool) error {
	if e := ensureRoot(); e != nil {
		return e
	}
	if e := f.validate(); e != nil {
		return e
	}
	binary := frpBinary(f.Role)
	if _, e := os.Stat(binary); e != nil {
		return errors.New("verified FRP component is not installed")
	}
	tempInstance := len(ephemeral) > 0 && ephemeral[0]
	dir := filepath.Join(frpRoot, f.Name)
	unitPath := filepath.Join(unitRoot, frpUnit(f.Name))
	if root, e := os.Lstat(frpRoot); e != nil || !root.IsDir() || root.Mode()&os.ModeSymlink != 0 {
		return errors.New("FRP manager directory missing or unsafe")
	}
	var oldFiles = map[string][]byte{}
	var previousUnit []byte
	exists := false
	if st, e := os.Lstat(dir); e == nil {
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("unsafe FRP instance directory")
		}
		old, e := loadFRP(f.Name)
		if e != nil || old.Role != f.Role {
			return errors.New("FRP instance is invalid or has another role")
		}
		if tempInstance || (len(ephemeral) > 1 && ephemeral[1]) {
			return errors.New("FRP name already exists; existing service unchanged")
		}
		exists = true
		for _, n := range []string{"config.json", "config.toml", "cert.pem", "key.pem"} {
			p := filepath.Join(dir, n)
			st, e := os.Lstat(p)
			if os.IsNotExist(e) && n == "key.pem" && f.Role == "client" {
				continue
			}
			if e != nil || !st.Mode().IsRegular() {
				return errors.New("unsafe or missing FRP config file")
			}
			b, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			oldFiles[n] = b
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	if st, e := os.Lstat(unitPath); e == nil {
		if !exists || !st.Mode().IsRegular() {
			return errors.New("FRP unit conflicts with another service")
		}
		previousUnit, e = os.ReadFile(unitPath)
		if e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	} else if exists {
		return errors.New("FRP service unit missing; repair the installation before editing")
	}
	own := ""
	if exists {
		own = frpCurrentPID(f.Name)
	}
	if e := checkLocalPorts(frpRequestedPorts(f), own); e != nil {
		return e
	}
	out, e := runCmd("getent", "group", serviceGroup)
	if e != nil {
		return e
	}
	parts := strings.Split(strings.TrimSpace(out), ":")
	if len(parts) < 3 {
		return errors.New("service group missing")
	}
	gid, e := strconv.Atoi(parts[2])
	if e != nil {
		return e
	}
	// Verify staged config with the official binary before stopping a service.
	stage, e := os.MkdirTemp(frpRoot, ".verify-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	if e = writeFRPFiles(f, stage, f.bindHost()); e != nil {
		return e
	}
	if o, err := runCmd(binary, "verify", "-c", filepath.Join(stage, "config.toml")); err != nil {
		return fmt.Errorf("FRP config validation failed: %s", safeLog(strings.ReplaceAll(o, f.Token, "[REDACTED]")))
	}
	wasActive, wasEnabled := false, false
	if exists {
		_, er := runCmd("systemctl", "is-active", frpUnit(f.Name))
		wasActive = er == nil
		_, er = runCmd("systemctl", "is-enabled", frpUnit(f.Name))
		wasEnabled = er == nil
		backups := "/var/lib/mekrov/backups"
		if e = os.MkdirAll(backups, 0700); e != nil {
			return e
		}
		b, e := os.CreateTemp(backups, "frp-"+f.Name+"-*.json")
		if e != nil {
			return e
		}
		_, e = b.Write(oldFiles["config.json"])
		if x := b.Close(); e == nil {
			e = x
		}
		if e != nil {
			return e
		}
		if wasActive {
			if e = sys("stop", frpUnit(f.Name)); e != nil {
				return e
			}
		}
	}
	if !exists {
		// Reserve the instance directory atomically before any write/rollback.
		// Concurrent CLI/web creation cannot overwrite a newly created tunnel.
		if e = os.Mkdir(dir, 0750); e != nil {
			return fmt.Errorf("FRP instance reservation failed: %w", e)
		}
	}
	rollback := func() string {
		var errs []string
		add := func(e error) {
			if e != nil {
				errs = append(errs, e.Error())
			}
		}
		_ = sys("stop", frpUnit(f.Name))
		if exists {
			for n, b := range oldFiles {
				add(os.WriteFile(filepath.Join(dir, n), b, 0600))
			}
			add(frpPermissions(dir, gid))
			add(os.WriteFile(unitPath, previousUnit, 0644))
			add(sys("daemon-reload"))
			if wasEnabled {
				add(sys("enable", frpUnit(f.Name)))
			} else {
				_ = sys("disable", frpUnit(f.Name))
			}
			if wasActive {
				add(sys("start", frpUnit(f.Name)))
			}
		} else {
			_ = sys("disable", frpUnit(f.Name))
			if x := os.Remove(unitPath); x != nil && !os.IsNotExist(x) {
				add(x)
			}
			add(sys("daemon-reload"))
			add(os.RemoveAll(dir))
		}
		if len(errs) > 0 {
			return "Rollback incomplete: " + safeLog(strings.Join(errs, "; "))
		}
		if exists {
			return "Previous FRP config and service state restored."
		}
		return "Failed FRP instance removed; other tunnels unchanged."
	}
	fail := func(err error) error {
		evidence := frpJournal(f)
		msg := safeLog(strings.ReplaceAll(err.Error(), f.Token, "[REDACTED]")) + "\n" + evidence + "\n" + rollback()
		os.MkdirAll(filepath.Dir(lastInstallError), 0700)
		os.WriteFile(lastInstallError, []byte(msg+"\n"), 0600)
		return errors.New(msg)
	}
	if e = writeFRPFiles(f, dir, f.bindHost()); e != nil {
		return fail(e)
	}
	if e = frpPermissions(dir, gid); e != nil {
		return fail(e)
	}
	if e = os.WriteFile(unitPath, []byte(frpUnitText(f, binary, dir)), 0644); e != nil {
		return fail(e)
	}
	if e = sys("daemon-reload"); e != nil {
		return fail(e)
	}
	if !exists || wasActive {
		if e = sys("start", frpUnit(f.Name)); e != nil {
			return fail(e)
		}
		if e = waitFRPStartup(f); e != nil {
			return fail(e)
		}
	}
	if !tempInstance && (!exists || wasEnabled) {
		if e = sys("enable", frpUnit(f.Name)); e != nil {
			return fail(e)
		}
	}
	autoProfileAfterCreate(!tempInstance && !exists && frpTCPBackend(f), autoTCPBudgetProfile)
	autoUDPProfileAfterCreate(!tempInstance && !exists && frpUDPBackend(f), autoUDPBudgetProfile)
	return nil
}
func frpPromptInt(label string, def, min, max int) (int, error) {
	for {
		v, e := prompt(label, strconv.Itoa(def))
		if e != nil {
			return 0, e
		}
		n, e := strconv.Atoi(v)
		if e == nil && n >= min && n <= max {
			return n, nil
		}
		text(fmt.Sprintf("  Enter a value from %d to %d.", min, max), "red")
	}
}
func frpCarrierChoice(def string) (string, error) {
	return choose("Carrier", def, "tcp", "quic", "kcp")
}
func frpReadLink() (string, error) {
	text("  Private pairing link contains an access token. Do not share screenshots.", "gold")
	v, e := choose("Pairing input", "visible", "visible", "hidden")
	if e != nil {
		return "", e
	}
	if v == "hidden" {
		return readSecret("Paste FRP pairing link")
	}
	return prompt("Paste FRP pairing link", "")
}
func frpAdvanced(f *FRPConfig, imported ...bool) error {
	var e error
	heading("ADVANCED SETTINGS · ENTER KEEPS VALUE")
	text("  Pinned TLS and token authentication remain enabled.", "green")
	oldBackend := f.targetHost()
	if f.TargetHost, e = prompt("Backend address (on foreign host)", f.targetHost()); e != nil {
		return e
	}
	if (f.TargetHost != oldBackend || (len(imported) > 0 && imported[0])) && !localBackend(f.TargetHost) && !confirm("Allow forwarding to non-loopback backend "+f.TargetHost+"?") {
		return errors.New("backend change cancelled")
	}
	if f.Role == "server" {
		def := f.BindHost
		if def == "" {
			def = "auto"
		}
		if f.BindHost, e = prompt("Control bind IP (auto uses all interfaces)", def); e != nil {
			return e
		}
		if f.BindHost == "auto" {
			f.BindHost = ""
		}
		def = f.PublishHost
		if def == "" {
			def = "auto"
		}
		if f.PublishHost, e = prompt("Forward bind IP (auto follows control bind)", def); e != nil {
			return e
		}
		if f.PublishHost == "auto" {
			f.PublishHost = ""
		}
	}
	if f.DialTimeout, e = frpPromptInt("Client dial timeout (seconds)", f.dialTimeout(), 1, 120); e != nil {
		return e
	}
	if f.DialKeepalive, e = frpPromptInt("Client TCP keepalive (seconds)", f.dialKeepalive(), 1, 600); e != nil {
		return e
	}
	if f.UDPPacketSize, e = frpPromptInt("UDP packet size (bytes; both peers)", f.udpPacketSize(), 512, 9000); e != nil {
		return e
	}
	return f.validate()
}
func frpSummary(f FRPConfig) {
	heading("FRP CONFIGURATION")
	fmt.Printf("  Name: %s  •  Role: %s\n", f.Name, f.Role)
	fmt.Printf("  Control: %s:%d (%s)\n", f.Host, f.Control, strings.ToUpper(f.Carrier))
	if f.Role == "server" {
		fmt.Printf("  Local bind: %s\n  Published bind: %s\n", f.bindHost(), f.publishedHost())
		if f.Carrier != "tcp" {
			text(fmt.Sprintf("  Open control port %d/UDP and %d/TCP on server.", f.Control, f.Control), "gold")
		} else {
			text(fmt.Sprintf("  Open control port %d/TCP on server.", f.Control), "gold")
		}
	}
	fmt.Printf("  Forward: %d/%s → %s:%d\n", f.Published, strings.ToUpper(f.Protocol), f.targetHost(), f.Target)
	fmt.Printf("  Dial timeout: %ds   Keepalive: %ds\n  UDP packet size: %d bytes\n", f.dialTimeout(), f.dialKeepalive(), f.udpPacketSize())
	text("  Security: pinned TLS + private token", "green")
}
func frpShowPair(f FRPConfig) error {
	p, e := frpLink(f)
	if e != nil {
		return e
	}
	heading("PRIVATE PAIRING LINK")
	text("  Copy the full link to the foreign client. Keep it private.", "gold")
	showPairFingerprint(p)
	fmt.Println(p)
	return nil
}

// mergeFRPClientPair updates the selected peer, preserving this client's local
// backend and dial settings. The UDP packet size and remote endpoints remain paired.
func mergeFRPClientPair(old, pair FRPConfig) (FRPConfig, error) {
	if old.Role != "client" || pair.Role != "client" {
		return FRPConfig{}, errors.New("client pairing required")
	}
	pair.Name = old.Name
	pair.TargetHost, pair.Target = old.TargetHost, old.Target
	pair.DialTimeout, pair.DialKeepalive = old.DialTimeout, old.DialKeepalive
	return pair, pair.validate()
}

func frpEdit(n string) error {
	f, e := loadFRP(n)
	if e != nil {
		return e
	}
	if f.Role == "client" {
		action, err := choose("Edit FRP client", "local", "local", "import-pair", "back")
		if err != nil || action == "back" {
			return err
		}
		if action == "import-pair" {
			link, err := frpReadLink()
			if err != nil {
				return err
			}
			paired, err := parseFRPLink(link)
			if err != nil {
				return err
			}
			showPairFingerprint(link)
			text("  Existing local backend and dial settings will be retained.", "dim")
			merged, err := mergeFRPClientPair(f, paired)
			if err != nil {
				return err
			}
			frpSummary(merged)
			if !confirm("Apply to the selected client after verifying the fingerprint with the server separately?") {
				return nil
			}
			if err = installFRP(merged); err != nil {
				return err
			}
			text("  Updated FRP pairing saved.", "green")
			showConnectionState(n, true)
			pause()
			return nil
		}
	}
	title("EDIT FRP TUNNEL", n+" · Enter keeps the current value")
	oldHost := f.Host
	if f.Host, e = prompt("Server public IP or domain", f.Host); e != nil {
		return e
	}
	if f.Carrier, e = frpCarrierChoice(f.Carrier); e != nil {
		return e
	}
	if f.Protocol, e = choose("Forward protocol", f.Protocol, "tcp", "udp"); e != nil {
		return e
	}
	if f.Control, e = portAsk("Control port", f.Control); e != nil {
		return e
	}
	if f.Published, e = portAsk("Published port", f.Published); e != nil {
		return e
	}
	if f.Target, e = portAsk("Backend port", f.Target); e != nil {
		return e
	}
	if f.Role == "server" {
		if oldHost != f.Host {
			f.CertPEM, f.KeyPEM, e = certFor(f.Host)
			if e != nil {
				return e
			}
		}
		rotate, e := choose("Regenerate pairing identity", "no", "no", "renew-cert", "yes")
		if e != nil {
			return e
		}
		if rotate == "renew-cert" {
			f.CertPEM, f.KeyPEM, e = certFor(f.Host)
			if e != nil {
				return e
			}
		}
		if rotate == "yes" {
			f.Token, e = randomToken()
			if e != nil {
				return e
			}
			f.CertPEM, f.KeyPEM, e = certFor(f.Host)
			if e != nil {
				return e
			}
		}
	} else if oldHost != f.Host {
		text("  Client identity remains pinned. If the certificate does not cover the new address, import a new pairing link.", "gold")
	}
	if e = frpAdvanced(&f); e != nil {
		return e
	}
	frpSummary(f)
	text("  Paired fields (carrier, ports, token, identity, UDP size) must match on both hosts. Re-pair after changing them.", "gold")
	if !confirm("Save changes with backup; preserve selected service state") {
		return nil
	}
	if e = installFRP(f); e != nil {
		return e
	}
	text("  FRP changes saved.", "green")
	if f.Role == "server" {
		if e = frpShowPair(f); e != nil {
			return e
		}
	}
	showConnectionState(n, true)
	pause()
	return nil
}
func frpAdapterMenu() error {
	title("FRP PORT FORWARDING", "Official FRP "+frpVersion+" · TCP / QUIC / KCP")
	opt(1, "↗", "Create FRP Server", "Choose carrier and forward protocol")
	opt(2, "↙", "Create FRP Client", "Paste server pairing link")
	opt(3, "◇", "Manage FRP", "Status, live logs, edit, lifecycle")
	opt(0, "×", "Back", "")
	v, e := choose("Select", "0", "0", "1", "2", "3")
	if e != nil || v == "0" {
		return e
	}
	switch v {
	case "1":
		title("CREATE FRP SERVER", "Step 1/3 · Connection")
		proto, e := choose("Forward protocol", "tcp", "tcp", "udp")
		if e != nil {
			return e
		}
		carrier, e := frpCarrierChoice("tcp")
		if e != nil {
			return e
		}
		title("CREATE FRP SERVER", "Step 2/3 · Endpoint and ports")
		name, e := prompt("Tunnel name", "frp-edge")
		if e != nil {
			return e
		}
		host, e := prompt("Public IP or domain", autoHost())
		if e != nil {
			return e
		}
		control, e := portAsk("FRP control port", 7000)
		if e != nil {
			return e
		}
		pub, e := portAsk("Forward / published port (Iran)", 443)
		if e != nil {
			return e
		}
		target, e := portAsk("Backend inbound port (foreign)", pub)
		if e != nil {
			return e
		}
		f, e := newFRP(name, host, proto, carrier, control, pub, target)
		if e != nil {
			return e
		}
		title("CREATE FRP SERVER", "Step 3/3 · Configuration and review")
		if e = frpAdvanced(&f); e != nil {
			return e
		}
		frpSummary(f)
		if _, er := loadFRP(f.Name); er == nil {
			text("  Existing same-name FRP instance will be backed up and replaced.", "gold")
		}
		if !confirm("Create FRP server") {
			return nil
		}
		if e = installFRP(f); e != nil {
			return e
		}
		frpSummary(f)
		showConnectionState(f.Name, true)
		if e = frpShowPair(f); e != nil {
			return e
		}
		pause()
	case "2":
		title("CREATE FRP CLIENT", "Step 1/2 · Private pairing")
		p, e := frpReadLink()
		if e != nil {
			return e
		}
		f, e := parseFRPLink(p)
		if e != nil {
			return e
		}
		title("CREATE FRP CLIENT", "Step 2/2 · Backend and review")
		showPairFingerprint(p)
		if f.Target, e = portAsk("Backend inbound port (local)", f.Target); e != nil {
			return e
		}
		if e = frpAdvanced(&f, true); e != nil {
			return e
		}
		frpSummary(f)
		if _, er := loadFRP(f.Name); er == nil {
			text("  Existing same-name FRP instance will be backed up and replaced.", "gold")
		}
		if frpTCPBackend(f) {
			text("  Host TCP profile: AUTO for a new TCP backend when RAM permits (runtime, reversible in Update).", "dim")
		}
		if frpUDPBackend(f) {
			text("  Host UDP profile: AUTO check for a new backend if near-limit usage persists.", "dim")
		}
		if !confirm("Create FRP client") {
			return nil
		}
		if e = installFRP(f); e != nil {
			return e
		}
		frpSummary(f)
		showConnectionState(f.Name, true)
		pause()
	case "3":
		ns := frpNames()
		if len(ns) == 0 {
			return errors.New("no FRP instances")
		}
		title("MANAGE FRP", "Select an instance")
		for i, n := range ns {
			f, _ := loadFRP(n)
			opt(i+1, "◇", n, strings.ToUpper(f.Carrier)+" · "+f.Role)
		}
		opt(0, "×", "Back", "")
		a, e := prompt("Select FRP tunnel", "1")
		if e != nil {
			return e
		}
		i, e := strconv.Atoi(a)
		if e != nil || i < 0 || i > len(ns) {
			return errors.New("invalid selection")
		}
		if i == 0 {
			return nil
		}
		n := ns[i-1]
		for {
			title("FRP TUNNEL", n)
			f, e := loadFRP(n)
			if e != nil {
				return e
			}
			frpSummary(f)
			showConnectionState(n, true)
			opt(1, "▶", "Start", "")
			opt(2, "■", "Stop", "")
			opt(3, "↻", "Restart", "")
			opt(4, "▥", "Live Logs / Peer Status", "")
			opt(5, "✎", "Edit Configuration", "")
			opt(6, "◇", "Pairing Link", "")
			opt(7, "×", "Delete Selected", "")
			opt(8, "↗", "Enable at Boot", "Start automatically after reboot")
			opt(9, "↘", "Disable at Boot", "Do not stop the running service")
			opt(0, "×", "Back", "")
			a, e := choose("Select", "0", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9")
			if e != nil {
				return e
			}
			switch a {
			case "0":
				return nil
			case "1":
				if e = sys("start", frpUnit(n)); e != nil {
					return e
				}
			case "2", "3":
				if confirm("Change only this FRP service") {
					if e = sys(map[string]string{"2": "stop", "3": "restart"}[a], frpUnit(n)); e != nil {
						return e
					}
				}
			case "4":
				if e = connectionLogs(n, true); e != nil {
					return e
				}
			case "5":
				if e = frpEdit(n); e != nil {
					return e
				}
			case "6":
				if e = frpShowPair(f); e != nil {
					text(e.Error(), "red")
				}
				pause()
			case "8":
				if e = sys("enable", frpUnit(n)); e != nil {
					return e
				}
				text("  Enabled at boot. Current service state unchanged.", "green")
				pause()
			case "9":
				if e = sys("disable", frpUnit(n)); e != nil {
					return e
				}
				text("  Disabled at boot. Current service state unchanged.", "green")
				pause()
			case "7":
				if confirm("Delete this FRP instance only (backup retained)") {
					dir := filepath.Join(frpRoot, n)
					backups := "/var/lib/mekrov/backups"
					if e = os.MkdirAll(backups, 0700); e != nil {
						return e
					}
					b, e := os.ReadFile(filepath.Join(dir, "config.json"))
					if e != nil {
						return e
					}
					file, e := os.CreateTemp(backups, "frp-"+n+"-*.json")
					if e != nil {
						return e
					}
					_, e = file.Write(b)
					if x := file.Close(); e == nil {
						e = x
					}
					if e != nil {
						return e
					}
					if e = sys("disable", "--now", frpUnit(n)); e != nil {
						return e
					}
					if e = os.Remove(filepath.Join(unitRoot, frpUnit(n))); e != nil && !os.IsNotExist(e) {
						return e
					}
					if e = sys("daemon-reload"); e != nil {
						return e
					}
					return os.RemoveAll(dir)
				}
			}
		}
	}
	return nil
}
