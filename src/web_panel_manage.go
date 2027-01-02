package main

// Web panel lifecycle is separate from all tunnel units, configs and processes.
// This is an opt-in, administrator-only HTTPS service. No firewall rules are
// changed by installation or port changes.
import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/sys/unix"
)

const webPanelDir = "/etc/mekrov-web-panel"
const webPanelUnit = "mekrov-web-panel.service"
const webPanelMarker = "# Managed by Mekrov Web Panel\n"

// Only a salted adaptive password hash is persisted.
type webPanelConfig struct {
	Port         int    `json:"port"`
	Host         string `json:"host"`
	Password     string `json:"-"`
	PasswordHash string `json:"passwordHash"`
	CertPath     string `json:"certPath"`
	KeyPath      string `json:"keyPath"`
}

func (c webPanelConfig) url() string {
	return "https://" + net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

func webPanelIP(host string) bool {
	a, e := netip.ParseAddr(host)
	return e == nil && a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLinkLocalUnicast() && !a.Is4In6() && a.String() != "255.255.255.255"
}
func webPanelPort(port int) bool { return port >= 1024 && port <= 65535 }
func webPanelPassword(s string) bool {
	if len(s) < 16 || len(s) > 128 || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	// Enforce a minimum variety as well as length. A long passphrase can
	// use fewer character classes; generated passwords are 32 random bytes.
	var lower, upper, digit, punct bool
	unique := map[rune]bool{}
	for _, ch := range s {
		unique[ch] = true
		switch {
		case ch >= 'a' && ch <= 'z':
			lower = true
		case ch >= 'A' && ch <= 'Z':
			upper = true
		case ch >= '0' && ch <= '9':
			digit = true
		default:
			punct = true
		}
	}
	classes := 0
	for _, present := range []bool{lower, upper, digit, punct} {
		if present {
			classes++
		}
	}
	return len(unique) >= 6 && (classes >= 3 || (len(s) >= 24 && classes >= 2))
}

// Only the lifecycle manager supplies paths. The service never trusts a path
// in the JSON file that could refer to a tunnel's secrets or another unit.
type webPanelManager struct {
	dir, unitFile string
	service       func(...string) error
	active        func() (bool, error)
	enabled       func() (bool, error)
	ready         func(webPanelConfig) error
	portFree      func(int) error
	unitAvailable func() error
	owner         int
}

func defaultWebPanelManager() webPanelManager {
	return webPanelManager{dir: webPanelDir, unitFile: filepath.Join(unitRoot, webPanelUnit), service: sys,
		active:  func() (bool, error) { return webPanelSystemProperty("ActiveState", "active", "inactive", "failed") },
		enabled: func() (bool, error) { return webPanelSystemProperty("UnitFileState", "enabled", "disabled") },
		ready:   webPanelReady, portFree: webPanelCheckPort, owner: 0,
		unitAvailable: func() error {
			o, e := runCmd("systemctl", "show", webPanelUnit, "--property=LoadState", "--value")
			// systemd versions differ in exit status for a missing unit. Only
			// an explicit not-found property is sufficient proof of availability.
			if strings.TrimSpace(o) == "not-found" {
				return nil
			}
			if e != nil {
				return fmt.Errorf("cannot verify that no other panel unit exists: %w", e)
			}
			return errors.New("a unit with the panel service name already exists")
		},
	}
}

func webPanelSystemProperty(prop, on string, off ...string) (bool, error) {
	out, e := runCmd("systemctl", "show", webPanelUnit, "--property="+prop, "--value")
	if e != nil {
		return false, e
	}
	s := strings.TrimSpace(out)
	if s == on {
		return true, nil
	}
	for _, v := range off {
		if s == v {
			return false, nil
		}
	}
	return false, fmt.Errorf("panel %s is %q; wait for its current operation to finish", prop, s)
}
func (m webPanelManager) configPath() string { return filepath.Join(m.dir, "panel.json") }
func (m webPanelManager) certPath() string   { return filepath.Join(m.dir, "tls.crt") }
func (m webPanelManager) keyPath() string    { return filepath.Join(m.dir, "tls.key") }
func (m webPanelManager) verifyOwner(path string, directory bool, maxPerm os.FileMode) error {
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(raw.Uid) != m.owner || (directory && !st.IsDir()) || (!directory && !st.Mode().IsRegular()) || st.Mode().Perm()&^maxPerm != 0 {
		return fmt.Errorf("unsafe web panel path or permissions: %s", path)
	}
	return nil
}
func (m webPanelManager) readFile(path string, limit int64) ([]byte, error) {
	if e := m.verifyOwner(path, false, 0600); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(raw.Uid) != m.owner || !st.Mode().IsRegular() || st.Mode().Perm()&^0600 != 0 {
		return nil, errors.New("unsafe web panel file")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("oversized web panel file")
	}
	return b, e
}
func webPanelAtomicWrite(path string, b []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".mekrov-panel-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chmod(mode); e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func panelHashPassword(password string) (string, error) {
	sum := sha256.Sum256([]byte(password))
	hash, e := bcrypt.GenerateFromPassword([]byte(hex.EncodeToString(sum[:])), 12)
	return string(hash), e
}
func panelVerifyPassword(hash, password string) bool {
	if len(password) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(password))
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(hex.EncodeToString(sum[:]))) == nil
}
func panelValidHash(hash string) bool {
	n, e := bcrypt.Cost([]byte(hash))
	return e == nil && n == 12 && len(hash) == 60
}
func (m webPanelManager) load() (webPanelConfig, error) {
	var c webPanelConfig
	if e := m.verifyOwner(m.dir, true, 0700); e != nil {
		return c, e
	}
	b, e := m.readFile(m.configPath(), 16384)
	if e != nil {
		return c, e
	}
	if e = json.Unmarshal(b, &c); e != nil {
		return webPanelConfig{}, errors.New("invalid web panel config")
	}
	if !webPanelIP(c.Host) || !webPanelPort(c.Port) || c.CertPath != m.certPath() || c.KeyPath != m.keyPath() {
		return webPanelConfig{}, errors.New("invalid web panel address or certificate paths")
	}
	if e = m.verifyOwner(c.CertPath, false, 0600); e != nil {
		return webPanelConfig{}, e
	}
	if e = m.verifyOwner(c.KeyPath, false, 0600); e != nil {
		return webPanelConfig{}, e
	}
	if !panelValidHash(c.PasswordHash) {
		return webPanelConfig{}, errors.New("invalid web panel password hash")
	}
	return c, nil
}
func loadWebPanelConfig() (webPanelConfig, error) {
	if os.Geteuid() != 0 {
		return webPanelConfig{}, errors.New("web panel requires root")
	}
	return defaultWebPanelManager().load()
}
func (m webPanelManager) save(c webPanelConfig) error {
	if !webPanelIP(c.Host) || !webPanelPort(c.Port) || c.CertPath != m.certPath() || c.KeyPath != m.keyPath() {
		return errors.New("invalid web panel configuration")
	}
	if c.Password != "" {
		if !webPanelPassword(c.Password) {
			return errors.New("invalid web panel password")
		}
		var err error
		c.PasswordHash, err = panelHashPassword(c.Password)
		if err != nil {
			return err
		}
	}
	if !panelValidHash(c.PasswordHash) {
		return errors.New("invalid web panel credential hash")
	}
	b, e := json.MarshalIndent(c, "", "  ")
	if e != nil {
		return e
	}
	return webPanelAtomicWrite(m.configPath(), append(b, '\n'), 0600)
}
func webPanelUnitText() string {
	return webPanelMarker + `[Unit]
Description=Mekrov Web Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/opt/mekrov/mekrov web-panel-serve
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET

[Install]
WantedBy=multi-user.target
`
}
func (m webPanelManager) ensureUnit() error {
	if e := m.verifyOwner(m.unitFile, false, 0644); e != nil {
		return e
	}
	b, e := os.ReadFile(m.unitFile)
	if e != nil {
		return e
	}
	if !strings.HasPrefix(string(b), webPanelMarker) {
		return errors.New("existing unit is not managed by the Mekrov web panel")
	}
	return nil
}
func webPanelCheckPort(port int) error {
	if !webPanelPort(port) {
		return errors.New("panel port must be between 1024 and 65535")
	}
	reserved := func(ports []localPort) bool {
		for _, p := range ports {
			if p.port == port && p.proto == "tcp" {
				return true
			}
		}
		return false
	}
	for _, n := range names() {
		if c, e := loadConfig(confPath(n)); e == nil && reserved(requestedPorts(c)) {
			return fmt.Errorf("TCP port %d is reserved by a configured tunnel", port)
		}
	}
	for _, n := range frpNames() {
		if c, e := loadFRP(n); e == nil && reserved(frpRequestedPorts(c)) {
			return fmt.Errorf("TCP port %d is reserved by a configured FRP tunnel", port)
		}
	}
	for _, n := range xdiNames() {
		if c, e := loadXDI(n); e == nil && reserved(xdiRequestedPorts(c)) {
			return fmt.Errorf("TCP port %d is reserved by a configured xDiRvs tunnel", port)
		}
	}
	// The same wildcard bind the daemon uses. No packets are sent and the
	// listener is released immediately. Installation verifies actual HTTPS
	// readiness afterwards to catch a port race.
	l, e := net.Listen("tcp", ":"+strconv.Itoa(port))
	if e != nil {
		return fmt.Errorf("TCP port %d is not available: %w", port, e)
	}
	return l.Close()
}
func webPanelRandomPort(check func(int) error) (int, error) {
	for i := 0; i < 64; i++ {
		n, e := rand.Int(rand.Reader, big.NewInt(12000))
		if e != nil {
			return 0, e
		}
		p := 20000 + int(n.Int64())
		if check(p) == nil {
			return p, nil
		}
	}
	return 0, errors.New("no random free panel port found; choose a different port")
}
func webPanelReady(c webPanelConfig) error {
	b, e := os.ReadFile(c.CertPath)
	if e != nil {
		return e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return errors.New("panel certificate is invalid")
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return errors.New("panel certificate is invalid")
	}
	pin := sha256.Sum256(block.Bytes)
	d := net.Dialer{Timeout: time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: c.Host, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 || sha256.Sum256(s.PeerCertificates[0].Raw) != pin {
			return errors.New("web panel certificate mismatch")
		}
		return nil
	}}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	}}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		res, err := client.Get(c.url() + "/")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return errors.New("panel did not become ready on its configured HTTPS port")
}
func (m webPanelManager) install(host string, port int, password string) (webPanelConfig, error) {
	var c webPanelConfig
	if !webPanelIP(host) || !webPanelPort(port) || !webPanelPassword(password) {
		return c, errors.New("invalid panel IP, port or password")
	}
	if e := m.portFree(port); e != nil {
		return c, e
	}
	host = netip.MustParseAddr(host).String() // browser canonicalizes literal IPv6 addresses.
	if _, e := os.Lstat(m.unitFile); !os.IsNotExist(e) {
		return c, errors.New("panel unit already exists; use its management menu")
	}
	if m.unitAvailable != nil {
		if e := m.unitAvailable(); e != nil {
			return c, e
		}
	}
	if e := os.Mkdir(m.dir, 0700); e != nil {
		return c, fmt.Errorf("cannot create dedicated panel directory: %w", e)
	}
	// Never remove a pre-existing directory; Mkdir above exclusively reserves it.
	createdUnit := false
	rollback := func(cause error) (webPanelConfig, error) {
		var errs []error
		if createdUnit {
			if e := m.service("disable", "--now", webPanelUnit); e != nil {
				errs = append(errs, e)
			} else if e = os.Remove(m.unitFile); e != nil {
				errs = append(errs, e)
			}
			if e := m.service("daemon-reload"); e != nil {
				errs = append(errs, e)
			}
		}
		if len(errs) == 0 {
			if e := os.RemoveAll(m.dir); e != nil {
				errs = append(errs, e)
			}
		}
		if len(errs) > 0 {
			return webPanelConfig{}, errors.Join(append([]error{cause, errors.New("panel rollback incomplete; run the panel management menu to recover")}, errs...)...)
		}
		return webPanelConfig{}, cause
	}
	cert, priv, e := certFor(host)
	if e != nil {
		return rollback(e)
	}
	if e = webPanelAtomicWrite(m.certPath(), []byte(cert), 0600); e != nil {
		return rollback(e)
	}
	if e = webPanelAtomicWrite(m.keyPath(), []byte(priv), 0600); e != nil {
		return rollback(e)
	}
	c = webPanelConfig{Port: port, Host: host, Password: password, CertPath: m.certPath(), KeyPath: m.keyPath()}
	if e = m.save(c); e != nil {
		return rollback(e)
	}
	f, e := os.OpenFile(m.unitFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if e != nil {
		return rollback(e)
	}
	createdUnit = true
	_, e = f.WriteString(webPanelUnitText())
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return rollback(e)
	}
	if e = m.service("daemon-reload"); e != nil {
		return rollback(e)
	}
	if e = m.service("enable", "--now", webPanelUnit); e != nil {
		return rollback(e)
	}
	if e = m.ready(c); e != nil {
		return rollback(e)
	}
	return c, nil
}
func (m webPanelManager) change(old, new webPanelConfig) error {
	if e := m.ensureUnit(); e != nil {
		return e
	}
	if new.Port != old.Port {
		if e := m.portFree(new.Port); e != nil {
			return e
		}
	}
	active, e := m.active()
	if e != nil {
		return e
	}
	raw, e := m.readFile(m.configPath(), 16384)
	if e != nil {
		return e
	}
	if e = m.save(new); e != nil {
		return e
	}
	if !active {
		return nil
	}
	err := m.service("restart", webPanelUnit)
	if err == nil {
		err = m.ready(new)
	}
	if err == nil {
		return nil
	}
	// Restore exact previous hashed config and restart only the panel.
	e = webPanelAtomicWrite(m.configPath(), raw, 0600)
	if e != nil {
		return errors.Join(err, fmt.Errorf("panel config rollback failed: %w", e))
	}
	if e = m.service("restart", webPanelUnit); e == nil {
		e = m.ready(old)
	}
	if e != nil {
		return errors.Join(err, fmt.Errorf("previous panel could not be restarted: %w", e))
	}
	return fmt.Errorf("panel change failed; previous settings restored: %w", err)
}
func (m webPanelManager) remove() error {
	if e := m.verifyOwner(m.dir, true, 0700); e != nil {
		return e
	}
	if e := m.ensureUnit(); e != nil {
		return e
	}
	enabled, e := m.enabled()
	if e != nil {
		return e
	}
	active, e := m.active()
	if e != nil {
		return e
	}
	// We own exactly three files. Do not remove unexpected user files.
	entries, e := os.ReadDir(m.dir)
	if e != nil {
		return e
	}
	allowed := map[string]bool{"panel.json": true, "tls.crt": true, "tls.key": true}
	for _, en := range entries {
		if !allowed[en.Name()] || en.IsDir() {
			return errors.New("panel directory contains an unexpected file; review it before removing")
		}
	}
	unit, e := os.ReadFile(m.unitFile)
	if e != nil {
		return e
	}
	restore := func(cause error) error {
		var errs []error
		if e := webPanelAtomicWrite(m.unitFile, unit, 0644); e != nil {
			errs = append(errs, e)
		}
		if e := m.service("daemon-reload"); e != nil {
			errs = append(errs, e)
		}
		if enabled {
			if e := m.service("enable", webPanelUnit); e != nil {
				errs = append(errs, e)
			}
		}
		if active {
			if e := m.service("start", webPanelUnit); e != nil {
				errs = append(errs, e)
			}
		}
		return errors.Join(append([]error{cause}, errs...)...)
	}
	if e = m.service("disable", "--now", webPanelUnit); e != nil {
		return restore(e)
	}
	if e = os.Remove(m.unitFile); e != nil {
		return restore(e)
	}
	if e = m.service("daemon-reload"); e != nil {
		return restore(e)
	}
	// Atomically move the dedicated directory off its active path before
	// purging its credentials. If rename fails, restore the original unit.
	tmp, e := os.MkdirTemp(filepath.Dir(m.dir), ".removed-mekrov-panel-")
	if e != nil {
		return restore(e)
	}
	defer os.Remove(tmp)
	gone := filepath.Join(tmp, "panel")
	if e = os.Rename(m.dir, gone); e != nil {
		return restore(e)
	}
	if e = os.RemoveAll(gone); e != nil {
		return fmt.Errorf("panel removed, but root-only credential cleanup failed in %s: %w", gone, e)
	}
	return nil
}
func webPanelFingerprint(c webPanelConfig) (string, error) {
	b, e := os.ReadFile(c.CertPath)
	if e != nil {
		return "", e
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", errors.New("invalid panel certificate")
	}
	h := sha256.Sum256(block.Bytes)
	return strings.ToUpper(hex.EncodeToString(h[:])), nil
}
func webPanelShow(c webPanelConfig, reveal bool) {
	fmt.Println("  URL: " + c.url())
	if reveal && c.Password != "" {
		fmt.Println("  Password: " + c.Password)
	}
	if fp, e := webPanelFingerprint(c); e == nil {
		fmt.Println("  TLS certificate SHA-256:")
		for _, s := range terminalWrap(fp, max(1, columns()-4)) {
			fmt.Println("    " + s)
		}
	}
	text("  HTTPS uses a self-signed certificate. Verify this fingerprint before trusting it in your browser.", "gold")
	text("  The panel controls this server only. Allow its TCP port only from trusted admin networks; no firewall changes were made.", "dim")
}
func webPanelNewPassword() (string, error) {
	s, e := readSecret("New password (Enter to generate a strong password)")
	if e != nil {
		return "", e
	}
	s = strings.TrimRight(s, "\r\n")
	if s == "" {
		return randomToken()
	}
	if !webPanelPassword(s) {
		return "", errors.New("use 16–128 printable ASCII characters, 6 distinct characters and 3 character classes (2 classes for a 24+ character passphrase)")
	}
	again, e := readSecret("Repeat new password")
	if e != nil {
		return "", e
	}
	if s != strings.TrimRight(again, "\r\n") {
		return "", errors.New("passwords do not match")
	}
	return s, nil
}
func webPanelLock() (*os.File, error) {
	f, e := os.OpenFile("/run/mekrov-web-panel.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&^0600 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		f.Close()
		return nil, errors.New("unsafe panel management lock")
	}
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("another panel management session is active")
	}
	return f, nil
}
func webPanelMenu() error {
	if e := ensureRoot(); e != nil {
		return e
	}
	lock, e := webPanelLock()
	if e != nil {
		return e
	}
	defer lock.Close()
	m := defaultWebPanelManager()
	for {
		title("WEB PANEL", "Independent HTTPS management for this server")
		c, loadErr := m.load()
		if loadErr == nil {
			if active, e := m.active(); e == nil && active {
				text("  HTTPS service: Running", "green")
			} else {
				text("  HTTPS service: Stopped or unavailable", "gold")
			}
			fmt.Println("  URL: " + c.url())
		} else if os.IsNotExist(loadErr) {
			text("  Panel not installed", "dim")
		} else {
			text("  Existing panel config could not be read: "+loadErr.Error(), "red")
		}
		opt(1, "↗", "Install Web Panel", "Random available port · unique password")
		opt(2, "◇", "Show URL & TLS Fingerprint", "Forgot password? Use Change Password")
		opt(3, "✎", "Change Password", "Existing browser sessions are ended")
		opt(4, "⇄", "Change Panel Port", "Keep previous settings if startup fails")
		opt(5, "×", "Remove Web Panel", "No tunnel is touched")
		opt(6, "↻", "Restart Web Panel", "Restart this HTTPS service only")
		opt(0, "×", "Back", "")
		v, e := choose("Select", "0", "0", "1", "2", "3", "4", "5", "6")
		if e != nil || v == "0" {
			return e
		}
		if v != "1" && v != "5" && loadErr != nil {
			text("  Panel is not available: "+loadErr.Error(), "red")
			pause()
			continue
		}
		switch v {
		case "1":
			if loadErr == nil {
				text("  Already installed. Use the other panel actions.", "gold")
				break
			}
			host, err := prompt("Bind IP (default local only; explicit server IP enables HTTPS remote access)", "127.0.0.1")
			if err != nil {
				return err
			}
			if !webPanelIP(host) {
				text("  Enter a literal IPv4 or IPv6 address.", "red")
				break
			}
			port, err := webPanelRandomPort(m.portFree)
			if err != nil {
				return err
			}
			pw, err := randomToken()
			if err != nil {
				return err
			}
			text("  Install HTTPS panel on "+net.JoinHostPort(host, strconv.Itoa(port))+"?", "gold")
			if !confirm("Install the independent web panel") {
				break
			}
			c, err = m.install(host, port, pw)
			if err != nil {
				text("  "+err.Error(), "red")
				break
			}
			title("WEB PANEL READY", "Copy URL and password into your password manager")
			webPanelShow(c, true)
		case "2":
			title("PANEL ACCESS", "Do not share this password")
			webPanelShow(c, false)
		case "3":
			pw, err := webPanelNewPassword()
			if err != nil {
				text("  "+err.Error(), "red")
				break
			}
			next := c
			next.Password = pw
			if !confirm("Change password and end existing panel sessions") {
				break
			}
			if err = m.change(c, next); err != nil {
				text("  "+err.Error(), "red")
				break
			}
			webPanelShow(next, true)
		case "4":
			p, err := portAsk("New panel TCP port (1024–65535)", c.Port)
			if err != nil {
				return err
			}
			if p == c.Port {
				text("  Port unchanged.", "dim")
				break
			}
			if !webPanelPort(p) {
				text("  Use a port between 1024 and 65535.", "red")
				break
			}
			next := c
			next.Port = p
			if !confirm("Change panel port and restart its HTTPS service") {
				break
			}
			if err = m.change(c, next); err != nil {
				text("  "+err.Error(), "red")
				break
			}
			webPanelShow(next, false)
		case "5":
			if !confirm("Remove only the web panel and its login credentials") {
				break
			}
			if err := m.remove(); err != nil {
				text("  "+err.Error(), "red")
				break
			}
			text("  Panel removed. All tunnel configurations and services unchanged.", "green")
		case "6":
			if e = m.ensureUnit(); e == nil {
				e = m.service("restart", webPanelUnit)
			}
			if e == nil {
				e = m.ready(c)
			}
			if e != nil {
				text("  "+e.Error(), "red")
			} else {
				text("  Panel restarted.", "green")
			}
		}
		pause()
	}
}
