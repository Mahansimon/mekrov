package main

// Independent process adapter for the unmodified upstream xDi reverse engine.
// This file contains only Mekrov's own configuration, process-management and
// status code. No upstream AGPL code is linked into the native engine.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const xdiRoot = "/etc/mekrov-xdirvs"
const xdiBinary = "/opt/mekrov/mekrov-xdirvs"
const xdiUpstreamVersion = "v2.2.0"
const xdiUpstreamCommit = "01256adbb7d218b1de40f5e3cca0905a45aaeacb"
const xdiUnitMarker = "# Managed by Mekrov xDiRvs adapter\n"

type XDIConfig struct {
	Name               string `json:"name"`
	Role               string `json:"role"`
	Host               string `json:"host"`
	Control            int    `json:"control"`
	Published          int    `json:"published"`
	Target             int    `json:"target"`
	Protocol           string `json:"protocol"`
	Token              string `json:"token"`
	PublishHost        string `json:"publishHost,omitempty"`
	TargetHost         string `json:"targetHost,omitempty"`
	Preset             string `json:"preset,omitempty"`
	AllowRemoteBackend bool   `json:"allowRemoteBackend,omitempty"`
	ICMPGuard          bool   `json:"icmpGuard,omitempty"`
}

func xdiValidPreset(s string) bool { return s == "balance" || s == "turbo" || s == "aggressive" }

func (c XDIConfig) preset() string {
	if c.Preset == "" {
		return "turbo"
	}
	return c.Preset
}
func (c XDIConfig) targetHost() string {
	if c.TargetHost == "" {
		return "127.0.0.1"
	}
	return c.TargetHost
}
func (c XDIConfig) bindHost() string {
	if ip, e := netip.ParseAddr(c.Host); e == nil && ip.Is6() {
		return "::"
	}
	return "0.0.0.0"
}
func (c XDIConfig) publishHost() string {
	if c.PublishHost == "" {
		return c.bindHost()
	}
	return c.PublishHost
}
func xdiIP(s string, allowUnspecified bool) bool {
	a, e := netip.ParseAddr(s)
	return e == nil && a.Zone() == "" && !a.Is4In6() && !a.IsMulticast() &&
		(allowUnspecified || !a.IsUnspecified()) && a.String() != "255.255.255.255"
}
func (c XDIConfig) validate() error {
	// Limit names to the existing manager syntax; all paths are local and
	// systemd arguments are generated, never interpolated from arbitrary input.
	if !safeName.MatchString(c.Name) || (c.Role != "server" && c.Role != "client") ||
		!xdiIP(c.Host, false) || !validPort(c.Control) || !validPort(c.Published) || !validPort(c.Target) {
		return errors.New("invalid xDiRvs configuration (literal IP required)")
	}
	if !xdiIP(c.publishHost(), true) || !xdiIP(c.targetHost(), false) {
		return errors.New("xDiRvs published and target address must be literal IPs")
	}
	if c.Role == "client" && !localBackend(c.targetHost()) && !c.AllowRemoteBackend {
		return errors.New("non-loopback xDiRvs client backend requires local approval")
	}
	if c.Role == "server" && c.AllowRemoteBackend {
		return errors.New("remote backend approval is client-local")
	}
	if c.Role == "client" && c.PublishHost != "" {
		return errors.New("xDiRvs client must not keep server bind settings")
	}
	if c.Protocol != "tcp" && c.Protocol != "udp" && c.Protocol != "both" {
		return errors.New("invalid xDiRvs forward protocol")
	}
	if !xdiValidPreset(c.preset()) {
		return errors.New("invalid xDiRvs preset")
	}
	if _, e := pairingSecret(c.Token); e != nil {
		return errors.New("invalid xDiRvs private token")
	}
	return nil
}
func xdiPair(c XDIConfig) (string, error) {
	if c.Role != "server" {
		return "", errors.New("only the server exports a pairing link")
	}
	if e := c.validate(); e != nil {
		return "", e
	}
	c.Role = "client"
	c.PublishHost = ""
	c.AllowRemoteBackend = false
	c.ICMPGuard = false // local firewall permission must never be conveyed by a pairing link
	b, e := json.Marshal(c)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return "mekrov://xdi/" + hex.EncodeToString(h[:8]) + "." + base64.RawURLEncoding.EncodeToString(b), nil
}
func parseXDIPair(link string) (XDIConfig, error) {
	var c XDIConfig
	link = strings.Join(strings.Fields(link), "")
	if len(link) > 8192 || !strings.HasPrefix(link, "mekrov://xdi/") {
		return c, errors.New("invalid xDiRvs pairing link")
	}
	p := strings.SplitN(strings.TrimPrefix(link, "mekrov://xdi/"), ".", 2)
	if len(p) != 2 {
		return c, errors.New("incomplete xDiRvs pairing link")
	}
	b, e := base64.RawURLEncoding.DecodeString(p[1])
	if e != nil {
		return c, errors.New("invalid pairing encoding")
	}
	h := sha256.Sum256(b)
	if p[0] != hex.EncodeToString(h[:8]) {
		return c, errors.New("pairing checksum mismatch")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return XDIConfig{}, errors.New("invalid xDiRvs pair data")
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return XDIConfig{}, errors.New("trailing xDiRvs pair data")
	}
	if c.Role != "client" || c.AllowRemoteBackend || c.ICMPGuard {
		return XDIConfig{}, errors.New("client pairing required; local consent cannot be imported")
	}
	// Validate the received address structurally without granting local consent.
	check := c
	check.AllowRemoteBackend = !localBackend(c.targetHost())
	return c, check.validate()
}

// Configuration values are the documented upstream presets, not copied
// implementation code. All roles use exactly the same xdi/FEC profile.
type xdiTuning struct {
	window, parity, pool, buffer, keepalive, heartbeat, channel, muxCon, muxFrame, muxReceive, muxStream int
	aggressive                                                                                           bool
}

func (c XDIConfig) tuning() xdiTuning {
	switch c.preset() {
	case "balance":
		return xdiTuning{512, 2, 4, 4 << 20, 75, 40, 2048, 4, 32768, 4 << 20, 256 << 10, false}
	case "aggressive":
		return xdiTuning{2048, 4, 16, 32 << 20, 60, 25, 8192, 16, 65535, 32 << 20, 16 << 20, true}
	default:
		return xdiTuning{1024, 3, 8, 8 << 20, 75, 40, 4096, 8, 32768, 16 << 20, 2 << 20, false}
	}
}
func xdiTOML(c XDIConfig) (string, error) {
	if e := c.validate(); e != nil {
		return "", e
	}
	t := c.tuning()
	var b strings.Builder
	line := func(k string, v any) { fmt.Fprintf(&b, "%s = %v\n", k, v) }
	q := strconv.Quote
	fmt.Fprintf(&b, "[%s]\n", c.Role)
	if c.Role == "server" {
		line("bind_addr", q(net.JoinHostPort(c.bindHost(), strconv.Itoa(c.Control))))
		line("ports", "["+q(net.JoinHostPort(c.publishHost(), strconv.Itoa(c.Published))+"="+net.JoinHostPort(c.targetHost(), strconv.Itoa(c.Target)))+"]")
		line("port_protocol", q(c.Protocol))
		line("accept_udp", c.Protocol != "tcp")
		line("heartbeat", t.heartbeat)
		line("channel_size", t.channel)
		line("mux_con", t.muxCon)
	} else {
		line("remote_addr", q(net.JoinHostPort(c.Host, strconv.Itoa(c.Control))))
		line("connection_pool", t.pool)
		line("mux_session", t.muxCon)
		line("aggressive_pool", t.aggressive)
	}
	line("transport", q("xdi"))
	line("token", q(c.Token))
	line("preset", q(c.preset()))
	line("peer_auth", q("required"))
	// Never allow auto sysctl changes or exposed monitor/debug listeners.
	line("skip_optz", true)
	line("sniffer", false)
	line("pprof", false)
	line("web_port", 0)
	line("log_level", q("info"))
	line("nodelay", true)
	line("keepalive_period", t.keepalive)
	line("so_rcvbuf", t.buffer)
	line("so_sndbuf", t.buffer)
	line("mux_version", 2)
	line("mux_framesize", t.muxFrame)
	line("mux_recievebuffer", t.muxReceive)
	line("mux_streambuffer", t.muxStream)
	line("kcp_mtu", 1250)
	line("kcp_interval", 10)
	line("kcp_resend", 2)
	line("kcp_nodelay", 1)
	line("kcp_nocongestion", 1)
	line("kcp_sndwnd", t.window)
	line("kcp_rcvwnd", t.window)
	line("kcp_acknodelay", true)
	line("kcp_datashards", 10)
	line("kcp_parityshards", t.parity)
	return b.String(), nil
}
func xdiUnit(name string) string     { return "mekrov-xdirvs@" + name + ".service" }
func xdiRuntime(name string) string  { return "/run/mekrov-xdirvs-" + name }
func xdiDir(name string) string      { return filepath.Join(xdiRoot, name) }
func xdiUnitPath(name string) string { return filepath.Join(unitRoot, xdiUnit(name)) }
func xdiSocket(name string) string   { return filepath.Join(xdiRuntime(name), "engine.sock") }

// Upstream checks EUID==0, even with CAP_NET_RAW. Confine this selected
// service to raw sockets and low ports only. No CAP_NET_ADMIN, no sysctl,
// read-only filesystem, no access to the other manager's configs and no
// iptables in PATH. Upstream optional firewall guards are intentionally not
// installed. Its private control socket is projected into the unit's own
// runtime directory; existing BackPack units cannot see or replace it.
func xdiUnitText(c XDIConfig) (string, error) {
	if e := c.validate(); e != nil {
		return "", e
	}
	rt := xdiRuntime(c.Name)
	src := filepath.Join(xdiDir(c.Name), "engine.toml")
	body := xdiUnitMarker + fmt.Sprintf(`[Unit]
Description=Mekrov xDiRvs %s
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5
[Service]
Type=simple
User=root
Group=root
RuntimeDirectory=mekrov-xdirvs-%s
RuntimeDirectoryMode=0700
ExecStartPre=/usr/bin/install -m 0600 %s %s/engine.toml
ExecStartPre=%s check -c %s/engine.toml
ExecStart=%s -c %s/engine.toml
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
LimitNOFILE=65536
UMask=0077
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
Environment=PATH=/opt/mekrov
Environment=HOME=%s
UnsetEnvironment=HTTP_PROXY http_proxy HTTPS_PROXY https_proxy ALL_PROXY all_proxy
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictRealtime=true
RestrictNamespaces=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
InaccessiblePaths=-/etc/mekrov -/etc/mekrov-frp -/etc/backpack
TemporaryFileSystem=/etc/mekrov-xdirvs:ro
BindReadOnlyPaths=%s
BindPaths=%s:/run/backpack
ReadWritePaths=%s /run/backpack
[Install]
WantedBy=multi-user.target
`, c.Name, c.Name, src, rt, xdiBinary, rt, xdiBinary, rt, rt, src, rt, rt)
	if c.ICMPGuard {
		// The engine retains the existing restricted capabilities. Only the
		// fixed, local pre/post commands may maintain the pinned upstream guard.
		// '+' applies to these commands, never the main engine process.
		body = strings.Replace(body, "ExecStart="+xdiBinary, fmt.Sprintf("ExecStartPre=+%s mekrov-xdi-guard install %s\nExecStart=", xdiBinary, src)+xdiBinary, 1)
		body = strings.Replace(body, "Restart=on-failure\n", fmt.Sprintf("ExecStopPost=+%s mekrov-xdi-guard cleanup %s\nRestart=on-failure\n", xdiBinary, src), 1)
	}
	return body, nil
}

// A test must not leave a permanently running service if its parent is
// killed. The normal adapter service remains restart-supervised.
func xdiTestUnitText(c XDIConfig) (string, error) {
	body, err := xdiUnitText(c)
	if err != nil {
		return "", err
	}
	return strings.Replace(body, "Restart=on-failure\n", "Restart=no\nRuntimeMaxSec=30min\n", 1), nil
}

type XDIStatus struct {
	Name       string `json:"name"`
	Role       string `json:"role"`
	Transport  string `json:"transport"`
	Connected  bool   `json:"connected"`
	Peer       string `json:"peer"`
	BytesIn    uint64 `json:"bytesIn"`
	BytesOut   uint64 `json:"bytesOut"`
	Generation int    `json:"generation"`
}

func xdiQuery(path string) (s XDIStatus, e error) {
	pc, e := net.DialTimeout("unix", path, time.Second)
	if e != nil {
		return s, e
	}
	defer pc.Close()
	return xdiQueryConn(pc)
}
func xdiQueryConn(pc net.Conn) (s XDIStatus, e error) {
	if e = pc.SetDeadline(time.Now().Add(time.Second)); e != nil {
		return s, e
	}
	if e = json.NewEncoder(pc).Encode(map[string]string{"op": "status"}); e != nil {
		return s, e
	}
	var msg struct {
		OK   bool            `json:"ok"`
		Body json.RawMessage `json:"body"`
	}
	if e = json.NewDecoder(io.LimitReader(pc, 16384)).Decode(&msg); e != nil {
		return s, e
	}
	if !msg.OK {
		return s, errors.New("xDiRvs engine did not answer")
	}
	if e = json.Unmarshal(msg.Body, &s); e != nil {
		return s, e
	}
	if s.Name != "engine" || s.Transport != "xdi" || (s.Role != "server" && s.Role != "client") || s.Generation < 1 {
		return XDIStatus{}, errors.New("xDiRvs engine identity or generation not ready")
	}
	return s, nil
}
func xdiStatus(n string) (XDIStatus, error) {
	c, e := loadXDI(n)
	if e != nil {
		return XDIStatus{}, e
	}
	s, e := xdiQuery(xdiSocket(n))
	if e == nil && s.Role != c.Role {
		return XDIStatus{}, errors.New("xDiRvs role mismatch")
	}
	return s, e
}
func xdiCurrentPID(n string) string {
	if !safeName.MatchString(n) {
		return ""
	}
	o, e := runCmd("systemctl", "show", xdiUnit(n), "--property=MainPID", "--value")
	if e != nil {
		return ""
	}
	if p := strings.TrimSpace(o); p != "" && p != "0" {
		return p
	}
	return ""
}
func xdiRequestedPorts(c XDIConfig) []localPort {
	// The control value is merely a paired identifier, not a TCP/UDP bind.
	if c.Role != "server" {
		return nil
	}
	if c.Protocol == "both" {
		return []localPort{{c.Published, "tcp"}, {c.Published, "udp"}}
	}
	return []localPort{{c.Published, c.Protocol}}
}
func xdiRootOwned(s os.FileInfo) bool { st, ok := s.Sys().(*syscall.Stat_t); return ok && st.Uid == 0 }
func loadXDI(n string) (XDIConfig, error) {
	var c XDIConfig
	if !safeName.MatchString(n) {
		return c, errors.New("invalid xDiRvs name")
	}
	dir := xdiDir(n)
	st, e := os.Lstat(dir)
	if e != nil {
		return c, e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 || !xdiRootOwned(st) {
		return c, errors.New("unsafe xDiRvs config directory")
	}
	p := filepath.Join(dir, "config.json")
	st, e = os.Lstat(p)
	if e != nil {
		return c, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 8192 || !xdiRootOwned(st) {
		return c, errors.New("unsafe xDiRvs config file")
	}
	b, e := os.ReadFile(p)
	if e != nil {
		return c, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return XDIConfig{}, e
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return XDIConfig{}, errors.New("unexpected config trailing data")
	}
	if c.Name != n {
		return XDIConfig{}, errors.New("xDiRvs config identity mismatch")
	}
	return c, c.validate()
}
func xdiNames() []string {
	es, _ := os.ReadDir(xdiRoot)
	var out []string
	for _, e := range es {
		if e.IsDir() && safeName.MatchString(e.Name()) {
			if _, err := loadXDI(e.Name()); err == nil {
				out = append(out, e.Name())
			}
		}
	}
	return out
}
func xdiRootLock() (*os.File, error) {
	if e := ensureRoot(); e != nil {
		return nil, e
	}
	if e := os.MkdirAll(xdiRoot, 0700); e != nil {
		return nil, e
	}
	s, e := os.Lstat(xdiRoot)
	if e != nil {
		return nil, e
	}
	if !s.IsDir() || s.Mode().Perm()&0077 != 0 {
		return nil, errors.New("unsafe xDiRvs manager root (expected 0700)")
	}
	if st, ok := s.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
		return nil, errors.New("xDiRvs manager root must be root-owned")
	}
	f, e := os.OpenFile(filepath.Join(xdiRoot, ".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("another xDiRvs management operation is running")
	}
	return f, nil
}
func xdiNameTaken(n string) (bool, error) {
	if !safeName.MatchString(n) {
		return false, errors.New("invalid xDiRvs name")
	}
	for _, p := range []string{xdiDir(n), xdiUnitPath(n), xdiRuntime(n), filepath.Dir(confPath(n)), filepath.Join(unitRoot, unit(n)), filepath.Join(frpRoot, n), filepath.Join(unitRoot, frpUnit(n))} {
		if _, e := os.Lstat(p); e == nil {
			return true, nil
		} else if !os.IsNotExist(e) {
			return false, e
		}
	}
	return false, nil
}

// The upstream ICMP demultiplexer keys on a token-derived tag. Never
// reuse a token or logical identifier across managed xDiRvs instances.
func xdiCheckCollision(c XDIConfig, existing []XDIConfig) error {
	for _, old := range existing {
		if old.Control == c.Control {
			return fmt.Errorf("xDiRvs logical ID %d is already configured", c.Control)
		}
		a, ae := pairingSecret(c.Token)
		b, be := pairingSecret(old.Token)
		if ae == nil && be == nil && bytes.Equal(a, b) {
			return errors.New("xDiRvs pairing token is already configured")
		}
	}
	return nil
}
func xdiWriteExclusive(p string, b []byte, mode os.FileMode) error {
	f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, mode)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		os.Remove(p)
	}
	return e
}
func xdiJournal(c XDIConfig) string {
	i, _ := runCmd("systemctl", "show", xdiUnit(c.Name), "--property=InvocationID", "--value")
	i = strings.TrimSpace(i)
	// Never trust a previous invocation's startup message.
	if len(i) != 32 || i == "00000000000000000000000000000000" {
		return ""
	}
	o, _ := runCmd("journalctl", "-u", xdiUnit(c.Name), "-n", "60", "--no-pager", "-o", "short-iso", "_SYSTEMD_INVOCATION_ID="+i)
	return safeLog(strings.ReplaceAll(o, c.Token, "[REDACTED]"))
}
func waitXDIStartup(c XDIConfig) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if xdiCurrentPID(c.Name) != "" {
			s, e := xdiStatus(c.Name)
			if e == nil {
				logs := strings.ToLower(xdiJournal(c))
				if c.Role == "client" {
					// The client's retry loop can exist before a peer is
					// reachable. This confirms service readiness, not a peer.
					if !(strings.Contains(logs, "raw icmp socket") && (strings.Contains(logs, "operation not permitted") || strings.Contains(logs, "permission denied"))) {
						return nil
					}
				} else if strings.Contains(logs, "server started successfully") && s.Role == "server" {
					return nil
				}
			}
		}
		time.Sleep(350 * time.Millisecond)
	}
	return errors.New("xDiRvs did not reach listener/retry-loop readiness")
}

// Test instances use an application-level authenticated echo for actual
// readiness. The upstream engine-control socket is best-effort, and the
// journal can be delayed or rate limited. Neither is sufficient to prove or
// disprove reachability. Start the isolated test once systemd holds a live
// process; keep the stricter ordinary tunnel installation check unchanged.
type xdiTestServiceState struct {
	active, sub, result, mainStatus string
	pid                             int
}

func xdiTestUnitState(name string) (xdiTestServiceState, error) {
	if !safeName.MatchString(name) {
		return xdiTestServiceState{}, errors.New("invalid xDiRvs test name")
	}
	out, err := quickStatusCommand("systemctl", "show", xdiUnit(name), "--property=ActiveState,SubState,Result,MainPID,ExecMainStatus")
	if err != nil {
		return xdiTestServiceState{}, err
	}
	values := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			values[k] = strings.TrimSpace(v)
		}
	}
	pid, _ := strconv.Atoi(values["MainPID"])
	return xdiTestServiceState{active: values["ActiveState"], sub: values["SubState"], result: values["Result"], mainStatus: values["ExecMainStatus"], pid: pid}, nil
}

func (s xdiTestServiceState) description() string {
	return fmt.Sprintf("state=%s/%s result=%s main-exit=%s", s.active, s.sub, s.result, s.mainStatus)
}

// Two consecutive matching process IDs distinguish successfully launched
// tests from a process that immediately exits. Do not falsely classify a
// reachable carrier as SKIPPED merely because a diagnostic socket is absent.
func waitXDITestProcess(ctx context.Context, interval time.Duration, sample func() (xdiTestServiceState, error)) error {
	lastPID := 0
	lastDetail := "no systemd service state received"
	for ctx.Err() == nil {
		s, err := sample()
		if err != nil {
			lastPID = 0
			lastDetail = err.Error()
		} else {
			lastDetail = s.description()
			if s.active == "failed" || s.active == "inactive" && s.pid == 0 {
				return fmt.Errorf("xDiRvs test process exited: %s", lastDetail)
			}
			if s.active == "active" && s.sub == "running" && s.pid > 0 {
				if lastPID == s.pid {
					return nil
				}
				lastPID = s.pid
			} else {
				lastPID = 0
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	return fmt.Errorf("xDiRvs temporary process did not start: %s", lastDetail)
}

// The unit is uniquely named and newly created; limit the evidence to this
// test's startup window and remove the private pairing token before displaying
// it on either peer. Capture evidence before the temporary unit is removed.
func xdiTestStartupError(c XDIConfig, startedAt time.Time, cause error) error {
	detail := strings.TrimSpace(cause.Error())
	if s, err := xdiTestUnitState(c.Name); err == nil {
		detail += "\n" + s.description()
	}
	out, _ := quickStatusCommand("journalctl", "-u", xdiUnit(c.Name), "--since", startedAt.UTC().Format("2006-01-02 15:04:05 UTC"), "-n", "12", "--no-pager", "-o", "cat")
	if strings.TrimSpace(out) == "-- No entries --" {
		out = ""
	}
	return errors.New(xdiTestDetail(c.Token, detail, out))
}

// Relay reports enforce a 1024-byte limit on each row detail. Keep the
// startup cause and newest available service evidence within that budget.
func xdiTestDetail(token, cause, evidence string) string {
	const limit = 900
	scrub := func(s string) string {
		if token != "" {
			s = strings.ReplaceAll(s, token, "[REDACTED]")
		}
		return strings.TrimSpace(safeLog(s))
	}
	prefix := func(s string, n int) string {
		if len(s) <= n {
			return s
		}
		n -= len("…")
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		return s[:n] + "…"
	}
	cause, evidence = scrub(cause), scrub(evidence)
	if evidence == "" {
		return prefix(cause, limit)
	}
	cause = prefix(cause, limit/2)
	remaining := limit - len(cause) - 1
	if len(evidence) > remaining {
		i := len(evidence) - remaining + len("…")
		for i < len(evidence) && !utf8.RuneStart(evidence[i]) {
			i++
		}
		evidence = "…" + evidence[i:]
	}
	return cause + "\n" + evidence
}

func installXDI(c XDIConfig, ephemeral bool) error {
	if e := c.validate(); e != nil {
		return e
	}
	lock, e := xdiRootLock()
	if e != nil {
		return e
	}
	defer lock.Close()
	// Refuse any existing instance; no replacement or collision path.
	if e = validateNewName(c.Name, xdiNameTaken); e != nil {
		return e
	}
	var existing []XDIConfig
	for _, n := range xdiNames() {
		old, e := loadXDI(n)
		if e != nil {
			return e
		}
		existing = append(existing, old)
	}
	if e = xdiCheckCollision(c, existing); e != nil {
		return e
	}
	s, e := os.Lstat(xdiBinary)
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0111 == 0 || s.Mode().Perm()&0022 != 0 || !xdiRootOwned(s) {
		return errors.New("verified xDiRvs component missing or unsafe; install a complete signed bundle")
	}
	if e = checkLocalPorts(xdiRequestedPorts(c), ""); e != nil {
		return e
	}
	dir := xdiDir(c.Name)
	up := xdiUnitPath(c.Name)
	if e = os.Mkdir(dir, 0700); e != nil {
		return e
	}
	createdUnit, startAttempted, enableAttempted := false, false, false
	fail := func(reason error) error {
		// Once a unit exists, stop it before removing files. Never remove any
		// configuration while its process may still be using it.
		if createdUnit {
			if startAttempted {
				if er := sys("stop", xdiUnit(c.Name)); er != nil {
					return fmt.Errorf("%w; cleanup stop failed: %v (instance retained)", reason, er)
				}
			}
			if startAttempted && c.ICMPGuard {
				if er := xdiGuardLocalCleanup(c); er != nil {
					return fmt.Errorf("%w; guard cleanup failed: %v (instance retained)", reason, er)
				}
			}
			if enableAttempted {
				if er := sys("disable", xdiUnit(c.Name)); er != nil {
					return fmt.Errorf("%w; cleanup disable failed: %v (instance retained)", reason, er)
				}
			}
			if er := os.Remove(up); er != nil && !os.IsNotExist(er) {
				return fmt.Errorf("%w; cleanup unit failed: %v", reason, er)
			}
			if er := sys("daemon-reload"); er != nil {
				return fmt.Errorf("%w; cleanup reload failed: %v", reason, er)
			}
		}
		os.Remove(filepath.Join(dir, "config.json"))
		os.Remove(filepath.Join(dir, "engine.toml"))
		if er := os.Remove(dir); er != nil && !os.IsNotExist(er) {
			return fmt.Errorf("%w; config cleanup failed: %v", reason, er)
		}
		return reason
	}
	b, e := json.MarshalIndent(c, "", "  ")
	if e != nil {
		return fail(e)
	}
	t, e := xdiTOML(c)
	if e != nil {
		return fail(e)
	}
	if e = xdiWriteExclusive(filepath.Join(dir, "config.json"), b, 0600); e != nil {
		return fail(e)
	}
	if e = xdiWriteExclusive(filepath.Join(dir, "engine.toml"), []byte(t), 0600); e != nil {
		return fail(e)
	}
	u, e := xdiUnitText(c)
	if ephemeral && e == nil {
		u, e = xdiTestUnitText(c)
	}
	if e != nil {
		return fail(e)
	}
	if e = xdiWriteExclusive(up, []byte(u), 0644); e != nil {
		return fail(e)
	}
	createdUnit = true
	if e = sys("daemon-reload"); e != nil {
		return fail(e)
	}
	if !ephemeral {
		enableAttempted = true
		if e = sys("enable", xdiUnit(c.Name)); e != nil {
			return fail(e)
		}
	}
	startAttempted = true
	startedAt := time.Now()
	if e = sys("start", xdiUnit(c.Name)); e != nil {
		if ephemeral {
			return fail(xdiTestStartupError(c, startedAt, e))
		}
		return fail(e)
	}
	if ephemeral {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if e = waitXDITestProcess(ctx, 350*time.Millisecond, func() (xdiTestServiceState, error) { return xdiTestUnitState(c.Name) }); e != nil {
			return fail(xdiTestStartupError(c, startedAt, e))
		}
		return nil
	}
	if e = waitXDIStartup(c); e != nil {
		return fail(fmt.Errorf("%w\n%s", e, xdiJournal(c)))
	}
	return nil
}
func xdiOwnedUnit(n string) error {
	if !safeName.MatchString(n) {
		return errors.New("invalid xDiRvs instance name")
	}
	p := xdiUnitPath(n)
	s, e := os.Lstat(p)
	if e != nil {
		return e
	}
	if !s.Mode().IsRegular() || s.Size() > 16384 || !xdiRootOwned(s) || s.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe xDiRvs unit")
	}
	b, e := os.ReadFile(p)
	if e != nil {
		return e
	}
	if !strings.HasPrefix(string(b), xdiUnitMarker) {
		return errors.New("unit not managed by the xDiRvs adapter")
	}
	return nil
}
func removeXDI(n string) error {
	lock, e := xdiRootLock()
	if e != nil {
		return e
	}
	defer lock.Close()
	c, e := loadXDI(n)
	if e != nil {
		return e
	}
	if e = xdiOwnedUnit(n); e != nil {
		return e
	}
	if e = sys("stop", xdiUnit(n)); e != nil {
		return e
	}
	if c.ICMPGuard {
		if e = xdiGuardLocalCleanup(c); e != nil {
			return fmt.Errorf("guard cleanup failed; stopped instance retained: %w", e)
		}
	}
	if e = sys("disable", xdiUnit(n)); e != nil {
		return e
	}
	if e = os.Remove(xdiUnitPath(n)); e != nil {
		return e
	}
	if e = sys("daemon-reload"); e != nil {
		return e
	}
	for _, f := range []string{"config.json", "engine.toml"} {
		if e = os.Remove(filepath.Join(xdiDir(n), f)); e != nil {
			return e
		}
	}
	return os.Remove(xdiDir(n))
}
