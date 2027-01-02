package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// All production operations are scoped to installed Mekrov instance identities.
// The web server does not expose a generic command runner, shell, or file path.
type panelProduction struct {
	ip                        string
	mu                        sync.RWMutex
	snapshot                  panelState
	counters                  map[string]panelCounters
	cpuTotal, cpuIdle, rx, tx uint64
	hostAt                    time.Time
}
type panelCounters struct {
	at       time.Time
	down, up uint64
}

func newProductionPanel(ip string) *panelProduction {
	h, _ := os.Hostname()
	return &panelProduction{ip: ip, snapshot: panelState{Hostname: h, HostIP: ip, Version: version, Tunnels: []panelTunnel{}}, counters: map[string]panelCounters{}}
}
func (b *panelProduction) state() panelState {
	b.mu.RLock()
	defer b.mu.RUnlock()
	s := b.snapshot
	s.Live = s.Live && time.Since(time.UnixMilli(s.UpdatedAt)) < 30*time.Second
	return s
}
func (b *panelProduction) collect(ctx context.Context) {
	for {
		b.sample()
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}
func panelNetworkBytes() (rx, tx uint64, ok bool) {
	raw, e := os.ReadFile("/proc/net/dev")
	if e != nil {
		return
	}
	for _, l := range strings.Split(string(raw), "\n") {
		name, s, yes := strings.Cut(l, ":")
		if !yes || strings.TrimSpace(name) == "lo" {
			continue
		}
		f := strings.Fields(s)
		if len(f) < 9 {
			continue
		}
		a, e1 := strconv.ParseUint(f[0], 10, 64)
		z, e2 := strconv.ParseUint(f[8], 10, 64)
		if e1 == nil && e2 == nil {
			rx += a
			tx += z
			ok = true
		}
	}
	return
}
func panelHostUptime() int64 {
	raw, e := os.ReadFile("/proc/uptime")
	if e != nil {
		return 0
	}
	f := strings.Fields(string(raw))
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.ParseFloat(f[0], 64)
	return int64(n)
}
func (b *panelProduction) sample() {
	now := time.Now()
	h, _ := os.Hostname()
	s := panelState{Hostname: h, HostIP: b.ip, Version: version, Uptime: panelHostUptime(), Live: true, UpdatedAt: now.UnixMilli(), Tunnels: []panelTunnel{}}
	if avail, total, ok := hostMemory(); ok && total >= avail {
		s.Host.RAM = pointer(float64(total-avail) * 100 / float64(total))
		s.Host.RAMUsed = pointer(float64(total-avail) / 1048576)
		s.Host.RAMTotal = pointer(float64(total) / 1048576)
	}
	if total, idle, ok := hostCPUTicks(); ok {
		if b.cpuTotal > 0 && total > b.cpuTotal && idle >= b.cpuIdle && idle-b.cpuIdle <= total-b.cpuTotal {
			s.Host.CPU = pointer(100 * (1 - float64(idle-b.cpuIdle)/float64(total-b.cpuTotal)))
		}
		b.cpuTotal, b.cpuIdle = total, idle
	}
	if rx, tx, ok := panelNetworkBytes(); ok {
		if !b.hostAt.IsZero() && rx >= b.rx && tx >= b.tx && now.After(b.hostAt) {
			sec := now.Sub(b.hostAt).Seconds()
			s.Host.RX = pointer(float64(rx-b.rx) * 8 / sec / 1e6)
			s.Host.TX = pointer(float64(tx-b.tx) * 8 / sec / 1e6)
		}
		b.rx, b.tx, b.hostAt = rx, tx, now
	}
	type job struct{ family, name string }
	var jobs []job
	for _, n := range names() {
		jobs = append(jobs, job{"native", n})
	}
	for _, n := range frpNames() {
		jobs = append(jobs, job{"frp", n})
	}
	for _, n := range xdiNames() {
		jobs = append(jobs, job{"xdi", n})
	}
	// Bounded worker pool keeps a slow status socket from blocking all routes.
	type reading struct {
		t     panelTunnel
		bytes *panelCounters
	}
	result := make(chan reading, len(jobs))
	queue := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < min(8, len(jobs)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range queue {
				z, c := panelReadTunnel(j.family, j.name)
				result <- reading{z, c}
			}
		}()
	}
	go func() {
		for _, j := range jobs {
			queue <- j
		}
		close(queue)
		wg.Wait()
		close(result)
	}()
	next := map[string]panelCounters{}
	for r := range result {
		t := r.t
		if t.Name == "" {
			continue
		}
		k := t.Family + "/" + t.Name
		if r.bytes != nil {
			if prev, ok := b.counters[k]; ok && r.bytes.at.After(prev.at) && r.bytes.down >= prev.down && r.bytes.up >= prev.up {
				d := r.bytes.at.Sub(prev.at).Seconds()
				if d <= 30 {
					t.Down = pointer(float64(r.bytes.down-prev.down) * 8 / d / 1e6)
					t.Up = pointer(float64(r.bytes.up-prev.up) * 8 / d / 1e6)
				}
			}
			next[k] = *r.bytes
		}
		s.Tunnels = append(s.Tunnels, t)
	}
	b.counters = next
	sort.Slice(s.Tunnels, func(i, j int) bool {
		return s.Tunnels[i].Family+s.Tunnels[i].Name < s.Tunnels[j].Family+s.Tunnels[j].Name
	})
	s.UpdatedAt = time.Now().UnixMilli()
	b.mu.Lock()
	b.snapshot = s
	b.mu.Unlock()
}
func panelReadTunnel(f, n string) (panelTunnel, *panelCounters) {
	t := panelTunnel{Name: n, Family: f, State: "Unknown"}
	if f == "frp" {
		c, e := loadFRP(n)
		if e != nil || c.Name != n {
			return panelTunnel{}, nil
		}
		t.Role, t.Direction, t.Host, t.Protocol, t.Transport = c.Role, "reverse", c.Host, c.Protocol, "FRP "+strings.ToUpper(c.Carrier)
		t.ControlPort, t.PublishedPort, t.TargetPort = c.Control, c.Published, c.Target
		v := getConnectionView(n, true)
		t.State = v.state
		t.Issue = redactConnectionText(v.failure, c.Token, c.KeyPEM)
		if v.state == stateConnected {
			t.State = "Registered"
		}
		if p := serviceProperties(frpUnit(n)); p["ActiveState"] == "inactive" {
			t.State = "Stopped"
		}
		return t, nil
	}
	if f == "xdi" {
		c, e := loadXDI(n)
		if e != nil || c.Name != n {
			return panelTunnel{}, nil
		}
		t.Role, t.Direction, t.Host, t.Protocol, t.Transport = c.Role, "reverse", c.Host, c.Protocol, "ICMP xDiRvs"
		t.ControlPort, t.PublishedPort, t.TargetPort, t.Profile = c.Control, c.Published, c.Target, c.Preset
		v, e := xdiStatus(n)
		if e == nil {
			if v.Connected {
				t.State = "Connected"
			} else {
				t.State = "Waiting"
			}
			return t, &panelCounters{at: time.Now(), down: v.BytesIn, up: v.BytesOut}
		}
		if p := serviceProperties(xdiUnit(n)); p["ActiveState"] == "inactive" {
			t.State = "Stopped"
		} else if p["ActiveState"] == "failed" {
			t.State = "Disconnected"
		}
		return t, nil
	}
	c, e := loadConfig(confPath(n))
	if e != nil || c.Name != n {
		return panelTunnel{}, nil
	}
	if c.Mode == "tun" {
		t.Family = "tun"
	}
	t.Role, t.Direction, t.Host, t.Protocol, t.Profile = c.Role, c.Direction, c.Host, c.Mode, c.Profile
	t.PublishedPort, t.TargetPort = c.ServicePort, c.TargetPort
	if c.Mode == "tun" && c.TUNForward != "" {
		t.Protocol = c.TUNForward
	}
	if len(c.Endpoints) > 0 {
		t.Transport = c.Endpoints[0].Transport
		_, p, _ := net.SplitHostPort(c.Endpoints[0].Address)
		t.ControlPort, _ = strconv.Atoi(p)
	}
	if c.PacketCarrier == nativePacketLabMode {
		t.Transport = "Ethernet"
	}
	v, e := quickStatus(n)
	if e == nil {
		a := analyticsFromStats(v, time.Now())
		t.State = a.State
		t.RTT = a.RTT
		t.Sessions = a.Sessions
		t.Slots = a.Slots
		t.Capacity = a.Limit
		t.Issue = a.LastIssue
		if c.PacketCarrier != nativePacketLabMode && v.Active != "" {
			t.Transport = v.Active
		}
		return t, &panelCounters{at: time.Now(), down: v.Download, up: v.Upload}
	}
	p := serviceProperties(unit(n))
	switch p["ActiveState"] {
	case "inactive":
		t.State = "Stopped"
	case "failed":
		t.State = "Disconnected"
	case "activating", "reloading":
		t.State = "Waiting"
	}
	return t, nil
}

type panelSelected struct {
	unit    string
	path    string
	secrets []string
	native  *Config
	frp     *FRPConfig
	xdi     *XDIConfig
}

func panelSelect(q panelRequest) (panelSelected, error) {
	var s panelSelected
	if !safeName.MatchString(q.Name) || !panelFamily(q.Family) {
		return s, errors.New("Invalid tunnel identity")
	}
	n := q.Name
	switch q.Family {
	case "native", "tun":
		path := confPath(n)
		st, e := os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() {
			return s, errors.New("Tunnel configuration is missing or unsafe")
		}
		c, e := loadConfig(path)
		if e != nil || c.Name != n || (q.Family == "tun") != (c.Mode == "tun") {
			return s, errors.New("Selected tunnel not found")
		}
		s.unit, s.path, s.native, s.secrets = unit(n), path, &c, []string{c.Token, c.KeyPEM, c.NoisePrivate}
	case "frp":
		path := filepath.Join(frpRoot, n, "config.json")
		st, e := os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() {
			return s, errors.New("FRP configuration is missing or unsafe")
		}
		c, e := loadFRP(n)
		if e != nil || c.Name != n {
			return s, errors.New("Selected FRP tunnel not found")
		}
		s.unit, s.path, s.frp, s.secrets = frpUnit(n), path, &c, []string{c.Token, c.KeyPEM}
	case "xdi":
		c, e := loadXDI(n)
		if e != nil {
			return s, errors.New("Selected xDiRvs tunnel not found")
		}
		s.unit, s.path, s.xdi, s.secrets = xdiUnit(n), filepath.Join(xdiDir(n), "config.json"), &c, []string{c.Token}
	}
	return s, nil
}
func (b *panelProduction) history(q panelRequest) ([]panelPoint, error) {
	s, e := panelSelect(q)
	if e != nil {
		return nil, e
	}
	if s.native == nil {
		return []panelPoint{}, nil
	}
	path, e := analyticsPath(analyticsRoot, q.Name)
	if e != nil {
		return nil, e
	}
	p, e := analyticsHistoryRead(path)
	if os.IsNotExist(e) {
		return []panelPoint{}, nil
	}
	if e != nil {
		return nil, e
	}
	if len(p) > 360 {
		p = p[len(p)-360:]
	}
	out := make([]panelPoint, 0, len(p))
	for _, a := range p {
		out = append(out, panelPoint{At: a.At, RTT: a.RTT, Down: a.DownRate, Up: a.UpRate, Sessions: a.Sessions})
	}
	return out, nil
}
func (b *panelProduction) logs(q panelRequest) ([]string, error) {
	s, e := panelSelect(q)
	if e != nil {
		return nil, e
	}
	raw, e := quickStatusCommand("journalctl", "-u", s.unit, "--no-pager", "-n", "120", "-o", "short-iso")
	if e != nil {
		return nil, errors.New("Journal is unavailable")
	}
	raw = redactConnectionText(raw, s.secrets...)
	if len(raw) > 96<<10 {
		raw = raw[len(raw)-(96<<10):]
	}
	return strings.Split(strings.TrimSpace(raw), "\n"), nil
}
func panelOwnedUnit(s panelSelected, n string) ([]byte, error) {
	p := filepath.Join(unitRoot, s.unit)
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("Managed service unit missing or unsafe")
	}
	raw, e := os.ReadFile(p)
	if e != nil {
		return nil, e
	}
	if s.native != nil && !ownsTUNUnit(n, raw) {
		return nil, errors.New("Unit ownership verification failed")
	}
	if s.frp != nil {
		expected := "ExecStart=" + frpBinary(s.frp.Role) + " -c " + filepath.Join(frpRoot, n, "config.toml")
		if !strings.Contains(string(raw), "Description=Mekrov FRP adapter "+n+"\n") || !strings.Contains(string(raw), "\n"+expected+"\n") || strings.Count(string(raw), "\nExecStart=") != 1 {
			return nil, errors.New("FRP unit ownership verification failed")
		}
	}
	if s.xdi != nil {
		if e = xdiOwnedUnit(n); e != nil {
			return nil, e
		}
	}
	return raw, nil
}
func panelSaveBackup(s panelSelected, n string) error {
	if s.native != nil {
		_, e := backupConfig(n)
		return e
	}
	dir := "/var/lib/mekrov/backups"
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	raw, e := os.ReadFile(s.path)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, "web-"+n+"-*.json")
	if e != nil {
		return e
	}
	_, e = f.Write(raw)
	return errors.Join(e, f.Close())
}
func panelDelete(s panelSelected, n string) error {
	if s.native != nil && s.native.Mode == "tun" {
		return deleteSelectedTUN(n)
	}
	if s.native != nil {
		lock, e := os.OpenFile(filepath.Join(configRoot, ".create.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
		if e != nil {
			return e
		}
		defer lock.Close()
		if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
			return errors.New("Another tunnel operation is in progress")
		}
		defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	}
	if s.xdi != nil {
		if e := panelSaveBackup(s, n); e != nil {
			return e
		}
		return removeXDI(n)
	}
	raw, e := panelOwnedUnit(s, n)
	if e != nil {
		return e
	}
	if e = panelSaveBackup(s, n); e != nil {
		return e
	}
	if e = sys("disable", "--now", s.unit); e != nil {
		return e
	}
	u := filepath.Join(unitRoot, s.unit)
	if e = os.Remove(u); e != nil {
		return e
	}
	restore := func(cause error) error {
		f, e := os.OpenFile(u, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if e == nil {
			_, e = f.Write(raw)
			e = errors.Join(e, f.Close())
			if e == nil {
				e = sys("daemon-reload")
			}
		}
		return errors.Join(cause, e)
	}
	if e = sys("daemon-reload"); e != nil {
		return restore(e)
	}
	// Preserve config until unit removal/reload succeeds. FRP directory is not recursively removed.
	if e = os.Remove(s.path); e != nil {
		return restore(e)
	}
	if s.native != nil {
		_ = os.Remove(filepath.Dir(s.path))
	}
	if s.frp != nil {
		for _, n := range []string{"config.toml", "cert.pem", "key.pem"} {
			p := filepath.Join(filepath.Dir(s.path), n)
			if e = os.Remove(p); e != nil && !os.IsNotExist(e) {
				return e
			}
		}
		if e = os.Remove(filepath.Dir(s.path)); e != nil {
			return e
		}
	}
	return nil
}
func (b *panelProduction) action(q panelRequest) error {
	s, e := panelSelect(q)
	if e != nil {
		return e
	}
	if _, e = panelOwnedUnit(s, q.Name); e != nil {
		return e
	}
	switch q.Action {
	case "start", "stop", "restart", "enable", "disable":
		return sys(q.Action, s.unit)
	case "guard-enable", "guard-disable":
		if s.xdi == nil || q.ConfirmName != q.Name {
			return errors.New("Confirm exact xDiRvs instance name for scoped guard change")
		}
		return xdiSetGuard(q.Name, q.Action == "guard-enable")
	case "delete":
		if q.ConfirmName != q.Name {
			return errors.New("Deletion confirmation mismatch")
		}
		return panelDelete(s, q.Name)
	default:
		return errors.New("Unsupported lifecycle operation")
	}
}
func (b *panelProduction) pair(q panelRequest) (string, error) {
	s, e := panelSelect(q)
	if e != nil {
		return "", e
	}
	if s.native != nil {
		return makePair(*s.native)
	}
	if s.frp != nil && s.frp.Role == "server" {
		return frpLink(*s.frp)
	}
	if s.xdi != nil {
		return xdiPair(*s.xdi)
	}
	return "", errors.New("Only a server exports its pairing link")
}
func (b *panelProduction) create(q panelRequest) (string, error) {
	if q.Role != "server" && q.Role != "client" {
		return "", errors.New("Choose server or client")
	}
	if !safeName.MatchString(q.Name) {
		return "", errors.New("Invalid name")
	}
	if q.Role == "client" && !q.VerifiedFingerprint {
		return "", errors.New("Verify pairing fingerprint independently before creating client")
	}
	// No creation can overwrite another configured service.
	if e := validateNewName(q.Name, xdiNameTaken); e != nil {
		return "", e
	}
	if q.Family == "frp" {
		var c FRPConfig
		var e error
		if q.Role == "client" {
			c, e = parseFRPLink(q.PairingLink)
			if e != nil {
				return "", e
			}
			c.Name = q.Name
			if q.TargetPort > 0 {
				c.Target = q.TargetPort
			}
			if !localBackend(c.targetHost()) && !q.AllowRemoteBackend {
				return "", errors.New("Explicit non-loopback backend approval required")
			}
		} else {
			c, e = newFRP(q.Name, q.Host, q.Protocol, q.Transport, q.ControlPort, q.PublishedPort, q.TargetPort)
		}
		if e != nil {
			return "", e
		}
		if c.Role != q.Role {
			return "", errors.New("Pairing role mismatch")
		}
		if e = panelFRPSettings(&c, q, true); e != nil {
			return "", e
		}
		if e = installFRP(c, false, true); e != nil {
			return "", errors.New(redactConnectionText(e.Error(), c.Token, c.KeyPEM))
		}
		if c.Role == "server" {
			return frpLink(c)
		}
		return "", nil
	}
	if q.Family == "xdi" {
		var c XDIConfig
		var e error
		if q.Role == "client" {
			c, e = parseXDIPair(q.PairingLink)
			if e != nil {
				return "", e
			}
			c.Name = q.Name
			// The upstream engine follows the server's target mapping exactly.
			if q.TargetPort > 0 && q.TargetPort != c.Target {
				return "", errors.New("xDiRvs backend port comes from the server pairing")
			}
			if q.TargetHost != "" && q.TargetHost != c.targetHost() {
				return "", errors.New("xDiRvs backend address comes from the server pairing")
			}
			if !localBackend(c.targetHost()) {
				if !q.AllowRemoteBackend {
					return "", errors.New("Explicit non-loopback backend approval required")
				}
				c.AllowRemoteBackend = true
			}
		} else {
			token, err := randomToken()
			if err != nil {
				return "", err
			}
			c = XDIConfig{Name: q.Name, Role: q.Role, Host: q.Host, Control: q.ControlPort, Published: q.PublishedPort, Target: q.TargetPort, Protocol: q.Protocol, Token: token, Preset: q.Preset, PublishHost: q.PublishHost, TargetHost: q.TargetHost}
			if !localBackend(c.targetHost()) && !q.AllowRemoteBackend {
				return "", errors.New("Explicit non-loopback backend approval required")
			}
		}
		if q.ICMPGuard != nil {
			c.ICMPGuard = *q.ICMPGuard
		}
		if e = c.validate(); e != nil {
			return "", e
		}
		if e = installXDI(c, false); e != nil {
			return "", errors.New(redactConnectionText(e.Error(), c.Token))
		}
		if c.Role == "server" {
			return xdiPair(c)
		}
		return "", nil
	}
	var c Config
	var e error
	if q.Role == "client" {
		c, e = parsePair(q.PairingLink)
		if e != nil {
			return "", e
		}
		if e = checkPairReuse(c, "", names(), func(n string) (Config, error) { return loadConfig(confPath(n)) }); e != nil {
			return "", e
		}
		c.Name = q.Name
		if q.TargetPort > 0 {
			if corePublishes(c) {
				return "", errors.New("Client publishing side: customize local published port, not backend")
			}
			c.TargetPort = q.TargetPort
		}
		if q.PublishedPort > 0 {
			if !corePublishes(c) {
				return "", errors.New("Client backend side: customize local backend port, not published port")
			}
			c.ServicePort = q.PublishedPort
		}
	} else {
		profile := q.Profile
		if profile == "" {
			profile = "balanced"
			if q.Protocol == "udp" {
				profile = "gaming"
			}
		}
		mode := q.Protocol
		if q.Family == "tun" {
			mode = "tun"
			profile = "stability"
		}
		pub, target := q.PublishedPort, q.TargetPort
		if mode == "tun" {
			pub, target = 1, 1
		}
		c, e = newServer(q.Name, q.Host, q.Direction, mode, profile, q.Transport, q.ControlPort, pub, target)
		if e != nil {
			return "", e
		}
		if mode == "tun" {
			if q.Protocol == "tcp" || q.Protocol == "udp" {
				if !validPort(q.PublishedPort) || !validPort(q.TargetPort) {
					return "", errors.New("Invalid forwarded ports")
				}
				prepareTunForward(&c, q.Protocol, q.PublishedPort, q.TargetPort)
			} else if q.Protocol == "none" {
				prepareTunForward(&c, "tcp", 1, 1)
				c.TUNForward = ""
				c.TUNRelayPort = 0
			} else {
				return "", errors.New("Choose TUN forward protocol")
			}
			if q.Overlay4 != "" {
				c.Overlay4 = q.Overlay4
			}
			if q.Peer4 != "" {
				c.Peer4 = q.Peer4
			}
			if q.TunRelayPort != 0 {
				c.TUNRelayPort = q.TunRelayPort
			}
			if q.TunMTU != 0 {
				c.TunnelMTU = q.TunMTU
			}
		}
	}
	if (q.Family == "tun") != (c.Mode == "tun") {
		return "", errors.New("Pairing belongs to a different family")
	}
	if q.Role == "server" {
		if e = panelWireSettings(&c, q); e != nil {
			return "", e
		}
	}
	if e = panelApplyNativeLocal(&c, q); e != nil {
		return "", e
	}
	if e = installNew(c); e != nil {
		return "", errors.New(redactConnectionText(e.Error(), c.Token, c.KeyPEM, c.NoisePrivate))
	}
	if c.Role == "server" {
		return makePair(c)
	}
	return "", nil
}
func (b *panelProduction) edit(q panelRequest) error {
	s, e := panelSelect(q)
	if e != nil {
		return e
	}
	if _, e = panelOwnedUnit(s, q.Name); e != nil {
		return e
	}
	if q.TargetPort != 0 && !validPort(q.TargetPort) {
		return errors.New("Invalid target port")
	}
	if s.native != nil {
		c := *s.native
		if q.Action != "" && q.Action != "local" {
			c, e = panelNativePairedEdit(c, q)
			if e != nil {
				return e
			}
			// Only the selected instance can reuse its own pairing.
			if e = checkPairReuse(c, q.Name, names(), func(n string) (Config, error) { return loadConfig(confPath(n)) }); e != nil {
				return e
			}
		} else {
			if q.TargetPort > 0 && q.TargetPort != c.TargetPort {
				if corePublishes(c) {
					return errors.New("Change backend on the backend host")
				}
				c.TargetPort = q.TargetPort
			}
			if q.PublishedPort > 0 && q.PublishedPort != c.ServicePort {
				if c.Role != "client" || !corePublishes(c) {
					return errors.New("Server-published port is a paired setting")
				}
				c.ServicePort = q.PublishedPort
			}
			if q.Profile != "" {
				c.Profile = q.Profile
			}
			if e = panelApplyNativeLocal(&c, q); e != nil {
				return e
			}
		}
		if e = installEdited(c); e != nil {
			return errors.New(redactConnectionText(e.Error(), c.Token, c.KeyPEM, c.NoisePrivate))
		}
		return nil
	}
	if s.frp != nil {
		c, e := panelFRPEdit(*s.frp, q)
		if e != nil {
			return e
		}
		if e = installFRP(c); e != nil {
			return errors.New(redactConnectionText(e.Error(), c.Token, c.KeyPEM))
		}
		return nil
	}
	return errors.New("xDiRvs has no general CLI edit workflow; manage the ICMP guard separately")
}
func (b *panelProduction) benchmark(q panelRequest) (BenchResult, error) {
	s, e := panelSelect(q)
	if e != nil {
		return BenchResult{}, e
	}
	if s.native == nil {
		return BenchResult{}, errors.New("Native benchmark unavailable for this independent engine")
	}
	var r BenchResult
	e = api(q.Name, "benchmark", &r)
	return r, e
}
func (b *panelProduction) checkPort(p int) (string, error) {
	if !validPort(p) {
		return "", errors.New("Port must be 1–65535")
	}
	r := localPortSnapshot(p)
	lines := portCheckLines(r, 100)
	var out []string
	for _, l := range lines {
		out = append(out, l.styled)
	}
	return strings.Join(out, "\n"), nil
}

// A sanitized edit form never includes credentials, private keys or pairing links.
func (b *panelProduction) config(q panelRequest) (map[string]any, error) {
	s, e := panelSelect(q)
	if e != nil {
		return nil, e
	}
	r := map[string]any{"name": q.Name, "family": q.Family}
	if c := s.native; c != nil {
		r["role"], r["direction"], r["protocol"], r["host"], r["targetPort"], r["publishedPort"], r["profile"] = c.Role, c.Direction, c.Mode, c.Host, c.TargetPort, c.ServicePort, c.Profile
		r["capacityMode"], r["maxStreams"], r["fairRateMbps"] = c.CapacityMode, c.MaxStreams, c.FairRateMbps
		if c.CapacityMode == "" {
			r["capacityMode"] = "auto"
		}
		r["connectTimeoutSec"], r["keepaliveSec"], r["healthIntervalSec"], r["healthTimeoutSec"] = c.ConnectTimeoutSec, c.KeepaliveSec, c.HealthIntervalSec, c.HealthTimeoutSec
		r["targetHost"], r["listenHost"], r["publishHost"] = c.TargetHost, c.ListenHost, c.PublishHost
		r["packetCarrier"], r["packetPeerIPv4"], r["noiseCipher"], r["privacyPadding"], r["resumeTCP"] = c.PacketCarrier, c.PacketPeerIPv4, c.NoiseCipher, c.PrivacyPadding, c.ResumeTCP
		r["noiseOverWeb"], r["tlsHybridOnly"], r["dtlsMutualAuth"] = c.NoiseOverWeb, c.TLSHybridOnly, c.DTLSMutualAuth
		r["overlay4"], r["peer4"], r["overlay6"], r["peer6"], r["tunForward"], r["tunRelayPort"], r["tunMTU"] = c.Overlay4, c.Peer4, c.Overlay6, c.Peer6, c.TUNForward, c.TUNRelayPort, effectiveTUNMTU(*c)
		r["endpoints"] = c.Endpoints
		r["controlPort"] = 0
		if len(c.Endpoints) > 0 {
			_, ps, _ := net.SplitHostPort(c.Endpoints[0].Address)
			port, _ := strconv.Atoi(ps)
			r["controlPort"] = port
		}
		if len(c.Endpoints) == 1 {
			r["transport"] = c.Endpoints[0].Transport
		} else {
			r["transport"] = "smart"
		}

	} else if c := s.frp; c != nil {
		r["role"], r["direction"], r["protocol"], r["host"], r["targetPort"], r["publishedPort"], r["transport"] = c.Role, "reverse", c.Protocol, c.Host, c.Target, c.Published, c.Carrier
		r["targetHost"], r["listenHost"], r["publishHost"] = c.targetHost(), c.bindHost(), c.publishedHost()
		r["connectTimeoutSec"], r["keepaliveSec"] = c.dialTimeout(), c.dialKeepalive()
		r["udpPacketSize"], r["controlPort"] = c.udpPacketSize(), c.Control

	} else if c := s.xdi; c != nil {
		r["role"], r["direction"], r["protocol"], r["host"], r["targetPort"], r["publishedPort"], r["transport"] = c.Role, "reverse", c.Protocol, c.Host, c.Target, c.Published, "ICMP xDiRvs"
		r["icmpGuard"], r["targetHost"] = c.ICMPGuard, c.targetHost()
	}
	return r, nil
}
func panelApplyNativeLocal(c *Config, q panelRequest) error {
	if q.Profile != "" {
		c.Profile = q.Profile
	}
	if q.CapacityMode != "" {
		c.CapacityMode = q.CapacityMode
	}
	if q.MaxStreams != nil {
		c.MaxStreams = *q.MaxStreams
	}
	if q.FairRateMbps != nil {
		c.FairRateMbps = *q.FairRateMbps
	}
	if q.ConnectTimeoutSec != nil {
		c.ConnectTimeoutSec = *q.ConnectTimeoutSec
	}
	if q.KeepaliveSec != nil {
		c.KeepaliveSec = *q.KeepaliveSec
	}
	if q.HealthIntervalSec != nil {
		c.HealthIntervalSec = *q.HealthIntervalSec
	}
	if q.HealthTimeoutSec != nil {
		c.HealthTimeoutSec = *q.HealthTimeoutSec
	}
	if q.TargetHost != "" && q.TargetHost != c.TargetHost {
		if !localBackend(q.TargetHost) && !q.AllowRemoteBackend {
			return errors.New("Non-loopback backend requires explicit approval")
		}
		if tunPublishedSide(*c) {
			return errors.New("Change backend on the backend host")
		}
		c.TargetHost = q.TargetHost
	}
	if q.ListenHost != "" {
		if c.Role != "server" {
			return errors.New("Control binding belongs to the server")
		}
		c.ListenHost = panelBindValue(q.ListenHost, c.Host, false)
	}
	if q.PublishHost != "" {
		if !corePublishes(*c) {
			return errors.New("Published binding belongs on the publishing host")
		}
		c.PublishHost = panelBindValue(q.PublishHost, c.Host, true)
	}
	if q.ResumeTCP != nil {
		c.ResumeTCP = q.ResumeTCP
	}
	return validateUIConfig(*c)
}
