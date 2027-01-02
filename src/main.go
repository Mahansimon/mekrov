package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

const configRoot = "/etc/mekrov"
const unitRoot = "/etc/systemd/system"
const installedExe = "/opt/mekrov/mekrov"
const serviceGroup = "mekrovd"

var reader = bufio.NewReader(os.Stdin)
var colors = map[string]string{"white": "232;239;247", "dim": "124;142;160", "blue": "101;201;246", "ice": "159;222;248", "gold": "236;191;112", "green": "87;221;157", "red": "242;125;124", "rule": "52;70;88"}

func color(s, k string, bold bool) string {
	if !term.IsTerminal(int(os.Stdout.Fd())) || os.Getenv("NO_COLOR") != "" {
		return s
	}
	b := "22"
	if bold {
		b = "1"
	}
	return "\033[" + b + ";38;2;" + colors[k] + "m" + s + "\033[0m"
}
func text(s, k string) {
	if !term.IsTerminal(int(os.Stdout.Fd())) || runeLen(s) <= columns() || strings.Contains(s, "\n") {
		fmt.Println(color(s, k, false))
		return
	}
	indent := ""
	for _, r := range s {
		if r != ' ' || len(indent) >= 6 {
			break
		}
		indent += " "
	}
	for _, line := range terminalWrap(s, max(1, columns()-len(indent))) {
		fmt.Println(color(indent+line, k, false))
	}
}
func columns() int {
	w, _, e := term.GetSize(int(os.Stdout.Fd()))
	if e != nil || w == 0 {
		return 48
	}
	if w < 24 {
		return 24
	}
	if w > 80 {
		return 80
	}
	return w
}
func rule()            { fmt.Println("  " + color(strings.Repeat("─", columns()-2), "rule", false)) }
func heading(s string) { fmt.Println(color("▰ ", "blue", true) + color(s, "white", true)); rule() }
func redraw() {
	if term.IsTerminal(int(os.Stdout.Fd())) && os.Getenv("TERM") != "dumb" {
		fmt.Print("\033[2J\033[H")
	}
}
func header(s, sub string) {
	fmt.Println()
	if runeLen("  ◈ MEKROV  /  "+s) > columns() {
		fmt.Println("  " + color("◈ MEKROV", "ice", true))
		text("  "+s, "white")
	} else {
		fmt.Println("  " + color("◈ MEKROV", "ice", true) + color("  /  "+s, "white", true))
	}
	if sub != "" {
		text("  "+sub, "dim")
	}
	rule()
}
func title(s, sub string) {
	redraw()
	header(s, sub)
}
func wrapText(s string, w int) []string { return terminalWrap(s, w) }
func opt(n int, ico, label, sub string) {
	prefix := fmt.Sprintf("  %02d  ", n)
	// Compact option rows: retain familiar icons and numeric actions.
	pad := strings.Repeat(" ", runeLen(prefix)+runeLen(ico)+1)
	rows := wrapText(label, max(1, columns()-runeLen(pad)))
	for i, line := range rows {
		if i == 0 {
			fmt.Println(color(prefix, "blue", true) + color(ico+" ", "ice", false) + color(line, "white", true))
		} else {
			text(pad+line, "white")
		}
	}
	if sub != "" {
		for _, line := range wrapText(sub, max(1, columns()-runeLen(pad))) {
			text(pad+line, "dim")
		}
	}
}
func prompt(s, def string) (string, error) {
	fmt.Print(color("  › ", "blue", true) + s)
	if def != "" {
		fmt.Print(color(" ["+def+"]", "dim", false))
	}
	fmt.Print(": ")
	v, e := reader.ReadString('\n')
	if e != nil && v == "" {
		return "", io.EOF
	}
	v = strings.TrimSpace(v)
	if v == "" {
		v = def
	}
	if v == "q" {
		return "", errors.New("cancelled")
	}
	return v, nil
}
func choose(s, def string, allowed ...string) (string, error) {
	numbered := false
	if len(allowed) > 1 && allowed[0] != "y" {
		if _, e := strconv.Atoi(allowed[0]); e != nil {
			numbered = true
		}
	}
	pdef := def
	if numbered {
		for i, a := range allowed {
			label, desc := a, ""
			if a == "reverse" {
				label, desc = "Reverse", "Server publishes; client is backend"
			} else if a == "direct" {
				label, desc = "Direct", "Client publishes; server is backend"
			} else if a == "tcp" || a == "udp" {
				label = strings.ToUpper(a)
			}
			opt(i+1, "◇", label, desc)
			if a == def {
				pdef = strconv.Itoa(i + 1)
			}
		}
	}
	for {
		v, e := prompt(s, pdef)
		if e != nil {
			return "", e
		}
		if numbered {
			if n, er := strconv.Atoi(v); er == nil && n > 0 && n <= len(allowed) {
				return allowed[n-1], nil
			}
		}
		for _, a := range allowed {
			if v == a || v == strings.TrimLeft(a, "0") {
				return a, nil
			}
		}
		text("  Choose a listed value.", "red")
	}
}
func portAsk(s string, d int) (int, error) {
	for {
		v, e := prompt(s, strconv.Itoa(d))
		if e != nil {
			return 0, e
		}
		n, err := strconv.Atoi(v)
		if err == nil && validPort(n) {
			return n, nil
		}
		text("  Port must be between 1 and 65535.", "red")
	}
}
func confirm(s string) bool { v, e := choose(s+" (y/n)", "n", "y", "n"); return e == nil && v == "y" }
func pause() {
	fmt.Print(color("\n  Press Enter to continue…", "dim", false))
	reader.ReadString('\n')
}
func runCmd(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	out, e := cmd.CombinedOutput()
	if e != nil {
		return string(out), fmt.Errorf("%s: %w: %s", args[0], e, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
func unit(name string) string       { return "mekrov@" + name + ".service" }
func confPath(name string) string   { return filepath.Join(configRoot, name, "config.json") }
func socketPath(name string) string { return filepath.Join("/run", "mekrov-"+name, "control.sock") }
func names() []string {
	dirs, _ := os.ReadDir(configRoot)
	var r []string
	for _, d := range dirs {
		if d.IsDir() && safeName.MatchString(d.Name()) {
			if _, e := os.Stat(confPath(d.Name())); e == nil {
				r = append(r, d.Name())
			}
		}
	}
	return r
}
func api(name, action string, out any) error {
	c, e := net.DialTimeout("unix", socketPath(name), time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	timeout := 20 * time.Second
	if action == "benchmark" {
		timeout = benchmarkAPITimeout
	}
	c.SetDeadline(time.Now().Add(timeout))
	if e = json.NewEncoder(c).Encode(map[string]string{"action": action}); e != nil {
		return e
	}
	return json.NewDecoder(c).Decode(out)
}
func status(name string) (Stats, error) { var s Stats; e := api(name, "status", &s); return s, e }
func unitText(c Config) string {
	name := c.Name
	caps := "CAP_NET_BIND_SERVICE"
	families := "AF_UNIX AF_INET AF_INET6 AF_NETLINK"
	if c.PacketCarrier == nativePacketLabMode {
		caps += " CAP_NET_RAW"
		families += " AF_PACKET"
	}
	private := "true"
	if c.Mode == "tun" {
		caps += " CAP_NET_ADMIN"
		private = "false"
	}
	return fmt.Sprintf(`[Unit]
Description=Mekrov tunnel %s
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5
[Service]
Type=simple
User=mekrovd
Group=mekrovd
ExecStart=%s daemon --config %s --socket %s
RuntimeDirectory=mekrov-%s
RuntimeDirectoryMode=0750
Restart=on-failure
RestartSec=2
TimeoutStopSec=15
LimitNOFILE=65536
UMask=0077
NoNewPrivileges=true
CapabilityBoundingSet=%s
AmbientCapabilities=%s
PrivateTmp=true
PrivateDevices=%s
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RestrictAddressFamilies=%s
[Install]
WantedBy=multi-user.target
`, name, installedExe, confPath(name), socketPath(name), name, caps, caps, private, families)
}
func sys(args ...string) error { _, e := runCmd(append([]string{"systemctl"}, args...)...); return e }
func installed() bool          { _, e := os.Stat("/run/systemd/system"); return e == nil }
func ensureRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("run with sudo/root to manage services")
	}
	if !installed() {
		return errors.New("running systemd is required for install/management; use daemon for foreground testing")
	}
	return nil
}
func setConfigPermissions(name string) error {
	out, e := runCmd("getent", "group", serviceGroup)
	if e != nil {
		return e
	}
	p := strings.Split(strings.TrimSpace(out), ":")
	if len(p) < 3 {
		return errors.New("service group missing")
	}
	gid, e := strconv.Atoi(p[2])
	if e != nil {
		return e
	}
	dir := filepath.Dir(confPath(name))
	for _, d := range []string{configRoot, dir} {
		if e = os.Chown(d, 0, gid); e != nil {
			return e
		}
		if e = os.Chmod(d, 0750); e != nil {
			return e
		}
	}
	if e = os.Chown(confPath(name), 0, gid); e != nil {
		return e
	}
	return os.Chmod(confPath(name), 0640)
}
func backupConfig(name string) (string, error) {
	p := confPath(name)
	b, e := os.ReadFile(p)
	if e != nil {
		return "", e
	}
	dir := "/var/lib/mekrov/backups"
	if e = os.MkdirAll(dir, 0700); e != nil {
		return "", e
	}
	f, e := os.CreateTemp(dir, name+"-*.json")
	if e != nil {
		return "", e
	}
	defer f.Close()
	f.Chmod(0600)
	_, e = f.Write(b)
	return f.Name(), e
}

const lastInstallError = "/var/lib/mekrov/last-install-error.txt"

func scrubInstallLog(c Config, s string) string {
	for _, secret := range []string{c.Token, c.KeyPEM, c.NoisePrivate} {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
	}
	return safeLog(s)
}

type localPort struct {
	port  int
	proto string
}

func requestedPorts(c Config) []localPort {
	var out []localPort
	if c.Role == "server" {
		for _, ep := range c.Endpoints {
			_, ps, _ := net.SplitHostPort(ep.Address)
			p, _ := strconv.Atoi(ps)
			proto := "tcp"
			if isUDPTransport(ep.Transport) {
				proto = "udp"
			}
			out = append(out, localPort{p, proto})
		}
	}
	if c.Mode != "tun" && (c.Role == "server" && c.Direction == "reverse" || c.Role == "client" && c.Direction == "direct") {
		out = append(out, localPort{c.ServicePort, c.Mode})
	}
	if c.Mode == "tun" && c.TUNForward != "" && tunPublishedSide(c) {
		out = append(out, localPort{c.ServicePort, c.TUNForward})
	}
	return out
}
func currentPID(n string) string {
	out, e := runCmd("systemctl", "show", unit(n), "--property=MainPID", "--value")
	if e != nil {
		return ""
	}
	p := strings.TrimSpace(out)
	if p == "0" {
		return ""
	}
	return p
}
func portPreflight(c Config, own string) error { return checkLocalPorts(requestedPorts(c), own) }
func checkLocalPorts(ports []localPort, own string) error {
	for _, p := range ports {
		arg := "-ltnp"
		if p.proto == "udp" {
			arg = "-lunp"
		}
		out, e := runCmd("ss", "-H", arg)
		if e != nil {
			continue
		} // actual bind failures still reported during startup.
		for _, row := range strings.Split(out, "\n") {
			v := strings.Fields(row)
			if len(v) < 4 {
				continue
			}
			i := 3
			if v[0] == "tcp" || v[0] == "udp" {
				i = 4
			}
			if len(v) <= i || !strings.HasSuffix(v[i], ":"+strconv.Itoa(p.port)) {
				continue
			}
			if own != "" && strings.Contains(row, "pid="+own+",") {
				continue
			}
			return fmt.Errorf("Port %d/%s is already occupied: %s", p.port, p.proto, safeLog(strings.TrimSpace(row)))
		}
	}
	return nil
}
func failureEvidence(c Config, reason error) string {
	state, _ := runCmd("systemctl", "show", unit(c.Name), "--property=ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,MainPID")
	logText, _ := runCmd("journalctl", "-u", unit(c.Name), "-n", "35", "--no-pager", "-o", "short-iso")
	msg := "Mekrov install failed: " + reason.Error() + "\n" + state + "\n" + logText
	return scrubInstallLog(c, msg)
}
func install(c Config, ephemeral ...bool) error {
	return installConfiguration(c, len(ephemeral) > 0 && ephemeral[0], false, false)
}
func installEdited(c Config) error { return installConfiguration(c, false, true, false) }
func installNew(c Config) error {
	if e := ensureRoot(); e != nil {
		return e
	}
	if e := os.MkdirAll(configRoot, 0750); e != nil {
		return e
	}
	lock, e := os.OpenFile(filepath.Join(configRoot, ".create.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("another tunnel creation is in progress; try again after it completes")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if e = installConfiguration(c, false, false, true); e != nil {
		return e
	}
	autoProfileAfterCreate(existingAutoReverseBackend(c), autoTCPBudgetProfile)
	autoUDPProfileAfterCreate(existingAutoUDPBackend(c), autoUDPBudgetProfile)
	return nil
}
func installConfiguration(c Config, ephemeral, preserveState, newOnly bool) error {
	if e := ensureRoot(); e != nil {
		return e
	}
	if e := validateUIConfig(c); e != nil {
		return e
	}
	if c.Mode == "tun" {
		if _, e := os.Stat("/dev/net/tun"); e != nil {
			return errors.New("Linux TUN device unavailable on this host; no config changed")
		}
	}
	if newOnly {
		if e := validateNewName(c.Name, coreNameTaken); e != nil {
			return e
		}
		if e := checkPairReuse(c, "", names(), func(n string) (Config, error) { return loadConfig(confPath(n)) }); e != nil {
			return e
		}
	}
	p := confPath(c.Name)
	exists := false
	old, e := os.ReadFile(p)
	if e == nil {
		exists = true
	} else if !os.IsNotExist(e) {
		return e
	}
	up := filepath.Join(unitRoot, unit(c.Name))
	var prevUnit []byte
	if b, er := os.ReadFile(up); er == nil {
		prevUnit = b
		if !exists {
			return errors.New("service unit already exists outside this manager")
		}
	}
	if e = portPreflight(c, currentPID(c.Name)); e != nil {
		return e
	}
	if newOnly && exists {
		return errors.New("tunnel name already exists; use a different name. Existing tunnel unchanged")
	}
	if exists && !confirm("Replace selected tunnel? Backup and brief restart") {
		return errors.New("cancelled")
	}
	wasActive, wasEnabled := false, false
	if exists {
		_, er := runCmd("systemctl", "is-active", unit(c.Name))
		wasActive = er == nil
		_, er = runCmd("systemctl", "is-enabled", unit(c.Name))
		wasEnabled = er == nil
		if _, e = backupConfig(c.Name); e != nil {
			return e
		}
	}
	rollback := func() string {
		var fails []string
		if er := sys("stop", unit(c.Name)); er != nil && exists {
			fails = append(fails, "stop: "+er.Error())
		}
		if exists {
			if er := os.WriteFile(p, old, 0600); er != nil {
				fails = append(fails, "config restore: "+er.Error())
			}
			if er := setConfigPermissions(c.Name); er != nil {
				fails = append(fails, "permissions: "+er.Error())
			}
		} else {
			sys("disable", unit(c.Name))
			os.Remove(p)
		}
		if prevUnit != nil {
			if er := os.WriteFile(up, prevUnit, 0644); er != nil {
				fails = append(fails, "unit restore: "+er.Error())
			}
		} else {
			os.Remove(up)
		}
		if er := sys("daemon-reload"); er != nil {
			fails = append(fails, "reload: "+er.Error())
		}
		if exists && wasEnabled {
			if er := sys("enable", unit(c.Name)); er != nil {
				fails = append(fails, "enable: "+er.Error())
			}
		} else if exists {
			sys("disable", unit(c.Name))
		}
		if wasActive {
			if er := sys("start", unit(c.Name)); er != nil {
				fails = append(fails, "start prior unit: "+er.Error())
			}
		}
		if len(fails) > 0 {
			return "Rollback incomplete: " + strings.Join(fails, "; ")
		}
		if exists {
			return "Previous selected tunnel restored."
		}
		return "Failed new instance removed; other services unchanged."
	}
	fail := func(err error) error {
		evidence := failureEvidence(c, err)
		result := rollback()
		os.MkdirAll(filepath.Dir(lastInstallError), 0700)
		os.WriteFile(lastInstallError, []byte(evidence+"\n"+result+"\n"), 0600)
		return errors.New(evidence + "\n" + result)
	}
	if exists && wasActive {
		if e = sys("stop", unit(c.Name)); e != nil {
			return e
		}
	}
	if e = writeConfig(p, c); e != nil {
		return fail(e)
	}
	if e = setConfigPermissions(c.Name); e != nil {
		return fail(e)
	}
	if e = os.WriteFile(up, []byte(unitText(c)), 0644); e != nil {
		return fail(e)
	}
	if e = sys("daemon-reload"); e != nil {
		return fail(e)
	}
	// Start first, verify actual daemon's management socket, only then enable.
	if e = sys("start", unit(c.Name)); e != nil {
		return fail(e)
	}
	deadline := time.Now().Add(12 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if _, er := status(c.Name); er == nil {
			ready = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !ready {
		return fail(errors.New("daemon never became ready; see precise service evidence below"))
	}
	if !ephemeral {
		if preserveState && exists && !wasEnabled {
			e = sys("disable", unit(c.Name))
		} else {
			e = sys("enable", unit(c.Name))
		}
		if e != nil {
			return fail(e)
		}
	}
	if preserveState && exists && !wasActive {
		if e = sys("stop", unit(c.Name)); e != nil {
			return fail(e)
		}
	}
	os.Remove(lastInstallError)
	return nil
}
func showLink(c Config) {
	p, e := makePair(c)
	if e != nil {
		text(e.Error(), "red")
		return
	}
	heading("PAIRING LINK")
	text("  Copy the full line to the client server.", "ice")
	text("  Treat the pairing link as a password.", "gold")
	showPairFingerprint(p)
	fmt.Println(p)
}
func qualityBar(r RouteState) string {
	width := min(24, columns()-4)
	if !r.Online || r.Sent == 0 {
		return color(strings.Repeat("━", width), "rule", false)
	}
	score := 100 / (1 + r.RTT/100 + r.Jitter/20 + r.Loss/5)
	n := int(math.Round(float64(width) * score / 100))
	if n < 0 {
		n = 0
	}
	if n > width {
		n = width
	}
	k := "green"
	if score < 65 {
		k = "gold"
	}
	return color(strings.Repeat("━", n), k, true) + color(strings.Repeat("━", width-n), "rule", false)
}
func spark(vals []float64) string {
	if len(vals) == 0 {
		return "No measurements yet"
	}
	top := 1.0
	for _, v := range vals {
		if v > top {
			top = v
		}
	}
	levels := []rune("▁▂▃▄▅▆▇█")
	var b strings.Builder
	for _, v := range vals {
		if v < 0 {
			b.WriteRune('×')
		} else {
			n := int(math.Round(v / top * 7))
			if n > 7 {
				n = 7
			}
			b.WriteRune(levels[n])
		}
	}
	return b.String()
}
func showStatus(s Stats, embedded ...bool) {
	if len(embedded) > 0 && embedded[0] {
		header("SMART TUNNELING", "Live measured state · "+s.Name)
	} else {
		title("SMART TUNNELING", "Live measured state · "+s.Name)
	}
	printPeerStatus(s)
	policy := "AUTO"
	if s.Forced != "" {
		policy = "MANUAL / fallback allowed"
	}
	fmt.Printf("  %s  │  %s  │  %d sessions\n", policy, s.Profile, s.Connections)
	heading("LIVE ROUTE TOPOLOGY")
	if s.Active != "" {
		fmt.Println(color("  [NODE] ", "ice", true) + color("━━━ ◆ ━━━", "blue", true) + color(" [PEER]", "ice", true))
		text("          "+transLabel(s.Active)+" · selected", "dim")
	}
	for _, r := range s.Routes {
		if r.Transport != s.Active && r.Online {
			text("      ╰┄┄┄○ "+transLabel(r.Transport)+" · reserve", "dim")
		}
	}
	heading("ROUTE QUALITY")
	for _, r := range s.Routes {
		col, state := "red", "WAITING"
		if r.Online {
			col, state = "blue", "READY"
			if r.Transport == s.Active {
				col, state = "green", "ACTIVE"
			}
		}
		fmt.Println(color("  ◆ ", col, true) + color(transLabel(r.Transport)+"  "+state, col, true))
		if r.Online && r.Sent > 0 {
			fmt.Printf("    Probe RTT %.1f ms · Jitter %.1f ms\n", r.RTT, r.Jitter)
			if r.TCPPathRTTMs != nil {
				fmt.Printf("    TCP path RTT %.1f ms\n", *r.TCPPathRTTMs)
			}
			fmt.Println("    " + qualityBar(r))
			fmt.Printf("    Probe loss %.1f%% (%d probes)\n", r.Loss, r.Sent)
		} else {
			text("    No current authenticated measurement.", "dim")
		}
		if r.Error != "" {
			text("    "+safeLog(r.Error), "gold")
		}
	}
	rule()
	fmt.Printf("  Up %.2f MiB · Down %.2f MiB\n", float64(s.Upload)/1048576, float64(s.Download)/1048576)
	fmt.Printf("  UDP drops %d · Failovers %d\n", s.Drops, s.Switches)
}
func setRoute(n, t string) (Stats, error) {
	var s Stats
	c, e := net.DialTimeout("unix", socketPath(n), time.Second)
	if e != nil {
		return s, e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if e = json.NewEncoder(c).Encode(map[string]string{"action": "route", "route": t}); e != nil {
		return s, e
	}
	e = json.NewDecoder(c).Decode(&s)
	return s, e
}
func smartMenu(n string) error {
	for {
		s, e := status(n)
		if e != nil {
			return e
		}
		showStatus(s)
		heading("CONTROL")
		opt(1, "◎", "Auto Policy", "Automatic selection / recovery")
		opt(2, "↔", "Manual Route", "Choose an authenticated route")
		opt(3, "↻", "Refresh Measurements", "Read live probes")
		opt(4, "▥", "Failover History", "Actual route changes")
		opt(0, "×", "Back", "")
		v, e := choose("Select", "0", "0", "1", "2", "3", "4")
		if e != nil {
			return e
		}
		switch v {
		case "0":
			return nil
		case "1":
			if _, e = setRoute(n, ""); e != nil {
				return e
			}
		case "2":
			var routes []RouteState
			for _, r := range s.Routes {
				if r.Online {
					routes = append(routes, r)
					opt(len(routes), "◇", transLabel(r.Transport), "")
				}
			}
			if len(routes) == 0 {
				text("No online route.", "gold")
				pause()
				continue
			}
			i, e := prompt("Route", "1")
			if e != nil {
				return e
			}
			j, er := strconv.Atoi(i)
			if er != nil || j < 1 || j > len(routes) {
				continue
			}
			if _, e = setRoute(n, routes[j-1].Transport); e != nil {
				return e
			}
		case "3":
			time.Sleep(2 * time.Second)
		case "4":
			if len(s.FailoverHistory) == 0 {
				text("  No recorded switches.", "dim")
			}
			for _, h := range s.FailoverHistory {
				text(h, "dim")
			}
			pause()
		}
	}
}
func showGaming(s Stats) {
	title("GAMING PROFILE", s.Name+" · measured recent probes")
	for _, r := range s.Routes {
		if r.Transport == s.Active {
			fmt.Printf("  %s  %s\n", color(fmt.Sprintf("%.1f ms", r.RTT), "ice", true), color(transLabel(r.Transport), "blue", true))
			fmt.Printf("  Jitter %.1f ms  │  Probe loss %.1f%%\n", r.Jitter, r.Loss)
			heading("LATENCY / RECENT PROBES")
			fmt.Println("  " + color(spark(r.History), "blue", true))
			text("  × = timed-out probe", "dim")
		}
	}
	if s.Active == "" {
		text("  No authenticated route yet.", "gold")
	}
	heading("ACTIVE PROFILE")
	fmt.Printf("  Policy: %s\n  Transport: %s\n  Sessions: %d\n", s.Profile, transLabel(s.Active), s.Connections)
	text("  Native datagrams are preferred for gaming UDP.", "dim")
}
func selectTunnel() (string, error) {
	title("SELECT TUNNEL", "Choose a configured instance · q cancels")
	ns := names()
	if len(ns) == 0 {
		return "", errors.New("no configured tunnels")
	}
	for i, n := range ns {
		desc := ""
		if c, err := loadConfig(confPath(n)); err == nil {
			desc = c.Role + " · " + c.Direction + " / " + strings.ToUpper(c.Mode)
			if c.Role == "client" {
				desc += " · " + c.Host
			}
		}
		opt(i+1, "◇", n, desc)
	}
	for {
		v, e := prompt("Select tunnel", "1")
		if e != nil {
			return "", e
		}
		n, er := strconv.Atoi(v)
		if er == nil && n > 0 && n <= len(ns) {
			return ns[n-1], nil
		}
	}
}
func transportSelect(mode string) (string, error) {
	heading("AUTO / POLICY")
	opt(1, "◎", "Smart Auto", "Measure, select & recover")
	heading("TRANSPORT")
	choices := []string{"smart", "tcp-tls", "wss", "h2", "quic", "quic-datagram", "dtls", "kcp-auto", "mekrov-tcp", "h3"}
	for i, t := range choices[1:] {
		d := ""
		if t == "mekrov-tcp" {
			d = "Noise NKpsk0 · TCP or optional Ethernet"
		}
		if t == "kcp-auto" {
			d = "Measured FEC / no-FEC lane switching"
		}
		if t == "quic-datagram" {
			d = "Gaming / native datagrams"
		}
		if t == "dtls" && mode != "udp" {
			d = "UDP services only"
		}
		opt(i+2, "◇", transLabel(t), d)
	}
	for {
		v, e := prompt("Select transport", "1")
		if e != nil {
			return "", e
		}
		n, er := strconv.Atoi(v)
		if er == nil && n >= 1 && n <= len(choices) {
			if choices[n-1] == "dtls" && mode != "udp" {
				text("  Choose UDP service mode for DTLS.", "red")
				continue
			}
			return choices[n-1], nil
		}
	}
}
func setupServer() error {
	title("CREATE SERVER", "Step 1/5 · Connection mode")
	dir, e := choose("Mode", "reverse", "reverse", "direct")
	if e != nil {
		return e
	}
	title("CREATE SERVER", "Step 2/5 · Service protocol")
	text("  "+strings.ToUpper(dir), "dim")
	mode, e := choose("Select service protocol", "tcp", "tcp", "udp")
	if e != nil {
		return e
	}
	title("CREATE SERVER", "Step 3/5 · Transport")
	text("  "+strings.ToUpper(dir)+" / "+strings.ToUpper(mode), "dim")
	t, e := transportSelect(mode)
	if e != nil {
		return e
	}
	title("CREATE SERVER", "Step 4/5 · Addresses and ports")
	text("  "+strings.ToUpper(dir)+" / "+strings.ToUpper(mode)+" · "+transLabel(t), "blue")
	host := autoHost()
	if host != "" {
		text("  Detected public interface: "+host, "green")
	} else {
		text("  Public IP could not be inferred automatically.", "gold")
	}
	host, e = promptHost("Public IP or domain of this server", host)
	if e != nil {
		return e
	}
	control, e := portAsk("Tunnel control port", 8443)
	if e != nil {
		return e
	}
	publishLabel, backendLabel := "Published port (server)", "Backend port (client)"
	if dir == "direct" {
		publishLabel, backendLabel = "Published port (client)", "Backend port (server)"
	}
	service, e := portAsk(publishLabel, 443)
	if e != nil {
		return e
	}
	target, e := portAsk(backendLabel, service)
	if e != nil {
		return e
	}
	profile := "balanced"
	if mode == "udp" {
		profile = "gaming"
	}
	name, e := chooseNewCoreName("mekrov", coreNameTaken, false)
	if e != nil {
		return e
	}
	c, e := newServer(name, host, dir, mode, profile, t, control, service, target)
	if e != nil {
		return e
	}
	title("CREATE SERVER", "Step 5/5 · Advanced settings")
	if e = configurePacketCarrier(&c); e != nil {
		return e
	}
	if e = configureAdvanced(&c); e != nil {
		return e
	}
	title("CREATE SERVER", "Review before installing")
	showConfigReview(c)
	text("  Secret keys and peer identity generated automatically.", "green")
	text("  Open only listed ports in the host/provider firewall.", "dim")
	if !confirm("Create tunnel") {
		return errors.New("cancelled")
	}
	if e = installNew(c); e != nil {
		return e
	}
	title("SERVER READY", "Waiting for your authenticated peer")
	showOverlay(c)
	showLink(c)
	text("  Waiting is normal until peer authenticates.", "dim")
	pause()
	return nil
}
func readSecret(label string) (string, error) {
	fmt.Print(color("  › ", "blue", true) + label + " (hidden): ")
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		return string(b), e
	}
	s, e := reader.ReadString('\n')
	if e != nil && s == "" {
		return "", e
	}
	return s, nil
}
func setupClient(expectedMode ...string) error {
	title("CREATE CLIENT", "Step 1/2 · Paste the server pairing link")
	v, e := readPairLink("Pairing link")
	if e != nil {
		return e
	}
	c, e := parsePair(v)
	if e != nil {
		return e
	}
	if len(expectedMode) > 0 && c.Mode != expectedMode[0] {
		return errors.New("link is not for a private TUN network")
	}
	if e = checkPairReuse(c, "", names(), func(n string) (Config, error) { return loadConfig(confPath(n)) }); e != nil {
		return e
	}
	title("CREATE CLIENT", "Step 2/2 · Review imported settings")
	c.Name, e = chooseNewCoreName(c.Name, coreNameTaken, true)
	if e != nil {
		return e
	}
	showConfigReview(c)
	text("  Secret and certificate imported. Verify the fingerprint through a separate trusted channel.", "green")
	showPairFingerprint(v)
	ok, e := promptBool("Customize local settings", false)
	if e != nil {
		return e
	}
	if ok {
		title("CLIENT ADVANCED", "Enter keeps each displayed value · q cancels")
		if e = editLocalSettings(&c); e != nil {
			return e
		}
		if e = validateUIConfig(c); e != nil {
			return e
		}
		title("CREATE CLIENT", "Review updated local settings")
		showConfigReview(c)
	}
	if existingAutoReverseBackend(c) {
		text("  Host TCP profile: AUTO when measured RAM permits (runtime, reversible in Update).", "dim")
	}
	if existingAutoUDPBackend(c) {
		text("  Host UDP profile: AUTO check near-limit usage and RAM (runtime, reversible in Update).", "dim")
	}
	if !confirm("Create paired client") {
		return errors.New("cancelled")
	}
	if e = installNew(c); e != nil {
		return e
	}
	for i := 0; i < 8; i++ {
		s, e := status(c.Name)
		if e == nil && s.Active != "" {
			break
		}
		time.Sleep(time.Second)
	}
	title("CLIENT READY", c.Name)
	showConnectionState(c.Name, false)
	showOverlay(c)
	pause()
	return nil
}
func manage() error {
	n, e := selectTunnel()
	if e != nil {
		return e
	}
	return manageSelected(n, "")
}

// The TUN submenu reuses the native status, journal, and lifecycle actions
// without presenting other types of tunnel for selection.
func manageSelected(n, requiredMode string) error {
	if !safeName.MatchString(n) {
		return errors.New("invalid tunnel name")
	}
	for {
		c, configErr := loadConfig(confPath(n))
		if requiredMode != "" && (configErr != nil || c.Name != n || c.Mode != requiredMode) {
			return errors.New("selected instance is no longer a configured TUN tunnel")
		}
		if requiredMode == "tun" {
			title("MANAGE TUN", n)
		} else {
			title("MANAGE", n)
		}
		showConnectionState(n, false)
		if configErr == nil {
			showOverlay(c)
		}
		heading("ACTIONS")
		opt(1, "▶", "Start", "")
		opt(2, "■", "Stop", "")
		opt(3, "↻", "Restart", "")
		opt(4, "◇", "Show Pairing Link", "")
		opt(5, "▥", "Connection Status & Logs", "Peer state and live journal")
		opt(6, "⊕", "Doctor", "")
		opt(7, "×", "Delete Selected", "")
		opt(8, "◇", "Edit Configuration", "Local and paired settings")
		opt(9, "↗", "Enable at Boot", "Start automatically after reboot")
		opt(10, "↘", "Disable at Boot", "Do not stop the running service")
		opt(0, "×", "Back", "")
		v, e := choose("Select", "0", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10")
		if e != nil {
			return e
		}
		if requiredMode == "tun" && v != "0" {
			// Recheck after the prompt: do not act on an instance that changed
			// type or disappeared while the submenu was open.
			if _, er := selectedTUNConfig(n); er != nil {
				return er
			}
		}
		switch v {
		case "0":
			return nil
		case "1":
			e = sys("start", unit(n))
		case "2", "3":
			if confirm("Existing sessions may disconnect. Continue") {
				e = sys(map[string]string{"2": "stop", "3": "restart"}[v], unit(n))
			}
		case "4":
			title("PAIRING LINK", n)
			c, er := loadConfig(confPath(n))
			if er != nil {
				return er
			}
			if c.Role == "server" {
				showLink(c)
			} else {
				text("  Pairing link is exported by the server.", "gold")
			}
			pause()
		case "5":
			e = connectionLogs(n, false)
		case "6":
			doctor(n)
			pause()
		case "7":
			if requiredMode == "tun" || (configErr == nil && c.Mode == "tun") {
				var deleted bool
				deleted, e = confirmDeleteTUN(n, deleteSelectedTUN)
				if e == nil && deleted {
					text("  Selected TUN deleted. Backup retained; other tunnels unchanged.", "green")
					pause()
					return nil
				}
				break
			}
			if confirm("Delete this tunnel only (backup retained)") {
				if _, er := backupConfig(n); er != nil {
					return er
				}
				sys("disable", "--now", unit(n))
				os.Remove(filepath.Join(unitRoot, unit(n)))
				sys("daemon-reload")
				os.Remove(confPath(n))
				return nil
			}
		case "8":
			e = editCoreTunnel(n)
		case "9":
			e = sys("enable", unit(n))
			if e == nil {
				text("  Enabled at boot. Current service state unchanged.", "green")
				pause()
			}
		case "10":
			e = sys("disable", unit(n))
			if e == nil {
				text("  Disabled at boot. Current service state unchanged.", "green")
				pause()
			}
		}
		if e != nil {
			text(e.Error(), "red")
			pause()
		}
	}
}
func safeLog(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r >= 32 && r != 127 && !(r >= 128 && r <= 159) {
			return r
		}
		return '?'
	}, s)
}
func processEvidence(n string) {
	out, e := runCmd("systemctl", "show", unit(n), "--property=MainPID,ActiveState,Result,LimitNOFILE,MemoryCurrent")
	if e != nil {
		return
	}
	heading("LOCAL RESOURCES")
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" {
			text("  "+line, "dim")
		}
	}
	var pid string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "MainPID=") {
			pid = strings.TrimPrefix(line, "MainPID=")
		}
	}
	if pid != "" && pid != "0" {
		fds, e := os.ReadDir(filepath.Join("/proc", pid, "fd"))
		if e == nil {
			fmt.Printf("  Open file descriptors: %d\n", len(fds))
		}
	}
}
func doctor(n string, interactive ...bool) {
	title("DOCTOR", n)
	c, err := loadConfig(confPath(n))
	if err != nil {
		text("  ! "+err.Error(), "red")
		return
	}
	text("  ✓ Configuration valid", "green")
	processEvidence(n)
	s, err := status(n)
	if err != nil {
		text("  ! Service not responding: "+err.Error(), "red")
	} else {
		showStatus(s, true)
	}
	if c.Role == "client" {
		for _, ep := range c.Endpoints {
			if isUDPTransport(ep.Transport) {
				text("  "+transLabel(ep.Transport)+": see authenticated route probe", "dim")
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			st := time.Now()
			conn, er := (&net.Dialer{}).DialContext(ctx, "tcp", ep.Address)
			cancel()
			if er != nil {
				text("  ! TCP path "+ep.Address+": "+er.Error(), "red")
			} else {
				conn.Close()
				fmt.Printf("  ✓ TCP reachability %s · %.1f ms\n", ep.Address, float64(time.Since(st))/float64(time.Millisecond))
			}
		}
	}
	if (c.Role == "client" && c.Direction == "reverse" || c.Role == "server" && c.Direction == "direct") && c.Mode == "tcp" {
		a := addrFor(c.TargetHost, c.TargetPort)
		p, er := net.DialTimeout("tcp", a, 2*time.Second)
		if er != nil {
			text("  ! Local target "+a+" unavailable", "red")
		} else {
			p.Close()
			text("  ✓ Local target "+a+" reachable", "green")
		}
	}
	fmt.Print(safeLog(func() string { o, _ := runCmd("journalctl", "-u", unit(n), "-n", "12", "--no-pager"); return o }()))
	text("  No global firewall or kernel settings changed.", "dim")
	if len(interactive) == 0 && s.Active == "" && confirm("Restart only this managed service") {
		sys("restart", unit(n))
	}
}
func menu() {
	for {
		redraw()
		ns, fs, xs := names(), frpNames(), xdiNames()
		drawHome(len(ns), len(fs), len(xs), homeSnapshot(ns, fs, xs))
		v, e := choose("Select [0–16]", "0", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16")
		if e != nil || v == "0" {
			return
		}
		switch v {
		case "1":
			e = setupServer()
		case "2":
			e = setupClient()
		case "3":
			e = manage()
		case "4":
			var n string
			n, e = selectTunnel()
			if e == nil {
				e = smartMenu(n)
			}
		case "5":
			var n string
			n, e = selectTunnel()
			if e == nil {
				c, er := loadConfig(confPath(n))
				if er != nil {
					e = er
				} else {
					if s, er := status(n); er == nil {
						showGaming(s)
					} else {
						title("GAMING PROFILE", n)
					}
					text("  Gaming prioritizes native UDP datagrams; choose UDP/QUIC at creation.", "dim")
					if confirm("Apply latency-first profile") {
						c.Profile = "gaming"
						c.PrivacyPadding = false
						e = install(c)
					}
				}
			}
		case "6":
			var n string
			n, e = selectTunnel()
			if e == nil {
				title("BENCHMARK", n)
				text("  Measuring peer throughput (up to 50s)…", "dim")
				var b BenchResult
				e = api(n, "benchmark", &b)
				if e == nil {
					title("BENCHMARK", n)
					showMeasuredBenchmark(b)
					pause()
				}
			}
		case "7":
			e = privateMenu()
		case "8":
			e = frpMenu()
		case "9":
			var n string
			n, e = selectTunnel()
			if e == nil {
				doctor(n)
				pause()
			}
		case "10":
			e = analyticsMenu()
		case "11":
			e = backupMenu()
		case "12":
			e = updateMenu()
		case "13":
			e = connectionTestMenu()
		case "14":
			e = backpackAdapterMenu()
		case "15":
			e = checkPortMenu()
		case "16":
			e = webPanelMenu()
		}
		if e != nil {
			text("  "+e.Error(), "red")
			pause()
		}
	}
}
func privateMenu() error { return privateMenuWithManage(manageTUN) }

func privateMenuWithManage(openManage func() error) error {
	title("PRIVATE NETWORK", "TUN + port forwarding · one-link pairing")
	opt(1, "↗", "Create TUN Server", "Private IPv4/IPv6 with port forwarding")
	opt(2, "↙", "Create TUN Client", "Paste server pairing link")
	opt(3, "◇", "Manage TUN", "Status, logs, lifecycle and delete selected")
	opt(0, "×", "Back", "")
	v, e := choose("Select", "0", "0", "1", "2", "3")
	if e != nil || v == "0" {
		return e
	}
	// A tunnel must remain manageable even after /dev/net/tun disappears.
	if v == "3" {
		return openManage()
	}
	if _, e = os.Stat("/dev/net/tun"); e != nil {
		return errors.New("Linux /dev/net/tun is unavailable; no changes made")
	}
	if v == "2" {
		return setupClient("tun")
	}
	title("CREATE TUN SERVER", "Step 1/4 · Connection")
	dir, e := choose("Mode", "reverse", "reverse", "direct")
	if e != nil {
		return e
	}
	protocol, e := choose("Forward protocol", "tcp", "tcp", "udp", "none")
	if e != nil {
		return e
	}
	title("CREATE TUN SERVER", "Step 2/4 · Transport")
	t, e := transportSelect("tun")
	if e != nil {
		return e
	}
	title("CREATE TUN SERVER", "Step 3/4 · Addresses and ports")
	host := autoHost()
	if host != "" {
		text("  Detected IP: "+host, "green")
	}
	host, e = promptHost("Public IP or domain", host)
	if e != nil {
		return e
	}
	control, e := portAsk("Control port", 8443)
	if e != nil {
		return e
	}
	// A pure private overlay needs no public service port.
	pub, target := 1, 1
	if protocol != "none" {
		pub, e = portAsk("Published / forwarding port", 443)
		if e != nil {
			return e
		}
		target, e = portAsk("Backend inbound port", pub)
		if e != nil {
			return e
		}
	}
	n, e := chooseNewCoreName("private-net", coreNameTaken, false)
	if e != nil {
		return e
	}
	c, e := newServer(n, host, dir, "tun", "stability", t, control, 1, 1)
	if e != nil {
		return e
	}
	if protocol == "none" {
		prepareTunForward(&c, "tcp", pub, target)
		c.TUNForward, c.TUNRelayPort = "", 0
	} else {
		prepareTunForward(&c, protocol, pub, target)
	}
	title("CREATE TUN SERVER", "Step 4/4 · Advanced settings")
	if e = configureAdvanced(&c); e != nil {
		return e
	}
	if e = validateUIConfig(c); e != nil {
		return e
	}
	title("CREATE TUN SERVER", "Review before installing")
	showConfigReview(c)
	text("  No global forwarding or default route changes.", "dim")
	if !confirm("Install TUN tunnel") {
		return nil
	}
	if e = installNew(c); e != nil {
		return e
	}
	title("TUN SERVER READY", "Private address pair · one-link setup")
	showOverlay(c)
	showLink(c)
	pause()
	return nil
}
func frpMenu() error { return frpAdapterMenu() }
func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--version", "version":
			fmt.Println("Mekrov " + version)
			return
		case "--commit-bundle":
			if len(os.Args) != 3 {
				log.Fatal("usage: mekrov --commit-bundle STAGE")
			}
			if e := commitBundleCLI(os.Args[2]); e != nil {
				log.Fatal(e)
			}
			return
		case "--recheck-saved-budget":
			if len(os.Args) != 2 {
				log.Fatal("unexpected arguments")
			}
			if e := recheckSavedBudgetProfiles(); e != nil {
				log.Fatal(e)
			}
			return
		case "--auto-tcp-budget":
			if len(os.Args) != 2 {
				log.Fatal("unexpected arguments")
			}
			if e := autoTCPBudgetProfile(); e != nil {
				log.Fatal(e)
			}
			return
		case "--auto-udp-budget":
			if len(os.Args) != 2 {
				log.Fatal("unexpected arguments")
			}
			if e := autoUDPBudgetProfile(); e != nil {
				log.Fatal(e)
			}
			return
		case "web-panel-maintain":
			if e := webPanelMaintenance(os.Args[2:]); e != nil {
				log.Fatal(e)
			}
			return
		case "web-panel-serve":
			if len(os.Args) != 2 {
				log.Fatal("unexpected arguments")
			}
			if e := runWebPanel(); e != nil {
				log.Fatal(e)
			}
			return
		case "web-panel-demo":
			if len(os.Args) != 2 {
				log.Fatal("unexpected arguments")
			}
			if e := runWebPanelDemo(); e != nil {
				log.Fatal(e)
			}
			return
		case "analytics-collect":
			if e := collectAnalytics(); e != nil {
				log.Fatal(e)
			}
			return
		case "daemon":
			f := flag.NewFlagSet("daemon", flag.ExitOnError)
			p := f.String("config", "", "")
			sp := f.String("socket", "", "")
			f.Parse(os.Args[2:])
			if *p == "" {
				log.Fatal("config required")
			}
			c, e := loadConfig(*p)
			if e != nil {
				log.Fatal(e)
			}
			en, e := NewEngine(c)
			if e != nil {
				log.Fatal(e)
			}
			if e = en.Start(); e != nil {
				log.Fatal(e)
			}
			if *sp != "" {
				if e = en.LocalAPI(*sp); e != nil {
					en.Close()
					log.Fatal(e)
				}
			}
			log.Printf("Mekrov %s %s/%s started", version, c.Role, c.Direction)
			ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
			defer cancel()
			var listenerErr error
			select {
			case <-ctx.Done():
			case listenerErr = <-en.listenerErr:
				log.Printf("Unrecoverable listener failure; stopping for supervised restart: %v", listenerErr)
			}
			en.Close()
			en.Wait()
			if listenerErr != nil {
				log.Fatal(listenerErr)
			}
			return
		case "test-server":
			if e := runRealTestServer(); e != nil {
				log.Fatal(e)
			}
			return
		case "test-client":
			if e := runRealTestClient(); e != nil {
				log.Fatal(e)
			}
			return
		case "pair":
			if len(os.Args) != 3 || !safeName.MatchString(os.Args[2]) {
				log.Fatal("usage: mekrov pair NAME")
			}
			c, e := loadConfig(confPath(os.Args[2]))
			if e != nil {
				log.Fatal(e)
			}
			showLink(c)
			return
		case "--diagnose", "doctor":
			if b, e := os.ReadFile(lastInstallError); e == nil {
				fmt.Println(safeLog(string(b)))
			}
			for _, n := range names() {
				doctor(n, false)
			}
			return
		}
		log.Fatal("Usage: mekrov [--version | daemon --config FILE | pair NAME | --diagnose]")
	}
	// Terminal is native; no alternate buffer or forced background.
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Println("Run mekrov in an interactive terminal.")
		return
	}

	menu()
}
