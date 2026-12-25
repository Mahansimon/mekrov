package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const frpRoot = "/etc/mekrov-frp"
const frpVersion = "0.72.1"

type FRPConfig struct {
	Name        string `json:"name"`
	Role        string `json:"role"`
	Host        string `json:"host"`
	Control     int    `json:"control"`
	Published   int    `json:"published"`
	Target      int    `json:"target"`
	Protocol    string `json:"protocol"`
	Carrier     string `json:"carrier"`
	Token       string `json:"token"`
	CertPEM     string `json:"certPEM"`
	KeyPEM      string `json:"keyPEM,omitempty"`
	PublishHost string `json:"publishHost,omitempty"`
}

func (f FRPConfig) validate() error {
	if !safeName.MatchString(f.Name) || !validHost(f.Host) || !validPort(f.Control) || !validPort(f.Published) || !validPort(f.Target) {
		return errors.New("invalid FRP pairing")
	}
	if f.Role != "server" && f.Role != "client" {
		return errors.New("invalid FRP role")
	}
	if f.Protocol != "tcp" && f.Protocol != "udp" {
		return errors.New("invalid FRP proxy protocol")
	}
	if f.Carrier != "quic" {
		return errors.New("FRP adapter currently enables the verified QUIC carrier only")
	}
	if f.Control == f.Published {
		return errors.New("FRP control and published ports must differ")
	}
	t, e := base64.RawURLEncoding.DecodeString(f.Token)
	if e != nil || len(t) != 32 {
		return errors.New("invalid token")
	}
	if len(f.CertPEM) > 16000 || !strings.Contains(f.CertPEM, "BEGIN CERTIFICATE") {
		return errors.New("invalid public certificate")
	}
	if f.Role == "server" && f.KeyPEM == "" {
		return errors.New("missing server key")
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
	if e := f.validate(); e != nil {
		return "", e
	}
	f.Role = "client"
	f.KeyPEM = ""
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
		out := fmt.Sprintf("bindAddr = %s\nbindPort = %d\nproxyBindAddr = %s\n", q(listen), f.Control, q(publish))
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
	return fmt.Sprintf("serverAddr = %s\nserverPort = %d\nloginFailExit = false\nauth.method = \"token\"\nauth.token = %s\ntransport.protocol = %s\ntransport.tls.enable = true\ntransport.tls.trustedCaFile = %s\ntransport.tls.serverName = %s\n[[proxies]]\nname = \"mekrov-service\"\ntype = %s\nlocalIP = \"127.0.0.1\"\nlocalPort = %d\nremotePort = %d\n", q(f.Host), f.Control, q(f.Token), q(f.Carrier), q(filepath.Join(dir, "cert.pem")), q(f.Host), q(f.Protocol), f.Target, f.Published)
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
		if e = os.WriteFile(p, b, 0600); e != nil {
			return e
		}
		if e = os.Chmod(p, 0600); e != nil {
			return e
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
func installFRP(f FRPConfig, ephemeral ...bool) error {
	if e := ensureRoot(); e != nil {
		return e
	}
	binary := frpBinary(f.Role)
	if _, e := os.Stat(binary); e != nil {
		return errors.New("verified FRP component is not installed")
	}
	dir := filepath.Join(frpRoot, f.Name)
	unitPath := filepath.Join(unitRoot, frpUnit(f.Name))
	if f.Role == "server" {
		if e := checkLocalPorts([]localPort{{f.Control, "tcp"}, {f.Control, "udp"}, {f.Published, f.Protocol}}, ""); e != nil {
			return e
		}
	}
	if _, e := os.Stat(dir); e == nil {
		return errors.New("FRP tunnel name already exists; choose a different name or delete selected instance")
	}
	if _, e := os.Stat(unitPath); e == nil {
		return errors.New("service unit name already exists")
	}
	listen := "0.0.0.0"
	if strings.Contains(f.Host, ":") {
		listen = "::"
	}
	if e := writeFRPFiles(f, dir, listen); e != nil {
		return e
	}
	cleanup := func() {
		sys("disable", "--now", frpUnit(f.Name))
		os.Remove(unitPath)
		sys("daemon-reload")
		os.RemoveAll(dir)
	}
	if o, e := runCmd(binary, "verify", "-c", filepath.Join(dir, "config.toml")); e != nil {
		os.RemoveAll(dir)
		return fmt.Errorf("FRP config validation failed: %s", o)
	}
	out, e := runCmd("getent", "group", serviceGroup)
	if e != nil {
		os.RemoveAll(dir)
		return e
	}
	parts := strings.Split(strings.TrimSpace(out), ":")
	if len(parts) < 3 {
		os.RemoveAll(dir)
		return errors.New("service group missing")
	}
	gid, e := strconv.Atoi(parts[2])
	if e != nil {
		os.RemoveAll(dir)
		return e
	}
	os.Chown(frpRoot, 0, gid)
	os.Chmod(frpRoot, 0750)
	os.Chown(dir, 0, gid)
	os.Chmod(dir, 0750)
	files, _ := os.ReadDir(dir)
	for _, a := range files {
		p := filepath.Join(dir, a.Name())
		os.Chown(p, 0, gid)
		os.Chmod(p, 0640)
	}
	u := fmt.Sprintf("[Unit]\nDescription=Mekrov FRP adapter %s\nAfter=network-online.target\nWants=network-online.target\n[Service]\nUser=mekrovd\nGroup=mekrovd\nExecStart=%s -c %s\nRestart=on-failure\nRestartSec=3\nLimitNOFILE=65536\nNoNewPrivileges=true\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nProtectKernelTunables=true\nProtectControlGroups=true\n[Install]\nWantedBy=multi-user.target\n", f.Name, binary, filepath.Join(dir, "config.toml"))
	if e = os.WriteFile(unitPath, []byte(u), 0644); e != nil {
		cleanup()
		return e
	}
	if e = sys("daemon-reload"); e != nil {
		cleanup()
		return e
	}
	if e = sys("start", frpUnit(f.Name)); e == nil {
		time.Sleep(time.Second)
		_, e = runCmd("systemctl", "is-active", frpUnit(f.Name))
	}
	if e != nil {
		logs, _ := runCmd("journalctl", "-u", frpUnit(f.Name), "-n", "35", "--no-pager")
		evidence := safeLog(strings.ReplaceAll(logs, f.Token, "[REDACTED]"))
		cleanup()
		return fmt.Errorf("FRP startup failed: %w\n%s", e, evidence)
	}
	if len(ephemeral) == 0 || !ephemeral[0] {
		if e = sys("enable", frpUnit(f.Name)); e != nil {
			cleanup()
			return e
		}
	}
	return nil
}
func frpAdapterMenu() error {
	title("FRP PORT FORWARDING", "Official FRP "+frpVersion+" · TCP/UDP service mapping")
	opt(1, "↗", "Create FRP Server", "Generate one-link pairing")
	opt(2, "↙", "Create FRP Client", "Paste pairing link")
	opt(3, "◇", "Manage FRP", "Start, stop, logs, delete")
	opt(0, "×", "Back", "")
	v, e := choose("Select", "0", "0", "1", "2", "3")
	if e != nil || v == "0" {
		return e
	}
	switch v {
	case "1":
		title("CREATE FRP SERVER", "Step 1/2 · Forward protocol")
		protocol, e := choose("Forward protocol", "tcp", "tcp", "udp")
		if e != nil {
			return e
		}
		title("CREATE FRP SERVER", "Step 2/2 · Ports and review")
		name, e := prompt("Tunnel name", "frp-edge")
		if e != nil {
			return e
		}
		host := autoHost()
		if host == "" {
			host, e = prompt("Public IP or domain", "")
			if e != nil {
				return e
			}
		} else {
			text("  Detected IP: "+host, "green")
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

		carrier := "quic"
		text("  FRP QUIC carrier (verified).", "blue")
		f, e := newFRP(name, host, protocol, carrier, control, pub, target)
		if e != nil {
			return e
		}
		heading("REVIEW")
		fmt.Printf("  FRP QUIC control %d/UDP\n  Forward %d/%s → backend %d\n", control, pub, protocol, target)
		text("  Shared token and TLS trust generated automatically.", "green")
		if !confirm("Create FRP server") {
			return nil
		}
		if e = installFRP(f); e != nil {
			return e
		}
		p, e := frpLink(f)
		if e != nil {
			return e
		}
		text("  Copy the private pairing link to the client:", "blue")
		fmt.Println(p)
		pause()
	case "2":
		title("CREATE FRP CLIENT", "One-link port forwarding")
		// Pairing link is private; prompt is hidden on interactive terminals.
		p, e := readSecret("Paste FRP pairing link")
		if e != nil {
			return e
		}
		f, e := parseFRPLink(p)
		if e != nil {
			return e
		}
		fmt.Printf("  FRP %s %s:%d\n  Forward %d/%s → local %d\n", f.Carrier, f.Host, f.Control, f.Published, f.Protocol, f.Target)
		if !confirm("Create FRP client") {
			return nil
		}
		if e = installFRP(f); e != nil {
			return e
		}
		pause()
	case "3":
		ns := frpNames()
		if len(ns) == 0 {
			return errors.New("no FRP instances")
		}
		for i, n := range ns {
			opt(i+1, "◇", n, "")
		}
		v, e := prompt("Select FRP tunnel", "1")
		if e != nil {
			return e
		}
		i, e := strconv.Atoi(v)
		if e != nil || i < 1 || i > len(ns) {
			return errors.New("invalid selection")
		}
		n := ns[i-1]
		opt(1, "▶", "Start", "")
		opt(2, "■", "Stop", "")
		opt(3, "↻", "Restart", "")
		opt(4, "▥", "Logs", "")
		opt(5, "◇", "Pairing Link", "")
		opt(6, "×", "Delete Selected", "")
		opt(0, "×", "Back", "")
		a, e := choose("Select", "0", "0", "1", "2", "3", "4", "5", "6")
		if e != nil {
			return e
		}
		switch a {
		case "1":
			return sys("start", frpUnit(n))
		case "2", "3":
			if confirm("Change only this FRP service") {
				return sys(map[string]string{"2": "stop", "3": "restart"}[a], frpUnit(n))
			}
		case "4":
			o, e := runCmd("journalctl", "-u", frpUnit(n), "-n", "60", "--no-pager")
			fmt.Print(safeLog(o))
			pause()
			return e
		case "5":
			f, e := loadFRP(n)
			if e != nil {
				return e
			}
			if f.Role != "server" {
				return errors.New("only server exports pairing link")
			}
			p, e := frpLink(f)
			if e != nil {
				return e
			}
			fmt.Println(p)
			pause()
		case "6":
			if confirm("Delete this FRP instance only") {
				dir := filepath.Join(frpRoot, n)
				backup := "/var/lib/mekrov/backups"
				os.MkdirAll(backup, 0700)
				b, e := os.ReadFile(filepath.Join(dir, "config.json"))
				if e != nil {
					return e
				}
				file, e := os.CreateTemp(backup, "frp-"+n+"-*.json")
				if e != nil {
					return e
				}
				file.Chmod(0600)
				file.Write(b)
				file.Close()
				if e = sys("disable", "--now", frpUnit(n)); e != nil {
					return e
				}
				os.Remove(filepath.Join(unitRoot, frpUnit(n)))
				sys("daemon-reload")
				os.RemoveAll(dir)
			}
		}
	}
	return nil
}
