package main

// Only the explicit loopback demo uses this deterministic in-memory fixture.
// It never calls systemctl, touches live configuration or reads the host.
import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

type panelDemo struct {
	mu      sync.Mutex
	tunnels []panelTunnel
	started time.Time
	guards  map[string]bool
}

func newDemoPanel() *panelDemo {
	return &panelDemo{started: time.Now(), guards: map[string]bool{}, tunnels: []panelTunnel{
		{Name: "atlas-core", Family: "native", Role: "server", Direction: "reverse", Transport: "Mekrov TCP", Protocol: "tcp", Host: "198.51.100.27", ControlPort: 9010, PublishedPort: 2053, TargetPort: 2053, State: "Connected", RTT: pointer(96.4), Down: pointer(182.0), Up: pointer(27.5), Sessions: pointer(int64(728)), Slots: pointer(734), Capacity: pointer(2500), Profile: "balanced"},
		{Name: "orbit-relay", Family: "native", Role: "server", Direction: "reverse", Transport: "Ethernet", Protocol: "tcp", Host: "203.0.113.8", ControlPort: 5050, PublishedPort: 443, TargetPort: 443, State: "Connected", RTT: pointer(109.8), Down: pointer(64.3), Up: pointer(9.1), Sessions: pointer(int64(271)), Slots: pointer(278), Capacity: pointer(1024), Profile: "stability"},
		{Name: "nova-edge", Family: "frp", Role: "client", Direction: "reverse", Transport: "FRP QUIC", Protocol: "tcp", Host: "192.0.2.49", ControlPort: 3001, PublishedPort: 8080, TargetPort: 8080, State: "Registered", Issue: "Proxy registered; payload not measured"},
		{Name: "ion-backup", Family: "xdi", Role: "client", Direction: "reverse", Transport: "ICMP xDiRvs", Protocol: "udp", Host: "203.0.113.44", ControlPort: 29001, PublishedPort: 5353, TargetPort: 5353, State: "Waiting", Issue: "Waiting for authenticated peer"},
		{Name: "mesh-private", Family: "tun", Role: "server", Direction: "direct", Transport: "TCP/TLS", Protocol: "tun", Host: "192.0.2.17", ControlPort: 8443, State: "Stopped", Profile: "stability"},
	}}
}
func (d *panelDemo) state() panelState {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := time.Since(d.started).Seconds()
	out := append([]panelTunnel(nil), d.tunnels...)
	for i := range out {
		a := &out[i]
		if a.State == "Connected" && a.Down != nil {
			a.Down = pointer(math.Max(0, *a.Down+math.Sin(t/5+float64(i))*5))
			a.Up = pointer(math.Max(0, *a.Up+math.Cos(t/5+float64(i))*1.5))
			a.RTT = pointer(*a.RTT + math.Sin(t/7)*2)
		}
	}
	return panelState{Hostname: "mekrov-gateway", HostIP: "198.51.100.27", Version: version, Uptime: 86400*12 + 7150 + int64(t), Live: true, Demo: true, UpdatedAt: time.Now().UnixMilli(), Host: panelHost{CPU: pointer(18.5 + math.Sin(t/6)*3.2), RAM: pointer(37.8), RAMUsed: pointer(1548.0), RAMTotal: pointer(4096.0), RX: pointer(265.0 + math.Sin(t/4)*9), TX: pointer(41.8 + math.Cos(t/4)*3)}, Tunnels: out}
}
func (d *panelDemo) find(q panelRequest) (int, error) {
	for i, t := range d.tunnels {
		if t.Name == q.Name && t.Family == q.Family {
			return i, nil
		}
	}
	return -1, errors.New("Selected sample tunnel does not exist")
}
func (d *panelDemo) history(q panelRequest) ([]panelPoint, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	i, e := d.find(q)
	if e != nil {
		return nil, e
	}
	v := d.tunnels[i]
	out := make([]panelPoint, 0, 72)
	for j := 0; j < 72; j++ {
		p := panelPoint{At: time.Now().Add(time.Duration(j-71) * time.Minute).UnixMilli()}
		s := float64(j)
		if v.Down != nil {
			p.Down = pointer(*v.Down * (.82 + .13*math.Sin(s/5) + .07*math.Cos(s/2)))
			p.Up = pointer(*v.Up * (.9 + .08*math.Sin(s/7)))
			p.RTT = pointer(*v.RTT + (math.Sin(s/5)+1)*8)
			p.Sessions = pointer(int64(float64(*v.Sessions) * (.9 + .1*math.Sin(s/8))))
		}
		out = append(out, p)
	}
	return out, nil
}
func (d *panelDemo) logs(q panelRequest) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	i, e := d.find(q)
	if e != nil {
		return nil, e
	}
	t := d.tunnels[i]
	out := []string{fmt.Sprintf("%s [DEMO] %s service loaded", time.Now().Add(-30*time.Minute).Format("15:04:05"), t.Name), fmt.Sprintf("%s [DEMO] service state: %s", time.Now().Add(-time.Minute).Format("15:04:05"), t.State)}
	if t.State == "Connected" {
		out = append(out, "[DEMO] authenticated peer · observed traffic sample", "[DEMO] health probe successful · no measured rejects")
	} else if t.Issue != "" {
		out = append(out, "[DEMO] "+t.Issue)
	}
	return out, nil
}
func (d *panelDemo) action(q panelRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	i, e := d.find(q)
	if e != nil {
		return e
	}
	switch q.Action {
	case "start", "restart":
		d.tunnels[i].State = "Waiting"
		d.tunnels[i].Issue = "Demo: awaiting sample peer"
	case "stop":
		d.tunnels[i].State = "Stopped"
		d.tunnels[i].Down = nil
		d.tunnels[i].Up = nil
		d.tunnels[i].RTT = nil
	case "enable", "disable":
	case "guard-enable", "guard-disable":
		if q.Family != "xdi" || q.ConfirmName != q.Name {
			return errors.New("Confirmation required")
		}
		d.guards[q.Name] = q.Action == "guard-enable"
	case "delete":
		if q.ConfirmName != q.Name {
			return errors.New("Confirmation required")
		}
		d.tunnels = append(d.tunnels[:i], d.tunnels[i+1:]...)
	default:
		return errors.New("Unsupported action")
	}
	return nil
}
func (d *panelDemo) pair(q panelRequest) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	i, e := d.find(q)
	if e != nil {
		return "", e
	}
	if d.tunnels[i].Role != "server" {
		return "", errors.New("Only server exports pairing link")
	}
	return "mekrov://demo-only/" + q.Name, nil
}
func (d *panelDemo) create(q panelRequest) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, t := range d.tunnels {
		if t.Name == q.Name {
			return "", errors.New("Name already exists")
		}
	}
	if q.Role != "server" && q.Role != "client" {
		return "", errors.New("Choose role")
	}
	if q.Role == "server" && (!validHost(q.Host) || !validPort(q.ControlPort)) {
		return "", errors.New("Enter server address and control port")
	}
	if q.Role == "client" && !strings.HasPrefix(q.PairingLink, "mekrov://demo-only/") {
		return "", errors.New("Demo only accepts a demo-only pairing link")
	}
	d.tunnels = append(d.tunnels, panelTunnel{Name: q.Name, Family: q.Family, Role: q.Role, Direction: q.Direction, Transport: q.Transport, Protocol: q.Protocol, Host: q.Host, ControlPort: q.ControlPort, PublishedPort: q.PublishedPort, TargetPort: q.TargetPort, Profile: q.Profile, State: "Waiting", Issue: "Demo instance; no real service was created"})
	if q.Role == "server" {
		return "mekrov://demo-only/" + q.Name, nil
	}
	return "", nil
}
func (d *panelDemo) edit(q panelRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	i, e := d.find(q)
	if e != nil {
		return e
	}
	t := &d.tunnels[i]
	if t.Family == "xdi" {
		return errors.New("xDiRvs has no general CLI edit workflow")
	}
	if q.Action != "" && q.Action != "local" {
		if q.ConfirmName != q.Name {
			return errors.New("Confirm exact tunnel name")
		}
		if q.Action == "import-pair" {
			if t.Role != "client" || !q.VerifiedFingerprint || !strings.HasPrefix(q.PairingLink, "mekrov://demo-only/") {
				return errors.New("Use a verified demo-only pairing link")
			}
		} else if q.Action != "paired" && q.Action != "rotate" && q.Action != "renew-cert" && q.Action != "revoke" {
			return errors.New("Unsupported edit")
		}
		if q.Host != "" {
			t.Host = q.Host
		}
		if q.Protocol != "" {
			t.Protocol = q.Protocol
		}
		if q.Transport != "" {
			t.Transport = q.Transport
		}
		if q.Direction != "" {
			t.Direction = q.Direction
		}
		if q.ControlPort > 0 {
			t.ControlPort = q.ControlPort
		}
		if q.PublishedPort > 0 {
			t.PublishedPort = q.PublishedPort
		}
		t.Issue = "Demo: configuration changed; no server or service was modified"
	}
	if q.TargetPort > 0 {
		t.TargetPort = q.TargetPort
	}
	if q.Profile != "" {
		t.Profile = q.Profile
	}
	return nil
}
func (d *panelDemo) benchmark(q panelRequest) (BenchResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	i, e := d.find(q)
	if e != nil {
		return BenchResult{}, e
	}
	t := d.tunnels[i]
	if t.State != "Connected" || t.Down == nil {
		return BenchResult{}, errors.New("No sample connected route")
	}
	return BenchResult{Transport: t.Transport, DownloadMbps: *t.Down, UploadMbps: *t.Up, RTT: *t.RTT, SampleBytes: 1048576}, nil
}
func (d *panelDemo) checkPort(p int) (string, error) {
	if !validPort(p) {
		return "", errors.New("Invalid port")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, t := range d.tunnels {
		if p == t.PublishedPort || p == t.ControlPort {
			return fmt.Sprintf("DEMO · Port %d\nTCP LISTENING (sample)\nOwner: %s · %s\nPublic reachability not established", p, t.Name, t.Family), nil
		}
	}
	return fmt.Sprintf("DEMO · Port %d\nTCP NO LISTENER\nUDP NO SOCKET\nSample data only", p), nil
}
func (d *panelDemo) config(q panelRequest) (map[string]any, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	i, e := d.find(q)
	if e != nil {
		return nil, e
	}
	v := d.tunnels[i]
	return map[string]any{"name": v.Name, "family": v.Family, "role": v.Role, "direction": v.Direction, "protocol": v.Protocol, "host": v.Host, "targetPort": v.TargetPort, "publishedPort": v.PublishedPort, "transport": v.Transport, "profile": v.Profile, "capacityMode": "auto", "maxStreams": 1024, "fairRateMbps": 0, "connectTimeoutSec": 10, "keepaliveSec": 10, "healthIntervalSec": 2, "healthTimeoutSec": 2, "targetHost": "127.0.0.1", "listenHost": "0.0.0.0", "publishHost": "0.0.0.0", "icmpGuard": d.guards[q.Name], "controlPort": v.ControlPort, "endpoints": []Endpoint{{Transport: "mekrov-tcp", Address: addrFor(v.Host, v.ControlPort)}}, "noiseOverWeb": false, "tlsHybridOnly": false, "dtlsMutualAuth": false, "privacyPadding": true, "udpPacketSize": 1200}, nil
}
