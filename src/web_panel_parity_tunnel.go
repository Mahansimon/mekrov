package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type parityDoctorCheck struct {
	Label  string `json:"label"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

func parityStats(n string, secrets []string) (Stats, error) {
	s, e := status(n)
	if e != nil {
		return s, e
	}
	return sanitizeParityStats(s, secrets), nil
}
func sanitizeParityStats(s Stats, secrets []string) Stats {
	s.LastError = redactConnectionText(s.LastError, secrets...)
	s.LastFailure = redactConnectionText(s.LastFailure, secrets...)
	for i := range s.Routes {
		s.Routes[i].Error = redactConnectionText(s.Routes[i].Error, secrets...)
	}
	for i := range s.FailoverHistory {
		s.FailoverHistory[i] = redactConnectionText(s.FailoverHistory[i], secrets...)
	}
	return s
}
func (p *panelHTTP) parityTunnel(action string, q panelParityRequest) (any, error) {
	if !safeName.MatchString(q.Name) || !panelFamily(q.Family) {
		return nil, errors.New("Select a configured tunnel")
	}
	if p.demo {
		var t *panelTunnel
		for _, r := range p.backend.state().Tunnels {
			if r.Name == q.Name && r.Family == q.Family {
				v := r
				t = &v
				break
			}
		}
		if t == nil {
			return nil, errors.New("Demo tunnel not found")
		}
		if action == "doctor" {
			return map[string]any{"demo": true, "checks": []parityDoctorCheck{{"Demo configuration", "Sample", "No host accessed"}, {"Demo service", "Sample", t.State}}}, nil
		}
		if action == "analytics" {
			h, e := p.backend.history(q.panelRequest)
			return map[string]any{"demo": true, "history": h, "state": t}, e
		}
		if action == "gaming" {
			if e := parityRequire(q, q.Name); e != nil {
				return nil, e
			}
			v := q.panelRequest
			v.Profile = "gaming"
			return map[string]any{"demo": true, "message": "Demo sample profile selected"}, p.backend.edit(v)
		}
		return map[string]any{"demo": true, "routes": []map[string]any{{"transport": t.Transport, "online": true, "rtt_ms": t.RTT}}, "message": "Sample only; no actual route probe"}, nil
	}
	s, e := panelSelect(q.panelRequest)
	if e != nil {
		return nil, e
	}
	switch action {
	case "doctor":
		return parityDoctor(q, s)
	case "analytics":
		if s.native == nil {
			return nil, errors.New("Native analytics is unavailable for independent FRP/xDiRvs engines")
		}
		path, e := analyticsPath(analyticsRoot, q.Name)
		if e != nil {
			return nil, e
		}
		pts, e := analyticsHistoryRead(path)
		if os.IsNotExist(e) {
			e = nil
		}
		if e != nil {
			return nil, e
		}
		retained := analyticsRetained(pts, time.Now())
		for i := range retained {
			retained[i].LastIssue = redactConnectionText(retained[i].LastIssue, s.secrets...)
		}
		st, e := parityStats(q.Name, s.secrets)
		return map[string]any{"stats": st, "statsAvailable": e == nil, "history": retained}, nil
	case "smart":
		if s.native == nil {
			return nil, errors.New("Smart route policy is a native transport feature")
		}
		st, e := parityStats(q.Name, s.secrets)
		if e != nil {
			return nil, e
		}
		if q.Action == "" || q.Action == "refresh" {
			return st, nil
		}
		if _, e = panelOwnedUnit(s, q.Name); e != nil {
			return nil, e
		}
		if q.Action == "auto" {
			v, e := setRoute(q.Name, "")
			return sanitizeParityStats(v, s.secrets), e
		}
		if q.Action == "manual" {
			for _, r := range st.Routes {
				if r.Transport == q.Route && r.Online {
					v, e := setRoute(q.Name, r.Transport)
					return sanitizeParityStats(v, s.secrets), e
				}
			}
			return nil, errors.New("Choose a currently authenticated, online route")
		}
		return nil, errors.New("Unknown smart policy action")
	case "gaming":
		if s.native == nil {
			return nil, errors.New("Gaming profile is native only")
		}
		if q.Action == "refresh" || q.Action == "" {
			return parityStats(q.Name, s.secrets)
		}
		if q.Action != "apply" {
			return nil, errors.New("Unknown gaming action")
		}
		if e = parityRequire(q, q.Name); e != nil {
			return nil, e
		}
		if _, e = panelOwnedUnit(s, q.Name); e != nil {
			return nil, e
		}
		c := *s.native
		c.Profile = "gaming"
		c.PrivacyPadding = false
		if e = installEdited(c); e != nil {
			return nil, errors.New(redactConnectionText(e.Error(), s.secrets...))
		}
		return map[string]string{"message": "Latency-first gaming profile applied to selected instance"}, nil
	}
	return nil, errors.New("Unknown advanced tunnel action")
}
func parityDoctor(q panelParityRequest, s panelSelected) (any, error) {
	var checks []parityDoctorCheck
	checks = append(checks, parityDoctorCheck{"Configuration", "Valid", "Loaded the selected managed instance"})
	if _, e := panelOwnedUnit(s, q.Name); e != nil {
		checks = append(checks, parityDoctorCheck{"Service ownership", "Error", e.Error()})
	} else {
		checks = append(checks, parityDoctorCheck{"Service ownership", "Valid", s.unit})
	}
	raw, e := quickStatusCommand("systemctl", "show", s.unit, "--property=MainPID,ActiveState,Result,LimitNOFILE,MemoryCurrent")
	if e == nil {
		checks = append(checks, parityDoctorCheck{"Local resources", "Observed", safeLog(raw)})
		for _, line := range strings.Split(raw, "\n") {
			if id, ok := strings.CutPrefix(line, "MainPID="); ok {
				if n, e := strconv.Atoi(id); e == nil && n > 0 {
					if fd, e := os.ReadDir(fmt.Sprintf("/proc/%d/fd", n)); e == nil {
						checks = append(checks, parityDoctorCheck{"File descriptors", "Observed", strconv.Itoa(len(fd))})
					}
				}
			}
		}
	} else {
		checks = append(checks, parityDoctorCheck{"Local resources", "Unavailable", "Systemd response unavailable"})
	}
	if c := s.native; c != nil {
		if st, e := parityStats(q.Name, s.secrets); e == nil {
			checks = append(checks, parityDoctorCheck{"Peer state", "Observed", st.PeerState + " · " + st.LastFailure})
		} else {
			checks = append(checks, parityDoctorCheck{"Peer state", "Unavailable", "No daemon response"})
		}
		if c.Role == "client" {
			for _, ep := range c.Endpoints {
				if isUDPTransport(ep.Transport) || c.PacketCarrier == nativePacketLabMode {
					checks = append(checks, parityDoctorCheck{transLabel(ep.Transport), "See route probe", "No conventional TCP connect probe applies"})
					continue
				}
				checks = append(checks, parityDialCheck("TCP path", ep.Address))
			}
		}
		if !corePublishes(*c) && c.Mode == "tcp" {
			checks = append(checks, parityDialCheck("Local target", addrFor(c.TargetHost, c.TargetPort)))
		}
	}
	if q.Action == "restart" {
		if e := parityRequire(q, q.Name); e != nil {
			return nil, e
		}
		if _, e := panelOwnedUnit(s, q.Name); e != nil {
			return nil, e
		}
		if e := sys("restart", s.unit); e != nil {
			return nil, e
		}
		checks = append(checks, parityDoctorCheck{"Restart", "Requested", "Only this service was restarted"})
	} else if q.Action != "" && q.Action != "inspect" {
		return nil, errors.New("Unknown doctor action")
	}
	if raw, e := quickStatusCommand("journalctl", "-u", s.unit, "-n", "12", "--no-pager"); e == nil {
		checks = append(checks, parityDoctorCheck{"Recent journal", "Observed", redactConnectionText(raw, s.secrets...)})
	}
	for i := range checks {
		checks[i].Detail = redactConnectionText(checks[i].Detail, s.secrets...)
	}
	return map[string]any{"checks": checks, "note": "No host-wide firewall or kernel settings changed"}, nil
}
func parityDialCheck(label, address string) parityDoctorCheck {
	start := time.Now()
	c, e := net.DialTimeout("tcp", address, 2*time.Second)
	if e != nil {
		return parityDoctorCheck{label, "Unavailable", address + ": " + e.Error()}
	}
	_ = c.Close()
	return parityDoctorCheck{label, "Reachable", fmt.Sprintf("%s · %.1f ms", address, float64(time.Since(start))/float64(time.Millisecond))}
}
