package main

import (
	"errors"
	"fmt"
	"strconv"
)

func xdiShow(c XDIConfig) {
	heading("MEKROV xDiRvs")
	fmt.Printf("  %s · %s · reverse %s\n", c.Name, c.Role, c.Protocol)
	fmt.Printf("  Server: %s · logical ID %d (no transport port bind)\n", c.Host, c.Control)
	if c.Role == "server" {
		fmt.Printf("  Forward: %s:%d → %s:%d\n", c.publishHost(), c.Published, c.targetHost(), c.Target)
	} else {
		fmt.Printf("  Server published port: %d → local backend %s:%d\n", c.Published, c.targetHost(), c.Target)
	}
	fmt.Printf("  Preset: %s · ICMP / KCP + FEC · %d:%d\n", c.preset(), 10, c.tuning().parity)
	text("  ICMP must already be permitted. Experimental, typically slower; use as a last resort.", "gold")
	if c.ICMPGuard {
		text("  ICMP echo guard enabled locally · scoped firewall rules only; no sysctl changes.", "gold")
	} else {
		text("  ICMP guard disabled · no host firewall/sysctl changes.", "dim")
	}
}
func xdiShowPair(c XDIConfig) error {
	p, e := xdiPair(c)
	if e != nil {
		return e
	}
	heading("PRIVATE PAIRING LINK")
	text("  Keep this link private; the peer token grants tunnel access.", "gold")
	showPairFingerprint(p)
	fmt.Println(p)
	return nil
}
func xdiShowState(c XDIConfig) {
	s, e := xdiStatus(c.Name)
	if e != nil {
		if xdiCurrentPID(c.Name) == "" {
			text("  State: stopped or unavailable", "gold")
		} else {
			text("  State: starting / local status unavailable", "gold")
		}
		return
	}
	if s.Connected {
		text("  State: Connected (engine-reported peer control channel)", "green")
	} else {
		text("  State: Waiting / disconnected", "gold")
	}
	fmt.Printf("  Engine bytes in: %d · out: %d · generation %d\n", s.BytesIn, s.BytesOut, s.Generation)
	if s.Peer != "" {
		fmt.Println("  Peer: " + safeLog(s.Peer))
	}
	text("  Actual application reachability and speed: use Connection Test.", "dim")
}
func xdiCreateServer() error {
	title("CREATE MEKROV xDiRvs", "Reverse tunnel · independent engine")
	if !confirm("Use experimental ICMP on a test tunnel? It will not change firewall or sysctl settings") {
		return nil
	}
	n, e := chooseNewCoreName("xdirvs", xdiNameTaken, false)
	if e != nil {
		return e
	}
	h, e := promptHost("Iran public literal IP", autoHost())
	if e != nil {
		return e
	}
	id, e := portAsk("Logical tunnel ID (not a network port)", 9010)
	if e != nil {
		return e
	}
	pub, e := portAsk("Forward / published port (Iran)", 2053)
	if e != nil {
		return e
	}
	target, e := portAsk("Backend port (foreign)", pub)
	if e != nil {
		return e
	}
	proto, e := choose("Forward protocol", "tcp", "tcp", "udp", "both")
	if e != nil {
		return e
	}
	preset, e := choose("Paired preset", "turbo", "balance", "turbo", "aggressive")
	if e != nil {
		return e
	}
	token, e := randomToken()
	if e != nil {
		return e
	}
	c := XDIConfig{Name: n, Role: "server", Host: h, Control: id, Published: pub, Target: target, Protocol: proto, Token: token, Preset: preset}
	c.ICMPGuard, e = promptBool("Use original ICMP echo guard (scoped firewall rules only)", true)
	if e != nil {
		return e
	}
	advanced, e := promptBool("Customize published and backend bind address?", false)
	if e != nil {
		return e
	}
	if advanced {
		c.PublishHost, e = prompt("Published bind IP", c.publishHost())
		if e != nil {
			return e
		}
		c.TargetHost, e = prompt("Backend literal IP on foreign server", c.targetHost())
		if e != nil {
			return e
		}
		if !localBackend(c.TargetHost) && !confirm("Allow paired server to forward to this non-loopback backend?") {
			return nil
		}
	}
	if e = c.validate(); e != nil {
		return e
	}
	xdiShow(c)
	if !confirm("Install this new xDiRvs instance only") {
		return nil
	}
	if e = installXDI(c, false); e != nil {
		return e
	}
	xdiShowState(c)
	if e = xdiShowPair(c); e != nil {
		return e
	}
	pause()
	return nil
}
func xdiCreateClient() error {
	title("CREATE MEKROV xDiRvs CLIENT", "Import the server's private pairing")
	text("  This link contains a private pairing token. Keep it secret.", "gold")
	input, e := choose("Pairing input", "visible", "visible", "hidden")
	if e != nil {
		return e
	}
	var p string
	if input == "hidden" {
		p, e = readSecret("Paste xDiRvs pairing link")
	} else {
		p, e = prompt("Paste xDiRvs pairing link", "")
	}
	if e != nil {
		return e
	}
	c, e := parseXDIPair(p)
	if e != nil {
		return e
	}
	showPairFingerprint(p)
	c.Name, e = chooseNewCoreName(c.Name, xdiNameTaken, true)
	if e != nil {
		return e
	}
	// The separate upstream engine accepts the server's target mapping, not
	// a native Mekrov local backend override. Make this trust explicit.
	text("  The paired server controls the backend destination. Pair only with an operator you trust.", "gold")
	if !localBackend(c.targetHost()) {
		if !confirm("Allow forwarding to non-loopback backend " + c.targetHost() + " on this client?") {
			return nil
		}
		c.AllowRemoteBackend = true
	}
	c.ICMPGuard, e = promptBool("Use original ICMP echo guard on THIS host (scoped firewall rules only)", true)
	if e != nil {
		return e
	}
	xdiShow(c)
	if !confirm("Install this xDiRvs client after verifying the pairing fingerprint independently") {
		return nil
	}
	if e = installXDI(c, false); e != nil {
		return e
	}
	xdiShowState(c)
	pause()
	return nil
}
func xdiManage() error {
	ns := xdiNames()
	if len(ns) == 0 {
		return errors.New("no xDiRvs instances")
	}
	title("MANAGE MEKROV xDiRvs", "Select one instance")
	for i, n := range ns {
		c, _ := loadXDI(n)
		opt(i+1, "◇", n, c.Role+" · "+c.Protocol)
	}
	opt(0, "×", "Back", "")
	v, e := prompt("Select tunnel", "1")
	if e != nil {
		return e
	}
	i, e := strconv.Atoi(v)
	if e != nil || i < 0 || i > len(ns) {
		return errors.New("invalid selection")
	}
	if i == 0 {
		return nil
	}
	n := ns[i-1]
	for {
		c, e := loadXDI(n)
		if e != nil {
			return e
		}
		title("MEKROV xDiRvs", n)
		xdiShow(c)
		xdiShowState(c)
		opt(1, "▶", "Start", "")
		opt(2, "■", "Stop", "")
		opt(3, "↻", "Restart", "")
		opt(4, "▥", "Recent logs", "")
		opt(5, "◇", "Pairing Link", "")
		opt(6, "×", "Delete Selected", "")
		opt(7, "↗", "Enable at Boot", "")
		opt(8, "↘", "Disable at Boot", "")
		opt(9, "◇", "ICMP echo guard", "Enable or disable for this tunnel only")
		opt(0, "×", "Back", "")
		a, e := choose("Select", "0", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9")
		if e != nil {
			return e
		}
		if a == "0" {
			return nil
		}
		if e = xdiOwnedUnit(n); e != nil {
			return e
		}
		switch a {
		case "1":
			e = sys("start", xdiUnit(n))
		case "2", "3":
			if confirm("Change only this xDiRvs service") {
				e = sys(map[string]string{"2": "stop", "3": "restart"}[a], xdiUnit(n))
			}
		case "4":
			fmt.Println(xdiJournal(c))
			pause()
		case "5":
			if er := xdiShowPair(c); er != nil {
				text(er.Error(), "red")
			}
			pause()
		case "6":
			got, er := prompt("Type exact tunnel name to delete this instance only", "")
			if er != nil {
				return er
			}
			if got == n {
				return removeXDI(n)
			}
		case "7":
			e = sys("enable", xdiUnit(n))
		case "8":
			e = sys("disable", xdiUnit(n))
		case "9":
			action := "Enable"
			if c.ICMPGuard {
				action = "Disable"
			}
			if confirm(action + " original ICMP guard for this tunnel only? Scoped firewall rules, briefly restarts a running tunnel") {
				e = xdiSetGuard(n, !c.ICMPGuard)
			}
		}
		if e != nil {
			return e
		}
	}
}
func backpackAdapterMenu() error {
	title("MEKROV xDiRvs", "ICMP Echo · KCP + FEC · reverse")
	opt(1, "↗", "Create xDiRvs Server", "Iran side")
	opt(2, "↙", "Create xDiRvs Client", "Foreign side")
	opt(3, "◇", "Manage xDiRvs", "Status, logs, pairing and lifecycle")
	opt(0, "×", "Back", "")
	v, e := choose("Select", "0", "0", "1", "2", "3")
	if e != nil {
		return e
	}
	switch v {
	case "1":
		return xdiCreateServer()
	case "2":
		return xdiCreateClient()
	case "3":
		return xdiManage()
	default:
		return nil
	}
}
