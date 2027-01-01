package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"time"
)

const (
	stateConnected    = "Connected"
	stateWaiting      = "Waiting"
	stateDisconnected = "Disconnected"
	stateUnknown      = "Unknown"
)

type peerFailure struct {
	message string
	at      time.Time
}
type peerHistory struct {
	connected bool
	failure   peerFailure
	loggedAt  time.Time
}

func peerState(online, hadPeer bool) string {
	switch {
	case online:
		return stateConnected
	case hadPeer:
		return stateDisconnected
	default:
		return stateWaiting
	}
}

func stateTimestamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// Logs may include remote-controlled input. Remove terminal controls and do not
// expose pairing links, credentials or private keys in the journal view.
var ansiControlPattern = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
var pairingLogPattern = regexp.MustCompile(`mekrov://[^[:space:]"]+`)
var secretLabelPattern = regexp.MustCompile(`(?i)(token|secret|password|noise_private|private_key|keypem|key_pem)(["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^[:space:],;]+)`)

var privatePEMStart = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
var privatePEMEnd = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY-----`)

func redactConnectionText(s string, secrets ...string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
		// Journald may split PEM into separate messages with timestamp
		// prefixes. Redact distinctive secret body lines individually.
		if strings.Contains(secret, "\n") {
			for _, line := range strings.Split(secret, "\n") {
				if len(line) >= 24 && !strings.HasPrefix(line, "-----") {
					s = strings.ReplaceAll(s, line, "[REDACTED]")
				}
			}
		}
	}
	s = ansiControlPattern.ReplaceAllString(s, "")
	s = pairingLogPattern.ReplaceAllString(s, "[REDACTED PAIRING LINK]")
	s = secretLabelPattern.ReplaceAllString(s, "${1}${2}[REDACTED]")
	for {
		i := privatePEMStart.FindStringIndex(s)
		if i == nil {
			break
		}
		end := privatePEMEnd.FindStringIndex(s[i[1]:])
		if end == nil {
			s = s[:i[0]] + "[REDACTED PRIVATE KEY]"
			break
		}
		s = s[:i[0]] + "[REDACTED PRIVATE KEY]" + s[i[1]+end[1]:]
	}
	return safeLog(s)
}

func cleanPeerError(c Config, msg string) string {
	s := strings.Join(strings.Fields(redactConnectionText(msg, c.Token, c.KeyPEM, c.NoisePrivate)), " ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

// Plain-language guidance keeps the original evidence visible, while avoiding
// claims that a timeout conclusively identifies which network hop failed.
func explainFailure(msg string) string {
	t := strings.ToLower(msg)
	switch {
	case msg == "":
		return ""
	case strings.Contains(t, "authentication") || strings.Contains(t, "token") || strings.Contains(t, "auth failed"):
		return "Peer authentication failed. Check that both sides use the same pairing link and credentials."
	case strings.Contains(t, "certificate") || strings.Contains(t, "unknown authority") || strings.Contains(t, "tls:"):
		return "Certificate or secure-session verification failed. Check the pairing, transport, certificate and server clock."
	case strings.Contains(t, "address already in use") || strings.Contains(t, "port already used") || strings.Contains(t, "already exists"):
		return "A requested port or proxy is already in use. Check the owning service before changing ports."
	case strings.Contains(t, "permission denied") || strings.Contains(t, "operation not permitted"):
		return "A local permission check failed. Review the service capabilities and device permissions."
	case strings.Contains(t, "backend") && strings.Contains(t, "rejected"):
		return "The tunnel peer is connected, but the service it forwards to rejected the connection. Check the target service and port at the other end."
	case strings.Contains(t, "local target") && strings.Contains(t, "refused"):
		return "The local forwarded service refused the connection. Check the backend's listening address and port."
	case strings.Contains(t, "refused"):
		return "The destination refused the connection. Check whether the peer service is listening on its configured port."
	case strings.Contains(t, "timeout") || strings.Contains(t, "timed out") || strings.Contains(t, "deadline exceeded") || strings.Contains(t, "health probe"):
		return "The peer did not respond in time. Check both ends, route reachability and firewall rules; the exact failing hop is not yet known."
	case strings.Contains(t, "no route") || strings.Contains(t, "unreachable"):
		return "The network path is unavailable. Check routing and peer address."
	case strings.Contains(t, "lookup") || strings.Contains(t, "no such host"):
		return "The configured peer hostname could not be resolved. Check DNS and the hostname."
	case strings.Contains(t, "disconnect") || strings.Contains(t, "closed") || strings.Contains(t, "eof"):
		return "The peer session closed. Check the remote service and network path before reconnecting."
	case strings.Contains(t, "protocol"):
		return "The peer did not agree on the tunnel protocol. Verify transport settings and both versions."
	}
	return "Check this diagnostic and the peer's log for the exact cause."
}

type connectionView struct {
	state   string
	detail  string
	failure string
	when    string
}

func nativeConnectionView(s Stats) connectionView {
	state := s.PeerState
	if state == "" {
		// Backward compatibility: older daemons did not export prior state.
		state = peerState(s.Active != "", false)
	}
	v := connectionView{state: state, failure: s.LastFailure, when: s.LastFailureAt}
	if s.LastError != "" && v.failure != "" && !strings.HasSuffix(v.failure, s.LastError) {
		// Prefer a currently observed route issue over unrelated history.
		v.failure = s.LastError
		v.when = ""
	} else if v.failure == "" {
		v.failure = s.LastError
	}
	switch state {
	case stateConnected:
		v.detail = "Authenticated peer is connected"
		if s.Active != "" {
			v.detail += " via " + transLabel(s.Active)
		}
		v.detail += fmt.Sprintf(" · %d active sessions", s.Connections)
		if s.StreamLimit > 0 {
			v.detail += fmt.Sprintf(" · %d/%d data slots · %d capacity rejects", s.StreamSlotsUsed, s.StreamLimit, s.CapacityRejected)
			if s.StreamSlotsUsed == 0 {
				v.detail += " · no application flows using a slot (peer/benchmark do not use data slots)"
			}
			if s.CapacityPolicy == "auto" {
				v.detail += fmt.Sprintf(" · auto safe estimate %d; %s (RAM %d MiB free, CPU %.0f%%)", s.CapacityBudget, s.CapacityReason, s.CapacityMemoryMiB, s.CapacityCPU)
			}
		}
	case stateDisconnected:
		v.detail = "Peer connection was lost; waiting to reconnect"
	default:
		v.detail = "No authenticated peer yet"
		if s.Role == "server" {
			v.detail += " · listening for client"
		}
		if s.Role == "client" {
			v.detail += " · attempting connection"
		}
	}
	return v
}

func printConnectionView(v connectionView) {
	c := "gold"
	if v.state == stateConnected {
		c = "green"
	}
	if v.state == stateDisconnected {
		c = "red"
	}
	text("  ● "+v.state+" · "+safeLog(v.detail), c)
	if v.failure != "" {
		label := "  Last observed issue"
		if v.when != "" {
			label += " (" + v.when + ")"
		}
		text(label+": "+safeLog(v.failure), "gold")
		if desc := explainFailure(v.failure); desc != "" {
			text("  "+desc, "dim")
		}
	}
}

func printPeerStatus(s Stats) { printConnectionView(nativeConnectionView(s)) }

// Classify official FRP proxy/control events, not arbitrary transport or user
// traffic messages; a running sidecar alone is never called Connected.
var frpRunID = regexp.MustCompile(`\[([a-f0-9]{16})\]`)

func frpJournalView(role, logs string) connectionView {
	v := connectionView{state: stateWaiting, detail: "No confirmed FRP peer/proxy in current service logs"}
	if role == "server" {
		v.detail += " · awaiting client"
	} else {
		v.detail += " · attempting login"
	}
	ever := false
	var activeID string
	for _, line := range strings.Split(logs, "\n") {
		l := strings.ToLower(line)
		id := ""
		if m := frpRunID.FindStringSubmatch(l); len(m) > 1 {
			id = m[1]
		}
		ours := strings.Contains(l, "mekrov-service")
		if ours && (strings.Contains(l, "start proxy success") ||
			strings.Contains(l, "new proxy [mekrov-service]") && strings.HasSuffix(strings.TrimSpace(l), "success")) {
			ever = true
			activeID = id
			v.state = stateConnected
			v.detail = "FRP peer authenticated and forwarding proxy registered (journal evidence)"
			continue
		}
		// Multiple clients may attempt server login; only an event from the
		// registered client's run ID can close that active proxy.
		matchingActive := role != "server" || activeID == "" || id == activeID
		if role == "client" && strings.Contains(l, "login to server success") {
			v.state = peerState(false, ever)
			v.detail = "FRP authenticated; waiting for forwarding proxy"
			continue
		}
		if matchingActive && (strings.Contains(l, "close proxy [mekrov-service] success") ||
			ours && strings.Contains(l, "proxy closing") ||
			strings.Contains(l, "client exit success") ||
			strings.Contains(l, "control message dispatcher exited") ||
			strings.Contains(l, "control is closed") ||
			strings.Contains(l, "control is already closed") ||
			strings.Contains(l, "try to reconnect") ||
			strings.Contains(l, "try to connect to server") && ever ||
			strings.Contains(l, "login to server failed") ||
			strings.Contains(l, "login to server error") ||
			strings.Contains(l, "connect to server error") ||
			strings.Contains(l, "frpc service for config file") && strings.Contains(l, "stopped") ||
			ours && (strings.Contains(l, "start error") || strings.Contains(l, "start proxy error") || strings.Contains(l, "new proxy") && strings.Contains(l, "error"))) {
			v.state = peerState(false, ever)
			v.detail = "FRP forwarding proxy is not confirmed active"
			v.failure = strings.TrimSpace(line)
		}
	}
	return v
}
func quickStatus(n string) (Stats, error) {
	var s Stats
	c, err := net.DialTimeout("unix", socketPath(n), 500*time.Millisecond)
	if err != nil {
		return s, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if err = json.NewEncoder(c).Encode(map[string]string{"action": "status"}); err != nil {
		return s, err
	}
	err = json.NewDecoder(c).Decode(&s)
	return s, err
}

func quickStatusCommand(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(b), err
}

func serviceProperties(u string) map[string]string {
	o, _ := quickStatusCommand("systemctl", "show", u, "--property=ActiveState,SubState,Result,InvocationID")
	v := map[string]string{}
	for _, line := range strings.Split(o, "\n") {
		k, val, ok := strings.Cut(line, "=")
		if ok {
			v[k] = val
		}
	}
	return v
}

func getConnectionView(n string, isFRP bool) connectionView {
	u := unit(n)
	if isFRP {
		u = frpUnit(n)
	}
	if !isFRP {
		if s, err := quickStatus(n); err == nil {
			return nativeConnectionView(s)
		}
	}
	p := serviceProperties(u)
	active := p["ActiveState"]
	switch active {
	case "active":
		// If there is no management socket response, we don't know the
		// peer state of an otherwise running service.
	case "inactive", "failed", "deactivating":
		v := connectionView{state: stateDisconnected, detail: "Local service is " + active}
		if p["Result"] != "" && p["Result"] != "success" {
			v.failure = p["Result"]
		}
		return v
	case "activating", "reloading":
		return connectionView{state: stateWaiting, detail: "Local service is " + active}
	default:
		return connectionView{state: stateUnknown, detail: "Local service state unavailable"}
	}
	if !isFRP {
		return connectionView{state: stateUnknown, detail: "Local service is running, but its peer-status API is unavailable"}
	}
	f, e := loadFRP(n)
	if e != nil {
		return connectionView{state: stateUnknown, detail: "FRP configuration unavailable"}
	}
	id := p["InvocationID"]
	if len(id) != 32 || id == strings.Repeat("0", 32) {
		return connectionView{state: stateUnknown, detail: "FRP running; current process invocation is unavailable"}
	}
	// Scope evidence to current service incarnation to avoid showing an old
	// connection after service restart. Log evidence remains weaker than an
	// active end-to-end data-plane test, which we state in the UI.
	o, err := quickStatusCommand("journalctl", "--no-pager", "-q", "-o", "cat", "-n", "120",
		`--grep=start proxy success|new proxy \[mekrov-service\]|close proxy \[mekrov-service\]|proxy closing|client exit success|login to server|control.*closed|control message dispatcher exited|try to connect to server|try to reconnect|connect to server error|frpc service for config file.*stopped|start error`,
		"_SYSTEMD_INVOCATION_ID="+id)
	if err != nil {
		// Some old journald releases lack --grep; use a larger bounded tail.
		o, err = quickStatusCommand("journalctl", "--no-pager", "-q", "-o", "cat", "-n", "1000", "_SYSTEMD_INVOCATION_ID="+id)
	}
	if err != nil {
		return connectionView{state: stateUnknown, detail: "FRP running; current journal unavailable"}
	}
	return frpJournalView(f.Role, redactConnectionText(o, f.Token, f.KeyPEM))
}

func showConnectionState(n string, isFRP bool) { printConnectionView(getConnectionView(n, isFRP)) }

// Show actual current state first, then journal changes in real time. Ctrl+C
// cancels just the follow process (not the managed tunnel or the CLI itself).
func connectionLogs(n string, isFRP bool) error {
	if !safeName.MatchString(n) {
		return fmt.Errorf("invalid tunnel name")
	}
	title("CONNECTION LOGS", n)
	u := unit(n)
	var secrets []string
	if isFRP {
		u = frpUnit(n)
		if f, e := loadFRP(n); e == nil {
			secrets = []string{f.Token, f.KeyPEM}
		}
	} else if c, e := loadConfig(confPath(n)); e == nil {
		secrets = []string{c.Token, c.KeyPEM, c.NoisePrivate}
	}
	showConnectionState(n, isFRP)
	heading("LOGS")
	opt(1, "▥", "Recent", "Last 60 entries")
	opt(2, "●", "Live", "Follow changes and peer status (Ctrl+C to return)")
	opt(0, "×", "Back", "")
	v, e := choose("Select", "2", "0", "1", "2")
	if e != nil || v == "0" {
		return e
	}
	if v == "1" {
		o, e := runCmd("journalctl", "-u", u, "-n", "60", "--no-pager", "-o", "short-iso")
		fmt.Print(redactConnectionText(o, secrets...))
		pause()
		if e != nil {
			return fmt.Errorf("journal unavailable")
		}
		return nil
	}
	text("  Live · Ctrl+C to return to the menu", "dim")
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", "-u", u, "--follow", "-n", "20", "--no-pager", "-o", "short-iso")
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	cmd.Stderr = nil
	if e = cmd.Start(); e != nil {
		return e
	}
	lines := make(chan string)
	done := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(pipe)
		sc.Buffer(make([]byte, 4096), 256*1024)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-ctx.Done():
				done <- cmd.Wait()
				close(lines)
				return
			}
		}
		err := sc.Err()
		if err != nil {
			cancel()
		}
		wait := cmd.Wait()
		if err == nil {
			err = wait
		}
		done <- err
		close(lines)
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	last := getConnectionView(n, isFRP)
	inPrivatePEM := false
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				err := <-done
				if ctx.Err() != nil {
					return nil
				}
				if err != nil {
					return fmt.Errorf("live journal ended: %w", err)
				}
				return nil
			}
			if inPrivatePEM {
				if privatePEMEnd.MatchString(line) {
					inPrivatePEM = false
				}
				continue
			}
			if privatePEMStart.MatchString(line) {
				inPrivatePEM = !privatePEMEnd.MatchString(line)
			}
			fmt.Println(redactConnectionText(line, secrets...))
		case <-tick.C:
			cur := getConnectionView(n, isFRP)
			// Session counters can change every second. Show only meaningful
			// peer or failure transitions rather than flooding the log.
			if cur.state != last.state || cur.failure != last.failure {
				printConnectionView(cur)
			}
			last = cur
		case <-ctx.Done():
			<-done
			return nil
		}
	}
}
