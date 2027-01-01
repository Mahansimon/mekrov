package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// The full probe and speed algorithms run in the separately licensed BackPack
// component already in the distribution; the native carrier keeps its own wire
// protocol. No fallback to a five-ping imitation is allowed.
var checkHelperBinary = xdiBinary

const checkRunLimit = 25 * time.Minute

type checkHelperConfig struct {
	Mode     string          `json:"mode"`
	Address  string          `json:"address,omitempty"`
	Protocol string          `json:"protocol,omitempty"`
	Key      string          `json:"key,omitempty"`
	Gaming   bool            `json:"gaming,omitempty"`
	Stage    string          `json:"stage,omitempty"`
	Report   json.RawMessage `json:"report,omitempty"`
}
type checkEvent struct {
	connectionBoardRow
	Type   string          `json:"type"`
	Report json.RawMessage `json:"report,omitempty"`
}

func checkHelperConfigFor(p connectionPlan, c connectionCase, port int, mode string) checkHelperConfig {
	return checkHelperConfig{Mode: mode, Address: addrFor("127.0.0.1", port), Protocol: c.Protocol, Key: hex.EncodeToString(connectionKey(p, c, "payload")), Gaming: p.Gaming}
}

// All stdout is machine-readable, and stderr is not put into the board.
// Keys are passed through a private stdin pipe and never in process args.
func checkHelper(ctx context.Context, c checkHelperConfig, event func(checkEvent)) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, checkHelperBinary, "mekrov-measure")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	cmd.Stdin = bytes.NewReader(append(data, '\n'))
	cmd.Stderr = io.Discard
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	scan := bufio.NewScanner(pipe)
	scan.Buffer(make([]byte, 4096), 64<<10)
	var parseErr error
	for scan.Scan() {
		var v checkEvent
		if err = json.Unmarshal(scan.Bytes(), &v); err != nil {
			parseErr = errors.New("measurement component returned an invalid response")
			_ = cmd.Process.Kill()
			break
		}
		if v.Type == "error" {
			parseErr = errors.New(safeLog(v.Detail))
		}
		if event != nil {
			event(v)
		}
	}
	if scan.Err() != nil {
		parseErr = scan.Err()
		_ = cmd.Process.Kill()
	}
	wait := cmd.Wait()
	if parseErr != nil {
		return parseErr
	}
	if wait != nil {
		return wait
	}
	return nil
}
func checkAvailable() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ready := false
	err := checkHelper(ctx, checkHelperConfig{Mode: "info"}, func(e checkEvent) { ready = e.Type == "ready" && e.Detail == "BackPack v2.2.0 measurement adapter / 3" })
	if err != nil || !ready {
		return errors.New("Connection Test engine missing or incompatible; install the complete matching Mekrov bundle")
	}
	return nil
}
func checkProbe(ctx context.Context, p connectionPlan, c connectionCase) bool {
	_, pub, _ := connectionPorts(p, c)
	cfg := checkHelperConfigFor(p, c, pub, "probe")
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ready := false
	err := checkHelper(pctx, cfg, func(e checkEvent) { ready = e.Type == "ready" || e.Type == "result" && e.Status == "ok" })
	return err == nil && ready
}
func checkWaitPeerRoutes(ctx context.Context, p connectionPlan, progress ...func(int, int, time.Duration)) []string {
	start := time.Now()
	attempts := 0
	for ctx.Err() == nil {
		var wg sync.WaitGroup
		ready := make(chan string, len(p.Cases))
		for _, id := range p.Cases {
			c, _, _ := connectionCaseByID(id)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if checkProbe(ctx, p, c) {
					ready <- c.ID
				}
			}()
		}
		wg.Wait()
		close(ready)
		var ids []string
		for id := range ready {
			ids = append(ids, id)
		}
		attempts += len(p.Cases)
		if len(progress) > 0 && progress[0] != nil {
			progress[0](attempts, len(ids), time.Since(start))
		}
		if len(ids) > 0 {
			return ids
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	return nil
}
func checkWaitPeer(ctx context.Context, p connectionPlan) bool {
	return len(checkWaitPeerRoutes(ctx, p)) > 0
}
func checkReportRoutes(p connectionPlan, r connectionBoardReport, finish bool, preferred ...string) []string {
	// Use a verified route immediately, before the first timed stability echo.
	// Prefer TCP report delivery, then a confirmed UDP route. No new public
	// control listener. Each attempt is bounded and authoritative.
	good := map[string]bool{}
	for _, id := range preferred {
		good[id] = true
	}
	for _, row := range r.Rows {
		if row.OK > 0 {
			good[row.ID] = true
		}
	}
	// Use xDiRvs only as a last resort for non-measurement reports. During
	// its bandwidth sample, don't inject the board's own traffic on xDiRvs.
	busy := false
	activeSpeed := ""
	for _, row := range r.Rows {
		if c, _, ok := connectionCaseByID(row.ID); ok && row.Status == "testing" && (row.Phase == "speed-down" || row.Phase == "speed-up" || row.Phase == "speed") {
			activeSpeed = row.ID
			if c.XDI {
				busy = true
			}
		}
	}
	var routes []string
	for _, proto := range []string{"tcp", "udp"} {
		for _, id := range p.Cases {
			c, _, ok := connectionCaseByID(id)
			if ok && !c.XDI && c.Protocol == proto && good[id] && (id != activeSpeed || finish || r.Final) {
				routes = append(routes, id)
			}
		}
	}
	if !busy || r.Final || finish {
		for _, id := range p.Cases {
			if c, _, ok := connectionCaseByID(id); ok && c.XDI && good[id] {
				routes = append(routes, id)
			}
		}
	}
	return routes
}

func checkNotifyRemote(ctx context.Context, p connectionPlan, r connectionBoardReport, finish bool, preferred ...string) bool {
	return checkNotifyRemoteRoutes(ctx, p, r, finish, "", preferred...)
}
func checkNotifyRemoteRoutes(ctx context.Context, p connectionPlan, r connectionBoardReport, finish bool, activeSpeed string, preferred ...string) bool {
	budget := 10 * time.Second
	if finish || r.Final {
		budget = 30 * time.Second
	}
	ctx, cancelBudget := context.WithTimeout(ctx, budget)
	defer cancelBudget()
	for _, id := range checkReportRoutes(p, r, finish, preferred...) {
		if id == activeSpeed {
			continue
		}
		if active, _, ok := connectionCaseByID(activeSpeed); ok && active.XDI {
			if candidate, _, ok := connectionCaseByID(id); ok && candidate.XDI {
				continue
			}
		}
		c, _, _ := connectionCaseByID(id)
		_, pub, _ := connectionPorts(p, c)
		mode := "report"
		if finish {
			mode = "finish"
		}
		frames := [][]byte{nil}
		if !finish {
			var err error
			frames, err = checkReportFrames(r, c.Protocol == "udp")
			if err != nil {
				continue
			}
		}
		delivered := true
		for _, frame := range frames {
			cfg := checkHelperConfigFor(p, c, pub, mode)
			if !finish {
				cfg.Report = frame
			}
			nctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			sent := false
			err := checkHelper(nctx, cfg, func(e checkEvent) { sent = e.Type == "result" && e.Status == "ok" || e.Type == "ready" })
			cancel()
			if err != nil || !sent {
				delivered = false
				break
			}
		}
		if delivered {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
	}
	return false
}

// Do not permit a verbose journal error from one failed startup to invalidate
// the complete authenticated report. Preserve the last specific evidence.
func checkBoundDetail(v string) string {
	v = safeLog(v)
	const limit = 900
	if len(v) <= limit {
		return v
	}
	head := v[:300]
	tail := v[len(v)-(limit-305):]
	for !utf8.ValidString(head) {
		head = head[:len(head)-1]
	}
	for !utf8.ValidString(tail) {
		tail = tail[1:]
	}
	return head + " … " + tail
}
func checkSanitizeReport(r connectionBoardReport) connectionBoardReport {
	r.Rows = append([]connectionBoardRow(nil), r.Rows...)
	for i := range r.Rows {
		r.Rows[i].Detail = checkBoundDetail(r.Rows[i].Detail)
	}
	return r
}
func checkOfferLatest(ch chan connectionBoardReport, r connectionBoardReport) {
	select {
	case ch <- r:
		return
	default:
	}
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- r:
	default:
	}
}

// A helper verdict is accepted only with complete authenticated measurements.
// A successful dial, a partial echo sample or a single speed direction cannot be green.
func checkVerifyVerdict(p connectionPlan, c connectionCase, r connectionBoardRow) connectionBoardRow {
	if r.Status != "ok" {
		return r
	}
	want := 60
	if p.Gaming {
		want = 300
	}
	finite := func(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }
	valid := r.Total == want && r.Tried == want && r.OK == want && finite(r.RTT) && r.RTTKnown && finite(r.Loss) && r.Loss == 0
	if valid && !p.Gaming && c.Protocol == "tcp" {
		valid = finite(r.Down) && finite(r.Up) && finite(r.DownPeak) && finite(r.UpPeak) && r.Down > 0 && r.Up > 0 && r.DownPeak >= r.Down && r.UpPeak >= r.Up
	}
	if !valid {
		r.Phase = ""
		if r.OK > 0 {
			r.Status = "unstable"
		} else {
			r.Status = "down"
		}
		r.Detail = checkBoundDetail("Incomplete verified test evidence; " + r.Detail)
	}
	return r
}

func checkResultReason(p connectionPlan, r connectionBoardRow, c connectionCase, inst *connectionInstance, gaming bool) connectionBoardRow {
	r = checkVerifyVerdict(p, c, r)
	if r.Status == "down" || r.Status == "unstable" {
		if inst != nil && inst.engine != nil {
			stats := inst.engine.Status()
			if stats.PeerState != "" {
				r.Detail += "; peer state: " + stats.PeerState
			}
			if stats.LastFailure != "" {
				r.Detail += "; " + stats.LastFailure
			}
		}
		if inst != nil {
			if err := inst.failure(); err != nil {
				r.Detail += "; " + err.Error()
			}
			if evidence := inst.testTail.evidence(); evidence != "" {
				r.Detail += "; " + evidence
			}
		}

		if !gaming && c.Protocol == "tcp" && r.Down <= 0 && r.Up <= 0 && (r.Total == 0 || r.OK < r.Total) {
			r.Detail += "; speed not run: stability did not pass"
		}
	}
	r.Detail = checkBoundDetail(strings.TrimPrefix(r.Detail, "; "))
	return r
}
func checkState(rows []connectionBoardRow, id string, row connectionBoardRow) {
	for i := range rows {
		if rows[i].ID == id {
			row.ID = id
			row.TestedPort = rows[i].TestedPort
			row.Detail = checkBoundDetail(row.Detail)
			rows[i] = row
			return
		}
	}
}
func checkMergeSpeed(base, newer connectionBoardRow) connectionBoardRow {
	base.Status, base.Phase, base.Detail = newer.Status, newer.Phase, newer.Detail
	if base.OK > 0 && base.Status == "down" {
		base.Status = "unstable"
	}
	if base.Status == "unstable" && base.Total > 0 && base.OK == base.Total {
		base.Detail = "stability passed; speed test incomplete: " + base.Detail
	}
	if newer.Down > 0 {
		base.Down = newer.Down
	}
	if newer.Up > 0 {
		base.Up = newer.Up
	}
	if newer.DownPeak > 0 {
		base.DownPeak = newer.DownPeak
	}
	if newer.UpPeak > 0 {
		base.UpPeak = newer.UpPeak
	}
	base.Detail = checkBoundDetail(base.Detail)
	return base
}
func checkMeasure(ctx context.Context, p connectionPlan, c connectionCase, stage string, report func(connectionBoardRow)) (row connectionBoardRow) {
	_, pub, _ := connectionPorts(p, c)
	cfg := checkHelperConfigFor(p, c, pub, "measure")
	cfg.Stage = stage
	row = connectionBoardRow{ID: c.ID, Status: "testing"}
	if stage == "speed" {
		row.Phase = "speed"
	}
	result := false
	err := checkHelper(ctx, cfg, func(v checkEvent) {
		if v.Type == "progress" || v.Type == "result" {
			row = v.connectionBoardRow
			row.ID = c.ID
			result = v.Type == "result"
			report(row)
		}
	})
	if err != nil || !result {
		row.Phase = ""
		if row.OK > 0 {
			row.Status = "unstable"
		} else {
			row.Status = "down"
		}
		if err != nil {
			row.Detail = safeLog(err.Error())
		} else {
			row.Detail = "measurement stopped before a verdict"
		}
		report(row)
	}
	return
}

func selectCheckCases(host string) ([]string, error) {
	title("CONNECTION TEST", "Transport selection")
	opt(1, "◇", "All transports", "Separate TCP and UDP forwarding")
	opt(2, "◇", "Only some", "Choose one or more")
	opt(3, "◇", "TCP forwarding only", "All supported carriers")
	opt(4, "◇", "UDP forwarding only", "All supported carriers")
	v, err := choose("Select", "1", "1", "2", "3", "4")
	if err != nil {
		return nil, err
	}
	var ids []string
	if v != "2" {
		match := func(c connectionCase) bool {
			return v == "1" || v == "3" && c.Protocol == "tcp" || v == "4" && c.Protocol == "udp"
		}
		for _, c := range connectionCases {
			if !c.Ethernet && !c.XDI && match(c) {
				ids = append(ids, c.ID)
			}
		}
		if v != "4" && net.ParseIP(host).To4() != nil {
			if yes, e := promptBool("Include Ethernet", false); e != nil {
				return nil, e
			} else if yes {
				ids = append(ids, "mekrov-ethernet")
			}
		}
		if yes, e := promptBool("Include Mekrov xDiRvs", false); e != nil {
			return nil, e
		} else if yes {
			for _, c := range connectionCases {
				if c.XDI && match(c) {
					ids = append(ids, c.ID)
				}
			}
		}
		return ids, nil
	}
	for i, c := range connectionCases {
		fmt.Printf("  %2d  %s\n", i+1, checkRowName(c.ID))
	}
	for {
		s, e := prompt("Numbers separated by commas", "1")
		if e != nil {
			return nil, e
		}
		seen := map[string]bool{}
		ids = nil
		ok := true
		for _, part := range strings.Split(s, ",") {
			i, parseErr := strconv.Atoi(strings.TrimSpace(part))
			if e = parseErr; e != nil || i < 1 || i > len(connectionCases) || seen[connectionCases[i-1].ID] {
				ok = false
				break
			}
			id := connectionCases[i-1].ID
			seen[id] = true
			ids = append(ids, id)
		}
		if ok && len(ids) > 0 {
			return ids, nil
		}
		text("  Choose valid, unique transport numbers.", "red")
	}
}
func checkDetails(rows []connectionBoardRow) {
	var bad []connectionBoardRow
	for _, r := range rows {
		if r.TestedPort != "" || r.Detail != "" && (r.Status != "ok" || strings.Contains(r.Detail, "speed varied")) {
			bad = append(bad, r)
		}
	}
	if len(bad) == 0 {
		return
	}
	if !confirm("Show test details") {
		return
	}
	for _, r := range bad {
		text("  "+checkRowName(r.ID)+" · "+r.TestedPort+" · "+safeLog(r.Detail), "gold")
	}
}

func runConnectionTestServer() (retErr error) {
	if err := checkAvailable(); err != nil {
		return err
	}
	title("CONNECTION TEST", "Iran / listening host")
	host, err := promptHost("Public IP or domain", autoHost())
	if err != nil {
		return err
	}
	base, err := promptInt("Free test port range start", 28000, 1024, 65535-3*len(connectionCases)+1)
	if err != nil {
		return err
	}
	opt(1, "◇", "Full Test", "Speed and stability")
	opt(2, "◇", "Gaming", "Ping, jitter and loss only")
	mode, err := choose("Measure", "1", "1", "2")
	if err != nil {
		return err
	}
	ids, err := selectCheckCases(host)
	if err != nil {
		return err
	}
	peer := ""
	xdiPeer := ""
	xdiLogicalID := 0
	xdiLogicalUDP := 0
	exactControl := 0
	if len(ids) == 1 {
		c, _, _ := connectionCaseByID(ids[0])
		if !c.XDI {
			if yes, e := promptBool("Test the exact control port planned for your tunnel", false); e != nil {
				return e
			} else if yes {
				exactControl, err = portAsk("Exact free control port", base)
				if err != nil {
					return err
				}
			}
		}
	}
	xdiPreset := ""
	xdiGuard := false
	for _, id := range ids {
		if id == "mekrov-ethernet" {
			peer, err = promptHost("Foreign server IPv4", peer)
			if err != nil {
				return err
			}
		}
		if (id == "xdi-rvs" || id == "xdi-rvs-udp") && !xdiIP(host, false) && xdiPeer == "" {
			for {
				xdiPeer, err = promptHost("Iran literal IP for xDiRvs", xdiPeer)
				if err != nil {
					return err
				}
				if xdiIP(xdiPeer, false) {
					break
				}
				text("  Enter an IP address (not domain).", "red")
			}
		}
		if (id == "xdi-rvs" || id == "xdi-rvs-udp") && xdiPreset == "" {
			xdiPreset, err = choose("xDiRvs test preset", "turbo", "balance", "turbo", "aggressive")
			if err != nil {
				return err
			}
			xdiGuard, err = promptBool("Use per-tunnel ICMP echo guard (temporary firewall rules only)", true)
			if err != nil {
				return err
			}
		}
		if id == "xdi-rvs" {
			xdiLogicalID, err = pickXDITestLogicalID(xdiLogicalUDP)
		}
		if id == "xdi-rvs-udp" {
			xdiLogicalUDP, err = pickXDITestLogicalID(xdiLogicalID)
		}
		if err != nil {
			return fmt.Errorf("xDiRvs test ID: %w", err)
		}
	}
	idbytes := make([]byte, 4)
	if _, err = rand.Read(idbytes); err != nil {
		return err
	}
	id := "mkvcheck-" + hex.EncodeToString(idbytes)
	master, err := newServer(id, host, "reverse", "tcp", "balanced", "mekrov-tcp", base, base+1, base+2)
	if err != nil {
		return err
	}
	p := connectionPlan{Version: connectionPlanVersion, Build: version, ID: id, Host: host, Base: base, Token: master.Token, Cert: master.CertPEM, Noise: master.NoisePublic, Cases: ids, EthernetPeer: peer, XDIPeerIP: xdiPeer, XDILogicalID: xdiLogicalID, XDILogicalUDP: xdiLogicalUDP, ExactControl: exactControl, XDIPreset: xdiPreset, XDIGuard: xdiGuard, Gaming: mode == "2"}
	if err = p.validate(); err != nil {
		return err
	}
	title("CONNECTION TEST", "Review")
	text(fmt.Sprintf("  %d transports · %s", len(ids), map[bool]string{true: "Gaming", false: "Full Test"}[p.Gaming]), "white")
	var tcpPorts, udpPorts []string
	for _, id := range ids {
		c, _, _ := connectionCaseByID(id)
		port, _, _ := connectionPorts(p, c)
		if c.XDI {
			text(fmt.Sprintf("  xDiRvs: ICMP Echo · %s · guard %t (test ID %d)", p.XDIPreset, p.XDIGuard, connectionXDILogicalID(p, c)), "dim")
			continue
		}
		if c.Ethernet {
			text(fmt.Sprintf("  Ethernet raw carrier: %d", port), "dim")
			continue
		}
		value := strconv.Itoa(port)
		if !isUDPTransport(c.Transport) || c.FRP != "" {
			tcpPorts = append(tcpPorts, value)
		}
		if isUDPTransport(c.Transport) || c.FRP == "kcp" || c.FRP == "quic" {
			udpPorts = append(udpPorts, value)
		}
	}
	if len(tcpPorts) > 0 {
		text("  TCP control: "+strings.Join(tcpPorts, ", "), "dim")
	}
	if len(udpPorts) > 0 {
		text("  UDP control: "+strings.Join(udpPorts, ", "), "dim")
	}
	text("  Allow selected control ports only; raw modes require permission.", "dim")
	if !p.Gaming {
		text("  Full Test measures sustained maximum rates and can use substantial traffic.", "gold")
	}
	text("  PASS applies only to the listed control port, forward protocol and temporary authenticated loopback backend. Public ingress / your real backend are NOT tested.", "gold")
	text("  Existing services and settings are unchanged.", "dim")
	if p.XDIGuard {
		text("  xDiRvs only: per-test ICMP firewall rules will be removed on stop.", "gold")
	}
	if !confirm("Start temporary test") {
		return nil
	}
	sig, cancelSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancelSig()
	ctx, cancel := context.WithTimeout(sig, checkRunLimit)
	defer cancel()
	// Global process logger belongs to this interactive invocation only. The
	// engine daemons on the host are different processes and remain untouched.
	prev := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(prev)
	started := map[string]*connectionInstance{}
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			for _, inst := range started {
				retErr = errors.Join(retErr, inst.close())
			}
		})
	}
	defer cleanup()
	board := newCheckBoard(p.Gaming)
	r := connectionBoardReport{Stage: "Preparing"}
	for _, id := range ids {
		c, _, _ := connectionCaseByID(id)
		r.Rows = append(r.Rows, connectionBoardRow{ID: id, Status: "starting", TestedPort: checkTestedPort(p, c)})
	}
	board.draw(r, true)
	var active []string
	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		c, _, _ := connectionCaseByID(id)
		inst, e := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
		if e != nil {
			checkState(r.Rows, id, connectionBoardRow{Status: "skipped", Detail: e.Error()})
		} else {
			started[id] = inst
			active = append(active, id)
			checkState(r.Rows, id, connectionBoardRow{Status: "waiting"})
		}
		board.draw(r, false)
	}
	if len(active) == 0 {
		r.Stage = "No transport started"
		r.Final = true
		board.draw(r, true)
		cleanup()
		checkDetails(r.Rows)
		return nil
	}
	p.Cases = active
	link, err := encodeConnectionPlan(p)
	if err != nil {
		return err
	}
	title("CONNECTION TEST", "Connect the foreign server")
	text("  Paste this private link into Connection Test on Kharej:", "ice")
	fmt.Println(link)
	text("  Waiting for the peer · Ctrl+C cancels", "gold")
	wait, cw := context.WithTimeout(ctx, 3*time.Minute)
	readyRoutes := checkWaitPeerRoutes(wait, p, func(attempts, ready int, elapsed time.Duration) {
		if board.tty {
			fmt.Printf("\r\033[2K%s", fitLabel(fmt.Sprintf("  %d probes · %d/%d verified · %s", attempts, ready, len(p.Cases), elapsed.Round(time.Second)), columns()-1))
		}
	})
	if board.tty {
		fmt.Println()
	}
	cw()
	if len(readyRoutes) == 0 {
		for _, id := range active {
			checkState(r.Rows, id, connectionBoardRow{Status: "down", Detail: "No authenticated response from peer"})
		}
		r.Stage = "Peer not reached"
		r.Final = true
		board.draw(r, true)
		cleanup()
		checkDetails(r.Rows)
		return nil
	}
	r.Stage = "Checking stability"
	total := 60
	if p.Gaming {
		total = 300
	}
	for _, id := range active {
		checkState(r.Rows, id, connectionBoardRow{Status: "testing", Phase: "connecting", Total: total})
	}
	board.draw(r, true)
	// Independent echo runs in parallel, exactly as upstream; measured rates
	// are deliberately scheduled one at a time to avoid self-interference.
	type update struct {
		id   string
		row  connectionBoardRow
		done bool
	}
	events := make(chan update, 256)
	for _, id := range active {
		c, _, _ := connectionCaseByID(id)
		go func() {
			v := checkMeasure(ctx, p, c, "stability", func(row connectionBoardRow) { events <- update{c.ID, row, false} })
			events <- update{c.ID, v, true}
		}()
	}
	remoteQueue := make(chan connectionBoardReport, 1)
	remoteDone := make(chan struct{})
	remoteCtx, stopRemote := context.WithCancel(ctx)
	var remoteDelivery sync.Mutex
	activeSpeedID := ""
	go func() {
		defer close(remoteDone)
		for {
			select {
			case <-remoteCtx.Done():
				return
			case report := <-remoteQueue:
				remoteDelivery.Lock()
				checkNotifyRemoteRoutes(remoteCtx, p, report, false, activeSpeedID, readyRoutes...)
				remoteDelivery.Unlock()
			}
		}
	}()
	defer func() { stopRemote(); <-remoteDone }()
	relay := func() { r.Sequence++; checkOfferLatest(remoteQueue, checkSanitizeReport(r)) }
	lastNotify := time.Time{}
	refresh := func() {
		board.draw(r, false)
		reportEvery := time.Second
		if routes := checkReportRoutes(p, r, false, readyRoutes...); len(routes) > 0 {
			if c, _, ok := connectionCaseByID(routes[0]); ok && (c.XDI || c.Protocol == "udp") {
				reportEvery = 5 * time.Second
			}
		}
		if time.Since(lastNotify) >= reportEvery {
			relay()
			lastNotify = time.Now()
		}
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	relay()
	for remaining := len(active); remaining > 0; {
		select {
		case u := <-events:
			if u.row.Status == "ok" {
				c, _, _ := connectionCaseByID(u.id)
				u.row = checkVerifyVerdict(p, c, u.row)
			}
			if u.done {
				remaining--
				c, _, _ := connectionCaseByID(u.id)
				u.row = checkResultReason(p, u.row, c, started[u.id], p.Gaming)
			}
			checkState(r.Rows, u.id, u.row)
			refresh()
		case <-ticker.C:
			refresh()
		}
	}
	if !p.Gaming {
		for i := range r.Rows {
			if ctx.Err() != nil {
				break
			}
			if r.Rows[i].Phase != "speed-queued" {
				continue
			}
			id := r.Rows[i].ID
			c, _, _ := connectionCaseByID(id)
			// Drain an earlier report; never send progress on the measured carrier.
			remoteDelivery.Lock()
			activeSpeedID = id
			remoteDelivery.Unlock()
			r.Stage = "Speed test · " + checkRowName(id)
			r.Rows[i].Phase = "speed-down"
			board.draw(r, true)
			relay()
			speedevents := make(chan update, 32)
			go func() {
				v := checkMeasure(ctx, p, c, "speed", func(row connectionBoardRow) { speedevents <- update{id, row, false} })
				speedevents <- update{id, v, true}
			}()
			for running := true; running; {
				select {
				case u := <-speedevents:
					r.Rows[i] = checkVerifyVerdict(p, c, checkMergeSpeed(r.Rows[i], u.row))
					if u.done {
						r.Rows[i] = checkResultReason(p, r.Rows[i], c, started[id], p.Gaming)
					}
					refresh()
					if u.done {
						running = false
					}
				case <-ticker.C:
					refresh()
				}
			}
			remoteDelivery.Lock()
			activeSpeedID = ""
			remoteDelivery.Unlock()
			relay()
		}
	}
	for i := range r.Rows {
		c, _, _ := connectionCaseByID(r.Rows[i].ID)
		r.Rows[i] = checkVerifyVerdict(p, c, r.Rows[i])
		r.Rows[i].TestedPort = checkTestedPort(p, c)
		if r.Rows[i].Status == "testing" || r.Rows[i].Status == "waiting" || r.Rows[i].Status == "starting" {
			r.Rows[i].Status = "skipped"
			r.Rows[i].Phase = ""
			r.Rows[i].Detail = "Test deadline or cancellation"
		}
	}
	r.Stage = "Final result"
	r.Final = true
	r.Sequence++
	r = checkSanitizeReport(r)
	board.draw(r, true)
	stopRemote()
	<-remoteDone
	if ctx.Err() == nil {
		if !checkNotifyRemote(ctx, p, r, false, readyRoutes...) {
			text("  Foreign result delivery not acknowledged.", "gold")
		}
		if !checkNotifyRemote(ctx, p, r, true, readyRoutes...) {
			text("  Stop foreign test with Ctrl+C.", "gold")
		}
	}
	cleanup()
	checkDetails(r.Rows)
	return nil
}

func runConnectionTestClient() (retErr error) {
	if err := checkAvailable(); err != nil {
		return err
	}
	title("CONNECTION TEST", "Kharej / connecting host")
	link, err := readPairLink("Paste test link")
	if err != nil {
		return err
	}
	p, err := decodeConnectionPlan(link)
	if err != nil {
		return err
	}
	text(fmt.Sprintf("  %s · %d transports", p.Host, len(p.Cases)), "dim")
	if p.XDIGuard {
		text("  xDiRvs only: this test requests temporary ICMP firewall rules on THIS host.", "gold")
	}
	if !confirm("Start temporary test") {
		return nil
	}
	sig, cancelSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancelSig()
	ctx, cancel := context.WithTimeout(sig, checkRunLimit+3*time.Minute)
	defer cancel()
	prev := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(prev)
	var started []*connectionInstance
	var wg sync.WaitGroup
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			cancel()
			for _, inst := range started {
				retErr = errors.Join(retErr, inst.close())
			}
			wg.Wait()
		})
	}
	defer cleanup()
	board := newCheckBoard(p.Gaming)
	r := connectionBoardReport{Stage: "Connecting"}
	for _, id := range p.Cases {
		c, _, _ := connectionCaseByID(id)
		r.Rows = append(r.Rows, connectionBoardRow{ID: id, Status: "starting", TestedPort: checkTestedPort(p, c)})
	}
	board.draw(r, true)
	reports := make(chan connectionBoardReport, 1)
	var reportMu sync.Mutex
	assembler := &checkReportAssembler{}
	var queuedSeq uint64
	var queuedFinal bool
	queueReport := func(incoming connectionBoardReport) {
		reportMu.Lock()
		defer reportMu.Unlock()
		if queuedFinal || incoming.Sequence < queuedSeq {
			return
		}
		queuedSeq = incoming.Sequence
		queuedFinal = incoming.Final
		checkOfferLatest(reports, incoming)
	}
	localFailures := map[string]string{}
	finish := make(chan struct{}, 1)
	for _, id := range p.Cases {
		if ctx.Err() != nil {
			break
		}
		c, _, _ := connectionCaseByID(id)
		_, _, target := connectionPorts(p, c)
		cfg := checkHelperConfigFor(p, c, target, "serve")
		bctx, bcancel := context.WithCancel(ctx)
		defer bcancel()
		ready := make(chan error, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			var once sync.Once
			e := checkHelper(bctx, cfg, func(v checkEvent) {
				switch v.Type {
				case "ready":
					once.Do(func() { ready <- nil })
				case "report":
					if incoming, complete := assembler.add(v.Report); complete && validCheckReport(p, incoming) {
						queueReport(incoming)
					}
				case "finished":
					select {
					case finish <- struct{}{}:
					default:
					}
				}
			})
			once.Do(func() {
				if e == nil {
					e = errors.New("test backend stopped")
				}
				ready <- e
			})
		}()
		select {
		case e := <-ready:
			if e != nil {
				bcancel()
				localFailures[id] = checkBoundDetail(e.Error())
				checkState(r.Rows, id, connectionBoardRow{Status: "skipped", Detail: localFailures[id]})
				continue
			}
		case <-time.After(5 * time.Second):
			bcancel()
			localFailures[id] = "Measurement backend timed out"
			checkState(r.Rows, id, connectionBoardRow{Status: "skipped", Detail: localFailures[id]})
			continue
		case <-ctx.Done():
			bcancel()
			return ctx.Err()
		}
		inst, e := startConnectionInstance(ctx, p, c, "client", "", "")
		if e != nil {
			bcancel()
			localFailures[id] = checkBoundDetail(e.Error())
			checkState(r.Rows, id, connectionBoardRow{Status: "skipped", Detail: localFailures[id]})
			continue
		}
		started = append(started, inst)
		checkState(r.Rows, id, connectionBoardRow{Status: "ready"})
		board.draw(r, false)
	}
	if len(started) == 0 {
		r.Stage = "No transport started"
		r.Final = true
		board.draw(r, true)
		cleanup()
		checkDetails(r.Rows)
		return nil
	}
	r.Stage = "Waiting for Iran results"
	board.draw(r, true)
	initialReport := time.NewTimer(4 * time.Minute)
	defer initialReport.Stop()
	initialDeadline := initialReport.C
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	accept := func(incoming connectionBoardReport) {
		if r.Final || incoming.Sequence < r.Sequence {
			return
		}
		for i := range incoming.Rows {
			if why, ok := localFailures[incoming.Rows[i].ID]; ok && incoming.Rows[i].OK == 0 {
				incoming.Rows[i].Detail = checkBoundDetail("Foreign startup: " + why + "; " + incoming.Rows[i].Detail)
				incoming.Rows[i].Status = "skipped"
				incoming.Rows[i].Phase = ""
			}
		}
		r = incoming
	}
	for {
		select {
		case incoming := <-reports:
			accept(incoming)
			initialDeadline = nil
			initialReport.Stop()
			board.draw(r, r.Final)
		case <-initialDeadline:
			for i := range r.Rows {
				if r.Rows[i].Status != "skipped" {
					r.Rows[i].Status = "skipped"
					r.Rows[i].Detail = "No authenticated result received from Iran; not measured"
				}
			}
			r.Stage = "No authenticated report from Iran"
			r.Final = true
			board.draw(r, true)
			cleanup()
			checkDetails(r.Rows)
			return nil
		case <-ticker.C:
			if !r.Final {
				board.draw(r, false)
			}
		case <-finish: // Preserve the last authenticated verdict before cleanup.
			for {
				select {
				case incoming := <-reports:
					accept(incoming)
				default:
					goto finished
				}
			}
		finished:
			if !r.Final {
				r.Stage = "Finished · final result not received"
				r.Final = true
			}
			board.draw(r, true)
			cleanup()
			checkDetails(r.Rows)
			return nil
		case <-ctx.Done():
			if !r.Final {
				r.Stage = "Stopped · final result not received"
				r.Final = true
			}
			board.draw(r, true)
			return nil
		}
	}
}
func validCheckReport(p connectionPlan, r connectionBoardReport) bool {
	if len(r.Rows) == 0 || len(r.Rows) > len(connectionCases) || len(r.Stage) > 100 {
		return false
	}
	seen := map[string]bool{}
	selected := map[string]bool{}
	for _, id := range p.Cases {
		selected[id] = true
	}
	for _, row := range r.Rows {
		c, _, ok := connectionCaseByID(row.ID)
		if !ok || seen[row.ID] || (!selected[row.ID] && row.Status != "skipped") || len(row.Detail) > 1024 || row.OK < 0 || row.Tried < row.OK || row.Total < row.Tried || row.Total > 300 {
			return false
		}
		if row.Status == "ok" && checkVerifyVerdict(p, c, row).Status != "ok" {
			return false
		}
		seen[row.ID] = true
	}
	return true
}
