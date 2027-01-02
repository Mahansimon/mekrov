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
	"os"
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

const (
	checkRunLimit          = 30 * time.Minute
	checkProbeWorkers      = 6
	checkStartupWorkers    = 4
	checkMeasureWorkers    = 8
	checkBackendReadyLimit = 15 * time.Second
	checkFinalReportGrace  = 8 * time.Second
)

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
	// A private process group ensures cancellation also stops any helper
	// descendants retaining its stdout; never signal an existing service.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM, Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.Stdin = bytes.NewReader(append(data, '\n'))
	cmd.Stderr = io.Discard
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	// CommandContext kills the immediate child, but an inherited stdout FD
	// can otherwise keep Scanner blocked after cancellation. Explicitly
	// close our pipe on cancellation so temporary test cleanup is bounded.
	stopPipe := context.AfterFunc(ctx, func() { _ = pipe.Close() })
	defer stopPipe()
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
	if ctx.Err() != nil {
		return ctx.Err()
	}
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

// A successful probe is evidence for only its own transport. Waiting for the
// first successful route used to start EVERY test while Kharej was still
// starting other engines. Accumulate per-case readiness until all are ready
// or the existing rendezvous deadline expires; preserve partial evidence.
func checkWaitPeerRoutes(ctx context.Context, p connectionPlan, progress ...func(int, int, time.Duration)) []string {
	return checkWaitPeerRoutesWithProbe(ctx, p, checkProbe, time.Second, progress...)
}

func checkWaitPeerRoutesWithProbe(ctx context.Context, p connectionPlan, probe func(context.Context, connectionPlan, connectionCase) bool, interval time.Duration, progress ...func(int, int, time.Duration)) []string {
	start := time.Now()
	attempts := 0
	verified := make(map[string]bool, len(p.Cases))
	for ctx.Err() == nil && len(verified) < len(p.Cases) {
		jobs := make(chan connectionCase, len(p.Cases))
		type probeResult struct {
			id string
			ok bool
		}
		results := make(chan probeResult, len(p.Cases))
		for _, id := range p.Cases {
			if !verified[id] {
				c, _, _ := connectionCaseByID(id)
				jobs <- c
			}
		}
		close(jobs)
		var wg sync.WaitGroup
		workers := min(checkProbeWorkers, len(jobs))
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for c := range jobs {
					if ctx.Err() != nil {
						return
					}
					results <- probeResult{c.ID, probe(ctx, p, c)}
				}
			}()
		}
		wg.Wait()
		close(results)
		for result := range results {
			attempts++
			if result.ok {
				verified[result.id] = true
			}
		}
		if len(progress) > 0 && progress[0] != nil {
			progress[0](attempts, len(verified), time.Since(start))
		}
		if len(verified) == len(p.Cases) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(interval):
		}
	}
	var ids []string
	for _, id := range p.Cases {
		if verified[id] {
			ids = append(ids, id)
		}
	}
	return ids
}

func checkWaitPeer(ctx context.Context, p connectionPlan) bool {
	return len(checkWaitPeerRoutes(ctx, p)) > 0
}

// Once genuine stability evidence is complete, failed temporary engines
// need not keep reconnecting throughout a throughput sample. Keep anything
// that carried replies (including unstable report paths). Only retire
// zero-echo failed cases when a TCP speed candidate is actually available.
func checkRetiredSpeedCases(r connectionBoardReport) []string {
	hasSpeed := false
	for _, row := range r.Rows {
		if row.Phase == "speed-queued" || strings.HasPrefix(row.Phase, "speed-") || row.Phase == "speed" || (r.Final && !checkUDP(row) && row.Total > 0 && row.OK == row.Total) {
			hasSpeed = true
			break
		}
	}
	if !hasSpeed {
		return nil
	}
	var ids []string
	for _, row := range r.Rows {
		if row.OK == 0 && (row.Status == "down" || row.Status == "skipped") {
			ids = append(ids, row.ID)
		}
	}
	return ids
}

// Instances is only this invocation's in-memory temporary registry.
// Retain a failed cleanup for a final retry instead of losing ownership.
func closeRetiredCheckInstances(instances map[string]*connectionInstance, ids []string) (retErr error) {
	for _, id := range ids {
		if inst := instances[id]; inst != nil {
			if err := inst.close(); err != nil {
				retErr = errors.Join(retErr, err)
				continue
			}
			delete(instances, id)
		}
	}
	return retErr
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
	// Only explicitly retired cases are excluded; an unsuccessful
	// retirement notice must not remove possible report fallback routes.
	for _, id := range r.Retired {
		delete(good, id)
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
	if base.OK > 0 && (base.Status == "down" || base.Status == "skipped") {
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
			// A failed local helper or cancelled measurement is not a
			// completed reachability test. DOWN requires a real verdict.
			row.Status = "skipped"
		}
		if err != nil {
			row.Detail = "Measurement incomplete: " + safeLog(err.Error())
		} else {
			row.Detail = "Measurement stopped before a verdict"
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
	// Global process logger belongs to this interactive invocation only. The
	// engine daemons on the host are different processes and remain untouched.
	prev := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(prev)
	board := newCheckBoard(p.Gaming)
	return executeConnectionTestServer(sig, p, master, connectionTestView{
		draw: board.draw,
		pair: func(link string) {
			title("CONNECTION TEST", "Connect the foreign server")
			text("  Paste this private link into Connection Test on Kharej:", "ice")
			fmt.Println(link)
			text("  Waiting for the peer · Ctrl+C cancels", "gold")
		},
		wait: func(attempts, ready, total int, elapsed time.Duration) {
			if board.tty {
				fmt.Printf("\r\033[2K%s", fitLabel(fmt.Sprintf("  %d probes · %d/%d verified · %s", attempts, ready, total, elapsed.Round(time.Second)), columns()-1))
			}
		},
		waitDone: func() {
			if board.tty {
				fmt.Println()
			}
		},
		detail: checkDetails,
		note:   func(s string) { text(s, "gold") },
	})
}

// Transport-independent reporting and cancellation allow both the terminal and
// the authenticated web panel to use the exact same measured Connection Test.
type connectionTestView struct {
	draw     func(connectionBoardReport, bool)
	pair     func(string)
	wait     func(int, int, int, time.Duration)
	waitDone func()
	detail   func([]connectionBoardRow)
	note     func(string)
}

func executeConnectionTestServer(sig context.Context, p connectionPlan, master Config, view connectionTestView) (retErr error) {
	ids := p.Cases
	ctx, cancel := context.WithTimeout(sig, checkRunLimit)
	defer cancel()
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
	r := connectionBoardReport{Stage: "Preparing"}
	for _, id := range ids {
		c, _, _ := connectionCaseByID(id)
		r.Rows = append(r.Rows, connectionBoardRow{ID: id, Status: "starting", TestedPort: checkTestedPort(p, c)})
	}
	view.draw(r, true)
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
		view.draw(r, false)
	}
	if len(active) == 0 {
		r.Stage = "No transport started"
		r.Final = true
		view.draw(r, true)
		cleanup()
		view.detail(r.Rows)
		return nil
	}
	p.Cases = active
	link, err := encodeConnectionPlan(p)
	if err != nil {
		return err
	}
	view.pair(link)
	wait, cw := context.WithTimeout(ctx, 3*time.Minute)
	readyRoutes := checkWaitPeerRoutes(wait, p, func(attempts, ready int, elapsed time.Duration) {
		view.wait(attempts, ready, len(p.Cases), elapsed)
	})
	view.waitDone()
	cw()
	// Even if no initial route responded, run the real independent
	// measurement unless the overall test was cancelled. A late peer may
	// establish during the measurement window. Never synthesize DOWN
	// for every row merely because the rendezvous probe did not succeed.
	if ctx.Err() != nil {
		for _, id := range active {
			checkState(r.Rows, id, connectionBoardRow{Status: "skipped", Detail: "Test cancelled before measurement"})
		}
		r.Stage = "Cancelled before measurement"
		r.Final = true
		view.draw(r, true)
		cleanup()
		view.detail(r.Rows)
		return nil
	}
	r.Stage = "Checking stability"
	total := 60
	if p.Gaming {
		total = 300
	}
	for _, id := range active {
		checkState(r.Rows, id, connectionBoardRow{Status: "waiting", Phase: "queued", Total: total})
	}
	view.draw(r, true)
	// Limit concurrent echo workers. Launching all 28 heavyweight helpers
	// at once can itself compete with the tunnel and other host services.
	// Each queued case gets its own complete timing budget when launched.
	type update struct {
		id   string
		row  connectionBoardRow
		done bool
	}
	events := make(chan update, 256)
	jobs := make(chan string, len(active))
	// Probe-verified routes first, then cases that did not respond during
	// rendezvous. Those still get their full independent connection test.
	readySet := make(map[string]bool, len(readyRoutes))
	for _, id := range readyRoutes {
		readySet[id] = true
		jobs <- id
	}
	for _, id := range active {
		if !readySet[id] {
			jobs <- id
		}
	}
	close(jobs)
	for i := 0; i < min(checkMeasureWorkers, len(active)); i++ {
		go func() {
			for id := range jobs {
				c, _, _ := connectionCaseByID(id)
				if ctx.Err() != nil {
					events <- update{id, connectionBoardRow{ID: id, Status: "skipped", Detail: "Test cancelled before measurement"}, true}
					continue
				}
				v := checkMeasure(ctx, p, c, "stability", func(row connectionBoardRow) { events <- update{c.ID, row, false} })
				events <- update{c.ID, v, true}
			}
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
		view.draw(r, false)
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
		// Tell the foreign process which zero-echo temporary engines are
		// finished before timing bulk transfers. They are never existing
		// services. Avoid reconnect storms competing with the measured path.
		var failed []string
		for _, id := range checkRetiredSpeedCases(r) {
			if started[id] != nil {
				failed = append(failed, id)
			}
		}
		if len(failed) > 0 && ctx.Err() == nil {
			r.Stage = "Preparing speed test"
			r.Retired = append([]string(nil), failed...)
			r.Sequence++
			remoteDelivery.Lock()
			delivered := checkNotifyRemote(ctx, p, checkSanitizeReport(r), false, readyRoutes...)
			remoteDelivery.Unlock()
			if delivered {
				retErr = errors.Join(retErr, closeRetiredCheckInstances(started, failed))
			} else {
				r.Retired = nil
			}
		}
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
			view.draw(r, true)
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
			if r.Rows[i].OK > 0 {
				r.Rows[i].Status = "unstable"
			}
			r.Rows[i].Phase = ""
			r.Rows[i].Detail = "Test deadline or cancellation; measurement incomplete"
		}
	}
	r.Stage = "Final result"
	r.Final = true
	r.Sequence++
	r = checkSanitizeReport(r)
	view.draw(r, true)
	stopRemote()
	<-remoteDone
	if ctx.Err() == nil {
		delivered := checkNotifyRemote(ctx, p, r, false, readyRoutes...)
		if !delivered {
			view.note("Foreign result delivery not acknowledged.")
		}
		if !checkNotifyRemote(ctx, p, r, true, readyRoutes...) {
			if delivered {
				view.note("Finish ACK missing; foreign stops after its verified final report.")
			} else {
				view.note("Stop foreign test with Ctrl+C if still waiting.")
			}
		}
	}
	cleanup()
	view.detail(r.Rows)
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
	prev := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(prev)
	board := newCheckBoard(p.Gaming)
	return executeConnectionTestClient(sig, p, connectionTestView{draw: board.draw, detail: checkDetails})
}

func executeConnectionTestClient(sig context.Context, p connectionPlan, view connectionTestView) (retErr error) {
	ctx, cancel := context.WithTimeout(sig, checkRunLimit+3*time.Minute)
	defer cancel()
	started := map[string]*connectionInstance{}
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
	r := connectionBoardReport{Stage: "Connecting"}
	for _, id := range p.Cases {
		c, _, _ := connectionCaseByID(id)
		r.Rows = append(r.Rows, connectionBoardRow{ID: id, Status: "starting", TestedPort: checkTestedPort(p, c)})
	}
	view.draw(r, true)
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
	// Run independent startup jobs in a bounded pool; a slow backend must
	// not consume the connection budget of every case that follows it.
	type startupResult struct {
		id   string
		inst *connectionInstance
		err  error
	}
	startCases := make(chan string, len(p.Cases))
	startResults := make(chan startupResult, len(p.Cases))
	for _, id := range p.Cases {
		startCases <- id
	}
	close(startCases)
	var xdiStartMu sync.Mutex
	startOne := func(id string) startupResult {
		if ctx.Err() != nil {
			return startupResult{id: id, err: ctx.Err()}
		}
		c, _, _ := connectionCaseByID(id)
		_, _, target := connectionPorts(p, c)
		cfg := checkHelperConfigFor(p, c, target, "serve")
		bctx, bcancel := context.WithCancel(ctx)
		ready := make(chan error, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer bcancel()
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
		timer := time.NewTimer(checkBackendReadyLimit)
		defer timer.Stop()
		select {
		case e := <-ready:
			if e != nil {
				bcancel()
				return startupResult{id: id, err: fmt.Errorf("measurement backend startup: %w", e)}
			}
		case <-timer.C:
			bcancel()
			return startupResult{id: id, err: errors.New("measurement backend did not become ready within 15s")}
		case <-ctx.Done():
			bcancel()
			return startupResult{id: id, err: ctx.Err()}
		}
		// xDiRvs invokes the shared local service manager; keep these two
		// optional starts serialized even while independent adapters start.
		if c.XDI {
			xdiStartMu.Lock()
			defer xdiStartMu.Unlock()
		}
		inst, e := startConnectionInstance(ctx, p, c, "client", "", "")
		if e != nil {
			bcancel()
			return startupResult{id: id, err: fmt.Errorf("temporary transport startup: %w", e)}
		}
		return startupResult{id: id, inst: inst}
	}
	for i := 0; i < min(checkStartupWorkers, len(p.Cases)); i++ {
		go func() {
			for id := range startCases {
				startResults <- startOne(id)
			}
		}()
	}
	for range p.Cases {
		v := <-startResults
		if v.err != nil {
			localFailures[v.id] = checkBoundDetail(v.err.Error())
			checkState(r.Rows, v.id, connectionBoardRow{Status: "skipped", Detail: localFailures[v.id]})
		} else {
			started[v.id] = v.inst
			checkState(r.Rows, v.id, connectionBoardRow{Status: "ready"})
		}
		view.draw(r, false)
	}
	if len(started) == 0 {
		r.Stage = "No transport started"
		r.Final = true
		view.draw(r, true)
		cleanup()
		view.detail(r.Rows)
		return nil
	}
	r.Stage = "Waiting for Iran results"
	view.draw(r, true)
	// A route may be established late in a later queued measurement
	// group. Account for the rendezvous plus every initial connect window
	// before declaring report delivery unavailable (max 9 minutes).
	groups := (len(p.Cases) + checkMeasureWorkers - 1) / checkMeasureWorkers
	initialReport := time.NewTimer(5*time.Minute + time.Duration(groups)*time.Minute)
	defer initialReport.Stop()
	initialDeadline := initialReport.C
	// A complete authenticated final report is already a terminal result.
	// Give the independent FINISH handshake time to arrive, but never
	// strand the foreign menu if that final acknowledgement is lost.
	var finalTimer *time.Timer
	var finalDeadline <-chan time.Time
	defer func() {
		if finalTimer != nil {
			finalTimer.Stop()
		}
	}()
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
		if !p.Gaming && !incoming.Final && (incoming.Stage == "Preparing speed test" || strings.HasPrefix(incoming.Stage, "Speed test")) {
			retErr = errors.Join(retErr, closeRetiredCheckInstances(started, incoming.Retired))
		}
		r = incoming
	}
	for {
		select {
		case incoming := <-reports:
			accept(incoming)
			initialDeadline = nil
			initialReport.Stop()
			view.draw(r, r.Final)
			if r.Final && finalTimer == nil {
				finalTimer = time.NewTimer(checkFinalReportGrace)
				finalDeadline = finalTimer.C
			}
		case <-finalDeadline:
			cleanup()
			view.detail(r.Rows)
			return nil
		case <-initialDeadline:
			for i := range r.Rows {
				if r.Rows[i].Status != "skipped" {
					r.Rows[i].Status = "skipped"
					r.Rows[i].Detail = "No authenticated result received from Iran; not measured"
				}
			}
			r.Stage = "No authenticated report from Iran"
			r.Final = true
			view.draw(r, true)
			cleanup()
			view.detail(r.Rows)
			return nil
		case <-ticker.C:
			if !r.Final {
				view.draw(r, false)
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
			view.draw(r, true)
			cleanup()
			view.detail(r.Rows)
			return nil
		case <-ctx.Done():
			if !r.Final {
				r.Stage = "Stopped · final result not received"
				r.Final = true
			}
			view.draw(r, true)
			if finalTimer != nil {
				cleanup()
				view.detail(r.Rows)
			}
			return nil
		}
	}
}
func validCheckReport(p connectionPlan, r connectionBoardReport) bool {
	if len(r.Rows) == 0 || len(r.Rows) > len(connectionCases) || len(r.Stage) > 100 {
		return false
	}
	seen := map[string]bool{}
	failed := map[string]bool{}
	selected := map[string]bool{}
	for _, id := range p.Cases {
		selected[id] = true
	}
	for _, row := range r.Rows {
		c, _, ok := connectionCaseByID(row.ID)
		if !ok || seen[row.ID] || (!selected[row.ID] && row.Status != "skipped") || len(row.Detail) > 1024 || row.OK < 0 || row.Tried < row.OK || row.Total < row.Tried || row.Total > 300 {
			return false
		}
		switch row.Status {
		case "ok", "down", "unstable", "skipped":
		case "waiting", "ready", "starting", "testing":
			if r.Final {
				return false
			}
		default:
			return false
		}
		if row.Status == "ok" && checkVerifyVerdict(p, c, row).Status != "ok" {
			return false
		}
		seen[row.ID] = true
		if row.OK == 0 && (row.Status == "down" || row.Status == "skipped") {
			failed[row.ID] = true
		}
	}
	retired := map[string]bool{}
	for _, id := range r.Retired {
		if p.Gaming || !selected[id] || !failed[id] || retired[id] {
			return false
		}
		retired[id] = true
	}
	if r.Final {
		for _, id := range p.Cases {
			if !seen[id] {
				return false
			}
		}
	}
	return true
}
