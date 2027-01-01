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
	"net"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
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
	err := checkHelper(ctx, checkHelperConfig{Mode: "info"}, func(e checkEvent) { ready = e.Type == "ready" })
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
func checkWaitPeer(ctx context.Context, p connectionPlan) bool {
	for ctx.Err() == nil {
		var wg sync.WaitGroup
		ready := make(chan bool, len(p.Cases))
		for _, id := range p.Cases {
			c, _, _ := connectionCaseByID(id)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if checkProbe(ctx, p, c) {
					ready <- true
				}
			}()
		}
		wg.Wait()
		if len(ready) > 0 {
			return true
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	return false
}
func checkNotifyRemote(ctx context.Context, p connectionPlan, r connectionBoardReport, finish bool) bool {
	// Prefer a TCP case that actually carried verified traffic. The report is
	// authenticated by the component; no new public control listener is opened.
	for _, proto := range []string{"tcp", "udp"} {
		for _, row := range r.Rows {
			c, _, ok := connectionCaseByID(row.ID)
			if !ok || c.Protocol != proto || row.OK == 0 {
				continue
			}
			_, pub, _ := connectionPorts(p, c)
			mode := "report"
			if finish {
				mode = "finish"
			}
			cfg := checkHelperConfigFor(p, c, pub, mode)
			if !finish {
				cfg.Report = checkRowsJSON(r)
			}
			nctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			sent := false
			err := checkHelper(nctx, cfg, func(e checkEvent) { sent = e.Type == "result" && e.Status == "ok" || e.Type == "ready" })
			cancel()
			if err == nil && sent {
				return true
			}
			if ctx.Err() != nil {
				return false
			}
		}
	}
	return false
}
func checkState(rows []connectionBoardRow, id string, row connectionBoardRow) {
	for i := range rows {
		if rows[i].ID == id {
			row.ID = id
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
	base.Down, base.Up = newer.Down, newer.Up
	base.DownPeak, base.UpPeak = newer.DownPeak, newer.UpPeak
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
	opt(1, "◇", "All transports", "Regular carriers; optional raw tests")
	opt(2, "◇", "Only some", "Choose one or more")
	v, err := choose("Select", "1", "1", "2")
	if err != nil {
		return nil, err
	}
	var ids []string
	if v == "1" {
		for _, c := range connectionCases {
			if !c.Ethernet && !c.XDI {
				ids = append(ids, c.ID)
			}
		}
		if net.ParseIP(host).To4() != nil {
			if yes, e := promptBool("Include Ethernet", false); e != nil {
				return nil, e
			} else if yes {
				ids = append(ids, "mekrov-ethernet")
			}
		}
		if yes, e := promptBool("Include Mekrov xDiRvs", false); e != nil {
			return nil, e
		} else if yes {
			ids = append(ids, "xdi-rvs")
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
		if r.Detail != "" && (r.Status != "ok" || strings.Contains(r.Detail, "speed varied")) {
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
		text("  "+checkRowName(r.ID)+" · "+safeLog(r.Detail), "gold")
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
	for _, id := range ids {
		if id == "mekrov-ethernet" {
			peer, err = promptHost("Foreign server IPv4", peer)
			if err != nil {
				return err
			}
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
	p := connectionPlan{Version: connectionPlanVersion, Build: version, ID: id, Host: host, Base: base, Token: master.Token, Cert: master.CertPEM, Noise: master.NoisePublic, Cases: ids, EthernetPeer: peer, Gaming: mode == "2"}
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
			text("  xDiRvs: ICMP Echo", "dim")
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
	text("  Existing services and settings are unchanged.", "dim")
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
		r.Rows = append(r.Rows, connectionBoardRow{ID: id, Status: "starting"})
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
	ready := checkWaitPeer(wait, p)
	cw()
	if !ready {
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
	go func() {
		defer close(remoteDone)
		for {
			select {
			case <-remoteCtx.Done():
				return
			case report := <-remoteQueue:
				checkNotifyRemote(remoteCtx, p, report, false)
			}
		}
	}()
	defer func() { stopRemote(); <-remoteDone }()
	relay := func() {
		snap := r
		snap.Rows = append([]connectionBoardRow(nil), r.Rows...)
		select {
		case remoteQueue <- snap:
		default:
		}
	}
	lastNotify := time.Time{}
	refresh := func() {
		board.draw(r, false)
		if time.Since(lastNotify) > 2*time.Second {
			relay()
			lastNotify = time.Now()
		}
	}
	for remaining := len(active); remaining > 0; {
		u := <-events
		checkState(r.Rows, u.id, u.row)
		if u.done {
			remaining--
		}
		refresh()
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
			baseRow := r.Rows[i]
			r.Stage = "Speed test · " + checkRowName(id)
			r.Rows[i].Phase = "speed"
			board.draw(r, true)
			relay()
			v := checkMeasure(ctx, p, c, "speed", func(row connectionBoardRow) { r.Rows[i] = checkMergeSpeed(baseRow, row); refresh() })
			r.Rows[i] = checkMergeSpeed(baseRow, v)
		}
	}
	for i := range r.Rows {
		if r.Rows[i].Status == "testing" || r.Rows[i].Status == "waiting" || r.Rows[i].Status == "starting" {
			r.Rows[i].Status = "skipped"
			r.Rows[i].Phase = ""
			r.Rows[i].Detail = "Test deadline or cancellation"
		}
	}
	r.Stage = "Final result"
	r.Final = true
	board.draw(r, true)
	stopRemote()
	<-remoteDone
	if ctx.Err() == nil {
		if !checkNotifyRemote(ctx, p, r, false) {
			text("  Foreign result delivery not acknowledged.", "gold")
		}
		if !checkNotifyRemote(ctx, p, r, true) {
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
		r.Rows = append(r.Rows, connectionBoardRow{ID: id, Status: "starting"})
	}
	board.draw(r, true)
	reports := make(chan connectionBoardReport, 16)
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
					var incoming connectionBoardReport
					if json.Unmarshal(v.Report, &incoming) == nil && validCheckReport(p, incoming) {
						select {
						case reports <- incoming:
						default:
						}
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
				checkState(r.Rows, id, connectionBoardRow{Status: "skipped", Detail: e.Error()})
				continue
			}
		case <-time.After(5 * time.Second):
			bcancel()
			checkState(r.Rows, id, connectionBoardRow{Status: "skipped", Detail: "Measurement backend timed out"})
			continue
		case <-ctx.Done():
			bcancel()
			return ctx.Err()
		}
		inst, e := startConnectionInstance(ctx, p, c, "client", "", "")
		if e != nil {
			bcancel()
			checkState(r.Rows, id, connectionBoardRow{Status: "skipped", Detail: e.Error()})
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
	for {
		select {
		case incoming := <-reports:
			r = incoming
			board.draw(r, r.Final)
		case <-finish: // Preserve the last authenticated verdict before cleanup.
			for {
				select {
				case incoming := <-reports:
					r = incoming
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
	for _, row := range r.Rows {
		if _, _, ok := connectionCaseByID(row.ID); !ok || seen[row.ID] || len(row.Detail) > 1024 || row.OK < 0 || row.Tried < row.OK || row.Total < row.Tried || row.Total > 300 {
			return false
		}
		seen[row.ID] = true
	}
	return true
}
