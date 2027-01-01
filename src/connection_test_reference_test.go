package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Opt in to the actual compiled upstream component in CI and integration runs.
func TestCheckActualReferenceEngine(t *testing.T) {
	bin := os.Getenv("MEKROV_MEASURE_TEST_BINARY")
	if bin == "" {
		t.Skip("actual upstream helper not supplied")
	}
	old := checkHelperBinary
	checkHelperBinary = bin
	defer func() { checkHelperBinary = old }()
	if err := checkAvailable(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	p, master := connectionFixture(t, "127.0.0.1", []string{"mekrov-tcp", "quic-datagram"})
	p.Gaming = true
	for _, id := range p.Cases {
		t.Run(id, func(t *testing.T) {
			c, _, _ := connectionCaseByID(id)
			_, _, target := connectionPorts(p, c)
			bctx, stop := context.WithCancel(ctx)
			defer stop()
			ready := make(chan bool, 1)
			report := make(chan connectionBoardReport, 1)
			assembler := &checkReportAssembler{}
			finished := make(chan bool, 1)
			done := make(chan error, 1)
			go func() {
				done <- checkHelper(bctx, checkHelperConfigFor(p, c, target, "serve"), func(v checkEvent) {
					switch v.Type {
					case "ready":
						ready <- true
					case "report":
						if r, ok := assembler.add(v.Report); ok {
							report <- r
						}
					case "finished":
						finished <- true
					}
				})
			}()
			select {
			case <-ready:
			case e := <-done:
				t.Fatal(e)
			case <-time.After(4 * time.Second):
				t.Fatal("helper not ready")
			}
			srv, e := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
			if e != nil {
				t.Fatal(e)
			}
			defer srv.close()
			cli, e := startConnectionInstance(ctx, p, c, "client", "", "")
			if e != nil {
				t.Fatal(e)
			}
			defer cli.close()
			if !checkWaitPeer(ctx, connectionPlan{Version: p.Version, Build: p.Build, ID: p.ID, Host: p.Host, Base: p.Base, Token: p.Token, Cert: p.Cert, Noise: p.Noise, Cases: []string{id}}) {
				t.Fatal("no peer")
			}
			// The foreign board receives a real authenticated connecting row
			// even before the first timed echo; no fabricated success count.
			pending := connectionBoardReport{Rows: []connectionBoardRow{{ID: id, Status: "testing", Phase: "connecting", Total: 300}}, Stage: "Checking stability", Sequence: 1}
			if !checkNotifyRemote(ctx, p, pending, false, id) {
				t.Fatal("initial zero-echo report not acknowledged")
			}
			select {
			case got := <-report:
				if got.Sequence != 1 || got.Rows[0].OK != 0 || got.Rows[0].Phase != "connecting" {
					t.Fatal(got)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("no initial progress report")
			}
			var events int
			r := checkMeasure(ctx, p, c, "stability", func(connectionBoardRow) { events++ })
			if r.Status != "ok" || r.OK != 300 || r.Total != 300 || events < 300 {
				t.Fatalf("%+v / events %d", r, events)
			}
			bp := connectionBoardReport{Rows: []connectionBoardRow{r}, Stage: "Final result", Final: true, Sequence: 2}
			if c.Protocol == "udp" {
				for _, other := range connectionCases {
					if other.ID != id {
						d := sha256.Sum256([]byte(other.ID))
						bp.Rows = append(bp.Rows, connectionBoardRow{ID: other.ID, Status: "skipped", Detail: fmt.Sprintf("%x", d)})
					}
				}
			}
			if !checkNotifyRemote(ctx, p, bp, false) {
				t.Fatal("result report not acknowledged")
			}
			select {
			case got := <-report:
				if len(got.Rows) != len(bp.Rows) || got.Rows[0].OK != 300 || got.Sequence != bp.Sequence {
					t.Fatal(got)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("no mirrored result")
			}
			if !checkNotifyRemote(ctx, p, bp, true) {
				t.Fatal("finish not acknowledged")
			}
			select {
			case <-finished:
			case <-time.After(3 * time.Second):
				t.Fatal("no finish event")
			}
			select {
			case e := <-done:
				if e != nil {
					t.Fatal(e)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("helper did not exit")
			}
		})
	}
}

func TestCheckActualFullReferenceEngine(t *testing.T) {
	bin := os.Getenv("MEKROV_MEASURE_TEST_BINARY")
	if bin == "" {
		t.Skip("actual upstream helper not supplied")
	}
	old := checkHelperBinary
	checkHelperBinary = bin
	defer func() { checkHelperBinary = old }()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	p, master := connectionFixture(t, "127.0.0.1", []string{"mekrov-tcp"})
	c, _, _ := connectionCaseByID("mekrov-tcp")
	_, _, target := connectionPorts(p, c)
	ready := make(chan bool, 1)
	done := make(chan error, 1)
	bctx, stop := context.WithCancel(ctx)
	defer func() { stop(); <-done }()
	go func() {
		done <- checkHelper(bctx, checkHelperConfigFor(p, c, target, "serve"), func(v checkEvent) {
			if v.Type == "ready" {
				ready <- true
			}
		})
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("helper not ready")
	}
	srv, e := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
	if e != nil {
		t.Fatal(e)
	}
	defer srv.close()
	cli, e := startConnectionInstance(ctx, p, c, "client", "", "")
	if e != nil {
		t.Fatal(e)
	}
	defer cli.close()
	if !checkWaitPeer(ctx, p) {
		t.Fatal("no peer")
	}
	stability := checkMeasure(ctx, p, c, "stability", func(connectionBoardRow) {})
	if stability.OK != 60 || stability.Total != 60 || stability.Phase != "speed-queued" {
		t.Fatalf("stability %+v", stability)
	}
	speed := checkMeasure(ctx, p, c, "speed", func(connectionBoardRow) {})
	if speed.Status != "ok" || speed.Down <= 0 || speed.Up <= 0 || speed.DownPeak < speed.Down || speed.UpPeak < speed.Up {
		t.Fatalf("speed %+v", speed)
	}
	r := checkMergeSpeed(stability, speed)
	t.Logf("Actual upstream full test: %d/%d echoes, ping %.1f ms, peak DL %.1f UL %.1f Mb/s (local)", r.OK, r.Total, r.RTT, r.DownPeak, r.UpPeak)
}

// A real PTY harness for the exact menu entry point, with only the executable
// path injected. This is intentionally skipped in regular test runs.
func TestConnectionMenuInteractiveHarness(t *testing.T) {
	if os.Getenv("MEKROV_MENU_PTY") != "1" {
		t.Skip("manual PTY harness")
	}
	bin := os.Getenv("MEKROV_MEASURE_TEST_BINARY")
	if bin == "" {
		t.Fatal("helper required")
	}
	checkHelperBinary = bin
	if dir := os.Getenv("MEKROV_FRP_TEST_DIR"); dir != "" {
		connectionFRPBinaryPath = func(role string) string {
			if role == "server" {
				return filepath.Join(dir, "frps")
			}
			return filepath.Join(dir, "frpc")
		}
	}
	if err := connectionTestMenu(); err != nil {
		t.Fatal(err)
	}
}

func TestCheckActualAllRegularReferenceCarriers(t *testing.T) {
	bin := os.Getenv("MEKROV_MEASURE_TEST_BINARY")
	if bin == "" {
		t.Skip("actual upstream helper not supplied")
	}
	old := checkHelperBinary
	checkHelperBinary = bin
	defer func() { checkHelperBinary = old }()
	frpdir := os.Getenv("MEKROV_FRP_TEST_DIR")
	oldFRP := connectionFRPBinaryPath
	defer func() { connectionFRPBinaryPath = oldFRP }()
	if frpdir != "" {
		connectionFRPBinaryPath = func(role string) string {
			if role == "server" {
				return filepath.Join(frpdir, "frps")
			}
			return filepath.Join(frpdir, "frpc")
		}
	}
	for _, c := range connectionCases {
		if c.Ethernet || c.XDI {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			if c.FRP != "" && frpdir == "" {
				t.Skip("official FRP fixture unavailable")
			}
			p, master := connectionFixture(t, "127.0.0.1", []string{c.ID})
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, _, target := connectionPorts(p, c)
			ready := make(chan bool, 1)
			done := make(chan error, 1)
			bctx, stop := context.WithCancel(ctx)
			defer func() { stop(); <-done }()
			go func() {
				done <- checkHelper(bctx, checkHelperConfigFor(p, c, target, "serve"), func(v checkEvent) {
					if v.Type == "ready" {
						ready <- true
					}
				})
			}()
			select {
			case <-ready:
			case <-time.After(4 * time.Second):
				t.Fatal("helper not ready")
			}
			srv, e := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
			if e != nil {
				t.Fatal(e)
			}
			defer srv.close()
			cli, e := startConnectionInstance(ctx, p, c, "client", "", "")
			if e != nil {
				t.Fatal(e)
			}
			defer cli.close()
			if !checkWaitPeer(ctx, p) {
				t.Fatal("no actual authenticated upstream probe")
			}
			t.Logf("Actual upstream echo through %s verified", c.ID)
		})
	}
}

func TestCheckActualUnreachableShowsConnectingNoFakeEcho(t *testing.T) {
	bin := os.Getenv("MEKROV_MEASURE_TEST_BINARY")
	if bin == "" {
		t.Skip("actual upstream helper not supplied")
	}
	old := checkHelperBinary
	checkHelperBinary = bin
	defer func() { checkHelperBinary = old }()
	p, _ := connectionFixture(t, "127.0.0.1", []string{"mekrov-tcp"})
	c, _, _ := connectionCaseByID("mekrov-tcp")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	connecting := false
	r := checkMeasure(ctx, p, c, "stability", func(row connectionBoardRow) {
		if row.Phase == "connecting" && row.Total == 60 && row.OK == 0 {
			connecting = true
		}
	})
	if !connecting || r.Status != "skipped" || r.OK != 0 || r.Down != 0 || r.Up != 0 {
		t.Fatalf("connecting=%v result=%+v", connecting, r)
	}
}

// Exercise the actual released measurement component with one foreign
// backend arriving after the first path was already authenticated.
func TestCheckActualDelayedForeignReadiness(t *testing.T) {
	bin := os.Getenv("MEKROV_MEASURE_TEST_BINARY")
	if bin == "" {
		t.Skip("actual upstream helper not supplied")
	}
	old := checkHelperBinary
	checkHelperBinary = bin
	defer func() { checkHelperBinary = old }()
	p, master := connectionFixture(t, "127.0.0.1", []string{"mekrov-tcp", "tcp-tls"})
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	for _, id := range p.Cases {
		c, _, _ := connectionCaseByID(id)
		srv, err := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.close()
	}
	first, _, _ := connectionCaseByID(p.Cases[0])
	second, _, _ := connectionCaseByID(p.Cases[1])
	start := func(c connectionCase) (*connectionInstance, context.CancelFunc, chan error, error) {
		_, _, target := connectionPorts(p, c)
		bctx, stop := context.WithCancel(ctx)
		ready := make(chan struct{}, 1)
		done := make(chan error, 1)
		go func() {
			done <- checkHelper(bctx, checkHelperConfigFor(p, c, target, "serve"), func(v checkEvent) {
				if v.Type == "ready" {
					ready <- struct{}{}
				}
			})
		}()
		select {
		case <-ready:
		case e := <-done:
			stop()
			return nil, nil, nil, e
		case <-ctx.Done():
			stop()
			<-done
			return nil, nil, nil, ctx.Err()
		}
		cli, err := startConnectionInstance(ctx, p, c, "client", "", "")
		if err != nil {
			stop()
			<-done
			return nil, nil, nil, err
		}
		return cli, stop, done, nil
	}
	cli, stop, done, err := start(first)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cli.close(); stop(); <-done }()
	// Establish that the first case alone can already carry authenticated data.
	if !checkWaitPeer(ctx, connectionPlan{Version: p.Version, Build: p.Build, ID: p.ID, Host: p.Host, Base: p.Base, Token: p.Token, Cert: p.Cert, Noise: p.Noise, Cases: []string{first.ID}}) {
		t.Fatal("first path not ready")
	}
	result := make(chan []string, 1)
	go func() { result <- checkWaitPeerRoutes(ctx, p) }()
	select {
	case got := <-result:
		t.Fatalf("first path prematurely ended rendezvous: %v", got)
	case <-time.After(1500 * time.Millisecond):
	}
	cli2, stop2, done2, err := start(second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cli2.close(); stop2(); <-done2 }()
	select {
	case got := <-result:
		if len(got) != 2 || got[0] != first.ID || got[1] != second.ID {
			t.Fatalf("missing actual late path: %v", got)
		}
		t.Logf("actual authenticated routes ready despite delayed foreign startup: %v", got)
	case <-ctx.Done():
		t.Fatal("rendezvous did not complete")
	}
}

// All regular modes in one shared test run, not 25 isolated sequential
// fixtures. This detects cross-case port, key and helper conflicts.
func TestCheckActualConcurrentRegularReadiness(t *testing.T) {
	bin, dir := os.Getenv("MEKROV_MEASURE_TEST_BINARY"), os.Getenv("MEKROV_FRP_TEST_DIR")
	if bin == "" || dir == "" {
		t.Skip("actual bundled helper and FRP required")
	}
	old, oldFRP := checkHelperBinary, connectionFRPBinaryPath
	checkHelperBinary = bin
	connectionFRPBinaryPath = func(role string) string {
		if role == "server" {
			return filepath.Join(dir, "frps")
		}
		return filepath.Join(dir, "frpc")
	}
	defer func() { checkHelperBinary = old; connectionFRPBinaryPath = oldFRP }()
	ids := []string{}
	for _, c := range connectionCases {
		if !c.XDI && !c.Ethernet {
			ids = append(ids, c.ID)
		}
	}
	p, master := connectionFixture(t, "127.0.0.1", ids)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	for _, id := range ids {
		c, _, _ := connectionCaseByID(id)
		srv, err := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
		if err != nil {
			t.Fatalf("%s server: %v", id, err)
		}
		defer srv.close()
	}
	type backend struct {
		stop context.CancelFunc
		done chan error
	}
	startBackend := func(c connectionCase, correct bool) (backend, error) {
		_, _, port := connectionPorts(p, c)
		cfg := checkHelperConfigFor(p, c, port, "serve")
		if !correct {
			cfg.Key = strings.Repeat("00", 32)
		}
		bctx, stop := context.WithCancel(ctx)
		ready := make(chan struct{}, 1)
		done := make(chan error, 1)
		go func() {
			done <- checkHelper(bctx, cfg, func(v checkEvent) {
				if v.Type == "ready" {
					ready <- struct{}{}
				}
			})
		}()
		select {
		case <-ready:
			return backend{stop, done}, nil
		case e := <-done:
			stop()
			return backend{}, fmt.Errorf("backend exited: %v", e)
		case <-ctx.Done():
			stop()
			<-done
			return backend{}, ctx.Err()
		}
	}
	type client struct {
		id   string
		inst *connectionInstance
		b    backend
		err  error
	}
	jobs := make(chan string, len(ids))
	results := make(chan client, len(ids))
	for _, id := range ids {
		jobs <- id
	}
	close(jobs)
	for i := 0; i < checkStartupWorkers; i++ {
		go func() {
			for id := range jobs {
				c, _, _ := connectionCaseByID(id)
				back, e := startBackend(c, false)
				if e != nil {
					results <- client{id: id, err: e}
					continue
				}
				cl, e := startConnectionInstance(ctx, p, c, "client", "", "")
				results <- client{id: id, inst: cl, b: back, err: e}
			}
		}()
	}
	clients := map[string]client{}
	defer func() {
		for _, v := range clients {
			if v.inst != nil {
				v.inst.close()
			}
			if v.b.stop != nil {
				v.b.stop()
				<-v.b.done
			}
		}
	}()
	for range ids {
		v := <-results
		clients[v.id] = v
		if v.err != nil || v.inst == nil {
			t.Errorf("%s client: %v", v.id, v.err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	// Same actual listeners/carriers, but wrong payload authentication.
	// An unrelated/bogus endpoint, open port or registered proxy cannot pass.
	badCtx, stopBad := context.WithTimeout(ctx, 25*time.Second)
	var tried atomic.Int32
	gotBad := checkWaitPeerRoutesWithProbe(badCtx, p, func(cctx context.Context, p connectionPlan, c connectionCase) bool {
		tried.Add(1)
		return checkProbe(cctx, p, c)
	}, time.Minute)
	stopBad()
	if len(gotBad) != 0 || tried.Load() != int32(len(ids)) {
		t.Fatalf("wrong backend probe matrix: false successes %v, attempts %d/%d", gotBad, tried.Load(), len(ids))
	}
	t.Logf("%d actual carriers rejected wrong backend credentials; no false OK", tried.Load())
	// Swap only the disposable loopback backends; do not rebuild carriers or
	// change their public control ports.
	for _, id := range ids {
		v := clients[id]
		v.b.stop()
		<-v.b.done
		v.b = backend{}
		clients[id] = v
		c, _, _ := connectionCaseByID(id)
		back, e := startBackend(c, true)
		if e != nil {
			t.Fatalf("%s correct backend: %v", id, e)
		}
		v.b = back
		clients[id] = v
	}
	got := checkWaitPeerRoutes(ctx, p)
	if len(got) != len(ids) {
		t.Fatalf("authenticated readiness %d/%d: %v", len(got), len(ids), got)
	}
	t.Logf("%d simultaneous real carriers verified with their own authenticated TCP/UDP echo", len(got))

	if os.Getenv("MEKROV_FULL_CHECK_MATRIX") != "1" {
		return
	}
	// The separate release gate gives EVERY regular case its actual complete
	// stability measurement, then real measured speeds for every TCP forward.
	// This is an integrity/false-positive test on loopback, not a WAN speed
	// comparison; intentionally concurrent speed fixtures may compete for CPU.
	type measured struct {
		id  string
		row connectionBoardRow
	}
	measuredRows := make(chan measured, len(ids))
	for _, id := range ids {
		go func(id string) {
			c, _, _ := connectionCaseByID(id)
			measuredRows <- measured{id, checkMeasure(ctx, p, c, "stability", func(connectionBoardRow) {})}
		}(id)
	}
	stable := map[string]connectionBoardRow{}
	for range ids {
		v := <-measuredRows
		c, _, _ := connectionCaseByID(v.id)
		if v.row.OK != 60 || v.row.Total != 60 || v.row.Tried != 60 {
			t.Errorf("%s full stability: %+v", v.id, v.row)
		} else if c.Protocol == "tcp" && v.row.Phase != "speed-queued" {
			t.Errorf("%s didn't reach speed stage: %+v", v.id, v.row)
		} else if c.Protocol == "udp" && checkVerifyVerdict(p, c, v.row).Status != "ok" {
			t.Errorf("%s UDP did not verify: %+v", v.id, v.row)
		}
		stable[v.id] = v.row
	}
	if t.Failed() {
		t.FailNow()
	}
	t.Logf("All %d regular paths completed exactly 60/60 authenticated replies", len(stable))
	speedJobs := make(chan string, len(ids))
	speedCount := 0
	for _, id := range ids {
		c, _, _ := connectionCaseByID(id)
		if c.Protocol == "tcp" {
			speedJobs <- id
			speedCount++
		}
	}
	close(speedJobs)
	for i := 0; i < 4; i++ {
		go func() {
			for id := range speedJobs {
				c, _, _ := connectionCaseByID(id)
				v := checkMeasure(ctx, p, c, "speed", func(connectionBoardRow) {})
				measuredRows <- measured{id, checkVerifyVerdict(p, c, checkMergeSpeed(stable[id], v))}
			}
		}()
	}
	for i := 0; i < speedCount; i++ {
		v := <-measuredRows
		if v.row.Status != "ok" || v.row.Down <= 0 || v.row.Up <= 0 || v.row.DownPeak < v.row.Down || v.row.UpPeak < v.row.Up {
			t.Errorf("%s real bidirectional speed invalid: %+v", v.id, v.row)
		} else {
			t.Logf("%s real bidirectional sample; DL %.2f UL %.2f Mb/s (local, concurrent integrity only)", v.id, v.row.Down, v.row.Up)
		}
	}
	t.Logf("%d TCP speed cases exercised by the actual reference component", speedCount)
}

// A completed failed reachability window is DOWN; local cancellation in the
// earlier regression is SKIPPED. These must never be conflated.
func TestCheckActualUnreachableCompletedDown(t *testing.T) {
	bin := os.Getenv("MEKROV_MEASURE_TEST_BINARY")
	if bin == "" {
		t.Skip("actual upstream helper not supplied")
	}
	old := checkHelperBinary
	checkHelperBinary = bin
	defer func() { checkHelperBinary = old }()
	p, _ := connectionFixture(t, "127.0.0.1", []string{"mekrov-tcp"})
	c, _, _ := connectionCaseByID(p.Cases[0])
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	r := checkMeasure(ctx, p, c, "stability", func(connectionBoardRow) {})
	if r.Status != "down" || r.OK != 0 || r.Down != 0 || r.Up != 0 || !strings.Contains(r.Detail, "never carried traffic") {
		t.Fatalf("completed unavailable transport misclassified: %+v", r)
	}
	t.Log("completed no-traffic window explicitly DOWN")
}

// The existing GitHub Actions workflow supplies the real helper and Python.
// Keep the independent asymmetric calibration within that established gate.
func TestCheckActualSpeedCalibration(t *testing.T) {
	bin := os.Getenv("MEKROV_MEASURE_TEST_BINARY")
	if bin == "" {
		t.Skip("actual reference helper not supplied")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "../scripts/test_connection_speed_calibration.py", bin)
	out, e := cmd.CombinedOutput()
	if e != nil || !strings.Contains(string(out), "PASS: independently calibrated asymmetric rates") {
		t.Fatalf("calibration: %v\n%s", e, out)
	}
	t.Log(string(out))
}
