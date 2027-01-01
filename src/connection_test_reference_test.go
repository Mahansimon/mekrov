package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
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
	if !connecting || r.Status != "down" || r.OK != 0 || r.Down != 0 || r.Up != 0 {
		t.Fatalf("connecting=%v result=%+v", connecting, r)
	}
}
