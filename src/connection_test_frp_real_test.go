package main

import (
	"context"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Use real bundled FRP and measurement adapter, not a TCP-open surrogate.
func TestCheckFRPQUICRejectsWrongBackendThenMeasures(t *testing.T) {
	bin, dir := os.Getenv("MEKROV_MEASURE_TEST_BINARY"), os.Getenv("MEKROV_FRP_TEST_DIR")
	if bin == "" || dir == "" {
		t.Skip("actual FRP/helper fixtures required")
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
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	p, master := connectionFixture(t, "127.0.0.1", []string{"frp-quic", "frp-quic-udp"})
	type fixture struct {
		c    connectionCase
		stop context.CancelFunc
		done chan error
	}
	var fs []fixture
	start := func(c connectionCase, correct bool) (context.CancelFunc, chan error) {
		_, _, target := connectionPorts(p, c)
		cfg := checkHelperConfigFor(p, c, target, "serve")
		if !correct {
			cfg.Key = hex.EncodeToString(make([]byte, 32))
		}
		bctx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		ready := make(chan bool, 1)
		go func() {
			done <- checkHelper(bctx, cfg, func(e checkEvent) {
				if e.Type == "ready" {
					ready <- true
				}
			})
		}()
		select {
		case <-ready:
		case e := <-done:
			stop()
			t.Fatal(e)
		case <-time.After(4 * time.Second):
			stop()
			t.Fatal("helper not ready")
		}
		return stop, done
	}
	for _, id := range p.Cases {
		c, _, _ := connectionCaseByID(id)
		s, e := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
		if e != nil {
			t.Fatal(e)
		}
		defer s.close()
		cl, e := startConnectionInstance(ctx, p, c, "client", "", "")
		if e != nil {
			t.Fatal(e)
		}
		defer cl.close()
		stop, done := start(c, c.Protocol == "udp")
		fs = append(fs, fixture{c, stop, done})
	}
	defer func() {
		for _, f := range fs {
			f.stop()
			<-f.done
		}
	}()
	c := fs[0].c
	_, pub, _ := connectionPorts(p, c)
	deadline := time.Now().Add(10 * time.Second)
	for {
		con, e := net.DialTimeout("tcp", addrFor("127.0.0.1", pub), 300*time.Millisecond)
		if e == nil {
			con.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("FRP published TCP socket never opened", e)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if checkProbe(ctx, p, c) {
		t.Fatal("wrong backend counted as verified")
	}
	probeCtx, probeStop := context.WithTimeout(ctx, 2*time.Second)
	bad := checkMeasure(probeCtx, p, c, "stability", func(connectionBoardRow) {})
	probeStop()
	if bad.Status != "down" || bad.OK != 0 {
		t.Fatal("false pass on listening FRP with wrong backend", bad)
	}
	fs[0].stop()
	<-fs[0].done
	fs[0].stop, fs[0].done = start(c, true)
	// Verify both modes concurrently, matching the actual test runner.
	type result struct {
		c connectionCase
		r connectionBoardRow
	}
	results := make(chan result, 2)
	for _, f := range fs {
		go func(c connectionCase) {
			results <- result{c, checkMeasure(ctx, p, c, "stability", func(connectionBoardRow) {})}
		}(f.c)
	}
	for range fs {
		got := <-results
		if got.r.OK != 60 || got.r.Total != 60 {
			t.Fatal(got)
		}
		if got.c.Protocol == "tcp" {
			if got.r.Phase != "speed-queued" {
				t.Fatal(got)
			}
			speed := checkMeasure(ctx, p, got.c, "speed", func(connectionBoardRow) {})
			merged := checkVerifyVerdict(p, got.c, checkMergeSpeed(got.r, speed))
			if merged.Status != "ok" {
				t.Fatal(merged)
			}
			t.Logf("FRP QUIC TCP: 60/60 + measured both directions %.2f / %.2f", merged.Down, merged.Up)
		} else {
			if checkVerifyVerdict(p, got.c, got.r).Status != "ok" {
				t.Fatal(got)
			}
			t.Log("FRP QUIC UDP: 60/60 authenticated echoes")
		}
	}
}
