package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Reserve a complete prospective test range in both socket families and
// release before actual engine startup. No external network or host settings.
var connectionFixtureSequence atomic.Uint32

func connectionTestBase(t *testing.T) int {
	t.Helper()
	// Other regression cases deliberately create thousands of ephemeral sockets.
	// Do not sample a contiguous 45-port fixture from the same ephemeral range.
	// Use a checked, rotating, non-ephemeral range on ordinary Linux and reserve
	// every TCP/UDP candidate before returning it.
	for tries := 0; tries < 300; tries++ {
		base := 12000 + int(connectionFixtureSequence.Add(1)%300)*96
		var held []interface{ Close() error }
		ok := true
		for i := 0; i < 3*len(connectionCases); i++ {
			p := base + i
			a, err := net.Listen("tcp", addrFor("127.0.0.1", p))
			if err != nil {
				ok = false
				break
			}
			held = append(held, a)
			b, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
			if err != nil {
				ok = false
				break
			}
			held = append(held, b)
		}
		for _, s := range held {
			s.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free local fixture range")
	return 0
}

func connectionFixture(t *testing.T, host string, ids []string) (connectionPlan, Config) {
	t.Helper()
	base := connectionTestBase(t)
	id := "mkvcheck-fixture"
	master, err := newServer(id, host, "reverse", "tcp", "balanced", "mekrov-tcp", base, base+1, base+2)
	if err != nil {
		t.Fatal(err)
	}
	return connectionPlan{Version: connectionPlanVersion, Build: version, ID: id, Host: host, Base: base, Token: master.Token, Cert: master.CertPEM, Noise: master.NoisePublic, Cases: ids}, master
}
func TestConnectionPlanRoundTrip(t *testing.T) {
	ids := []string{}
	for _, c := range connectionCases {
		ids = append(ids, c.ID)
	}
	p, master := connectionFixture(t, "192.0.2.10", ids)
	p.EthernetPeer = "198.51.100.20"
	p.XDILogicalID = 54321
	p.XDILogicalUDP = 54322
	link, err := encodeConnectionPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(link) > 3500 || strings.Contains(link, "PRIVATE KEY") {
		t.Fatal("oversize/insecure link")
	}
	restored, err := decodeConnectionPlan(link)
	if err != nil {
		t.Fatal(err)
	}
	if restored.XDILogicalUDP != p.XDILogicalUDP || restored.XDILogicalID != p.XDILogicalID || restored.EthernetPeer != p.EthernetPeer || len(restored.Cases) != len(ids) {
		t.Fatal("lost case list")
	}
	occupied := map[int]bool{}
	tokens := map[string]bool{}
	for _, id := range ids {
		c, _, _ := connectionCaseByID(id)
		a, b, d := connectionPorts(p, c)
		for _, port := range []int{a, b, d} {
			if occupied[port] {
				t.Fatal("port collision")
			}
			occupied[port] = true
		}
		token := base64.RawURLEncoding.EncodeToString(connectionKey(p, c, "carrier"))
		if tokens[token] {
			t.Fatal("token reused")
		}
		tokens[token] = true
		if c.FRP != "" || c.XDI {
			continue
		}
		srv, err := connectionCoreConfig(p, c, "server", master.KeyPEM, master.NoisePrivate)
		if err != nil {
			t.Fatal(id, err)
		}
		cli, err := connectionCoreConfig(p, c, "client", "", "")
		if err != nil {
			t.Fatal(id, err)
		}
		if srv.PublishHost != "127.0.0.1" || cli.TargetHost != "127.0.0.1" || srv.Token != cli.Token || cli.KeyPEM != "" || cli.NoisePrivate != "" || len(srv.Endpoints) != 1 {
			t.Fatal("unsafe or mismatched case", id)
		}
	}
	p.Build = "other-build"
	if _, err = encodeConnectionPlan(p); err == nil {
		t.Fatal("mixed build accepted")
	}
	p.Build = version
	p.Cases = append(p.Cases, p.Cases[0])
	if _, err = encodeConnectionPlan(p); err == nil {
		t.Fatal("duplicate case accepted")
	}
}
func TestConnectionChallengeRejectsForgery(t *testing.T) {
	key := []byte("test-secret-key")
	req, err := connectionRequest(key, connectionUpload, 4)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("test")
	reply := connectionReply(key, req, data)
	if err = verifyConnectionReply(key, req, reply, data); err != nil {
		t.Fatal(err)
	}
	if verifyConnectionReply(key, req, reply, []byte("fake")) == nil {
		t.Fatal("corrupt payload accepted")
	}
	other, _ := connectionRequest(key, connectionUpload, 4)
	if verifyConnectionReply(key, other, reply, data) == nil {
		t.Fatal("stale nonce accepted")
	}
	bad := append([]byte(nil), req...)
	bad[8] = connectionDownload
	if _, _, err = parseConnectionRequest(key, bad, connectionMaxPayload); err == nil {
		t.Fatal("tampered operation accepted")
	}
	if _, _, err = parseConnectionRequest([]byte("bad-key"), req, connectionMaxPayload); err == nil {
		t.Fatal("wrong key accepted")
	}
}
func TestConnectionBackendActualTCPUDP(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		t.Run(proto, func(t *testing.T) {
			key := []byte("actual-test-key")
			b, err := startConnectionBackend(proto, 0, key)
			if err != nil {
				t.Fatal(err)
			}
			defer b.close()
			address := ""
			if proto == "tcp" {
				address = b.ln.Addr().String()
			} else {
				address = b.udp.LocalAddr().String()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			r := measureConnection(ctx, proto, address, key)
			if r.Received != 5 || !r.UploadOK || !r.DownloadOK || r.Up <= 0 || r.Down <= 0 || r.UpBytes == 0 || r.DownBytes == 0 {
				t.Fatalf("measurement failed: %+v", r)
			}
			wrongCtx, wrongCancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
			defer wrongCancel()
			if _, err = connectionTransfer(wrongCtx, proto, address, []byte("wrong"), connectionPing, 0); err == nil {
				t.Fatal("wrong key got response")
			}
			if _, err = boundedConnectionTransfer(ctx, proto, address, key, connectionFinish, 0, time.Second); err != nil {
				t.Fatal(err)
			}
			select {
			case <-b.finished:
			case <-time.After(time.Second):
				t.Fatal("authenticated finish not signaled")
			}

		})
	}
}
func TestConnectionActualNativeTransports(t *testing.T) {
	for _, c := range connectionCases {
		if c.FRP != "" || c.XDI || c.Ethernet {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			p, master := connectionFixture(t, "127.0.0.1", []string{c.ID})
			_, pub, target := connectionPorts(p, c)
			key := connectionKey(p, c, "payload")
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			backend, err := startConnectionBackend(c.Protocol, target, key)
			if err != nil {
				t.Fatal(err)
			}
			defer backend.close()
			server, err := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
			if err != nil {
				t.Fatal(err)
			}
			defer server.close()
			client, err := startConnectionInstance(ctx, p, c, "client", "", "")
			if err != nil {
				t.Fatal(err)
			}
			defer client.close()
			address := addrFor("127.0.0.1", pub)
			for {
				_, err = boundedConnectionTransfer(ctx, c.Protocol, address, key, connectionPing, 0, 500*time.Millisecond)
				if err == nil {
					break
				}
				if ctx.Err() != nil {
					t.Fatalf("no authenticated probe: %v", err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			size := 64 << 10
			if c.Protocol == "udp" {
				size = connectionMaxDatagram
			}
			for _, op := range []byte{connectionUpload, connectionDownload} {
				if _, err = boundedConnectionTransfer(ctx, c.Protocol, address, key, op, size, 5*time.Second); err != nil {
					t.Fatal(op, err)
				}
			}
			r := measureConnection(ctx, c.Protocol, address, key)
			if r.Received != 5 || !r.UploadOK || !r.DownloadOK || r.Up <= 0 || r.Down <= 0 {
				t.Fatalf("actual measured path failed: %+v", r)
			}
			t.Logf("actual %s carrier: %d bytes each way integrity, measured %d up / %d down bytes; %.2f/%.2f Mbps, RTT %.1f ms", c.ID, size, r.UpBytes, r.DownBytes, r.Up, r.Down, r.RTTms)
		})
	}
}
func TestConnectionActualFRPCarriers(t *testing.T) {
	dir := os.Getenv("MEKROV_FRP_TEST_DIR")
	if dir == "" {
		t.Skip("official FRP fixture unavailable")
	}
	old := connectionFRPBinaryPath
	defer func() { connectionFRPBinaryPath = old }()
	connectionFRPBinaryPath = func(role string) string {
		if role == "server" {
			return filepath.Join(dir, "frps")
		}
		return filepath.Join(dir, "frpc")
	}
	for _, c := range connectionCases {
		if c.FRP == "" {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			p, master := connectionFixture(t, "127.0.0.1", []string{c.ID})
			_, pub, target := connectionPorts(p, c)
			key := connectionKey(p, c, "payload")
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			backend, err := startConnectionBackend(c.Protocol, target, key)
			if err != nil {
				t.Fatal(err)
			}
			defer backend.close()
			server, err := startConnectionInstance(ctx, p, c, "server", master.KeyPEM, master.NoisePrivate)
			if err != nil {
				t.Fatal(err)
			}
			defer server.close()
			client, err := startConnectionInstance(ctx, p, c, "client", "", "")
			if err != nil {
				t.Fatal(err)
			}
			defer client.close()
			address := addrFor("127.0.0.1", pub)
			for {
				_, err = boundedConnectionTransfer(ctx, c.Protocol, address, key, connectionPing, 0, 500*time.Millisecond)
				if err == nil {
					break
				}
				if ctx.Err() != nil {
					t.Fatalf("no authenticated probe: %v; server %v; client %v", err, server.failure(), client.failure())
				}
				time.Sleep(100 * time.Millisecond)
			}
			size := 64 << 10
			if c.Protocol == "udp" {
				size = connectionMaxDatagram
			}
			for _, op := range []byte{connectionUpload, connectionDownload} {
				if _, err = boundedConnectionTransfer(ctx, c.Protocol, address, key, op, size, 5*time.Second); err != nil {
					t.Fatal(op, err)
				}
			}
			r := measureConnection(ctx, c.Protocol, address, key)
			if r.Received != 5 || !r.UploadOK || !r.DownloadOK || r.Up <= 0 || r.Down <= 0 {
				t.Fatalf("actual measured adapter path failed: %+v", r)
			}
			t.Logf("actual %s adapter: measured %d up / %d down bytes; %.2f/%.2f Mbps, RTT %.1f ms", c.ID, r.UpBytes, r.DownBytes, r.Up, r.Down, r.RTTms)
		})
	}
}

func TestConnectionAdapterCleanupFailureIsNotHidden(t *testing.T) {
	inst := &connectionInstance{externalClose: func() error { return errors.New("retained test unit") }}
	if err := inst.close(); err == nil || !strings.Contains(err.Error(), "retained test unit") {
		t.Fatal("cleanup failure hidden", err)
	}
}

func TestCheckTCPMeasurementCapacityHasHeadroom(t *testing.T) {
	for _, c := range connectionCases {
		if c.XDI || c.FRP != "" || c.Ethernet {
			continue
		}
		p, m := connectionFixture(t, "127.0.0.1", []string{c.ID})
		cfg, e := connectionCoreConfig(p, c, "server", m.KeyPEM, m.NoisePrivate)
		if e != nil {
			t.Fatal(e)
		}
		if c.Protocol == "tcp" && cfg.MaxStreams < 2*64+32 {
			t.Fatalf("%s speed stage can hit synthetic quota %d", c.ID, cfg.MaxStreams)
		}
		if c.Protocol == "udp" && cfg.MaxStreams != 64 {
			t.Fatalf("%s unexpected UDP test quota %d", c.ID, cfg.MaxStreams)
		}
	}
}
