package main

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func peerTestClient(t *testing.T, s Config) Config {
	t.Helper()
	p, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(p)
	if err != nil {
		t.Fatal(err)
	}
	c.ListenHost = "127.0.0.1"
	c.MaxStreams, c.CapacityMode = 256, "fixed"
	return c
}

func TestPeerCredentialRotationAndReplacementUI(t *testing.T) {
	a, err := newServer("same", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 7070, 2053, 3000)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newServer("same", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 7071, 2054, 3000)
	if err != nil {
		t.Fatal(err)
	}
	if samePairingSecret(a.Token, b.Token) || a.CertPEM == b.CertPEM || a.NoisePublic == b.NoisePublic {
		t.Fatal("independent tunnels share credentials")
	}
	previous := a
	rotated, err := rotatePeerCredential(a, false)
	if err != nil {
		t.Fatal(err)
	}
	if samePairingSecret(rotated.Token, a.Token) {
		t.Fatal("rotation reused token")
	}
	expected := a
	expected.Token = rotated.Token
	if !reflect.DeepEqual(expected, rotated) || !reflect.DeepEqual(previous, a) {
		t.Fatal("credential-only rotation changed pinned identity or settings")
	}
	all, err := rotatePeerCredential(a, true)
	if err != nil {
		t.Fatal(err)
	}
	if samePairingSecret(all.Token, a.Token) || all.NoisePublic == a.NoisePublic || all.CertPEM == a.CertPEM {
		t.Fatal("full rotation kept old identity")
	}
	ac, bc, rc := peerTestClient(t, a), peerTestClient(t, b), peerTestClient(t, rotated)
	ac.Name = "custom-local-alias"
	refresh := ac
	refresh.Name = "different-exported-name"
	refresh.ServicePort++
	if !samePairedCredentials(ac, refresh) || samePairedCredentials(ac, bc) || samePairedCredentials(ac, rc) {
		t.Fatal("host/local alias confused with credential identity")
	}
	if _, err = rotatePeerCredential(ac, false); err == nil {
		t.Fatal("client issued its own credential")
	}
	out := uiInput(t, "\n", func() {
		if confirmPairReplacement(ac, bc) {
			t.Fatal("different credential accepted by default")
		}
	})
	if !strings.Contains(out, "selected client custom-local-alias") || strings.Contains(out, ac.Token) || strings.Contains(out, bc.Token) {
		t.Fatal("warning missing or credential leaked")
	}
	uiInput(t, "y\n", func() {
		if !confirmPairReplacement(ac, rc) {
			t.Fatal("explicit credential rotation denied")
		}
	})
	uiInput(t, "", func() {
		if !confirmPairReplacement(ac, refresh) {
			t.Fatal("known credential refresh asked for replacement")
		}
	})
	// Re-import after revocation or certificate renewal preserves local ports by default.
	ac.TargetPort = 4000
	uiInput(t, "\n", func() { preserveLocalClientPort(ac, &rc) })
	if rc.TargetPort != 4000 {
		t.Fatal("local backend port silently overwritten")
	}
	rc.TargetPort = 3000
	uiInput(t, "y\n", func() { preserveLocalClientPort(ac, &rc) })
	if rc.TargetPort != 3000 {
		t.Fatal("explicit new backend port denied")
	}
	ac.Direction = "direct"
	rc.Direction = "direct"
	ac.ServicePort = 5000
	uiInput(t, "\n", func() { preserveLocalClientPort(ac, &rc) })
	if rc.ServicePort != 5000 {
		t.Fatal("custom local published port silently overwritten")
	}
}

func TestPeerCredentialNoSameRoleReuse(t *testing.T) {
	s, err := newServer("same", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 7070, 2053, 3000)
	if err != nil {
		t.Fatal(err)
	}
	c := peerTestClient(t, s)
	c.Name = "client"
	load := func(n string) (Config, error) {
		if n == "server" {
			return s, nil
		}
		return c, nil
	}
	for _, candidate := range []Config{s, c} {
		if err := checkPairReuse(candidate, "", []string{"server", "client"}, load); err == nil {
			t.Fatalf("duplicate %s secret accepted", candidate.Role)
		}
	}
	// Local integration or advanced loopback setups may intentionally use a
	// matching client/server on the same host, but not duplicate same-role instances.
	if err := checkPairReuse(s, "server", []string{"server", "client"}, load); err != nil {
		t.Fatal(err)
	}
	if err := checkPairReuse(c, "client", []string{"server", "client"}, load); err != nil {
		t.Fatal(err)
	}
	rotated, err := rotatePeerCredential(s, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPairReuse(rotated, "", []string{"server", "client"}, load); err != nil {
		t.Fatal(err)
	}
}

func TestPeerCredentialRevokesSelectedTunnelOnly(t *testing.T) {
	for _, carrier := range []string{"mekrov-tcp", "tcp-tls"} {
		t.Run(carrier, func(t *testing.T) {
			target := echoTCP(t)
			setup := func(name string) Config {
				s, err := newServer(name, "127.0.0.1", "reverse", "tcp", "balanced", carrier, freePort(t, false), freePort(t, false), target)
				if err != nil {
					t.Fatal(err)
				}
				s.ListenHost = "127.0.0.1"
				s.MaxStreams = 256
				s.CapacityMode = "fixed"
				return s
			}
			start := func(c Config) *Engine {
				e, err := NewEngine(c)
				if err != nil {
					t.Fatal(err)
				}
				if err = e.Start(); err != nil {
					e.Close()
					t.Fatal(err)
				}
				t.Cleanup(func() { e.Close(); e.Wait() })
				return e
			}
			a, b := setup("peer-a"), setup("peer-b")
			ca, cb := peerTestClient(t, a), peerTestClient(t, b)
			sa, sb := start(a), start(b)
			ea, eb := start(ca), start(cb)
			waitOnline(t, sa, ea)
			waitOnline(t, sb, eb)
			if carrier == "mekrov-tcp" {
				waitLanes(t, sa, 4)
				waitLanes(t, sb, 4)
			}
			flowsA, flowsB := openCapacity(t, a.ServicePort, 4), openCapacity(t, b.ServicePort, 4)
			oldB := sb.Status().LastConnectedAt
			// Restart only A to activate revocation; B keeps its existing sessions.
			ea.Close()
			sa.Close()
			ea.Wait()
			sa.Wait()
			newA, err := rotatePeerCredential(a, false)
			if err != nil {
				t.Fatal(err)
			}
			server := start(newA)
			newClient := peerTestClient(t, newA)
			for i, badToken := range []string{ca.Token, cb.Token} {
				bad := newClient
				bad.Token = badToken
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				conn, err := dialTransport(ctx, bad, bad.Endpoints[0])
				if err == nil {
					err = authenticate(ctx, conn, bad.Token, false)
					conn.Close()
				}
				cancel()
				if err == nil {
					t.Fatalf("unauthorized credential %d accepted", i)
				}
				for j, flow := range flowsB {
					if err = capacityEcho(flow, j+100+i*10); err != nil {
						t.Fatalf("peer B interrupted: %v", err)
					}
				}
			}
			for i, flow := range flowsA {
				if err := capacityEcho(flow, i+200); err == nil {
					t.Fatal("old peer A flow survived revocation")
				}
			}
			client := start(newClient)
			waitOnline(t, server, client)
			if carrier == "mekrov-tcp" {
				waitLanes(t, server, 4)
			}
			newFlows := openCapacity(t, newA.ServicePort, 4)
			for i, flow := range append(newFlows, flowsB...) {
				if err := capacityEcho(flow, i+300); err != nil {
					t.Fatalf("new/retained flow: %v", err)
				}
			}
			if sb.Status().LastConnectedAt != oldB {
				t.Fatal("unrelated peer B reconnected")
			}
		})
	}
}

func TestPeerCredentialDTLSRevocation(t *testing.T) {
	for _, mutual := range []bool{false, true} {
		t.Run(fmt.Sprintf("mutual-%t", mutual), func(t *testing.T) {
			s, err := newServer("peer-dtls", "127.0.0.1", "reverse", "udp", "balanced", "dtls", freePort(t, true), freePort(t, true), freePort(t, true))
			if err != nil {
				t.Fatal(err)
			}
			s.ListenHost = "127.0.0.1"
			s.DTLSMutualAuth = mutual
			old := peerTestClient(t, s)
			s, err = rotatePeerCredential(s, false)
			if err != nil {
				t.Fatal(err)
			}
			a, err := listenDTLS(s, s.Endpoints[0])
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			peer, err := dialDTLS(ctx, old, old.Endpoints[0])
			if err == nil {
				defer peer.Close()
				accepted, err := a.Accept(ctx)
				if err == nil {
					accepted.Close()
					cancel()
					t.Fatal("old DTLS credential accepted")
				}
			}
			cancel()
			newClient := peerTestClient(t, s)
			ctx, cancel = context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			live, err := dialDTLS(ctx, newClient, newClient.Endpoints[0])
			if err != nil {
				t.Fatal(err)
			}
			defer live.Close()
			accepted, err := a.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer accepted.Close()
			if err := live.SendDatagram([]byte("new authorization")); err != nil {
				t.Fatal(err)
			}
			got, err := accepted.RecvDatagram(ctx)
			if err != nil || string(got) != "new authorization" {
				t.Fatal("new DTLS credential not usable", err)
			}
		})
	}
}
