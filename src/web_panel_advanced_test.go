package main

import (
	"testing"
)

func TestWebPanelPairedSettingsAndCredentialRotation(t *testing.T) {
	c, e := newServer("advanced", "192.0.2.1", "reverse", "tcp", "balanced", "mekrov-tcp", 48000, 443, 443)
	if e != nil {
		t.Fatal(e)
	}
	oldToken, oldNoise := c.Token, c.NoisePublic
	next, e := panelNativePairedEdit(c, panelRequest{Action: "paired", ConfirmName: c.Name, Host: "192.0.2.2", Transport: "wss", ControlPort: 48010, NoiseOverWeb: pointer(true), NoiseCipher: "aes-256-gcm", TLSHybridOnly: pointer(true), EndpointPorts: map[string]int{"wss": 48012}})
	if e != nil {
		t.Fatal(e)
	}
	if next.Host != "192.0.2.2" || next.Endpoints[0].Address != "192.0.2.2:48012" || !next.NoiseOverWeb || next.NoiseCipher != "aes-256-gcm" || next.Token != oldToken || !next.TLSHybridOnly {
		t.Fatal("paired settings not applied")
	}
	if c.Host != "192.0.2.1" || c.Endpoints[0].Address != "192.0.2.1:48000" {
		t.Fatal("mutated old config")
	}
	rev, e := panelNativePairedEdit(c, panelRequest{Action: "revoke", ConfirmName: c.Name})
	if e != nil || rev.Token == oldToken || rev.NoisePublic != oldNoise {
		t.Fatalf("revocation: %v", e)
	}
	rot, e := panelNativePairedEdit(c, panelRequest{Action: "rotate", ConfirmName: c.Name})
	if e != nil || rot.Token == oldToken || rot.NoisePublic == oldNoise {
		t.Fatalf("rotation: %v", e)
	}
	if _, e = panelNativePairedEdit(c, panelRequest{Action: "rotate", ConfirmName: "other"}); e == nil {
		t.Fatal("missing confirmation")
	}
	link, e := makePair(c)
	if e != nil {
		t.Fatal(e)
	}
	client, e := parsePair(link)
	if e != nil {
		t.Fatal(e)
	}
	client.TargetPort = 4040
	newLink, e := makePair(rot)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = panelNativePairedEdit(client, panelRequest{Action: "import-pair", ConfirmName: client.Name, PairingLink: newLink, VerifiedFingerprint: true}); e == nil {
		t.Fatal("credential replacement not confirmed")
	}
	imported, e := panelNativePairedEdit(client, panelRequest{Action: "import-pair", ConfirmName: client.Name, PairingLink: newLink, VerifiedFingerprint: true, ReplaceCredentials: true})
	if e != nil || imported.TargetPort != 4040 || imported.Token != rot.Token {
		t.Fatalf("pair import lost local settings: %v", e)
	}
}
func TestWebPanelPairedDTLSAndFRP(t *testing.T) {
	c, e := newServer("d", "192.0.2.1", "reverse", "udp", "gaming", "dtls", 48000, 443, 443)
	if e != nil {
		t.Fatal(e)
	}
	if e = panelWireSettings(&c, panelRequest{DTLSMutualAuth: pointer(false)}); e == nil {
		t.Fatal("unapproved downgrade")
	}
	if e = panelWireSettings(&c, panelRequest{DTLSMutualAuth: pointer(false), AllowLegacyDTLS: true}); e != nil {
		t.Fatal(e)
	}
	f, e := newFRP("f", "192.0.2.1", "tcp", "tcp", 49000, 443, 443)
	if e != nil {
		t.Fatal(e)
	}
	oldToken := f.Token
	next, e := panelFRPEdit(f, panelRequest{Action: "paired", ConfirmName: f.Name, Transport: "quic", Protocol: "udp", UDPPacketSize: pointer(1400), ControlPort: 49010})
	if e != nil || next.Token != oldToken || next.Carrier != "quic" || next.Protocol != "udp" || next.UDPPacketSize != 1400 {
		t.Fatalf("FRP paired edit failed: %v", e)
	}
	if _, e = panelFRPEdit(f, panelRequest{Action: "rotate"}); e == nil {
		t.Fatal("missing FRP confirmation")
	}
	link, e := frpLink(next)
	if e != nil {
		t.Fatal(e)
	}
	client, e := parseFRPLink(link)
	if e != nil {
		t.Fatal(e)
	}
	client.Target = 1234
	if _, e = panelFRPEdit(client, panelRequest{Action: "import-pair", ConfirmName: client.Name, PairingLink: link}); e == nil {
		t.Fatal("unverified reimport")
	}
	newClient, e := panelFRPEdit(client, panelRequest{Action: "import-pair", ConfirmName: client.Name, PairingLink: link, VerifiedFingerprint: true})
	if e != nil || newClient.Target != 1234 {
		t.Fatalf("lost FRP local settings: %v", e)
	}
}
