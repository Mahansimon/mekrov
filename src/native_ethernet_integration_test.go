package main

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func TestEthernetRouteDiscovery(t *testing.T) {
	local, remote := net.IPv4(192, 0, 2, 10), net.IPv4(198, 51, 100, 20)
	var routes []ethernetRoute
	if err := json.Unmarshal([]byte(`[{"dst":"198.51.100.20","gateway":"192.0.2.1","dev":"eth0","prefsrc":"192.0.2.10"}]`), &routes); err != nil {
		t.Fatal(err)
	}
	dev, hop, err := parseEthernetRoute(routes, local, remote)
	if err != nil || dev != "eth0" || hop != "192.0.2.1" {
		t.Fatal(dev, hop, err)
	}
	var neighbors []ethernetNeighbor
	if err = json.Unmarshal([]byte(`[{"dst":"192.0.2.1","dev":"eth0","lladdr":"02:00:00:00:00:01","state":["STALE"]}]`), &neighbors); err != nil {
		t.Fatal(err)
	}
	mac, err := parseEthernetNeighbor(neighbors, dev, hop)
	if err != nil || mac.String() != "02:00:00:00:00:01" {
		t.Fatal(mac, err)
	}
	neighbors[0].State = []string{"FAILED"}
	if _, err = parseEthernetNeighbor(neighbors, dev, hop); err == nil {
		t.Fatal("failed neighbor accepted")
	}
	if _, _, err = parseEthernetRoute(routes, remote, local); err == nil {
		t.Fatal("wrong local route accepted")
	}
	routes[0].Gateway = ""
	_, hop, err = parseEthernetRoute(routes, local, remote)
	if err != nil || hop != remote.String() {
		t.Fatal("direct next hop", hop, err)
	}
}
func TestEthernetUnitIsolation(t *testing.T) {
	s, err := newServer("ethlab", "192.0.2.10", "reverse", "tcp", "balanced", "mekrov-tcp", 9010, 2053, 2053)
	if err != nil {
		t.Fatal(err)
	}
	classic := unitText(s)
	if strings.Contains(classic, "CAP_NET_RAW") || strings.Contains(classic, "AF_PACKET") {
		t.Fatal("classic got raw privileges")
	}
	s.PacketCarrier = nativePacketLabMode
	s.PacketPeerIPv4 = "198.51.100.20"
	if err = s.Validate(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unitText(s), "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW") || !strings.Contains(unitText(s), "AF_NETLINK AF_PACKET") {
		t.Fatal("missing dedicated raw privileges")
	}
	link, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(link)
	if err != nil {
		t.Fatal(err)
	}
	if c.PacketPeerIPv4 != "" || !ethernetPeer(c).Equal(net.ParseIP(s.Host)) || !ethernetPeer(s).Equal(net.ParseIP(s.PacketPeerIPv4)) {
		t.Fatal("peer role or pairing mismatch")
	}
	if !strings.Contains(unitText(c), "CAP_NET_RAW") {
		t.Fatal("client missing limited capability")
	}
	s.PacketCarrier = ""
	s.PacketPeerIPv4 = ""
	if unitText(s) != classic {
		t.Fatal("switch back changed classic service")
	}
}
func TestEthernetOptionNine(t *testing.T) {
	s, err := newServer("ethui", "192.0.2.10", "reverse", "tcp", "balanced", "mekrov-tcp", 9010, 2053, 2053)
	if err != nil {
		t.Fatal(err)
	}
	uiInput(t, "\n", func() {
		if err := configurePacketCarrier(&s); err != nil {
			t.Fatal(err)
		}
	})
	if s.PacketCarrier != "" {
		t.Fatal("default changed")
	}
	uiInput(t, "2\ny\n198.51.100.20\n", func() {
		if err := configurePacketCarrier(&s); err != nil {
			t.Fatal(err)
		}
	})
	if s.PacketCarrier != nativePacketLabMode || s.PacketPeerIPv4 != "198.51.100.20" || s.Validate() != nil {
		t.Fatal("Ethernet UI not integrated")
	}
	uiInput(t, "1\n", func() {
		if err := configurePacketCarrier(&s); err != nil {
			t.Fatal(err)
		}
	})
	if s.PacketCarrier != "" || s.PacketPeerIPv4 != "" || s.Validate() != nil {
		t.Fatal("classic UI restore failed")
	}
}
