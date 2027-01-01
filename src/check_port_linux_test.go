//go:build linux

package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func reserveCheckPort(t *testing.T) (net.Listener, net.PacketConn, int) {
	t.Helper()
	for i := 0; i < 30; i++ {
		tcp, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := tcp.Addr().(*net.TCPAddr).Port
		udp, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return tcp, udp, port
		}
		tcp.Close()
	}
	t.Fatal("could not reserve a port for both protocols")
	return nil, nil, 0
}

func hasBinding(p portProtocolCheck, want netip.AddrPort, connected bool) bool {
	for _, b := range p.bindings {
		if b.local == want && b.connected == connected {
			return true
		}
	}
	return false
}

func TestCheckPortRealTCPUDPAndClosed(t *testing.T) {
	tcp, udp, port := reserveCheckPort(t)
	defer tcp.Close()
	defer udp.Close()
	want := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))
	r := localPortSnapshot(port)
	if !hasBinding(r.tcp, want, false) || !hasBinding(r.udp, want, false) {
		t.Fatalf("kernel inventory missed live test sockets: %+v", r)
	}
	if state, _ := portCheckStatus(r.tcp, true); state != "LISTENING" {
		t.Fatal(state)
	}
	if state, _ := portCheckStatus(r.udp, false); state != "BOUND" {
		t.Fatal(state)
	}
	// Close each actual protocol independently and ensure a TCP listening
	// report never comes from UDP, and vice versa.
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	r = localPortSnapshot(port)
	if len(r.tcp.bindings) != 0 || !hasBinding(r.udp, want, false) {
		t.Fatalf("protocol confusion after TCP listener closed: %+v", r)
	}
	if err := udp.Close(); err != nil {
		t.Fatal(err)
	}
	r = localPortSnapshot(port)
	if len(r.tcp.bindings) != 0 || len(r.udp.bindings) != 0 {
		t.Fatalf("closed sockets still reported: %+v", r)
	}
	if len(r.tcp.unavailable) == 0 {
		if state, _ := portCheckStatus(r.tcp, true); state != "NO LISTENER" {
			t.Fatal(state)
		}
	}
	if len(r.udp.unavailable) == 0 {
		if state, _ := portCheckStatus(r.udp, false); state != "NO SOCKET" {
			t.Fatal(state)
		}
	}
}

func TestCheckPortRealUDPConnectedNotListener(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.Dial("udp4", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	want := netip.MustParseAddrPort(client.LocalAddr().String())
	r := localPortSnapshot(int(want.Port()))
	if !hasBinding(r.udp, want, true) {
		t.Fatalf("connected datagram socket missed: %+v", r)
	}
	if state, _ := portCheckStatus(r.udp, false); state != "BOUND (connected only)" {
		t.Fatal(state)
	}
}

func TestCheckPortRealIPv6(t *testing.T) {
	tcp, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer tcp.Close()
	port := tcp.Addr().(*net.TCPAddr).Port
	want := netip.MustParseAddrPort(fmt.Sprintf("[::1]:%d", port))
	r := localPortSnapshot(port)
	if !hasBinding(r.tcp, want, false) {
		t.Fatalf("IPv6 listener missed: %+v", r)
	}
}

func socketTableAddress(addr netip.Addr, p uint16) string {
	raw := addr.AsSlice()
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(raw[i:i+4], binary.NativeEndian.Uint32(raw[i:i+4]))
	}
	return strings.ToUpper(hex.EncodeToString(raw)) + fmt.Sprintf(":%04X", p)
}

func TestCheckPortKernelParserAndEvidence(t *testing.T) {
	const header = "sl local_address rem_address st\n"
	for _, tc := range []struct {
		tcp           bool
		v6            bool
		local, remote string
		state         string
		port          int
		want          int
		peer          bool
	}{
		{true, false, "0.0.0.0", "0.0.0.0", "0A", 9010, 1, false},
		{true, false, "127.0.0.1", "127.0.0.1", "01", 9010, 0, false},
		{true, true, "2001:db8:0:1:abcd:ef12:3456:7890", "::", "0A", 9010, 1, false},
		{false, true, "::1", "::", "07", 9010, 1, false},
		{false, false, "192.0.2.1", "198.51.100.1", "01", 9010, 1, true},
	} {
		a, b := netip.MustParseAddr(tc.local), netip.MustParseAddr(tc.remote)
		var remotePort uint16
		if !b.IsUnspecified() {
			remotePort = 12345
		}
		line := fmt.Sprintf("0: %s %s %s\n", socketTableAddress(a, uint16(tc.port)), socketTableAddress(b, remotePort), tc.state)
		rows, err := parsePortTable(strings.NewReader(header+line), tc.port, tc.tcp, tc.v6)
		if err != nil || len(rows) != tc.want {
			t.Fatalf("%+v rows=%+v err=%v", tc, rows, err)
		}
		if tc.want > 0 && (rows[0].local != netip.AddrPortFrom(a, uint16(tc.port)) || rows[0].connected != tc.peer) {
			t.Fatalf("bad parse %+v", rows)
		}
		other, err := parsePortTable(strings.NewReader(header+line), tc.port-10, tc.tcp, tc.v6)
		if err != nil || len(other) != 0 {
			t.Fatal("nonmatching port accepted", other, err)
		}
	}
	if _, err := parsePortTable(strings.NewReader(header+"garbled row\n"), 9010, true, false); err == nil {
		t.Fatal("unreadable table silently reported empty")
	}
	if state, _ := portCheckStatus(portProtocolCheck{unavailable: []string{"IPv4"}}, true); state != "UNKNOWN" {
		t.Fatal("missing data reported closed", state)
	}
}

func TestCheckPortEntryPointAndMobile(t *testing.T) {
	tcp, udp, port := reserveCheckPort(t)
	defer tcp.Close()
	defer udp.Close()
	out := uiInput(t, fmt.Sprintf("15\n65536\n%d\n0\n0\n", port), menu)
	// Prompts aren't stripped by uiInput; the renderer preserves complete
	// wording and states while never contacting remote systems.
	for _, want := range []string{"CHECK PORT", "between 1 and 65535", "LISTENING", "BOUND", "loopback", "public access not tested"} {
		if !strings.Contains(strings.Join(strings.Fields(out), " "), want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	fixture := localPortCheck{port: 65535,
		tcp: portProtocolCheck{bindings: []portBinding{{local: netip.MustParseAddrPort("[2001:db8:0:1:abcd:ef12:3456:7890]:65535")}}},
		udp: portProtocolCheck{unavailable: []string{"IPv4", "IPv6"}},
	}
	for w := 24; w <= 80; w++ {
		var combined []string
		for _, line := range portCheckLines(fixture, w) {
			if line.width > w || line.width != runeLen(line.styled) {
				t.Fatalf("overflow at width %d: %+v", w, line)
			}
			combined = append(combined, line.styled)
		}
		if s := strings.Join(strings.Fields(strings.Join(combined, " ")), " "); !strings.Contains(s, "UNKNOWN") || !strings.Contains(s, "not tested") {
			t.Fatalf("width %d lost evidence: %s", w, s)
		}
	}
}
