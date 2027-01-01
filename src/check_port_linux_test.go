//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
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

func TestCheckPortRealSocketOwner(t *testing.T) {
	tcp, udp, port := reserveCheckPort(t)
	defer tcp.Close()
	defer udp.Close()
	r := localPortSnapshot(port)
	for _, table := range []portProtocolCheck{r.tcp, r.udp} {
		found := false
		for _, b := range table.bindings {
			for _, o := range r.owners[b.inode] {
				if o.pid == os.Getpid() && o.name != "" && o.executable != "" {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("real process ownership missing: %+v %+v", table, r.owners)
		}
	}
	var lines []string
	for _, l := range portCheckLines(r, 80) {
		lines = append(lines, l.styled)
	}
	if !strings.Contains(strings.Join(lines, " "), fmt.Sprintf("PID %d", os.Getpid())) {
		t.Fatal(lines)
	}
}

func TestCheckPortOwnerSharedInodeAndUnit(t *testing.T) {
	root := t.TempDir()
	for _, pid := range []int{101, 202} {
		base := filepath.Join(root, fmt.Sprint(pid))
		if err := os.MkdirAll(filepath.Join(base, "fd"), 0700); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"3", "4"} {
			if err := os.Symlink("socket:[12345]", filepath.Join(base, "fd", n)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(base, "comm"), []byte("mekrov\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, "cgroup"), []byte("0::/system.slice/mekrov@alpha.service\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/usr/local/bin/mekrov", filepath.Join(base, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	owners, incomplete := lookupPortOwners(root, map[uint64]bool{12345: true, 99999: true})
	if incomplete || len(owners[12345]) != 2 || len(owners[99999]) != 0 || owners[12345][0].pid != 101 || owners[12345][1].unit != "mekrov@alpha.service" {
		t.Fatal(owners, incomplete)
	}
	r := localPortCheck{port: 2053, tcp: portProtocolCheck{bindings: []portBinding{{local: netip.MustParseAddrPort("0.0.0.0:2053"), state: "0A", inode: 12345}}}, owners: owners}
	for w := 24; w <= 80; w++ {
		var lines []string
		for _, l := range portCheckLines(r, w) {
			if l.width > w {
				t.Fatalf("overflow %d: %+v", w, l)
			}
			lines = append(lines, l.styled)
		}
		if !strings.Contains(strings.Join(lines, " "), "PID 101") || !strings.Contains(strings.Join(lines, " "), "PID 202") {
			t.Fatal(lines)
		}
	}
}

func TestCheckPortRealTCPConnectedWithoutListener(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	s, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	port := c.LocalAddr().(*net.TCPAddr).Port
	r := localPortSnapshot(port)
	if len(r.tcp.bindings) != 0 || len(r.tcp.connections) == 0 {
		t.Fatalf("non-listening TCP socket not distinguished: %+v", r.tcp)
	}
	if state, _ := portCheckStatus(r.tcp, true); state != "NO LISTENER (TCP IN USE)" {
		t.Fatal(state)
	}
	found := false
	for _, b := range r.tcp.connections {
		for _, o := range r.owners[b.inode] {
			if o.pid == os.Getpid() {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("connected port owner missing: %+v", r)
	}
}

func TestCheckPortChildHelper(t *testing.T) {
	if os.Getenv("MEKROV_PORT_CHILD") != "1" {
		t.Skip("child socket fixture")
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	fmt.Println(l.Addr().(*net.TCPAddr).Port)
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestCheckPortActualDifferentProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCheckPortChildHelper$")
	cmd.Env = append(os.Environ(), "MEKROV_PORT_CHILD=1")
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { in.Close(); _ = cmd.Wait() }()
	line, e := bufio.NewReader(out).ReadString('\n')
	if e != nil {
		t.Fatal(e)
	}
	port, e := strconv.Atoi(strings.TrimSpace(line))
	if e != nil {
		t.Fatal(e, line)
	}
	r := localPortSnapshot(port)
	for _, b := range r.tcp.bindings {
		for _, o := range r.owners[b.inode] {
			if o.pid == cmd.Process.Pid && o.pid != os.Getpid() {
				return
			}
		}
	}
	t.Fatalf("actual child PID %d was not attributed: %+v", cmd.Process.Pid, r.owners)
}
