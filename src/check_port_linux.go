//go:build linux

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Check Port observes the kernel's socket tables. It does not bind a test
// socket (which can affect a service), send network traffic, or change any
// firewall rules. A locally bound socket is not proof of public reachability.
type portBinding struct {
	local     netip.AddrPort
	connected bool // UDP peer is fixed; this is not a general listening socket.
}

type portProtocolCheck struct {
	bindings    []portBinding
	unavailable []string
}

type localPortCheck struct {
	port int
	tcp  portProtocolCheck
	udp  portProtocolCheck
}

// Linux prints addresses in /proc/net in CPU-byte order for each 32-bit word.
// This also handles proc's four-word IPv6 representation on either endianness.
func procPortAddress(field string, ipv6 bool) (netip.AddrPort, error) {
	host, port, ok := strings.Cut(field, ":")
	if !ok || len(port) != 4 || (!ipv6 && len(host) != 8) || (ipv6 && len(host) != 32) {
		return netip.AddrPort{}, fmt.Errorf("invalid kernel socket address")
	}
	raw, err := hex.DecodeString(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for i := 0; i < len(raw); i += 4 {
		word := binary.BigEndian.Uint32(raw[i : i+4])
		binary.NativeEndian.PutUint32(raw[i:i+4], word)
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("invalid kernel IP address")
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr, uint16(p)), nil
}

func parsePortTable(r io.Reader, port int, tcp, ipv6 bool) ([]portBinding, error) {
	s := bufio.NewScanner(r)
	if !s.Scan() {
		if err := s.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("kernel socket table missing header")
	}
	if h := s.Text(); !strings.Contains(h, "local_address") || !strings.Contains(h, "st") {
		return nil, fmt.Errorf("unrecognized kernel socket table")
	}
	var bindings []portBinding
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 4 {
			return bindings, fmt.Errorf("invalid kernel socket table row")
		}
		if tcp && f[3] != "0A" { // TCP_LISTEN, not a connection/ephemeral port.
			continue
		}
		// Parse exact port numbers; matching textual suffixes is insufficient
		// (e.g. port 80 versus 8080), and IPv6 has its own address format.
		local, err := procPortAddress(f[1], ipv6)
		if err != nil {
			return bindings, err
		}
		if int(local.Port()) != port {
			continue
		}
		b := portBinding{local: local}
		if !tcp {
			remote, err := procPortAddress(f[2], ipv6)
			if err != nil {
				return bindings, err
			}
			b.connected = remote.Port() != 0 || !remote.Addr().IsUnspecified()
		}
		bindings = append(bindings, b)
	}
	return bindings, s.Err()
}

func localPortSnapshot(port int) localPortCheck {
	result := localPortCheck{port: port}
	for _, table := range []struct {
		name, family string
		tcp, ipv6    bool
		out          *portProtocolCheck
	}{
		{"tcp", "IPv4", true, false, &result.tcp},
		{"tcp6", "IPv6", true, true, &result.tcp},
		{"udp", "IPv4", false, false, &result.udp},
		{"udp6", "IPv6", false, true, &result.udp},
	} {
		f, err := os.Open("/proc/net/" + table.name)
		if err != nil {
			table.out.unavailable = append(table.out.unavailable, table.family)
			continue
		}
		rows, err := parsePortTable(f, port, table.tcp, table.ipv6)
		f.Close()
		table.out.bindings = append(table.out.bindings, rows...)
		if err != nil {
			// Preserve confirmed positives but never present an incomplete read
			// as an unoccupied/closed port.
			table.out.unavailable = append(table.out.unavailable, table.family)
		}
	}
	for _, p := range []*portProtocolCheck{&result.tcp, &result.udp} {
		sort.Slice(p.bindings, func(i, j int) bool {
			a, b := p.bindings[i], p.bindings[j]
			if a.local != b.local {
				return a.local.Compare(b.local) < 0
			}
			return !a.connected && b.connected
		})
	}
	return result
}

func portCheckStatus(p portProtocolCheck, tcp bool) (string, string) {
	if len(p.bindings) > 0 {
		if tcp {
			return "LISTENING", "green"
		}
		for _, b := range p.bindings {
			if !b.connected {
				return "BOUND", "green"
			}
		}
		return "BOUND (connected only)", "gold"
	}
	if len(p.unavailable) > 0 {
		return "UNKNOWN", "gold"
	}
	if tcp {
		return "NO LISTENER", "dim"
	}
	return "NO SOCKET", "dim"
}

// Keep the full addresses and labels readable in the same single-column CLI
// even at 24 columns. Distinct bindings are shown once (SO_REUSEPORT may have
// many identical entries). Limit the details so busy servers remain usable.
func portCheckLines(r localPortCheck, width int) []homeLine {
	var out []homeLine
	appendWrapped := func(s, accent string, indent int, bold bool) {
		for _, line := range terminalWrap(s, max(1, width-indent)) {
			out = append(out, homeJoin(homeSpaces(indent), homeStyled(line, accent, bold)))
		}
	}
	for _, p := range []struct {
		name string
		tcp  bool
		data portProtocolCheck
	}{{"TCP", true, r.tcp}, {"UDP", false, r.udp}} {
		state, tone := portCheckStatus(p.data, p.tcp)
		appendWrapped(fmt.Sprintf("%s %d · %s", p.name, r.port, state), tone, 2, true)
		seen := map[portBinding]bool{}
		const limit = 8
		for _, b := range p.data.bindings {
			if seen[b] {
				continue
			}
			seen[b] = true
			if len(seen) > limit {
				continue
			}
			addr := b.local.Addr()
			family, scope := "IPv4", "specific address"
			if addr.Is6() {
				family = "IPv6"
			}
			if addr.IsUnspecified() {
				scope = "all interfaces"
			} else if addr.Unmap().IsLoopback() {
				scope = "loopback"
			}
			if b.connected {
				scope += ", connected socket"
			}
			appendWrapped(b.local.String()+" · "+family+", "+scope, "white", 4, false)
		}
		if len(seen) > limit {
			appendWrapped(fmt.Sprintf("+%d more distinct bindings", len(seen)-limit), "dim", 4, false)
		}
		if len(p.data.unavailable) > 0 {
			appendWrapped("Socket table unavailable: "+strings.Join(p.data.unavailable, ", "), "gold", 4, false)
		}
	}
	appendWrapped("Local sockets only. Firewall, routing and public access not tested.", "dim", 2, false)
	return out
}

func checkPortMenu() error {
	title("CHECK PORT", "Local server · read-only")
	for {
		v, err := prompt("Port (0 = back)", "")
		if err == io.EOF || v == "0" || err != nil && err.Error() == "cancelled" {
			return nil
		}
		if err != nil {
			return err
		}
		port, err := strconv.Atoi(v)
		if err != nil || !validPort(port) {
			text("  Port must be between 1 and 65535.", "red")
			continue
		}
		title("CHECK PORT", fmt.Sprintf("Port %d · local sockets", port))
		for _, line := range portCheckLines(localPortSnapshot(port), columns()) {
			fmt.Println(line.styled)
		}
		rule()
	}
}
