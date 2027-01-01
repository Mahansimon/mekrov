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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Check Port observes the kernel's socket tables. It does not bind a test
// socket (which can affect a service), send network traffic, or change any
// firewall rules. A locally bound socket is not proof of public reachability.
type portBinding struct {
	local     netip.AddrPort
	connected bool // UDP peer is fixed; this is not a general listening socket.
	inode     uint64
	state     string
}

type portSocketOwner struct {
	pid        int
	name       string
	executable string
	unit       string
}

type portProtocolCheck struct {
	bindings    []portBinding
	connections []portBinding // TCP non-listening sockets on the same local port.
	unavailable []string
}

type localPortCheck struct {
	port                int
	tcp                 portProtocolCheck
	udp                 portProtocolCheck
	owners              map[uint64][]portSocketOwner
	ownerScanIncomplete bool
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

func parsePortTable(r io.Reader, port int, tcp, ipv6 bool, includeTCPConnections ...bool) ([]portBinding, error) {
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
		if tcp && f[3] != "0A" && (len(includeTCPConnections) == 0 || !includeTCPConnections[0]) {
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
		// In the Linux socket table, inode is a stable join key to the
		// socket:[inode] fd symlinks of processes. No command-line secrets.
		if len(f) > 9 {
			b.inode, _ = strconv.ParseUint(f[9], 10, 64)
		}
		if tcp {
			b.state = f[3]
		}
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
		rows, err := parsePortTable(f, port, table.tcp, table.ipv6, true)
		f.Close()
		for _, row := range rows {
			if table.tcp && row.state != "0A" {
				table.out.connections = append(table.out.connections, row)
			} else {
				table.out.bindings = append(table.out.bindings, row)
			}
		}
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
	wanted := map[uint64]bool{}
	for _, p := range []*portProtocolCheck{&result.tcp, &result.udp} {
		rows := p.bindings
		if len(rows) == 0 {
			rows = p.connections
		}
		for _, row := range rows {
			if row.inode != 0 {
				wanted[row.inode] = true
			}
		}
	}
	if len(wanted) > 0 {
		result.owners, result.ownerScanIncomplete = lookupPortOwners("/proc", wanted)
	}
	return result
}

// The unit is a kernel-observed cgroup component, not a guessed mapping
// from process name. Service/scope may be unavailable outside systemd.
func portOwnerUnit(cgroup string) string {
	for _, line := range strings.Split(cgroup, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		path := strings.Split(parts[2], "/")
		for i := len(path) - 1; i >= 0; i-- {
			if strings.HasSuffix(path[i], ".service") || strings.HasSuffix(path[i], ".scope") {
				return safeLog(path[i])
			}
		}
	}
	return ""
}
func lookupPortOwners(proc string, wanted map[uint64]bool) (map[uint64][]portSocketOwner, bool) {
	out := map[uint64][]portSocketOwner{}
	dirs, err := os.ReadDir(proc)
	if err != nil {
		return out, true
	}
	incomplete := false
	deadline := time.Now().Add(4 * time.Second)
	for _, dir := range dirs {
		if time.Now().After(deadline) {
			incomplete = true
			break
		}
		pid, e := strconv.Atoi(dir.Name())
		if e != nil || pid <= 0 || !dir.IsDir() {
			continue
		}
		base := filepath.Join(proc, dir.Name())
		fds, e := os.ReadDir(filepath.Join(base, "fd"))
		if e != nil {
			if os.IsPermission(e) {
				incomplete = true
			}
			continue
		}
		matches := map[uint64]bool{}
		for _, fd := range fds {
			if time.Now().After(deadline) {
				incomplete = true
				break
			}
			link, e := os.Readlink(filepath.Join(base, "fd", fd.Name()))
			if e != nil {
				if os.IsPermission(e) {
					incomplete = true
				}
				continue
			}
			inside, ok := strings.CutPrefix(link, "socket:[")
			if !ok || !strings.HasSuffix(inside, "]") {
				continue
			}
			inode, e := strconv.ParseUint(strings.TrimSuffix(inside, "]"), 10, 64)
			if e == nil && wanted[inode] {
				matches[inode] = true
			}
		}
		if len(matches) == 0 {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join(base, "comm"))
		exe, _ := os.Readlink(filepath.Join(base, "exe"))
		cgroup, _ := os.ReadFile(filepath.Join(base, "cgroup"))
		o := portSocketOwner{pid: pid, name: safeLog(strings.TrimSpace(string(comm))), executable: safeLog(exe), unit: portOwnerUnit(string(cgroup))}
		if o.name == "" {
			o.name = "unknown process"
		}
		for inode := range matches {
			out[inode] = append(out[inode], o)
		}
	}
	for inode := range out {
		sort.Slice(out[inode], func(i, j int) bool { return out[inode][i].pid < out[inode][j].pid })
	}
	return out, incomplete
}

func portTCPState(state string) string {
	switch state {
	case "01":
		return "ESTABLISHED"
	case "02":
		return "SYN-SENT"
	case "03":
		return "SYN-RECV"
	case "04":
		return "FIN-WAIT-1"
	case "05":
		return "FIN-WAIT-2"
	case "06":
		return "TIME-WAIT"
	case "07":
		return "CLOSED"
	case "08":
		return "CLOSE-WAIT"
	case "09":
		return "LAST-ACK"
	case "0B":
		return "CLOSING"
	default:
		return "TCP state " + state
	}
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
	if tcp && len(p.connections) > 0 {
		return "NO LISTENER (TCP IN USE)", "gold"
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
		type bindingGroup struct {
			local     netip.AddrPort
			connected bool
			state     string
		}
		seen := map[bindingGroup][]portBinding{}
		order := []bindingGroup{}
		rows := p.data.bindings
		if p.tcp && len(rows) == 0 {
			rows = p.data.connections
		}
		for _, b := range rows {
			k := bindingGroup{b.local, b.connected, b.state}
			if _, ok := seen[k]; !ok {
				order = append(order, k)
			}
			seen[k] = append(seen[k], b)
		}
		const limit = 8
		for i, k := range order {
			if i >= limit {
				break
			}
			addr := k.local.Addr()
			family, scope := "IPv4", "specific address"
			if addr.Is6() {
				family = "IPv6"
			}
			if addr.IsUnspecified() {
				scope = "all interfaces"
			} else if addr.Unmap().IsLoopback() {
				scope = "loopback"
			}
			if k.connected {
				scope += ", connected socket"
			}
			if p.tcp && k.state != "" && k.state != "0A" {
				scope += ", " + portTCPState(k.state)
			}
			appendWrapped(k.local.String()+" · "+family+", "+scope, "white", 4, false)
			found := map[int]portSocketOwner{}
			for _, b := range seen[k] {
				for _, owner := range r.owners[b.inode] {
					found[owner.pid] = owner
				}
			}
			pids := make([]int, 0, len(found))
			for pid := range found {
				pids = append(pids, pid)
			}
			sort.Ints(pids)
			if len(pids) == 0 {
				appendWrapped("Owner: unavailable (kernel socket, exited process or permission)", "dim", 6, false)
			}
			for j, pid := range pids {
				if j >= limit {
					break
				}
				o := found[pid]
				appendWrapped(fmt.Sprintf("PID %d · %s", o.pid, o.name), "ice", 6, true)
				if o.executable != "" {
					appendWrapped("Executable: "+o.executable, "dim", 6, false)
				}
				if o.unit != "" {
					appendWrapped("Unit: "+o.unit, "dim", 6, false)
				}
			}
			if len(pids) > limit {
				appendWrapped(fmt.Sprintf("+%d more owners", len(pids)-limit), "dim", 6, false)
			}
		}
		if len(order) > limit {
			appendWrapped(fmt.Sprintf("+%d more distinct bindings", len(order)-limit), "dim", 4, false)
		}
		if p.tcp && len(p.data.bindings) > 0 && len(p.data.connections) > 0 {
			appendWrapped(fmt.Sprintf("%d additional non-listening TCP sockets", len(p.data.connections)), "dim", 4, false)
		}
		if len(p.data.unavailable) > 0 {
			appendWrapped("Socket table unavailable: "+strings.Join(p.data.unavailable, ", "), "gold", 4, false)
		}
	}
	if r.ownerScanIncomplete {
		appendWrapped("Process ownership scan incomplete (permissions or scan deadline).", "gold", 2, false)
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
