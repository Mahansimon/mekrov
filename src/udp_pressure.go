package main

// Linux UDP accounting is independent of TCP. These are host-wide numeric
// samples: socket-buffer errors are not an end-to-end packet-loss estimate.
import (
	"os"
	"strconv"
	"strings"
)

type udpMemoryReading struct {
	Known                                 bool
	Used                                  uint64 // kernel pages
	Limits                                tcpBudgetValues
	RcvbufErrors, SndbufErrors, MemErrors uint64
	BufferErrorsKnown, MemErrorsKnown     bool
}

func parseUDPMemory(sockstat, limits, snmp string) udpMemoryReading {
	var r udpMemoryReading
	var e error
	r.Limits, e = parseBudgetValues(limits)
	if e == nil {
		for _, line := range strings.Split(sockstat, "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || f[0] != "UDP:" {
				continue
			}
			for i := 1; i+1 < len(f); i += 2 {
				if f[i] == "mem" {
					n, err := strconv.ParseUint(f[i+1], 10, 64)
					if err == nil && n < 1<<40 {
						r.Used = n
						r.Known = true
					}
					break
				}
			}
		}
	}
	lines := strings.Split(snmp, "\n")
	for i := 0; i+1 < len(lines); i++ {
		keys, values := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(keys) == 0 || len(keys) != len(values) || keys[0] != "Udp:" || values[0] != "Udp:" {
			continue
		}
		var rx, tx bool
		for k, key := range keys {
			n, err := strconv.ParseUint(values[k], 10, 64)
			if err != nil {
				continue
			}
			switch key {
			case "RcvbufErrors":
				r.RcvbufErrors, rx = n, true
			case "SndbufErrors":
				r.SndbufErrors, tx = n, true
			case "MemErrors":
				r.MemErrors, r.MemErrorsKnown = n, true
			}
		}
		r.BufferErrorsKnown = rx && tx
	}
	return r
}
func readUDPMemory() udpMemoryReading {
	a, _ := os.ReadFile("/proc/net/sockstat")
	b, _ := os.ReadFile(udpBudgetSysctl)
	c, _ := os.ReadFile("/proc/net/snmp")
	return parseUDPMemory(string(a), string(b), string(c))
}
func (r udpMemoryReading) high() bool {
	return r.Known && r.Limits.valid() && r.Used >= r.Limits[2]*85/100
}
func (r udpMemoryReading) hard() bool {
	return r.Known && r.Limits.valid() && r.Used >= r.Limits[2]*95/100
}
func (r udpMemoryReading) recovered() bool {
	return r.Known && r.Limits.valid() && r.Used <= r.Limits[2]*70/100
}
func (r udpMemoryReading) megabytes() (uint64, uint64) {
	page := uint64(os.Getpagesize())
	return r.Used * page / mib, r.Limits[2] * page / mib
}
func usesUDPService(c Config) bool {
	return c.Mode == "udp" || (c.Mode == "tun" && c.TUNForward == "udp")
}
func usesUDPSockets(c Config) bool {
	if usesUDPService(c) {
		return true
	}
	for _, ep := range c.Endpoints {
		if isUDPTransport(ep.Transport) {
			return true
		}
	}
	return false
}

// A mixed-carrier TCP tunnel retains its TCP routes during unrelated UDP
// pressure. Only UDP service flows or an exclusively UDP carrier set use
// this shared read-only admission guard.
func watchesUDPAdmission(c Config) bool {
	if usesUDPService(c) {
		return true
	}
	if len(c.Endpoints) == 0 {
		return false
	}
	for _, ep := range c.Endpoints {
		if !isUDPTransport(ep.Transport) {
			return false
		}
	}
	return true
}
