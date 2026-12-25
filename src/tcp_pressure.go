package main

// Linux TCP memory is a separate kernel budget from MemAvailable. Read only;
// the service must never rewrite host-wide sysctls on the operator's behalf.
import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type tcpMemoryReading struct {
	Known                    bool
	Used, Low, Pressure, Max uint64 // kernel pages
	PressureEvents           uint64
	EventsKnown              bool
	NewPressure              bool
}

func parseTCPMemory(sockstat, limits, netstat string) tcpMemoryReading {
	var r tcpMemoryReading
	fields := strings.Fields(limits)
	if len(fields) != 3 {
		return r
	}
	var err error
	if r.Low, err = strconv.ParseUint(fields[0], 10, 64); err != nil {
		return r
	}
	if r.Pressure, err = strconv.ParseUint(fields[1], 10, 64); err != nil {
		return r
	}
	if r.Max, err = strconv.ParseUint(fields[2], 10, 64); err != nil {
		return r
	}
	if r.Low == 0 || r.Low > r.Pressure || r.Pressure > r.Max || r.Max > 1<<40 {
		return r
	}
	for _, line := range strings.Split(sockstat, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "TCP:" {
			continue
		}
		for i := 1; i+1 < len(f); i += 2 {
			if f[i] == "mem" {
				n, e := strconv.ParseUint(f[i+1], 10, 64)
				if e == nil && n < 1<<40 {
					r.Used = n
					r.Known = true
				}
				break
			}
		}
	}
	lines := strings.Split(netstat, "\n")
	for i := 0; i+1 < len(lines); i++ {
		f, v := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(f) == 0 || len(f) != len(v) || f[0] != "TcpExt:" || v[0] != "TcpExt:" {
			continue
		}
		for k, key := range f {
			if key == "TCPMemoryPressures" {
				n, e := strconv.ParseUint(v[k], 10, 64)
				if e == nil {
					r.PressureEvents = n
					r.EventsKnown = true
				}
				break
			}
		}
	}
	return r
}
func readTCPMemory() tcpMemoryReading {
	a, e := os.ReadFile("/proc/net/sockstat")
	if e != nil {
		return tcpMemoryReading{}
	}
	b, e := os.ReadFile("/proc/sys/net/ipv4/tcp_mem")
	if e != nil {
		return tcpMemoryReading{}
	}
	c, _ := os.ReadFile("/proc/net/netstat")
	return parseTCPMemory(string(a), string(b), string(c))
}
func (r tcpMemoryReading) megabytes() (uint64, uint64) {
	return r.Used * uint64(os.Getpagesize()) / mib, r.Pressure * uint64(os.Getpagesize()) / mib
}

// Limit only local backend sockets. Loopback has negligible propagation
// delay, so bounding its kernel queue does not constrain a remote WAN socket.
// Linux doubles these requested buffers for accounting. The backend's own
// sockets and other applications remain untouched.
const localBackendBuffer = 32 * 1024

func dialManagedBackend(ctx context.Context, address string, managed bool) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if managed {
		d.Control = func(network, addr string, raw syscall.RawConn) error {
			host, _, err := net.SplitHostPort(addr)
			if err != nil || !net.ParseIP(host).IsLoopback() {
				return nil
			}
			_ = raw.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, localBackendBuffer)
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, localBackendBuffer)
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 16*1024)
			})
			return nil
		}
	}
	return d.DialContext(ctx, "tcp", address)
}

// Get the physical TCP socket under the authenticated record layer. This
// is diagnostic only and never modifies a network-wide setting.
func carrierTCP(s Session) *net.TCPConn {
	y, ok := s.(*yamSession)
	if !ok {
		return nil
	}
	var conn net.Conn = y.conn
	for i := 0; i < 5; i++ {
		switch v := conn.(type) {
		case *net.TCPConn:
			return v
		case *noiseRecord:
			conn = v.Conn
		case *recordConn:
			conn = v.Conn
		case *tls.Conn:
			conn = v.NetConn()
		default:
			return nil
		}
	}
	return nil
}
func carrierWindowSample(s Session) (uint32, uint32, bool) {
	tcp := carrierTCP(s)
	if tcp == nil {
		return 0, 0, false
	}
	raw, e := tcp.SyscallConn()
	if e != nil {
		return 0, 0, false
	}
	var wnd, notsent uint32
	var known bool
	_ = raw.Control(func(fd uintptr) {
		info, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		// Older kernels may not expose Snd_wnd. Do not label its zero
		// value as a measurement in that case.
		if e == nil && info.Snd_wnd > 0 {
			wnd = info.Snd_wnd
			notsent = info.Notsent_bytes
			known = true
		}
	})
	return wnd, notsent, known
}
func measuredPeerWindow(s Session) (uint32, bool) {
	wnd, _, known := carrierWindowSample(s)
	return wnd, known
}
