package main

// Resource-aware, bounded admission. Existing flows are never torn down by
// this controller. All peer/control/API quotas remain separate from data.
import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const adaptiveHardMax = 8192 // implementation safety rail, not a promised capacity
const mib = uint64(1024 * 1024)
const bytesPerFlow = mib

type resourceReading struct {
	TCP             tcpMemoryReading
	UDP             udpMemoryReading
	MemoryAvailable uint64
	MemoryTotal     uint64
	FDUsed          uint64
	FDLimit         uint64
	ProcessCPU      float64
	HostCPU         float64
	HostCPUKnown    bool
	Known           bool
	CPUKnown        bool
}

type capacityView struct {
	TCP          tcpMemoryReading
	TCPGuard     bool
	UDP          udpMemoryReading
	UDPGuard     bool
	Mode         string
	Used         int
	Limit        int
	Budget       int
	Reason       string
	MemoryMiB    uint64
	FDUsed       uint64
	FDLimit      uint64
	CPU          float64
	HostCPU      float64
	HostCPUKnown bool
	CPUKnown     bool
}

func capacityMode(c Config) string {
	if c.CapacityMode == "fixed" {
		return "fixed"
	}
	return "auto"
}
func transportStreamCeiling(c Config) int {
	if capacityMode(c) == "auto" {
		return adaptiveHardMax
	}
	return c.MaxStreams
}

type adaptiveGate struct {
	watchTCP           bool
	watchUDP           bool
	mu                 sync.Mutex
	mode               string
	base               int
	fallback           int
	used               int
	limit              int
	budget             int
	canGrow            bool
	paused             bool
	reason             string
	reading            resourceReading
	sampledAt          time.Time
	hotSamples         int
	hostCPUCeiling     int
	tcpGuard           bool
	tcpPressureLatched bool
	tcpCeiling         int
	udpGuard           bool
	udpPressureLatched bool
	udpCeiling         int
}

func newAdaptiveGate(c Config) *adaptiveGate {
	configured := max(1, c.MaxStreams)
	base := configured
	mode := capacityMode(c)
	if mode == "auto" && c.CapacityMode == "" {
		// Existing rc3 default configurations now bootstrap adaptively; a local
		// explicit fixed policy remains available. Resource sampling caps the
		// target before the first connection is accepted.
		base = max(base, defaultMaxStreams)
	}
	g := &adaptiveGate{watchTCP: usesTCPService(c), watchUDP: watchesUDPAdmission(c), mode: mode, base: base, fallback: configured, limit: configured, budget: configured, reason: "configured fixed quota"}
	if mode == "auto" {
		g.reason = "waiting for resource sample"
	}
	return g
}
func (g *adaptiveGate) Acquire() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.paused {
		return false
	}
	if g.mode == "auto" && g.canGrow && time.Since(g.sampledAt) < 4*time.Second &&
		(g.used+1)*100 >= g.limit*85 && g.budget > g.limit {
		g.limit = min(g.budget, g.limit+max(128, g.limit/4))
	}
	if g.used >= g.limit {
		return false
	}
	g.used++
	return true
}
func (g *adaptiveGate) Release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used > 0 {
		g.used--
	}
}
func (g *adaptiveGate) Snapshot() capacityView {
	g.mu.Lock()
	defer g.mu.Unlock()
	return capacityView{Mode: g.mode, Used: g.used, Limit: g.limit, Budget: g.budget, Reason: g.reason,
		MemoryMiB: g.reading.MemoryAvailable / mib, FDUsed: g.reading.FDUsed, FDLimit: g.reading.FDLimit,
		CPU: g.reading.ProcessCPU, HostCPU: g.reading.HostCPU, HostCPUKnown: g.reading.HostCPUKnown, CPUKnown: g.reading.CPUKnown, TCP: g.reading.TCP, TCPGuard: g.tcpGuard, UDP: g.reading.UDP, UDPGuard: g.udpGuard}
}

// The budget is deliberately conservative. Available memory and fd headroom
// are measured, not inferred from the number of connected users. CPU
// saturation freezes growth; resource pressure can lower future admissions,
// but no existing connection is evicted. A failed sample never expands quota.
func (g *adaptiveGate) Update(r resourceReading) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reading = r
	g.tcpGuard = false
	g.udpGuard = false
	g.sampledAt = time.Now()
	if g.mode == "fixed" {
		return
	}
	if !r.Known || r.MemoryTotal == 0 || r.FDLimit == 0 {
		g.canGrow = false
		g.budget = min(g.budget, g.fallback)
		g.limit = min(g.limit, g.budget)
		g.reason = "resource sample unavailable; growth paused"
		return
	}
	reserveMem := max(32*mib, min(256*mib, r.MemoryTotal/8))
	reserveFD := max(uint64(64), min(uint64(2048), r.FDLimit/10))
	memRoom := uint64(0)
	if r.MemoryAvailable > reserveMem {
		memRoom = (r.MemoryAvailable - reserveMem) / bytesPerFlow
	}
	fdRoom := uint64(0)
	if r.FDLimit > r.FDUsed && r.FDLimit-r.FDUsed > reserveFD {
		fdRoom = (r.FDLimit - r.FDUsed - reserveFD) / 2
	}
	extra := min(memRoom, fdRoom, uint64(adaptiveHardMax))
	g.budget = min(adaptiveHardMax, g.used+int(extra))
	g.limit = min(g.limit, g.budget)
	if r.MemoryAvailable <= reserveMem || fdRoom == 0 {
		g.canGrow = false
		g.paused = true
		g.reason = "memory or file descriptor reserve reached; new flows paused"
		return
	}
	// UDP is a separate kernel queue budget. Freeze only new-flow growth
	// at measured high occupancy, permit replacement under mild load, and
	// pause new admission near exhaustion without closing existing flows.
	if g.watchUDP {
		u := r.UDP
		if u.high() && !g.udpPressureLatched {
			g.udpPressureLatched = true
			g.udpCeiling = max(g.used, g.limit)
		}
		if u.recovered() {
			g.udpPressureLatched = false
			g.udpCeiling = 0
		}
		if g.udpPressureLatched {
			g.canGrow = false
			g.udpGuard = true
			if u.Known {
				g.paused = u.hard()
			}
			g.budget = min(g.budget, max(g.used, g.udpCeiling))
			g.limit = g.budget
			g.reason = "kernel UDP budget high; flow growth frozen"
			if !u.Known {
				g.reason = "UDP memory sample unavailable; growth paused"
			} else if g.paused {
				g.reason = "kernel UDP upper budget near; new flows paused"
			}
			if g.paused {
				return
			}
		}
	}
	if g.watchTCP && !r.TCP.Known && g.tcpPressureLatched {
		g.canGrow = false
		g.tcpGuard = true
		g.reason = "TCP memory sample unavailable; growth paused"
		return
	}
	if g.watchTCP && r.TCP.Known {
		// The global TCP budget can enter pressure even when system RAM is
		// mostly free. Leave space for carrier packets and unrelated sockets.
		t := r.TCP
		if t.Used >= t.Pressure || t.NewPressure {
			g.tcpPressureLatched = true
		}
		if t.Used <= t.Low {
			g.tcpPressureLatched = false
			g.tcpCeiling = 0
		}
		if g.tcpPressureLatched {
			g.canGrow = false
			g.tcpGuard = true
			// Mild pressure freezes growth but allows replacement of
			// completed flows, avoiding a blanket outage for new requests.
			// Close to the kernel hard ceiling, pause even replacements.
			g.paused = t.Used >= t.Max*90/100
			if g.tcpCeiling == 0 {
				// Capture a stable admission ceiling once; never ratchet
				// it down merely because short connections complete.
				g.tcpCeiling = max(g.used, min(g.limit, g.base))
			}
			ceiling := max(g.used, g.tcpCeiling)
			if !g.paused {
				ceiling = max(ceiling, min(g.base, 32))
			}
			g.budget = min(g.budget, ceiling)
			g.limit = g.budget
			g.reason = "kernel TCP memory pressure; flow growth frozen"
			if g.paused {
				g.reason = "kernel TCP hard ceiling near; new flows paused"
			}
			return
		}
		// At high occupancy, bound admission by remaining kernel TCP
		// headroom; 128 KiB per new flow is a conservative estimate,
		// not an allocation or a guarantee.
		if t.Used >= t.Pressure*80/100 {
			target := t.Pressure * 95 / 100
			room := uint64(0)
			if target > t.Used {
				room = (target - t.Used) * uint64(os.Getpagesize()) / (128 * 1024)
			}
			if g.tcpCeiling == 0 {
				g.tcpCeiling = max(g.used, min(g.limit, g.base))
			}
			g.budget = min(g.budget, max(g.tcpCeiling, g.used+int(min(room, uint64(adaptiveHardMax)))))
			g.limit = min(g.limit, g.budget)
			g.tcpGuard = true
		} else if !g.tcpPressureLatched {
			g.tcpCeiling = 0
		}
	}
	// A different named tunnel can momentarily exhaust shared host CPU.
	// Do not impose a total outage on a demonstrably quiet engine. Freeze
	// its growth and admit at most bounded replacements plus eight spare
	// slots from the original quota; own saturation and memory/FD/UDP/
	// TCP guards still take precedence.
	if r.CPUKnown && r.HostCPU >= 95 && r.ProcessCPU <= 15 && !g.tcpGuard && !g.udpGuard {
		if g.hostCPUCeiling == 0 {
			g.hostCPUCeiling = max(g.used, min(g.limit, g.used+8))
		}
		g.canGrow = false
		g.paused = false
		g.hotSamples = 0
		g.limit = min(g.budget, max(g.used, g.hostCPUCeiling))
		g.reason = "shared host CPU busy; bounded replacement admission"
		return
	}
	g.hostCPUCeiling = 0
	if r.CPUKnown && (r.ProcessCPU >= 90 || r.HostCPU >= 95) {
		if r.ProcessCPU >= 97 || r.HostCPU >= 98 {
			g.hotSamples++
		} else {
			g.hotSamples = 0
		}
		g.canGrow = false
		g.reason = "CPU busy; automatic growth paused"
		if g.hotSamples >= 2 {
			g.limit = min(g.limit, g.used)
			g.paused = true
			g.reason = "sustained CPU saturation; new flow admission paused"
		}
		return
	}
	g.hotSamples = 0
	g.paused = false
	g.canGrow = r.CPUKnown && !g.udpGuard
	g.reason = "resource headroom available"
	if g.tcpGuard {
		g.reason = "kernel TCP budget guard; limited new flow growth"
	}
	if g.udpGuard {
		g.reason = "kernel UDP budget high; flow growth frozen"
	}
	if !r.CPUKnown {
		g.reason = "CPU sample pending; growth paused"
	}
	if g.limit < min(g.base, g.budget) {
		g.limit = min(g.base, g.budget)
	}
	if g.canGrow && g.used*100 >= g.limit*85 && g.budget > g.limit {
		g.limit = min(g.budget, g.limit+max(128, g.limit/4))
	}
}

type resourceSampler struct {
	lastTime              time.Time
	lastCPU               float64
	lastHostTotal         uint64
	lastHostIdle          uint64
	lastTCPPressureEvents uint64
	tcpEventsKnown        bool
}

func hostMemory() (uint64, uint64, bool) {
	raw, e := os.ReadFile("/proc/meminfo")
	if e != nil {
		return 0, 0, false
	}
	var total, avail uint64
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, e := strconv.ParseUint(f[1], 10, 64)
		if e != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = n * 1024
		case "MemAvailable:":
			avail = n * 1024
		}
	}
	return avail, total, total > 0
}

func readUintFile(path string) (uint64, bool) {
	b, e := os.ReadFile(path)
	if e != nil {
		return 0, false
	}
	v, e := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v, e == nil
}

// Respect cgroup-v2 ancestors' memory.max and memory.high as well as
// system MemAvailable. A container or systemd unit may be tighter than host.
func effectiveMemory(avail, total uint64) (uint64, uint64) {
	b, e := os.ReadFile("/proc/self/cgroup")
	if e != nil {
		return avail, total
	}
	root := "/sys/fs/cgroup"
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		rel := filepath.Clean("/" + strings.TrimPrefix(line, "0::"))
		dir := filepath.Join(root, strings.TrimPrefix(rel, "/"))
		for {
			current, ok := readUintFile(filepath.Join(dir, "memory.current"))
			if ok {
				for _, file := range []string{"memory.max", "memory.high"} {
					lim, valid := readUintFile(filepath.Join(dir, file))
					if !valid || lim == 0 {
						continue
					}
					total = min(total, lim)
					head := uint64(0)
					if lim > current {
						head = lim - current
					}
					avail = min(avail, head)
				}
			}
			if dir == root {
				break
			}
			next := filepath.Dir(dir)
			if next == dir || !strings.HasPrefix(next, root) {
				break
			}
			dir = next
		}
		break
	}
	return avail, total
}

func processCPUSeconds() (float64, bool) {
	var r unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &r) != nil {
		return 0, false
	}
	return float64(r.Utime.Nano()+r.Stime.Nano()) / 1e9, true
}
func hostCPUTicks() (uint64, uint64, bool) {
	raw, e := os.ReadFile("/proc/stat")
	if e != nil {
		return 0, 0, false
	}
	f := strings.Fields(strings.SplitN(string(raw), "\n", 2)[0])
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	var total, idle uint64
	for i := 1; i < len(f) && i <= 8; i++ {
		n, e := strconv.ParseUint(f[i], 10, 64)
		if e != nil {
			return 0, 0, false
		}
		total += n
		if i == 4 || i == 5 {
			idle += n
		}
	}
	return total, idle, true
}
func (p *resourceSampler) Read() resourceReading {
	var r resourceReading
	r.TCP = readTCPMemory()
	r.UDP = readUDPMemory()
	if r.TCP.EventsKnown {
		r.TCP.NewPressure = p.tcpEventsKnown && r.TCP.PressureEvents > p.lastTCPPressureEvents
		p.tcpEventsKnown = true
		p.lastTCPPressureEvents = r.TCP.PressureEvents
	}
	avail, total, memOK := hostMemory()
	if memOK {
		r.MemoryAvailable, r.MemoryTotal = effectiveMemory(avail, total)
		// If the operator set a finite Go runtime memory budget, respect
		// its remaining headroom as an additional guard. A Go limit is
		// soft, not a cgroup memory ceiling.
		soft := debug.SetMemoryLimit(-1)
		if soft > 0 && soft < int64(1<<60) {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			used := ms.Sys - min(ms.HeapReleased, ms.Sys)
			lim := uint64(soft)
			free := uint64(0)
			if lim > used {
				free = lim - used
			}
			r.MemoryTotal = min(r.MemoryTotal, lim)
			r.MemoryAvailable = min(r.MemoryAvailable, free)
		}
	}
	var lim unix.Rlimit
	fdOK := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim) == nil
	if fdOK {
		r.FDLimit = lim.Cur
		if r.FDLimit > uint64(adaptiveHardMax*64) {
			r.FDLimit = uint64(adaptiveHardMax * 64)
		}
	}
	entries, e := os.ReadDir("/proc/self/fd")
	if e == nil {
		r.FDUsed = uint64(len(entries))
	}
	r.Known = memOK && fdOK && e == nil
	now := time.Now()
	cpu, cpuOK := processCPUSeconds()
	ht, hi, hostOK := hostCPUTicks()
	elapsed := now.Sub(p.lastTime).Seconds()
	if !p.lastTime.IsZero() && elapsed > 0 && cpuOK && cpu >= p.lastCPU {
		r.ProcessCPU = max(0, (cpu-p.lastCPU)*100/(elapsed*float64(max(1, runtime.GOMAXPROCS(0)))))
		r.CPUKnown = true
	}
	if hostOK && p.lastHostTotal > 0 && ht > p.lastHostTotal && hi >= p.lastHostIdle {
		d := ht - p.lastHostTotal
		idle := min(d, hi-p.lastHostIdle)
		r.HostCPU = 100 * float64(d-idle) / float64(d)
		r.HostCPUKnown = true
	}
	p.lastTime, p.lastCPU, p.lastHostTotal, p.lastHostIdle = now, cpu, ht, hi
	return r
}

func (v capacityView) description() string {
	if v.Mode == "fixed" {
		return fmt.Sprintf("fixed %d/%d", v.Used, v.Limit)
	}
	host := "—"
	if v.HostCPUKnown {
		host = fmt.Sprintf("%.0f%%", v.HostCPU)
	}
	return fmt.Sprintf("auto %d/%d · safe estimate %d · RAM %d MiB free · FD %d/%d · CPU %.0f%% · host CPU %s", v.Used, v.Limit, v.Budget, v.MemoryMiB, v.FDUsed, v.FDLimit, v.CPU, host)
}
