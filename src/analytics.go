package main

// Live and historical analytics for native Mekrov tunnels. The root-owned
// systemd timer collects only numerical telemetry and finite status categories;
// raw errors, endpoints, credentials and pairing material are never archived.
import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	analyticsRoot       = "/var/lib/mekrov/analytics"
	analyticsWindow     = 24 * time.Hour
	analyticsFileLimit  = 2 * 1024 * 1024
	analyticsMaxPoints  = 2882
	analyticsMinSpacing = 30 * time.Second
	analyticsMaxTunnels = 128
)

type analyticsPoint struct {
	NativeResume            *resumeReadings      `json:"-"`
	NativeStages            *nativeStageReadings `json:"-"`
	HostCPU                 *float64             `json:"-"`
	TCPRetransRecentPct     *float64             `json:"-"`
	TCPRetransRecentSeconds float64              `json:"-"`
	TCPMemoryMiB            *uint64              `json:"tcp_memory_mib,omitempty"`
	TCPPressureMiB          *uint64              `json:"tcp_pressure_mib,omitempty"`
	TCPBudgetGuard          bool                 `json:"tcp_budget_guard,omitempty"`
	UDPMemoryMiB            *uint64              `json:"udp_memory_mib,omitempty"`
	UDPBudgetMiB            *uint64              `json:"udp_budget_mib,omitempty"`
	UDPBudgetGuard          bool                 `json:"udp_budget_guard,omitempty"`
	UDPHostRXErrors         *uint64              `json:"udp_host_rx_errors,omitempty"`
	UDPHostTXErrors         *uint64              `json:"udp_host_tx_errors,omitempty"`
	UDPHostMemErrors        *uint64              `json:"udp_host_mem_errors,omitempty"`
	PeerWindowKiB           *float64             `json:"peer_window_kib,omitempty"`
	TCPPathRTTMs            *float64             `json:"tcp_path_rtt_ms,omitempty"`
	TCPRetransPct           *float64             `json:"tcp_retrans_bytes_pct,omitempty"`
	TCPNotSentKiB           *float64             `json:"tcp_notsent_kib,omitempty"`
	PendingOpens            int                  `json:"pending_opens,omitempty"`
	PendingOpenLimit        int                  `json:"pending_open_limit,omitempty"`
	AutoPaceMbps            int                  `json:"auto_pace_mbps,omitempty"`
	AutoPaceExactMbps       float64              `json:"auto_pace_exact_mbps,omitempty"`
	AutoPaceWaiters         int64                `json:"auto_pace_waiters,omitempty"`
	AutoPaceTrialBase       int                  `json:"auto_pace_trial_base,omitempty"`
	AutoPacePathClear       bool                 `json:"auto_pace_path_clear,omitempty"`
	AutoPaceMeasuredMbps    float64              `json:"auto_pace_measured_mbps,omitempty"`
	OpenRetryRecovered      uint64               `json:"open_retry_recovered,omitempty"`
	Lanes                   int                  `json:"carrier_lanes,omitempty"`
	LaneTarget              int                  `json:"carrier_lane_target,omitempty"`
	At                      int64                `json:"at_ms"`
	State                   string               `json:"state"`
	API                     bool                 `json:"api"`
	Uptime                  int64                `json:"uptime_sec,omitempty"`
	UpBytes                 uint64               `json:"upload_bytes,omitempty"`
	DownBytes               uint64               `json:"download_bytes,omitempty"`
	UpRate                  *float64             `json:"upload_mbps,omitempty"`
	DownRate                *float64             `json:"download_mbps,omitempty"`
	Sessions                *int64               `json:"tcp_sessions,omitempty"`
	Slots                   *int                 `json:"data_slots_used,omitempty"`
	Limit                   *int                 `json:"data_slot_limit,omitempty"`
	RTT                     *float64             `json:"rtt_ms,omitempty"`
	Loss                    *float64             `json:"sampled_probe_loss_pct,omitempty"`
	CPU                     *float64             `json:"engine_cpu_pct,omitempty"`
	MemoryMiB               *uint64              `json:"available_memory_mib,omitempty"`
	Rejects                 uint64               `json:"capacity_rejects,omitempty"`
	Drops                   uint64               `json:"udp_drops,omitempty"`
	LastIssue               string               `json:"issue_category,omitempty"`
	IssueAt                 int64                `json:"issue_at_ms,omitempty"`
}

func pointer[T any](v T) *T { return &v }

func validMetric(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }

func normAnalyticsState(state string) string {
	switch state {
	case stateConnected, stateDisconnected, stateWaiting, stateUnknown:
		return state
	default:
		return stateUnknown
	}
}

// Persist only a closed vocabulary of failure classes. Although the existing
// status API redacts known credentials, arbitrary remote error strings must
// not be copied to disk or rendered by analytics.
func analyticsIssueCategory(message string) string {
	if message == "" {
		return ""
	}
	s := strings.ToLower(message)
	switch {
	case strings.Contains(s, "authentication") || strings.Contains(s, "token") || strings.Contains(s, "auth failed"):
		return "Authentication failed"
	case strings.Contains(s, "certificate") || strings.Contains(s, "tls:") || strings.Contains(s, "unknown authority"):
		return "Secure session verification failed"
	case strings.Contains(s, "capacity") || strings.Contains(s, "stream limit"):
		return "Admission capacity reached"
	case strings.Contains(s, "permission denied") || strings.Contains(s, "operation not permitted"):
		return "Permission denied"
	case strings.Contains(s, "backend") || strings.Contains(s, "local target"):
		return "Backend connection issue"
	case strings.Contains(s, "timeout") || strings.Contains(s, "timed out") || strings.Contains(s, "deadline") || strings.Contains(s, "health probe"):
		return "Response timeout"
	case strings.Contains(s, "route") && strings.Contains(s, "unreachable"):
		return "Network path unavailable"
	case strings.Contains(s, "lookup") || strings.Contains(s, "no such host"):
		return "DNS resolution failed"
	case strings.Contains(s, "refused"):
		return "Connection refused"
	case strings.Contains(s, "closed") || strings.Contains(s, "eof") || strings.Contains(s, "disconnect"):
		return "Peer connection closed"
	case strings.Contains(s, "address already in use"):
		return "Port unavailable"
	default:
		return "Other issue (see Connection Logs)"
	}
}

func analyticsFromStats(s Stats, at time.Time) analyticsPoint {
	p := analyticsPoint{
		At: at.UnixMilli(), State: normAnalyticsState(nativeConnectionView(s).state),
		API: true, Uptime: s.Uptime, UpBytes: s.Upload, DownBytes: s.Download,
		Rejects: s.CapacityRejected, Drops: s.Drops, AutoPaceMbps: s.AutoPaceMbps, AutoPaceExactMbps: s.AutoPaceExactMbps, AutoPaceWaiters: s.AutoPaceWaiters, AutoPaceTrialBase: s.AutoPaceTrialBase, AutoPacePathClear: s.AutoPacePathClear, AutoPaceMeasuredMbps: s.AutoPaceMeasuredMbps,
	}
	p.TCPMemoryMiB = s.TCPMemoryMiB
	p.TCPPressureMiB = s.TCPPressureMiB
	p.TCPBudgetGuard = s.TCPBudgetGuard
	p.UDPMemoryMiB, p.UDPBudgetMiB = s.UDPMemoryMiB, s.UDPBudgetMiB
	p.UDPBudgetGuard = s.UDPBudgetGuard
	p.UDPHostRXErrors, p.UDPHostTXErrors, p.UDPHostMemErrors = s.UDPHostRXErrors, s.UDPHostTXErrors, s.UDPHostMemErrors
	p.OpenRetryRecovered = s.OpenRetryRecovered
	p.NativeStages = s.NativeStages
	p.NativeResume = s.NativeResume
	if s.CapacityHostCPU != nil && validMetric(*s.CapacityHostCPU) {
		p.HostCPU = s.CapacityHostCPU
	}
	p.PendingOpens = s.PendingOpens
	p.PendingOpenLimit = s.PendingOpenLimit
	if s.CapacityCPUKnown && validMetric(s.CapacityCPU) {
		p.CPU = pointer(s.CapacityCPU)
	}
	if s.CapacityMemoryMiB > 0 {
		p.MemoryMiB = pointer(s.CapacityMemoryMiB)
	}
	// Stats.Connections is specifically the active TCP bridge count.
	// Data slots are a separate measure of admission, including pending flows.
	if s.Mode == "tcp" && s.Connections >= 0 {
		p.Sessions = pointer(s.Connections)
	}
	if s.StreamLimit > 0 && s.StreamSlotsUsed >= 0 {
		p.Limit, p.Slots = pointer(s.StreamLimit), pointer(s.StreamSlotsUsed)
	}
	for _, r := range s.Routes {
		if r.Transport == s.Active && r.Online {
			p.Lanes, p.LaneTarget = r.Lanes, r.LaneTarget
			p.PeerWindowKiB = r.PeerWindowKiB
			p.TCPPathRTTMs, p.TCPRetransPct, p.TCPNotSentKiB = r.TCPPathRTTMs, r.TCPRetransPct, r.TCPNotSentKiB
			p.TCPRetransRecentPct, p.TCPRetransRecentSeconds = r.TCPRetransRecentPct, r.TCPRetransRecentSeconds
			if r.Sent > 0 && validMetric(r.RTT) && r.RTT > 0 {
				p.RTT = pointer(r.RTT)
			}
			if r.Sent > 0 && validMetric(r.Loss) && r.Loss <= 100 {
				p.Loss = pointer(r.Loss)
			}
			break
		}
	}
	p.LastIssue = analyticsIssueCategory(s.LastFailure)
	if t, err := time.Parse(time.RFC3339, s.LastFailureAt); err == nil && !t.After(at.Add(time.Second)) {
		p.IssueAt = t.UnixMilli()
	}
	return p
}

func analyticsStatus(n string) (Stats, error) { return analyticsStatusAt(socketPath(n)) }

func analyticsStatusAt(path string) (Stats, error) {
	c, err := net.DialTimeout("unix", path, 500*time.Millisecond)
	if err != nil {
		return Stats{}, err
	}
	defer c.Close()
	return analyticsReadStatus(c)
}

// Shared by the real local socket and in-memory handler integration tests.
func analyticsReadStatus(c net.Conn) (Stats, error) {
	var s Stats
	_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if err := json.NewEncoder(c).Encode(map[string]string{"action": "status"}); err != nil {
		return s, err
	}
	err := json.NewDecoder(io.LimitReader(c, 256*1024)).Decode(&s)
	return s, err
}

func sampleAnalytics(n string) analyticsPoint {
	if s, err := analyticsStatus(n); err == nil && s.Name == n {
		return analyticsFromStats(s, time.Now())
	}
	// A management socket failure is not proof of a peer outage. Only a
	// locally stopped/failed service can justify a disconnected sample.
	p := analyticsPoint{At: time.Now().UnixMilli(), State: stateUnknown}
	prop := serviceProperties(unit(n))
	switch prop["ActiveState"] {
	case "inactive", "failed", "deactivating":
		p.State = stateDisconnected
	case "activating", "reloading":
		p.State = stateWaiting
	}
	return p
}

func analyticsRate(prev, cur analyticsPoint, maxGap time.Duration) (*float64, *float64) {
	dt := time.Duration(cur.At-prev.At) * time.Millisecond
	if !prev.API || !cur.API || dt <= 0 || dt > maxGap ||
		cur.UpBytes < prev.UpBytes || cur.DownBytes < prev.DownBytes ||
		cur.Uptime < prev.Uptime || cur.Uptime < 0 || prev.Uptime < 0 {
		return nil, nil
	}
	// Compare daemon start times using reported whole-second uptime. An
	// actual restart can end with greater than previous bytes or uptime.
	startDrift := math.Abs(dt.Seconds() - float64(cur.Uptime-prev.Uptime))
	if startDrift > 2.5 {
		return nil, nil
	}
	up := float64(cur.UpBytes-prev.UpBytes) * 8 / dt.Seconds() / 1e6
	down := float64(cur.DownBytes-prev.DownBytes) * 8 / dt.Seconds() / 1e6
	if !validMetric(up) || !validMetric(down) {
		return nil, nil
	}
	return &up, &down
}

func privateAnalyticsPath(path string, directory bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if (directory && !fi.IsDir()) || (!directory && !fi.Mode().IsRegular()) || fi.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("unsafe analytics path %s", filepath.Base(path))
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("analytics path must be owned by the current privileged user")
	}
	return nil
}

func analyticsPath(root, name string) (string, error) {
	if !safeName.MatchString(name) {
		return "", errors.New("invalid tunnel name")
	}
	return filepath.Join(root, name+".jsonl"), nil
}

func analyticsHistoryRead(path string) ([]analyticsPoint, error) {
	if err := privateAnalyticsPath(path, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > analyticsFileLimit {
		return nil, errors.New("analytics archive exceeds its size limit")
	}
	sc := bufio.NewScanner(io.LimitReader(f, analyticsFileLimit+1))
	sc.Buffer(make([]byte, 4096), 8192)
	points := make([]analyticsPoint, 0, analyticsMaxPoints)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var p analyticsPoint
		if err := json.Unmarshal(sc.Bytes(), &p); err != nil || p.At <= 0 {
			continue
		}
		// Avoid replaying corrupted or non-monotonic records.
		if len(points) > 0 && p.At <= points[len(points)-1].At {
			continue
		}
		p.State = normAnalyticsState(p.State)
		points = append(points, p)
	}
	return points, sc.Err()
}

func analyticsRetained(points []analyticsPoint, now time.Time) []analyticsPoint {
	cut := now.Add(-analyticsWindow).UnixMilli()
	end := now.UnixMilli()
	first, last := 0, len(points)
	for first < last && points[first].At < cut {
		first++
	}
	for last > first && points[last-1].At > end {
		last--
	}
	if last-first > analyticsMaxPoints {
		first = last - analyticsMaxPoints
	}
	return points[first:last]
}

func analyticsHistoryRewrite(path string, points []analyticsPoint) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".analytics-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, p := range points {
		if err = enc.Encode(p); err != nil {
			return err
		}
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func analyticsHistoryAppend(root, name string, p analyticsPoint) error {
	path, err := analyticsPath(root, name)
	if err != nil {
		return err
	}
	all, err := analyticsHistoryRead(path)
	if err != nil {
		return err
	}
	now := time.UnixMilli(p.At)
	retained := analyticsRetained(all, now)
	if len(retained) > 0 {
		prev := retained[len(retained)-1]
		if p.At-prev.At < analyticsMinSpacing.Milliseconds() {
			return nil
		}
		p.UpRate, p.DownRate = analyticsRate(prev, p, 2*time.Minute)
	}
	// Compact hourly, rather than rewriting the entire day every minute.
	// The UI always filters exactly 24h. A sparse stopped timer is also
	// repaired as soon as the next real sample arrives.
	if len(all) == 0 || len(all)-len(retained) >= 60 ||
		(len(all) > 0 && all[len(all)-1].At > p.At) || len(all) >= analyticsMaxPoints {
		return analyticsHistoryRewrite(path, analyticsRetained(append(retained, p), now))
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Size()+int64(len(b))+2 > analyticsFileLimit {
		return analyticsHistoryRewrite(path, analyticsRetained(append(retained, p), now))
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	// Starting with newline permits recovery from a torn last record.
	if _, err = f.Write(append(append([]byte{'\n'}, b...), '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func ensureAnalyticsDir(root string) error {
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	return privateAnalyticsPath(root, true)
}

func collectAnalytics() error {
	if os.Geteuid() != 0 {
		return errors.New("analytics collection requires root")
	}
	if err := ensureAnalyticsDir(analyticsRoot); err != nil {
		return err
	}
	lockPath := filepath.Join(analyticsRoot, ".collector.lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = privateAnalyticsPath(lockPath, false); err != nil {
		return err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil
		}
		return err
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	ns := names()
	if len(ns) > analyticsMaxTunnels {
		log.Printf("Analytics: sampling first %d of %d configured native tunnels", analyticsMaxTunnels, len(ns))
		ns = ns[:analyticsMaxTunnels]
	}
	// Bounded parallel status calls avoid the minute timer being held up
	// by a few stopped services; all calls remain local.
	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				p := sampleAnalytics(n)
				if err := analyticsHistoryAppend(analyticsRoot, n, p); err != nil {
					log.Printf("Analytics %s: %v", n, err)
				}
			}
		}()
	}
	for _, n := range ns {
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	// Prune abandoned archive files after retention expires. Only files
	// with our exact archive naming and owned regular-file mode qualify.
	dirs, _ := os.ReadDir(analyticsRoot)
	for _, d := range dirs {
		n, ok := strings.CutSuffix(d.Name(), ".jsonl")
		if !ok || !safeName.MatchString(n) {
			continue
		}
		path := filepath.Join(analyticsRoot, d.Name())
		if privateAnalyticsPath(path, false) != nil {
			continue
		}
		fi, err := d.Info()
		if err == nil && time.Since(fi.ModTime()) > analyticsWindow {
			_ = os.Remove(path)
		}
	}
	return nil
}

func analyticsFmt(v *float64, suffix string) string {
	if v == nil || !validMetric(*v) {
		return "—"
	}
	return fmt.Sprintf("%.1f %s", *v, suffix)
}

func analyticsSpark(values []*float64) string {
	if len(values) == 0 {
		return "Waiting for samples…"
	}
	top := 0.0
	for _, v := range values {
		if v != nil && validMetric(*v) && *v > top {
			top = *v
		}
	}
	levels := []rune("▁▂▃▄▅▆▇█")
	var b strings.Builder
	for _, v := range values {
		if v == nil || !validMetric(*v) {
			b.WriteRune('·')
			continue
		}
		level := 0
		if top > 0 {
			level = int(math.Round(*v / top * 7))
		}
		b.WriteRune(levels[min(7, max(0, level))])
	}
	return b.String()
}

func analyticsLiveRender(name string, pts []analyticsPoint) {
	title("LIVE ANALYTICS", name+" · observed data / local engine")
	if len(pts) == 0 {
		text("  Waiting for engine status…", "dim")
		return
	}
	p := pts[len(pts)-1]
	c := "gold"
	if p.State == stateConnected {
		c = "green"
	} else if p.State == stateDisconnected {
		c = "red"
	}
	text("  ● "+p.State, c)
	if !p.API {
		text("  No current management API sample.", "dim")
	}
	ups, downs, rtts := make([]*float64, 0, len(pts)), make([]*float64, 0, len(pts)), make([]*float64, 0, len(pts))
	for _, x := range pts {
		ups = append(ups, x.UpRate)
		downs = append(downs, x.DownRate)
		rtts = append(rtts, x.RTT)
	}
	heading("THROUGHPUT")
	text("  ↓ "+analyticsFmt(p.DownRate, "Mb/s"), "ice")
	text("  "+analyticsSpark(downs), "blue")
	text("  ↑ "+analyticsFmt(p.UpRate, "Mb/s"), "ice")
	text("  "+analyticsSpark(ups), "green")
	heading("HEALTH")
	if p.TCPMemoryMiB != nil && p.TCPPressureMiB != nil {
		fmt.Printf("  Kernel TCP memory: %d / %d MiB (pressure threshold)\n", *p.TCPMemoryMiB, *p.TCPPressureMiB)
		if p.TCPBudgetGuard {
			text("  TCP memory guard active", "gold")
		}
	}
	if p.UDPMemoryMiB != nil && p.UDPBudgetMiB != nil {
		fmt.Printf("  Kernel UDP memory: %d / %d MiB (upper budget)\n", *p.UDPMemoryMiB, *p.UDPBudgetMiB)
	}
	if p.UDPBudgetGuard {
		text("  UDP memory guard active", "gold")
	}
	if p.UDPHostRXErrors != nil && p.UDPHostTXErrors != nil {
		fmt.Printf("  Host UDPv4 buffer errors (total): RX %d · TX %d\n", *p.UDPHostRXErrors, *p.UDPHostTXErrors)
	}
	if p.UDPHostMemErrors != nil {
		fmt.Printf("  Host UDPv4 memory errors (total): %d\n", *p.UDPHostMemErrors)
	}
	if p.PendingOpenLimit > 0 {
		fmt.Printf("  Pending opens: %d/%d\n", p.PendingOpens, p.PendingOpenLimit)
	}
	if p.OpenRetryRecovered > 0 {
		fmt.Printf("  Recovered stream opens: %d\n", p.OpenRetryRecovered)
	}
	if p.PeerWindowKiB != nil {
		fmt.Println("  Min peer receive window: " + analyticsFmt(p.PeerWindowKiB, "KiB"))
	}
	if p.NativeResume != nil {
		r := p.NativeResume
		if r.Supported {
			fmt.Printf("  Native resume (%s): %d/%d lanes negotiated · recovered attachments %d · safe classic fallback %d\n", r.Policy, r.NegotiatedLanes, r.OnlineLanes, r.AcceptedRecoveryAttachments, r.SafeClassicFallbacks)
			if r.NegotiatedLanes > 0 {
				fmt.Printf("  Resume flight: %.0f/%.0f KiB bulk · %.0f/%.0f KiB short · waiters %d\n", float64(r.LaneBulkFlightBytes)/1024, float64(r.LaneBulkTargetBytes)/1024, float64(r.LaneShortFlightBytes)/1024, float64(r.LaneShortReserveBytes)/1024, r.LaneCreditWaiters)
			}
			if r.LaneCreditFaults > 0 {
				fmt.Printf("  Resume credit accounting faults: %d\n", r.LaneCreditFaults)
			}
		} else {
			fmt.Printf("  Native resume (%s): not available on this tunnel\n", r.Policy)
		}
	}
	if p.LaneTarget > 0 {
		fmt.Printf("  TCP carriers: %d/%d online\n", p.Lanes, p.LaneTarget)
		if p.AutoPaceMbps > 0 {
			rate := p.AutoPaceExactMbps
			if rate <= 0 {
				rate = float64(p.AutoPaceMbps)
			}
			fmt.Printf("  Adaptive send pacing: %.2f Mbps · waiters %d\n", rate, p.AutoPaceWaiters)
			if p.AutoPaceTrialBase > 0 {
				fmt.Printf("  Rate recovery trial: %d → %d Mbps · delivery %.1f Mbps\n", p.AutoPaceTrialBase, p.AutoPaceMbps, p.AutoPaceMeasuredMbps)
			} else if p.AutoPacePathClear {
				fmt.Printf("  Rate recovery: checking headroom · delivery %.1f Mbps\n", p.AutoPaceMeasuredMbps)
			}
		}
	}
	if p.TCPPathRTTMs != nil {
		fmt.Println("  TCP path RTT " + analyticsFmt(p.TCPPathRTTMs, "ms"))
	}
	if p.TCPRetransPct != nil {
		fmt.Println("  TCP retrans bytes (socket lifetime): " + analyticsFmt(p.TCPRetransPct, "%"))
	}
	if p.TCPRetransRecentPct != nil {
		fmt.Printf("  TCP retrans bytes (last %.1fs): %s\n", p.TCPRetransRecentSeconds, analyticsFmt(p.TCPRetransRecentPct, "%"))
	}
	if p.TCPNotSentKiB != nil {
		fmt.Println("  TCP not-yet-sent queue: " + analyticsFmt(p.TCPNotSentKiB, "KiB"))
	}
	fmt.Println("  Tunnel probe RTT " + analyticsFmt(p.RTT, "ms") + " · probe loss " + analyticsFmt(p.Loss, "%"))
	text("  "+analyticsSpark(rtts), "blue")
	if p.NativeStages != nil {
		fmt.Println("  Native TCP stages (recent ~30s, successes only for P95)")
		for _, line := range []string{stageDisplay("Mux OPEN (+ ACK on multi-lane)", p.NativeStages.Open), stageDisplay("Peer backend confirmation (round trip)", p.NativeStages.Confirm), stageDisplay("Local backend dial", p.NativeStages.Dial), stageDisplay("Backend first byte (passive)", p.NativeStages.FirstResponse)} {
			if line != "" {
				fmt.Println(line)
			}
		}
	}
	if p.Sessions != nil {
		fmt.Printf("  TCP sessions: %d\n", *p.Sessions)
	}
	if p.Slots != nil && p.Limit != nil {
		width := min(20, max(8, columns()-10))
		fill := int(math.Round(float64(width) * float64(*p.Slots) / float64(*p.Limit)))
		fill = min(width, max(0, fill))
		fmt.Printf("  Data slots: %d/%d\n", *p.Slots, *p.Limit)
		if p.Sessions != nil && int64(*p.Slots) > *p.Sessions {
			fmt.Printf("  Non-bridged slots: %d\n", int64(*p.Slots)-*p.Sessions)
		}
		fmt.Println("  " + color(strings.Repeat("━", fill), "blue", true) + color(strings.Repeat("━", width-fill), "rule", false))
	}
	if p.API {
		fmt.Printf("  Rejects %d · UDP drops %d\n", p.Rejects, p.Drops)
	}
	if p.CPU != nil || p.MemoryMiB != nil {
		mem := "—"
		if p.MemoryMiB != nil {
			mem = fmt.Sprintf("%d MiB", *p.MemoryMiB)
		}
		fmt.Println("  Engine CPU " + analyticsFmt(p.CPU, "%") + " · Host CPU " + analyticsFmt(p.HostCPU, "%") + " · Free RAM " + mem)
	}
	if p.LastIssue != "" && p.IssueAt != 0 {
		text("  Last issue: "+p.LastIssue, "gold")
	}
	rule()
	text("  · = no measurement; rates are engine payload.", "dim")
	text("  Ctrl+C returns without touching the service.", "dim")
}

func runLiveAnalytics(name string) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	var pts []analyticsPoint
	for {
		p := sampleAnalytics(name)
		if len(pts) > 0 {
			p.UpRate, p.DownRate = analyticsRate(pts[len(pts)-1], p, 5*time.Second)
		}
		pts = append(pts, p)
		width := min(32, max(12, columns()-6))
		if len(pts) > width {
			pts = pts[len(pts)-width:]
		}
		analyticsLiveRender(name, pts)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

type analyticsSummary struct {
	Total, Connected, Disconnected, Waiting, Unknown int
	PeakDown, PeakUp, MeanRTT                        *float64
}

func summarizeAnalytics(pts []analyticsPoint) analyticsSummary {
	var s analyticsSummary
	var sum float64
	var count int
	for _, p := range pts {
		s.Total++
		switch p.State {
		case stateConnected:
			s.Connected++
		case stateDisconnected:
			s.Disconnected++
		case stateWaiting:
			s.Waiting++
		default:
			s.Unknown++
		}
		if p.DownRate != nil && validMetric(*p.DownRate) && (s.PeakDown == nil || *p.DownRate > *s.PeakDown) {
			s.PeakDown = pointer(*p.DownRate)
		}
		if p.UpRate != nil && validMetric(*p.UpRate) && (s.PeakUp == nil || *p.UpRate > *s.PeakUp) {
			s.PeakUp = pointer(*p.UpRate)
		}
		if p.RTT != nil && validMetric(*p.RTT) {
			sum += *p.RTT
			count++
		}
	}
	if count > 0 {
		s.MeanRTT = pointer(sum / float64(count))
	}
	return s
}

func analyticsBuckets(pts []analyticsPoint, now time.Time, width int, metric func(analyticsPoint) *float64) []*float64 {
	out := make([]*float64, width)
	start := now.Add(-analyticsWindow).UnixMilli()
	for _, p := range pts {
		if p.At < start || p.At > now.UnixMilli() {
			continue
		}
		idx := int((p.At - start) * int64(width) / analyticsWindow.Milliseconds())
		idx = min(idx, width-1)
		v := metric(p)
		if v != nil && validMetric(*v) && (out[idx] == nil || *v > *out[idx]) {
			out[idx] = pointer(*v)
		}
	}
	return out
}

func analyticsHistoryRender(name string, pts []analyticsPoint, now time.Time) {
	title("24H ANALYTICS", name+" · one-minute samples")
	if len(pts) == 0 {
		text("  No recorded samples yet.", "gold")
		text("  Check mekrov-analytics.timer or wait a minute.", "dim")
		return
	}
	s := summarizeAnalytics(pts)
	fmt.Printf("  %d samples · %s to %s\n", s.Total, time.UnixMilli(pts[0].At).Local().Format("15:04"), time.UnixMilli(pts[len(pts)-1].At).Local().Format("15:04"))
	heading("SAMPLED AVAILABILITY")
	fmt.Printf("  Connected: %d / %d observed\n", s.Connected, s.Total)
	fmt.Printf("  Disconnected: %d · Waiting: %d\n", s.Disconnected, s.Waiting)
	fmt.Printf("  Unknown: %d (not classified as outage)\n", s.Unknown)
	heading("24H TRAFFIC · PEAK PER TIME BUCKET")
	width := min(32, max(12, columns()-6))
	fmt.Println("  ↓ peak " + analyticsFmt(s.PeakDown, "Mb/s"))
	text("  "+analyticsSpark(analyticsBuckets(pts, now, width, func(p analyticsPoint) *float64 { return p.DownRate })), "blue")
	fmt.Println("  ↑ peak " + analyticsFmt(s.PeakUp, "Mb/s"))
	text("  "+analyticsSpark(analyticsBuckets(pts, now, width, func(p analyticsPoint) *float64 { return p.UpRate })), "green")
	fmt.Println("  Mean observed RTT: " + analyticsFmt(s.MeanRTT, "ms"))
	text("  Oldest → newest; · = missing", "dim")
	heading("RECENT OBSERVATIONS")
	type event struct {
		at    int64
		label string
	}
	var events []event
	var lastState, lastIssue string
	var lastIssueAt int64
	for _, p := range pts {
		if p.State != lastState {
			events = append(events, event{p.At, "State: " + p.State})
			lastState = p.State
		}
		if p.IssueAt > 0 && p.IssueAt != lastIssueAt && p.LastIssue != "" && p.IssueAt >= now.Add(-analyticsWindow).UnixMilli() {
			events = append(events, event{p.IssueAt, p.LastIssue})
			lastIssueAt, lastIssue = p.IssueAt, p.LastIssue
		} else if p.IssueAt > 0 && p.LastIssue != "" && p.LastIssue != lastIssue {
			// Different category at same second may be observed in peer logs.
			lastIssue = p.LastIssue
		}
	}
	for i := max(0, len(events)-6); i < len(events); i++ {
		ev := events[i]
		text("  "+time.UnixMilli(ev.at).Local().Format("15:04")+" · "+ev.label, "dim")
	}
	rule()
	text("  Brief changes between samples may be missed.", "dim")
	text("  No packet data or credentials stored.", "dim")
}

func analyticsMenu() error {
	if os.Geteuid() != 0 {
		return errors.New("run with sudo/root to view private analytics")
	}
	if len(names()) == 0 {
		title("LIVE ANALYTICS", "Native engine metrics")
		text("  No configured native tunnel found.", "gold")
		if len(frpNames()) > 0 {
			text("  FRP telemetry is not exposed here; use FRP Connection Logs.", "dim")
		}
		pause()
		return nil
	}
	n, err := selectTunnel()
	if err != nil {
		return err
	}
	for {
		title("ANALYTICS", n+" · native engine")
		opt(1, "▥", "Live Dashboard", "Throughput, session capacity, RTT")
		opt(2, "◇", "Past 24 Hours", "Sampled traffic and connection history")
		opt(0, "×", "Back", "")
		text("  FRP adapters do not expose native metrics.", "dim")
		v, err := choose("Select", "1", "0", "1", "2")
		if err != nil || v == "0" {
			return err
		}
		if v == "1" {
			runLiveAnalytics(n)
			continue
		}
		path, err := analyticsPath(analyticsRoot, n)
		if err != nil {
			return err
		}
		pts, err := analyticsHistoryRead(path)
		if err != nil {
			return err
		}
		now := time.Now()
		analyticsHistoryRender(n, analyticsRetained(pts, now), now)
		pause()
	}
}
