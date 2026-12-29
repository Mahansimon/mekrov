package main

// Reversible host-wide runtime profile. Unlike the daemon's read-only
// pressure guard, this must only run from the root installer or CLI.
// It never writes a sysctl.d file; optional boot rechecks are separate.
import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const tcpBudgetSysctl = "/proc/sys/net/ipv4/tcp_mem"
const tcpBudgetState = "/var/lib/mekrov/tcp-memory-profile.json"

type tcpBudgetValues [3]uint64
type tcpBudgetProfile struct {
	Before  tcpBudgetValues `json:"before"`
	Applied tcpBudgetValues `json:"applied"`
	Created time.Time       `json:"created"`
}

func (v tcpBudgetValues) valid() bool {
	return v[0] > 0 && v[0] <= v[1] && v[1] <= v[2] && v[2] < 1<<40
}
func (v tcpBudgetValues) str() string { return fmt.Sprintf("%d %d %d", v[0], v[1], v[2]) }
func (v tcpBudgetValues) mb(page uint64) string {
	return fmt.Sprintf("%d / %d / %d MiB", v[0]*page/mib, v[1]*page/mib, v[2]*page/mib)
}
func parseBudgetValues(s string) (tcpBudgetValues, error) {
	var v tcpBudgetValues
	fields := strings.Fields(s)
	if len(fields) != 3 {
		return v, errors.New("invalid Linux socket memory thresholds")
	}
	for i, x := range fields {
		n, e := strconv.ParseUint(x, 10, 64)
		if e != nil {
			return v, e
		}
		v[i] = n
	}
	if !v.valid() {
		return v, errors.New("invalid Linux socket memory thresholds")
	}
	return v, nil
}
func budgetFromReading(r tcpMemoryReading) tcpBudgetValues {
	return tcpBudgetValues{r.Low, r.Pressure, r.Max}
}
func planTCPBudget(r tcpMemoryReading, available, total, page uint64) (tcpBudgetValues, error) {
	old := budgetFromReading(r)
	if !r.Known || !old.valid() || page == 0 || page > 65536 {
		return old, errors.New("actual TCP memory budget is unavailable")
	}
	if total < 1536*mib || available < 512*mib || available < total/4 {
		return old, errors.New("not enough measured free RAM for a safe host profile")
	}
	// Conservative bounded headroom. It is not a reservation: the Linux
	// network stack allocates socket memory only as required.
	pressure := min(total/8, available/3, 384*mib) / page
	if pressure <= old[1] {
		return old, errors.New("existing TCP pressure threshold already meets the safe profile")
	}
	if pressure < r.Used+r.Used/5 {
		return old, errors.New("safe RAM-derived threshold would not give adequate headroom")
	}
	high := min(total/5, available/2, 576*mib) / page
	high = min(high, pressure+pressure/2)
	if high < pressure {
		return old, errors.New("insufficient upper-bound headroom")
	}
	next := tcpBudgetValues{max(old[0], pressure*2/3), pressure, max(old[2], high)}
	if !next.valid() {
		return old, errors.New("invalid proposed budget")
	}
	return next, nil
}
func readBudget(path string) (tcpBudgetValues, error) {
	raw, e := os.ReadFile(path)
	if e != nil {
		return tcpBudgetValues{}, e
	}
	return parseBudgetValues(string(raw))
}
func writeBudget(path string, v tcpBudgetValues) error {
	if !v.valid() {
		return errors.New("invalid write values")
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if e != nil {
		return e
	}
	_, e = f.WriteString(v.str() + "\n")
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	got, e := readBudget(path)
	if e != nil {
		return e
	}
	if got != v {
		return errors.New("kernel did not retain the requested values")
	}
	return nil
}
func readBudgetProfile(path string) (tcpBudgetProfile, error) {
	var p tcpBudgetProfile
	fi, e := os.Lstat(path)
	if e != nil {
		return p, e
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		return p, errors.New("unsafe profile state file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Geteuid()) {
		return p, errors.New("unexpected profile state owner")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		return p, e
	}
	if e = json.Unmarshal(data, &p); e != nil {
		return p, e
	}
	if !p.Before.valid() || !p.Applied.valid() {
		return p, errors.New("invalid saved profile")
	}
	return p, nil
}
func saveBudgetProfile(path string, p tcpBudgetProfile) error {
	dir := filepath.Dir(path)
	fi, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("unsafe private profile directory")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Geteuid()) {
		return errors.New("unexpected private profile directory owner")
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	data, e := json.Marshal(p)
	if e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		_ = os.Remove(path)
	}
	return e
}
func applyBudgetProfile(sysctl, state string, before, after tcpBudgetValues) error {
	current, e := readBudget(sysctl)
	if e != nil {
		return e
	}
	if current != before {
		return errors.New("socket memory thresholds changed since review; recalculate before applying")
	}
	if !before.valid() || !after.valid() || after[0] < before[0] || after[1] < before[1] || after[2] < before[2] {
		return errors.New("unsafe profile change")
	}
	p := tcpBudgetProfile{Before: before, Applied: after, Created: time.Now()}
	// Save rollback evidence before changing kernel state.
	if e = saveBudgetProfile(state, p); e != nil {
		return e
	}
	if e = writeBudget(sysctl, after); e != nil {
		if got, readErr := readBudget(sysctl); readErr == nil && got == before {
			_ = os.Remove(state)
		}
		return e
	}
	return nil
}
func restoreBudgetProfile(sysctl, state string) error {
	p, e := readBudgetProfile(state)
	if e != nil {
		return e
	}
	current, e := readBudget(sysctl)
	if e != nil {
		return e
	}
	if current == p.Before {
		return os.Remove(state)
	}
	if current != p.Applied {
		return errors.New("another process changed socket memory thresholds; refusing to overwrite newer settings")
	}
	if e = writeBudget(sysctl, p.Before); e != nil {
		return e
	}
	return os.Remove(state)
}

// TCP service mode describes the backend sockets independently of the
// carrier. Even a QUIC carrier can forward a large number of TCP sockets.
func usesTCPService(c Config) bool {
	return c.Mode == "tcp" || (c.Mode == "tun" && c.TUNForward == "tcp")
}
func frpTCPBackend(f FRPConfig) bool {
	return f.Role == "client" && f.Protocol == "tcp"
}
func hasTCPBackend() bool {
	for _, n := range names() {
		c, e := loadConfig(confPath(n))
		if e == nil && usesTCPService(c) && !corePublishes(c) {
			return true
		}
	}
	for _, n := range frpNames() {
		f, e := loadFRP(n)
		if e == nil && frpTCPBackend(f) {
			return true
		}
	}
	return false
}
func tcpBudgetProfileMenu() error {
	if e := ensureRoot(); e != nil {
		return e
	}
	r := readTCPMemory()
	if !r.Known {
		return errors.New("kernel TCP memory thresholds are unavailable; nothing changed")
	}
	page := uint64(os.Getpagesize())
	current := budgetFromReading(r)
	title("KERNEL TCP MEMORY", "Host-wide runtime profile · explicit consent · no restart")
	used, threshold := r.megabytes()
	fmt.Printf("  Current thresholds: %s\n  Allocated / pressure threshold: %d / %d MiB\n", current.mb(page), used, threshold)
	p, e := readBudgetProfile(tcpBudgetState)
	if e == nil {
		fmt.Printf("  Saved original: %s\n  Applied profile: %s\n", p.Before.mb(page), p.Applied.mb(page))
		if current != p.Before && current != p.Applied {
			text("  TCP settings modified outside Mekrov; restore will not overwrite them.", "gold")
		}
		opt(1, "↶", "Restore original thresholds", "May restore the smaller kernel TCP budget; disables boot profile")
		enabled, e := showBudgetPersistence(tcpBudgetPersist)
		if e != nil {
			return e
		}
		opt(0, "×", "Back", "")
		v, e := choose("Select", "0", "0", "1", "2")
		if e != nil || v == "0" {
			return e
		}
		if v == "2" {
			return toggleBudgetPersistence(tcpBudgetSysctl, tcpBudgetState, tcpBudgetPersist, enabled, autoProfileEligible)
		}
		if !confirm("Restore the original host-wide TCP memory thresholds?") {
			return nil
		}
		e = withBundleLock(func() error {
			return restoreBudgetAndDisablePersistence(tcpBudgetSysctl, tcpBudgetState, tcpBudgetPersist)
		})
		if e == nil {
			text("  Original thresholds restored.", "green")
			pause()
		}
		return e
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if !hasTCPBackend() {
		return errors.New("this host has no configured TCP service backend; do not tune the publishing/forwarding host")
	}
	available, total, ok := hostMemory()
	if !ok {
		return errors.New("cannot read measured host memory")
	}
	next, e := planTCPBudget(r, available, total, page)
	if e != nil {
		return e
	}
	fmt.Printf("  Proposed: %s\n  Host RAM available: %d MiB\n", next.mb(page), available/mib)
	text("  Affects all TCP sockets on THIS host. Runtime only; reboot restores system policy.", "gold")
	opt(1, "✓", "Apply reversible host profile", "No service restart; unrelated processes share this kernel budget")
	opt(0, "×", "Back", "")
	v, e := choose("Select", "0", "0", "1")
	if e != nil || v == "0" {
		return e
	}
	if !confirm("Apply these HOST-WIDE TCP memory thresholds, saving original values for rollback?") {
		return nil
	}
	e = withBundleLock(func() error {
		// Recheck headroom and the live limits immediately before the write.
		live := readTCPMemory()
		avail, total, known := hostMemory()
		if !known {
			return errors.New("cannot recheck host memory")
		}
		planned, e := planTCPBudget(live, avail, total, page)
		if e != nil {
			return e
		}
		if planned != next || budgetFromReading(live) != current {
			return errors.New("host conditions changed; recalculate profile")
		}
		if !hasTCPBackend() {
			return errors.New("TCP backend configuration changed")
		}
		return applyBudgetProfile(tcpBudgetSysctl, tcpBudgetState, current, next)
	})
	if e == nil {
		text("  Host profile applied. No tunnel was restarted.", "green")
		pause()
	}
	return e
}

// The automatic profile is a single host-wide operation, not a budget per
// tunnel. Limit it to native reverse AUTO TCP backends (including explicit
// TUN TCP forwarding), or managed FRP client TCP proxies. Pure UDP, pure
// overlays, publishing-side hosts and fixed native policies are excluded.
func existingAutoReverseBackend(c Config) bool {
	return c.Role == "client" && c.Direction == "reverse" && usesTCPService(c) && capacityMode(c) == "auto"
}
func autoProfileEligible() bool {
	for _, n := range names() {
		c, e := loadConfig(confPath(n))
		if e == nil && existingAutoReverseBackend(c) {
			return true
		}
	}
	for _, n := range frpNames() {
		f, e := loadFRP(n)
		if e == nil && frpTCPBackend(f) {
			return true
		}
	}
	return false
}

// Creation is already successful at this point. Optional profile failure
// must never roll back the new tunnel or interrupt unrelated services.
func autoProfileAfterCreate(eligible bool, apply func() error) {
	if eligible {
		if e := apply(); e != nil {
			text("  Automatic TCP memory profile unchanged: "+safeLog(e.Error()), "gold")
		}
	}
}
func applyAutoProfileAt(sysctl, state string, r tcpMemoryReading, available, total, page uint64) (string, error) {
	current := budgetFromReading(r)
	p, e := readBudgetProfile(state)
	if e == nil {
		if current == p.Applied {
			return "Existing managed TCP memory profile is already active.", nil
		}
		// Runtime settings may have reset after reboot. Do not silently
		// overwrite an external administrator change.
		if current != p.Before {
			return "", errors.New("TCP thresholds changed outside Mekrov; profile left untouched")
		}
		planned, e := planTCPBudget(r, available, total, page)
		if e != nil || planned != p.Applied {
			return "", errors.New("previous profile is no longer within measured safe headroom")
		}
		got, e := readBudget(sysctl)
		if e != nil {
			return "", e
		}
		if got != p.Before {
			return "", errors.New("kernel values changed during review")
		}
		if e = writeBudget(sysctl, p.Applied); e != nil {
			return "", e
		}
		return "Reapplied the saved runtime profile: " + p.Applied.mb(page), nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	next, e := planTCPBudget(r, available, total, page)
	if e != nil {
		return "Automatic profile skipped: " + e.Error(), nil
	}
	if e = applyBudgetProfile(sysctl, state, current, next); e != nil {
		return "", e
	}
	return "Applied reversible host TCP profile: " + current.mb(page) + " -> " + next.mb(page), nil
}
func autoTCPBudgetProfile() error {
	if e := ensureRoot(); e != nil {
		return e
	}
	if !autoProfileEligible() {
		return nil
	}
	return withBundleLock(func() error {
		if !autoProfileEligible() {
			return nil
		}
		r := readTCPMemory()
		if !r.Known {
			fmt.Println("Mekrov: TCP memory budget unavailable; host unchanged.")
			return nil
		}
		available, total, ok := hostMemory()
		if !ok {
			fmt.Println("Mekrov: host RAM sample unavailable; host unchanged.")
			return nil
		}
		msg, e := applyAutoProfileAt(tcpBudgetSysctl, tcpBudgetState, r, available, total, uint64(os.Getpagesize()))
		if e != nil {
			return e
		}
		fmt.Println("Mekrov: " + msg)
		if !strings.HasPrefix(msg, "Automatic profile skipped") {
			fmt.Println("Mekrov: runtime TCP memory profile is host-wide and reversible in Update > Kernel TCP memory profile.")
		} else {
			fmt.Println("Mekrov: host TCP settings unchanged.")
		}
		return nil
	})
}
