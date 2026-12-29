package main

import (
	"errors"
	"fmt"
	"os"
	"time"
)

const udpBudgetSysctl = "/proc/sys/net/ipv4/udp_mem"
const udpBudgetState = "/var/lib/mekrov/udp-memory-profile.json"

func existingAutoUDPBackend(c Config) bool {
	return c.Role == "client" && c.Direction == "reverse" && capacityMode(c) == "auto" && usesUDPSockets(c)
}
func frpUDPBackend(f FRPConfig) bool {
	return f.Role == "client" && (f.Protocol == "udp" || f.Carrier == "quic" || f.Carrier == "kcp")
}
func autoUDPProfileEligible() bool {
	for _, n := range names() {
		c, e := loadConfig(confPath(n))
		if e == nil && existingAutoUDPBackend(c) {
			return true
		}
	}
	for _, n := range frpNames() {
		f, e := loadFRP(n)
		if e == nil && frpUDPBackend(f) {
			return true
		}
	}
	return false
}

// Unlike TCP, UDP's middle setting is not a TCP-style pressure signal.
// Use two readings near the configured upper bound and never increase
// per-socket buffers or lower an administrator's existing threshold.
func planUDPBudget(first, latest udpMemoryReading, available, total, page uint64) (tcpBudgetValues, error) {
	old := latest.Limits
	if !first.Known || !latest.Known || !old.valid() || first.Limits != old || page == 0 || page > 65536 {
		return old, errors.New("measured UDP memory budget unavailable or changed")
	}
	if !first.high() || !latest.high() {
		return old, errors.New("no sustained near-limit UDP memory usage")
	}
	if total < 1536*mib || available < 512*mib || available < total/4 {
		return old, errors.New("not enough measured free RAM")
	}
	// A one-time conservative increment, capped to 1/16 of system RAM,
	// 1/8 of available RAM, 128 MiB, and 1.5x current upper threshold.
	upper := min(total/16, available/8, 128*mib) / page
	upper = min(upper, old[2]+old[2]/2)
	if upper <= old[2] || upper < latest.Used+latest.Used/5 {
		return old, errors.New("existing UDP limits already meet the safe profile or headroom is insufficient")
	}
	next := tcpBudgetValues{max(old[0], upper*2/3), max(old[1], upper*5/6), upper}
	if !next.valid() {
		return old, errors.New("invalid proposed UDP profile")
	}
	return next, nil
}

func applyAutoUDPProfileAt(sysctl, state string, first, latest udpMemoryReading, available, total, page uint64) (string, error) {
	current := latest.Limits
	p, e := readBudgetProfile(state)
	if e == nil {
		if !latest.Known {
			return "UDP memory accounting unavailable; host unchanged.", nil
		}
		if current == p.Applied {
			return "Existing managed UDP memory profile is already active.", nil
		}
		if current != p.Before {
			return "", errors.New("UDP thresholds changed outside Mekrov; profile left untouched")
		}
		planned, err := planUDPBudget(first, latest, available, total, page)
		if err != nil || planned != p.Applied {
			return "Saved UDP profile not reapplied: current measurements do not justify it.", nil
		}
		got, err := readBudget(sysctl)
		if err != nil || got != p.Before {
			return "", errors.New("UDP thresholds changed during review")
		}
		if err = writeBudget(sysctl, p.Applied); err != nil {
			return "", err
		}
		return "Reapplied saved runtime UDP profile: " + p.Applied.mb(page), nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	next, e := planUDPBudget(first, latest, available, total, page)
	if e != nil {
		return "Automatic UDP profile skipped: " + e.Error(), nil
	}
	if e = applyBudgetProfile(sysctl, state, current, next); e != nil {
		return "", e
	}
	return "Applied reversible host UDP profile: " + current.mb(page) + " -> " + next.mb(page), nil
}
func autoUDPBudgetProfile() error {
	if e := ensureRoot(); e != nil {
		return e
	}
	if !autoUDPProfileEligible() {
		return nil
	}
	return withBundleLock(func() error {
		if !autoUDPProfileEligible() {
			return nil
		}
		first := readUDPMemory()
		if !first.Known {
			fmt.Println("Mekrov: UDP memory budget unavailable; host unchanged.")
			return nil
		}
		if first.high() {
			time.Sleep(300 * time.Millisecond)
		}
		latest := readUDPMemory()
		available, total, ok := hostMemory()
		if !ok {
			fmt.Println("Mekrov: host RAM sample unavailable; UDP settings unchanged.")
			return nil
		}
		msg, e := applyAutoUDPProfileAt(udpBudgetSysctl, udpBudgetState, first, latest, available, total, uint64(os.Getpagesize()))
		if e != nil {
			return e
		}
		fmt.Println("Mekrov: " + msg)
		return nil
	})
}
func udpBudgetProfileMenu() error {
	if e := ensureRoot(); e != nil {
		return e
	}
	title("KERNEL UDP MEMORY", "Host-wide · measured queue usage · reversible")
	r := readUDPMemory()
	if r.Known {
		used, limit := r.megabytes()
		fmt.Printf("  Allocated / upper budget: %d / %d MiB\n", used, limit)
		fmt.Printf("  Current thresholds: %s\n", r.Limits.mb(uint64(os.Getpagesize())))
	} else {
		text("  UDP memory budget unavailable.", "gold")
	}
	if r.BufferErrorsKnown {
		fmt.Printf("  Host UDPv4 buffer errors (cumulative): RX %d · TX %d\n", r.RcvbufErrors, r.SndbufErrors)
	}
	if r.MemErrorsKnown {
		fmt.Printf("  Host UDPv4 memory errors (cumulative): %d\n", r.MemErrors)
	}
	p, e := readBudgetProfile(udpBudgetState)
	if e == nil {
		fmt.Printf("  Saved original: %s\n  Applied profile: %s\n", p.Before.mb(uint64(os.Getpagesize())), p.Applied.mb(uint64(os.Getpagesize())))
		opt(1, "↶", "Restore original thresholds", "May restore a smaller host budget; disables boot profile")
		enabled, e := showBudgetPersistence(udpBudgetPersist)
		if e != nil {
			return e
		}
		opt(0, "×", "Back", "")
		v, e := choose("Select", "0", "0", "1", "2")
		if e != nil || v == "0" {
			return e
		}
		if v == "2" {
			return toggleBudgetPersistence(udpBudgetSysctl, udpBudgetState, udpBudgetPersist, enabled, autoUDPProfileEligible)
		}
		if !confirm("Restore original HOST-WIDE UDP memory thresholds?") {
			return nil
		}
		e = withBundleLock(func() error {
			return restoreBudgetAndDisablePersistence(udpBudgetSysctl, udpBudgetState, udpBudgetPersist)
		})
		if e == nil {
			text("  Original UDP thresholds restored.", "green")
			pause()
		}
		return e
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if !r.Known || !autoUDPProfileEligible() {
		text("  No eligible UDP reverse backend or measured budget; no changes.", "dim")
		pause()
		return nil
	}
	opt(1, "✓", "Check and apply if warranted", "Measured near-limit usage and RAM required; no restart")
	opt(0, "×", "Back", "")
	v, e := choose("Select", "0", "0", "1")
	if e != nil || v == "0" {
		return e
	}
	if !confirm("Allow reversible HOST-WIDE UDP budget adjustment only if needed?") {
		return nil
	}
	e = autoUDPBudgetProfile()
	pause()
	return e
}

// An optional memory-profile check must not roll back a successful install.
func autoUDPProfileAfterCreate(eligible bool, apply func() error) {
	if eligible {
		if e := apply(); e != nil {
			text("  Automatic UDP memory profile could not be verified: "+safeLog(e.Error()), "gold")
		}
	}
}
