package main

// Opt-in persistence for the already authorized reversible memory profiles.
// A reboot starts from the administrator's kernel policy, not from stale
// thresholds stored in sysctl.d. We only reconsider the saved profile if the
// original thresholds still match and a fresh plan exactly matches its cap.
import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const tcpBudgetPersist = "/var/lib/mekrov/tcp-memory-profile.persist"
const udpBudgetPersist = "/var/lib/mekrov/udp-memory-profile.persist"
const bootIdentityPath = "/proc/sys/kernel/random/boot_id"

func validBudgetBootID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	raw, e := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	return e == nil && len(raw) == 16
}
func readBudgetBootID(path string) (string, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return "", e
	}
	s := strings.TrimSpace(string(b))
	if !validBudgetBootID(s) {
		return "", errors.New("invalid kernel boot identity")
	}
	return s, nil
}
func privateBudgetPath(path string, directory bool) error {
	fi, e := os.Lstat(path)
	if e != nil {
		return e
	}
	owner, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || fi.Mode().Perm()&0077 != 0 || (directory && !fi.IsDir()) || (!directory && !fi.Mode().IsRegular()) {
		return errors.New("unsafe budget persistence path")
	}
	return nil
}
func readBudgetPersistence(path string) (string, error) {
	if e := privateBudgetPath(filepath.Dir(path), true); e != nil {
		return "", e
	}
	if e := privateBudgetPath(path, false); e != nil {
		return "", e
	}
	return readBudgetBootID(path)
}
func setBudgetPersistence(path, boot string, enabled bool) error {
	if e := privateBudgetPath(filepath.Dir(path), true); e != nil {
		return e
	}
	_, e := readBudgetPersistence(path)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if !enabled {
		if errors.Is(e, os.ErrNotExist) {
			return nil
		}
		return os.Remove(path)
	}
	if !validBudgetBootID(boot) {
		return errors.New("invalid kernel boot identity")
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".budget-persist-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(boot + "\n")
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}

// Called under the same bundle lock as runtime profile writes and restoration.
// Temporary lack of RAM/UDP demand can be rechecked by the next timer tick;
// a successful application or an external change is consumed for THIS boot,
// so routine administrator edits later in the same boot are never undone.
func recheckBudgetAt(sysctl, state, persist, boot string, eligible bool, plan func(tcpBudgetValues) (tcpBudgetValues, error)) (string, error) {
	if !validBudgetBootID(boot) {
		return "", errors.New("invalid kernel boot identity")
	}
	last, e := readBudgetPersistence(persist)
	if errors.Is(e, os.ErrNotExist) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	if boot == last || !eligible {
		return "", nil
	}
	p, e := readBudgetProfile(state)
	if errors.Is(e, os.ErrNotExist) {
		return "", setBudgetPersistence(persist, boot, false)
	}
	if e != nil {
		return "", e
	}
	current, e := readBudget(sysctl)
	if errors.Is(e, os.ErrNotExist) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	if current != p.Before {
		// If the administrator or distribution now supplies different limits,
		// even a matching applied threshold is not evidence that we own it.
		if e = setBudgetPersistence(persist, boot, true); e != nil {
			return "", e
		}
		return "Host policy differs from saved original; no boot profile write.", nil
	}
	next, e := plan(current)
	if e != nil || next != p.Applied || !next.valid() {
		return "", nil
	}
	if latest, e := readBudget(sysctl); e != nil || latest != current {
		return "", errors.New("kernel values changed during persistence review")
	}
	if e = writeBudget(sysctl, next); e != nil {
		return "", e
	}
	if e = setBudgetPersistence(persist, boot, true); e != nil {
		return "", e
	}
	return "Reapplied the saved, currently justified host memory profile for this boot.", nil
}
func recheckSavedBudgetProfiles() error {
	if e := ensureRoot(); e != nil {
		return e
	}
	boot, e := readBudgetBootID(bootIdentityPath)
	if e != nil {
		return e
	}
	// No persistent choice means no host measurements or writes.
	tcpLast, tcpErr := readBudgetPersistence(tcpBudgetPersist)
	udpLast, udpErr := readBudgetPersistence(udpBudgetPersist)
	var priorErr error
	if tcpErr != nil && !errors.Is(tcpErr, os.ErrNotExist) {
		priorErr = fmt.Errorf("TCP persistence: %w", tcpErr)
	}
	if udpErr != nil && !errors.Is(udpErr, os.ErrNotExist) {
		priorErr = errors.Join(priorErr, fmt.Errorf("UDP persistence: %w", udpErr))
	}
	if (tcpErr != nil || tcpLast == boot) && (udpErr != nil || udpLast == boot) {
		return priorErr
	}
	err := withBundleLock(func() error {
		var profileErr error
		if tcpErr == nil && tcpLast != boot {
			msg, e := recheckBudgetAt(tcpBudgetSysctl, tcpBudgetState, tcpBudgetPersist, boot, autoProfileEligible(), func(current tcpBudgetValues) (tcpBudgetValues, error) {
				r := readTCPMemory()
				if budgetFromReading(r) != current {
					return current, errors.New("TCP thresholds changed")
				}
				a, total, ok := hostMemory()
				if !ok {
					return current, errors.New("RAM unavailable")
				}
				return planTCPBudget(r, a, total, uint64(os.Getpagesize()))
			})
			if e != nil {
				profileErr = fmt.Errorf("TCP persistence: %w", e)
			}
			if msg != "" {
				fmt.Println("Mekrov TCP: " + msg)
			}
		}
		if udpErr == nil && udpLast != boot {
			msg, e := recheckBudgetAt(udpBudgetSysctl, udpBudgetState, udpBudgetPersist, boot, autoUDPProfileEligible(), func(current tcpBudgetValues) (tcpBudgetValues, error) {
				first := readUDPMemory()
				if first.Limits != current {
					return current, errors.New("UDP thresholds changed")
				}
				if first.high() {
					time.Sleep(300 * time.Millisecond)
				}
				latest := readUDPMemory()
				a, total, ok := hostMemory()
				if !ok {
					return current, errors.New("RAM unavailable")
				}
				return planUDPBudget(first, latest, a, total, uint64(os.Getpagesize()))
			})
			if e != nil {
				profileErr = errors.Join(profileErr, fmt.Errorf("UDP persistence: %w", e))
			}
			if msg != "" {
				fmt.Println("Mekrov UDP: " + msg)
			}
		}
		return profileErr
	})
	return errors.Join(priorErr, err)
}

func budgetPersistenceEnabled(path string) (bool, error) {
	_, e := readBudgetPersistence(path)
	if errors.Is(e, os.ErrNotExist) {
		return false, nil
	}
	return e == nil, e
}
func showBudgetPersistence(path string) (bool, error) {
	enabled, e := budgetPersistenceEnabled(path)
	if e != nil {
		return false, e
	}
	if enabled {
		fmt.Println("  Boot profile: Enabled (recheck measured safe limits)")
		opt(2, "◇", "Disable boot profile", "Keep current runtime thresholds")
	} else {
		fmt.Println("  Boot profile: Disabled")
		opt(2, "◇", "Enable boot profile", "Recheck approved profile after reboot; no fixed sysctl.d writes")
	}
	return enabled, nil
}

// Do not save an opt-in if the installer skipped its units or activation.
// This also rejects an administrator-owned replacement of either unit.
func budgetTimerReady() error {
	for _, path := range []string{"/etc/systemd/system/mekrov-budget-recheck.service", "/etc/systemd/system/mekrov-budget-recheck.timer"} {
		if e := ownedUpdatePath(path, 0, false); e != nil {
			return errors.New("managed boot profile timer is not installed")
		}
		b, e := os.ReadFile(path)
		if e != nil || !strings.HasPrefix(string(b), "# Managed by Mekrov budget persistence\n") {
			return errors.New("managed boot profile timer is not installed")
		}
	}
	if e := ownedUpdatePath("/opt/mekrov/.budget-persist-v1", 0, false); e != nil {
		return errors.New("installed bundle does not support boot profiles")
	}
	if e := sys("is-enabled", "--quiet", "mekrov-budget-recheck.timer"); e != nil {
		return errors.New("managed boot profile timer is not enabled")
	}
	if e := sys("is-active", "--quiet", "mekrov-budget-recheck.timer"); e != nil {
		return errors.New("managed boot profile timer is not running")
	}
	return nil
}
func toggleBudgetPersistence(sysctl, state, path string, enabled bool, eligible func() bool) error {
	if !enabled && !confirm("Allow reapplication of this approved profile after reboot only if host measurements still justify it?") {
		return nil
	}
	err := withBundleLock(func() error {
		now, e := budgetPersistenceEnabled(path)
		if e != nil {
			return e
		}
		if enabled != now {
			return errors.New("boot profile choice changed; review again")
		}
		if enabled {
			return setBudgetPersistence(path, "", false)
		}
		if !eligible() {
			return errors.New("no configured eligible AUTO reverse backend for the boot recheck")
		}
		if e := budgetTimerReady(); e != nil {
			return e
		}
		p, e := readBudgetProfile(state)
		if e != nil {
			return e
		}
		current, e := readBudget(sysctl)
		if e != nil {
			return e
		}
		if current != p.Applied {
			return errors.New("the saved profile is not active; nothing made persistent")
		}
		boot, e := readBudgetBootID(bootIdentityPath)
		if e != nil {
			return e
		}
		return setBudgetPersistence(path, boot, true)
	})
	if err == nil {
		if enabled {
			text("  Boot profile disabled. Current runtime thresholds unchanged.", "green")
		} else {
			text("  Boot profile enabled. Current runtime thresholds unchanged.", "green")
		}
		pause()
	}
	return err
}

// Restoring the original budget also forgets the opt-in, preventing a later
// boot or a pending timer invocation from reapplying a removed profile.
func restoreBudgetAndDisablePersistence(sysctl, state, persist string) error {
	if e := setBudgetPersistence(persist, "", false); e != nil {
		return e
	}
	return restoreBudgetProfile(sysctl, state)
}
