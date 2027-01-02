package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

func (p *panelHTTP) parityBackup(action string, q panelParityRequest) (any, error) {
	pw := []byte(q.Passphrase)
	defer clear(pw)
	if action == "backup-create" {
		if len(pw) < 12 || len(pw) > 1024 || q.Passphrase != q.Repeat {
			return nil, errors.New("Choose and repeat a passphrase of at least 12 bytes")
		}
		var m backupManifest
		var e error
		if p.demo {
			c, er := newServer("demo-backup", "203.0.113.8", "reverse", "tcp", "balanced", "mekrov-tcp", 28100, 28101, 28102)
			if er != nil {
				return nil, er
			}
			m = backupManifest{Format: 1, SourceVersion: version, Created: time.Now(), Native: []Config{c}}
		} else {
			m, e = collectBackup(configRoot, frpRoot, 0)
		}
		if e != nil {
			return nil, e
		}
		b, e := encryptBackup(m, pw)
		if e != nil {
			return nil, e
		}
		return map[string]any{"archive": b, "native": len(m.Native), "frp": len(m.FRP), "demo": p.demo}, nil
	}
	m, e := decryptBackup(q.Archive, pw)
	if e != nil {
		return nil, e
	}
	type Item struct{ Name, Family, Role string }
	var items []Item
	for _, c := range m.Native {
		f := "native"
		if c.Mode == "tun" {
			f = "tun"
		}
		items = append(items, Item{c.Name, f, c.Role})
	}
	for _, c := range m.FRP {
		items = append(items, Item{c.Name, "frp", c.Role})
	}
	if action == "backup-restore" {
		if e = parityRequire(q, "RESTORE STOPPED CONFIGURATIONS"); e != nil {
			return nil, e
		}
		if !p.demo {
			t, e := systemBackupRestoreTarget()
			if e != nil {
				return nil, e
			}
			if e = restoreBackup(m, t); e != nil {
				return nil, e
			}
		}
		return map[string]any{"message": "Restored new configurations only; no service started or enabled", "demo": p.demo, "items": items}, nil
	}
	return map[string]any{"created": m.Created, "sourceVersion": m.SourceVersion, "items": items, "demo": p.demo, "message": "Review all names, IPs, ports and target services. Restore refuses existing names; services remain stopped."}, nil
}
func parityUpdateWarnings() []string {
	var a []string
	now := time.Now()
	for _, n := range names() {
		if c, e := loadConfig(confPath(n)); e == nil && (hasTLSCarrier(c) || hasRoute(c, "mekrov-tcp") && c.NoisePublic == "" || c.DTLSMutualAuth) {
			if w := certificateWarning(c.CertPEM, now); w != "" {
				a = append(a, "Native "+n+": "+w)
			}
		}
	}
	for _, n := range frpNames() {
		if c, e := loadFRP(n); e == nil {
			if w := certificateWarning(c.CertPEM, now); w != "" {
				a = append(a, "FRP "+n+": "+w)
			}
		}
	}
	return a
}
func parityUpdateCandidates() []map[string]string {
	var a []map[string]string
	for _, s := range updateServices() {
		if gen, e := unitBinaryGeneration(s); e == nil && gen == "previous" {
			f := "native"
			if s.frp {
				f = "frp"
			} else if s.xdi {
				f = "xdi"
			} else if s.panel {
				f = "panel"
			} else if c, e := loadConfig(confPath(s.name)); e == nil && c.Mode == "tun" {
				f = "tun"
			}
			a = append(a, map[string]string{"family": f, "name": s.name, "unit": s.unit()})
		}
	}
	return a
}
func (p *panelHTTP) parityUpdate(action string, q panelParityRequest) (any, error) {
	if p.demo {
		switch action {
		case "update-status":
			return map[string]any{"current": version, "previous": "0.2.25", "trusted": true, "candidates": []any{}, "demo": true}, nil
		case "update-check":
			return map[string]any{"current": version, "available": "0.2.27", "size": 32 * 1024 * 1024, "demo": true}, nil
		default:
			return map[string]any{"demo": true, "message": "Demonstration only; no host updated"}, nil
		}
	}
	switch action {
	case "update-status":
		current, e := bundleVersionAt(installedExe)
		if e != nil {
			return nil, e
		}
		previous, _ := bundleVersionAt(filepath.Join(updatePrevious, "mekrov"))
		_, trustErr := trustedUpdateSigningKey(updateSigningKey, 0, releasePublicKeyHex)
		return map[string]any{"current": current, "previous": previous, "trusted": trustErr == nil, "candidates": parityUpdateCandidates(), "warnings": parityUpdateWarnings()}, nil
	case "update-check":
		current, e := bundleVersionAt(installedExe)
		if e != nil {
			return nil, e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		release, e := latestStable(ctx, stableUpdateClient(), updateLatestURL, current)
		if e != nil {
			return nil, e
		}
		if release == nil {
			return map[string]any{"current": current, "available": "", "message": "Already on latest stable release"}, nil
		}
		return map[string]any{"current": current, "available": release.version, "size": release.bundle.Size}, nil
	case "update-activate":
		if e := parityRequire(q, q.Name); e != nil {
			return nil, e
		}
		if q.Family == "panel" {
			return nil, errors.New("Activate the panel itself through Panel Settings; this request cannot restart its own process")
		}
		s, e := panelSelect(q.panelRequest)
		if e != nil {
			return nil, e
		}
		if _, e = panelOwnedUnit(s, q.Name); e != nil {
			return nil, e
		}
		u := updateService{name: q.Name, frp: s.frp != nil, xdi: s.xdi != nil}
		note := ""
		if e = activateManagedUpdateService(u, func(s string) { note = s }); e != nil {
			return nil, e
		}
		return map[string]string{"message": note}, nil
	case "update-rollback":
		if e := parityRequire(q, "RESTORE PREVIOUS DISK BUNDLE"); e != nil {
			return nil, e
		}
		if e := safeToRollbackBundles(); e != nil {
			return nil, e
		}
		e := withBundleLock(func() error {
			if e := safeToRollbackBundles(); e != nil {
				return e
			}
			return rollbackBundleSwap(filepath.Dir(installedExe), updatePrevious, 0)
		})
		if e != nil {
			return nil, e
		}
		return map[string]string{"message": "Previous disk binaries restored; no service restarted"}, nil
	}
	return nil, errors.New("Unknown update action")
}
func (p *panelHTTP) parityUpdateStage(q panelParityRequest) (string, error) {
	if e := parityRequire(q, "STAGE SIGNED UPDATE"); e != nil {
		return "", e
	}
	if _, e := parseUpdateVersion(q.ExpectedVersion); e != nil {
		return "", errors.New("Check the stable release first")
	}
	if p.demo {
		return p.startParityJob("signed-update", func(ctx context.Context, id string) (any, error) {
			for _, s := range []string{"DEMO · Downloading", "DEMO · Signature verified", "DEMO · Staging disk bundle"} {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(time.Second):
				}
				p.parity.mutate(id, func(v *panelParityJob) { v.Stage = s })
			}
			return map[string]any{"demo": true, "message": "Simulated update; no host updated"}, nil
		})
	}
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return "", errors.New("Unsupported architecture")
	}
	return p.startParityJob("signed-update", func(ctx context.Context, id string) (any, error) {
		current, e := bundleVersionAt(installedExe)
		if e != nil {
			return nil, e
		}
		if current != q.ExpectedCurrent {
			return nil, errors.New("Installed release changed; recheck first")
		}
		checkCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		hc := stableUpdateClient()
		s, e := latestStable(checkCtx, hc, updateLatestURL, current)
		cancel()
		if e != nil {
			return nil, e
		}
		if s == nil || s.version != q.ExpectedVersion {
			return nil, errors.New("Selected official stable release changed; recheck first")
		}
		note := func(s string) {
			p.parity.mutate(id, func(v *panelParityJob) { v.Stage = s; v.Notes = append(v.Notes, s) })
		}
		note("Downloading official release and detached signature")
		if e = stageStableRelease(ctx, hc, s, current, io.Discard, note); e != nil {
			return nil, e
		}
		return map[string]string{"message": "Verified stable bundle staged on disk only", "version": s.version}, nil
	})
}

type parityBudgetInfo struct {
	Protocol     string `json:"protocol"`
	Current      string `json:"current"`
	Original     string `json:"original,omitempty"`
	Applied      string `json:"applied,omitempty"`
	Proposed     string `json:"proposed,omitempty"`
	Boot         bool   `json:"boot"`
	Eligible     bool   `json:"eligible"`
	Note         string `json:"note,omitempty"`
	AllocatedMiB uint64 `json:"allocatedMiB"`
	LimitMiB     uint64 `json:"limitMiB"`
}

func parityMemoryBudget(protocol string) (sysctl, state, persist string, eligible func() bool, e error) {
	switch protocol {
	case "tcp":
		return tcpBudgetSysctl, tcpBudgetState, tcpBudgetPersist, autoProfileEligible, nil
	case "udp":
		return udpBudgetSysctl, udpBudgetState, udpBudgetPersist, autoUDPProfileEligible, nil
	default:
		return "", "", "", nil, errors.New("Select TCP or UDP")
	}
}
func parityBudgetRead(protocol string) (parityBudgetInfo, error) {
	var info parityBudgetInfo
	info.Protocol = protocol
	sysctl, state, persist, eligible, e := parityMemoryBudget(protocol)
	if e != nil {
		return info, e
	}
	v, e := readBudget(sysctl)
	if e != nil {
		return info, e
	}
	info.Current = v.str()
	info.Eligible = eligible()
	page := uint64(os.Getpagesize())
	if protocol == "tcp" {
		r := readTCPMemory()
		info.AllocatedMiB, info.LimitMiB = r.megabytes()
		info.Eligible = hasTCPBackend()
		if info.Eligible {
			a, t, ok := hostMemory()
			if ok {
				if n, e := planTCPBudget(r, a, t, page); e == nil {
					info.Proposed = n.str()
				} else {
					info.Note = e.Error()
				}
			}
		}
	} else {
		r := readUDPMemory()
		info.AllocatedMiB, info.LimitMiB = r.megabytes()
		info.Note = "UDP adjustment runs the existing measured queue and RAM check; no adjustment if not warranted"
	}
	if p, e := readBudgetProfile(state); e == nil {
		info.Original, info.Applied = p.Before.str(), p.Applied.str()
	} else if !os.IsNotExist(e) {
		return info, e
	}
	info.Boot, e = budgetPersistenceEnabled(persist)
	return info, e
}
func (p *panelHTTP) parityBudget(action string, q panelParityRequest) (any, error) {
	sysctl, state, persist, eligible, e := parityMemoryBudget(q.Budget)
	if e != nil {
		return nil, e
	}
	if p.demo {
		return map[string]any{"demo": true, "protocol": q.Budget, "current": "4096 8192 16384", "proposed": "4096 12288 24576", "eligible": true, "note": "Demo only; no kernel settings changed"}, nil
	}
	if action == "budget-status" {
		return parityBudgetRead(q.Budget)
	}
	if e = parityRequire(q, "CHANGE HOST-WIDE MEMORY PROFILE"); e != nil {
		return nil, e
	}
	switch action {
	case "budget-apply":
		if q.Budget == "udp" {
			e = autoUDPBudgetProfile()
		} else {
			before, er := parseBudgetValues(q.Before)
			if er != nil {
				return nil, er
			}
			after, er := parseBudgetValues(q.After)
			if er != nil {
				return nil, er
			}
			e = withBundleLock(func() error {
				live := readTCPMemory()
				a, total, ok := hostMemory()
				if !ok || !hasTCPBackend() {
					return errors.New("No eligible measured TCP backend")
				}
				plan, er := planTCPBudget(live, a, total, uint64(os.Getpagesize()))
				if er != nil {
					return er
				}
				if budgetFromReading(live) != before || plan != after {
					return errors.New("Host measurements changed; review again")
				}
				return applyBudgetProfile(sysctl, state, before, after)
			})
		}
	case "budget-restore":
		e = withBundleLock(func() error { return restoreBudgetAndDisablePersistence(sysctl, state, persist) })
	case "budget-boot-enable", "budget-boot-disable":
		e = withBundleLock(func() error {
			now, e := budgetPersistenceEnabled(persist)
			if e != nil {
				return e
			}
			if action == "budget-boot-disable" {
				if !now {
					return nil
				}
				return setBudgetPersistence(persist, "", false)
			}
			if !eligible() {
				return errors.New("No configured eligible AUTO reverse backend")
			}
			if e = budgetTimerReady(); e != nil {
				return e
			}
			saved, e := readBudgetProfile(state)
			if e != nil {
				return e
			}
			cur, e := readBudget(sysctl)
			if e != nil {
				return e
			}
			if cur != saved.Applied {
				return errors.New("Saved profile is not active")
			}
			boot, e := readBudgetBootID(bootIdentityPath)
			if e != nil {
				return e
			}
			return setBudgetPersistence(persist, boot, true)
		})
	}
	if e != nil {
		return nil, e
	}
	return parityBudgetRead(q.Budget)
}
