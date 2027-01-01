package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Change only the selected, manager-owned local instance, on explicit operator
// consent. Preserve the full previous unit and config bytes on failure.
func xdiSetGuard(name string, enabled bool) error {
	lock, err := xdiRootLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	c, err := loadXDI(name)
	if err != nil {
		return err
	}
	if c.ICMPGuard == enabled {
		return nil
	}
	if err = xdiOwnedUnit(name); err != nil {
		return err
	}
	if stringsHasTestName(name) {
		return errors.New("temporary test instances cannot be edited")
	}
	unitpath, configpath := xdiUnitPath(name), filepath.Join(xdiDir(name), "config.json")
	priorUnit, err := os.ReadFile(unitpath)
	if err != nil {
		return err
	}
	priorConfig, err := os.ReadFile(configpath)
	if err != nil {
		return err
	}
	state, err := xdiTestUnitState(name)
	if err != nil {
		return err
	}
	wasRunning := state.active == "active" || state.active == "activating" || state.active == "reloading"
	priorGuard := c.ICMPGuard
	c.ICMPGuard = enabled
	if err = c.validate(); err != nil {
		return err
	}
	newUnit, err := xdiUnitText(c)
	if err != nil {
		return err
	}
	newConf, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return xdiGuardTransition(xdiUnit(name), unitpath, configpath, priorUnit, priorConfig, []byte(newUnit), newConf, wasRunning, sys, xdiAtomicReplace, func() error { return waitXDIStartup(c) }, func(newGeneration bool) error {
		if (!newGeneration && priorGuard) || (newGeneration && enabled) {
			return xdiGuardLocalCleanup(c)
		}
		return nil
	})
}

func xdiGuardTransition(unitName, unitpath, configpath string, priorUnit, priorConfig, newUnit, newConf []byte, wasRunning bool, command func(...string) error, replace func(string, []byte, os.FileMode) error, ready func() error, clean func(bool) error) error {
	if err := command("stop", unitName); err != nil {
		return err
	}
	if err := clean(false); err != nil {
		return fmt.Errorf("old guard cleanup failed; stopped instance retained: %w", err)
	}
	rollback := func(cause error) error {
		// Stop the new generation so its exact guard is cleaned before restoring.
		if err := command("stop", unitName); err != nil {
			return errors.Join(cause, fmt.Errorf("selected unit stop failed; inspect before retrying: %w", err))
		}
		if err := clean(true); err != nil {
			return errors.Join(cause, fmt.Errorf("new guard cleanup failed; stopped instance retained: %w", err))
		}
		rerr := errors.Join(replace(unitpath, priorUnit, 0644), replace(configpath, priorConfig, 0600))
		if rerr != nil {
			return errors.Join(cause, fmt.Errorf("restore failed: %w", rerr))
		}
		if rerr = command("daemon-reload"); rerr != nil {
			return errors.Join(cause, rerr)
		}
		if wasRunning {
			rerr = command("start", unitName)
		}
		if rerr != nil {
			return errors.Join(cause, fmt.Errorf("old unit restart failed: %w", rerr))
		}
		return fmt.Errorf("guard change reverted: %w", cause)
	}
	if err := replace(unitpath, []byte(newUnit), 0644); err != nil {
		return rollback(err)
	}
	if err := replace(configpath, newConf, 0600); err != nil {
		return rollback(err)
	}
	if err := command("daemon-reload"); err != nil {
		return rollback(err)
	}
	if wasRunning {
		if err := command("start", unitName); err != nil {
			return rollback(err)
		}
		if err := ready(); err != nil {
			return rollback(err)
		}
	}
	return nil
}

func stringsHasTestName(name string) bool { return len(name) >= 9 && name[:9] == "mkvcheck-" }

func xdiAtomicReplace(path string, body []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".xdi-stage-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(body)
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// A second exact cleanup after stop protects against failed systemd stop-post
// commands before deleting the instance's local configuration.
func xdiGuardLocalCleanup(c XDIConfig) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, xdiBinary, "mekrov-xdi-guard", "cleanup", filepath.Join(xdiDir(c.Name), "engine.toml"))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("xDiRvs guard cleanup not confirmed: %w", err)
	}
	return nil
}
