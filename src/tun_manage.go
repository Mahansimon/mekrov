package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Only valid, explicitly TUN-mode native configurations can enter this menu.
// A name alone is not evidence that the instance belongs to this transport.
func tunManageCandidates(ns []string, load func(string) (Config, error)) []Config {
	var result []Config
	for _, n := range ns {
		if !safeName.MatchString(n) {
			continue
		}
		if c, err := load(n); err == nil && c.Name == n && c.Mode == "tun" {
			result = append(result, c)
		}
	}
	return result
}

func selectedTUNConfig(n string) (Config, error) {
	if !safeName.MatchString(n) {
		return Config{}, errors.New("invalid TUN name")
	}
	c, err := loadConfig(confPath(n))
	if err != nil {
		return Config{}, err
	}
	if c.Name != n || c.Mode != "tun" {
		return Config{}, errors.New("selected instance is not a configured TUN tunnel")
	}
	return c, nil
}

func selectTUN(cs []Config) (string, error) {
	title("SELECT TUN", "Choose a configured TUN instance · q cancels")
	if len(cs) == 0 {
		text("  No configured TUN tunnels.", "dim")
		pause()
		return "", nil
	}
	for i, c := range cs {
		desc := c.Role + " · " + c.Direction + " / TUN"
		if c.TUNForward != "" {
			desc += " · " + strings.ToUpper(c.TUNForward) + " forwarding"
		}
		opt(i+1, "◇", c.Name, desc)
	}
	opt(0, "×", "Back", "")
	for {
		v, err := prompt("Select TUN", "0")
		if err != nil {
			return "", err
		}
		i, err := strconv.Atoi(v)
		if err == nil && i >= 0 && i <= len(cs) {
			if i == 0 {
				return "", nil
			}
			return cs[i-1].Name, nil
		}
		text("  Choose a listed TUN tunnel.", "red")
	}
}

func manageTUN() error {
	n, err := selectTUN(tunManageCandidates(names(), func(n string) (Config, error) { return loadConfig(confPath(n)) }))
	if err != nil || n == "" {
		return err
	}
	return manageSelected(n, "tun")
}

func confirmDeleteTUN(n string, remove func(string) error) (bool, error) {
	if !safeName.MatchString(n) {
		return false, errors.New("invalid TUN name")
	}
	text("  Delete ONLY TUN "+n+"? Existing sessions on it will disconnect.", "gold")
	text("  A local configuration backup will be retained.", "dim")
	entered, err := prompt("Type the exact tunnel name to delete", "")
	if err != nil {
		return false, err
	}
	if entered != n {
		text("  Name did not match. Nothing deleted.", "gold")
		return false, nil
	}
	if !confirm("Delete selected TUN " + n) {
		return false, nil
	}
	if err = remove(n); err != nil {
		return false, err
	}
	return true, nil
}

// Preserve compatibility with previously generated native service units by
// checking their two exact identity lines rather than every versioned option.
func ownsTUNUnit(n string, data []byte) bool {
	if !safeName.MatchString(n) {
		return false
	}
	description := "Description=Mekrov tunnel " + n
	execStart := "ExecStart=" + installedExe + " daemon --config " + confPath(n) + " --socket " + socketPath(n)
	foundDescription, foundExec := false, false
	for _, line := range strings.Split(string(data), "\n") {
		if line == description {
			foundDescription = true
		}
		if strings.HasPrefix(line, "ExecStart=") {
			if line != execStart || foundExec {
				return false
			}
			foundExec = true
		}
	}
	return foundDescription && foundExec
}

// Testable transaction: there is no recursive removal, and the configuration
// stays in place if backup, service stop, unit removal, or reload fails.
func deleteTUNFiles(n, configFile, serviceFile string, saveBackup func(string) (string, error), systemctl func(...string) error) error {
	if !safeName.MatchString(n) {
		return errors.New("invalid TUN name")
	}
	for _, f := range []string{configFile, serviceFile} {
		st, err := os.Lstat(f)
		if err != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("missing or unsafe selected TUN file: %s", filepath.Base(f))
		}
	}
	c, err := loadConfig(configFile)
	if err != nil || c.Mode != "tun" || c.Name != n {
		return errors.New("selected instance is not a valid TUN configuration")
	}
	unitData, err := os.ReadFile(serviceFile)
	if err != nil || !ownsTUNUnit(n, unitData) {
		return errors.New("service unit is not the selected Mekrov TUN; nothing deleted")
	}
	if _, err = saveBackup(n); err != nil {
		return fmt.Errorf("TUN backup failed; nothing deleted: %w", err)
	}
	if err = systemctl("disable", "--now", unit(n)); err != nil {
		return fmt.Errorf("could not stop/disable selected TUN; files retained: %w", err)
	}
	if err = os.Remove(serviceFile); err != nil {
		return fmt.Errorf("TUN stopped; could not remove its unit, config retained: %w", err)
	}
	// If systemd reload or configuration removal fails, restore the selected
	// unit in stopped/disabled state so it remains manageable and retryable.
	restore := func(cause error) error {
		f, er := os.OpenFile(serviceFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if er == nil {
			_, er = f.Write(unitData)
			er = errors.Join(er, f.Close())
		}
		if er == nil {
			er = systemctl("daemon-reload")
		}
		if er != nil {
			return errors.Join(cause, fmt.Errorf("selected unit restoration failed; config and backup retained: %w", er))
		}
		return fmt.Errorf("selected TUN remains stopped/disabled with configuration retained: %w", cause)
	}
	if err = systemctl("daemon-reload"); err != nil {
		return restore(err)
	}
	if err = os.Remove(configFile); err != nil {
		return restore(err)
	}
	return nil
}

func deleteSelectedTUN(n string) error {
	if err := ensureRoot(); err != nil {
		return err
	}
	if _, err := selectedTUNConfig(n); err != nil {
		return err
	}
	// Serialize against new native creations, which use the same local lock.
	lock, err := os.OpenFile(filepath.Join(configRoot, ".create.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another native tunnel creation is in progress; try deleting again later")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return deleteTUNFiles(n, confPath(n), filepath.Join(unitRoot, unit(n)), backupConfig, sys)
}
