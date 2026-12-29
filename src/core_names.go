package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// Instance names identify local configuration, service and status socket,
// not the remote peer's wire identity.
func nameTakenAt(name, configs, units string) (bool, error) {
	for _, path := range []string{
		filepath.Join(configs, name, "config.json"),
		filepath.Join(units, unit(name)),
	} {
		if _, e := os.Lstat(path); e == nil {
			return true, nil
		} else if !os.IsNotExist(e) {
			return false, e
		}
	}
	return false, nil
}
func coreNameTaken(name string) (bool, error) {
	return nameTakenAt(name, configRoot, unitRoot)
}
func validateNewName(name string, taken func(string) (bool, error)) error {
	if !safeName.MatchString(name) {
		return errors.New("use 1–48 letters, digits, hyphens or underscores; start with a letter or digit")
	}
	exists, e := taken(name)
	if e != nil {
		return e
	}
	if exists {
		return fmt.Errorf("tunnel name %q is already in use; existing tunnel unchanged", name)
	}
	return nil
}
func nextCoreName(base string, taken func(string) (bool, error)) (string, error) {
	if !safeName.MatchString(base) {
		return "", errors.New("invalid tunnel name")
	}
	for i := 1; i <= 10000; i++ {
		name := base
		if i > 1 {
			suffix := "-" + strconv.Itoa(i)
			name = base[:min(len(base), 48-len(suffix))] + suffix
		}
		exists, e := taken(name)
		if e != nil {
			return "", e
		}
		if !exists {
			return name, nil
		}
	}
	return "", errors.New("no available instance name")
}

// Existing names may never be replaced through a creation wizard. For a first
// client preserve the one-link flow; a collision prompts with a safe default.
func chooseNewCoreName(base string, taken func(string) (bool, error), client bool) (string, error) {
	def, e := nextCoreName(base, taken)
	if e != nil {
		return "", e
	}
	if client && def == base {
		return base, nil
	}
	if def != base {
		text("  Name "+base+" is already in use. Existing tunnel will stay unchanged.", "gold")
	}
	for {
		name, e := prompt("Local tunnel name", def)
		if e != nil {
			return "", e
		}
		if e = validateNewName(name, taken); e == nil {
			return name, nil
		}
		text("  "+e.Error(), "red")
	}
}
func checkPairReuse(c Config, omit string, existing []string, load func(string) (Config, error)) error {
	for _, n := range existing {
		if n == omit {
			continue
		}
		old, e := load(n)
		if e != nil {
			continue
		}
		if old.Role == c.Role && samePairingSecret(old.Token, c.Token) {
			return fmt.Errorf("this pairing credential is already configured as %q; use an independent tunnel and pairing instead", n)
		}
	}
	return nil
}
