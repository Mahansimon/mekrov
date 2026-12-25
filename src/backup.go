package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// The archive is deliberately a data-only manifest, never an executable tar
// or an imported systemd unit. Existing custom units, logs, binaries and OS
// configuration are outside this portable archive's scope.
const backupMagic = "MEKROV-BACKUP\x00\x01"
const backupSaltSize = 16
const backupNonceSize = 12
const backupMaxSize = 32 * 1024 * 1024
const backupMaxConfigs = 256
const backupMaxConfigSize = 65536

// Version 1 fixes the Argon2id parameters. The archive cannot select work
// factors and force the receiver to allocate arbitrary memory.
type backupManifest struct {
	Format        int         `json:"format"`
	SourceVersion string      `json:"sourceVersion"`
	Created       time.Time   `json:"created"`
	Native        []Config    `json:"native"`
	FRP           []FRPConfig `json:"frp"`
}

func (m backupManifest) validate() error {
	if m.Format != 1 || m.Created.IsZero() || len(m.SourceVersion) == 0 || len(m.SourceVersion) > 64 {
		return errors.New("unsupported or invalid backup format")
	}
	if len(m.Native)+len(m.FRP) == 0 || len(m.Native)+len(m.FRP) > backupMaxConfigs {
		return errors.New("backup must contain between 1 and 256 tunnel configurations")
	}
	seen := map[string]bool{}
	for _, c := range m.Native {
		if !safeName.MatchString(c.Name) || seen["native/"+c.Name] {
			return errors.New("invalid or duplicate native tunnel name")
		}
		if e := validateUIConfig(c); e != nil {
			return fmt.Errorf("invalid native configuration %s", c.Name)
		}
		b, e := json.MarshalIndent(c, "", "  ")
		n := len(b)
		clear(b)
		if e != nil || n > backupMaxConfigSize {
			return errors.New("native configuration too large")
		}
		seen["native/"+c.Name] = true
	}
	for _, f := range m.FRP {
		if !safeName.MatchString(f.Name) || seen["frp/"+f.Name] {
			return errors.New("invalid or duplicate FRP tunnel name")
		}
		if e := f.validate(); e != nil {
			return fmt.Errorf("invalid FRP configuration %s", f.Name)
		}
		b, e := json.MarshalIndent(f, "", "  ")
		n := len(b)
		clear(b)
		if e != nil || n > backupMaxConfigSize {
			return errors.New("FRP configuration too large")
		}
		seen["frp/"+f.Name] = true
	}
	return nil
}

func backupDecodeJSON(b []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(dst); e != nil {
		return errors.New("invalid or incompatible configuration data")
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return errors.New("unexpected trailing configuration data")
	}
	return nil
}

func backupAEAD(password, salt []byte) (cipher.AEAD, error) {
	if len(password) == 0 || len(password) > 1024 {
		return nil, errors.New("invalid passphrase length")
	}
	key := argon2.IDKey(password, salt, 3, 64*1024, 2, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encryptBackup(m backupManifest, password []byte) ([]byte, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	if len(password) < 12 || len(password) > 1024 {
		return nil, errors.New("choose a passphrase of at least 12 bytes (prefer a long random phrase)")
	}
	plain, err := json.Marshal(m)
	if err != nil {
		return nil, errors.New("backup encoding failed")
	}
	defer clear(plain)
	hlen := len(backupMagic) + backupSaltSize + backupNonceSize
	if len(plain)+hlen+16 > backupMaxSize {
		return nil, errors.New("backup exceeds the maximum archive size")
	}
	header := make([]byte, hlen)
	copy(header, backupMagic)
	if _, err = io.ReadFull(rand.Reader, header[len(backupMagic):]); err != nil {
		return nil, err
	}
	salt := header[len(backupMagic) : len(backupMagic)+backupSaltSize]
	nonce := header[len(backupMagic)+backupSaltSize:]
	aead, err := backupAEAD(password, salt)
	if err != nil {
		return nil, err
	}
	return aead.Seal(header, nonce, plain, header), nil
}

func decryptBackup(blob, password []byte) (backupManifest, error) {
	var m backupManifest
	hlen := len(backupMagic) + backupSaltSize + backupNonceSize
	if len(blob) < hlen+16 || len(blob) > backupMaxSize || string(blob[:len(backupMagic)]) != backupMagic {
		return m, errors.New("invalid or unsupported Mekrov backup")
	}
	salt := blob[len(backupMagic) : len(backupMagic)+backupSaltSize]
	nonce := blob[len(backupMagic)+backupSaltSize : hlen]
	aead, err := backupAEAD(password, salt)
	if err != nil {
		return m, err
	}
	plain, err := aead.Open(nil, nonce, blob[hlen:], blob[:hlen])
	if err != nil {
		return m, errors.New("backup authentication failed: incorrect passphrase or damaged file")
	}
	defer clear(plain)
	if err = backupDecodeJSON(plain, &m); err != nil {
		return backupManifest{}, err
	}
	if err = m.validate(); err != nil {
		return backupManifest{}, err
	}
	return m, nil
}

func backupReadFile(path string, limit int) ([]byte, error) {
	// O_NOFOLLOW also prevents reading a raced leaf symlink. Nonblocking
	// open prevents a FIFO supplied as a backup from hanging the CLI.
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > int64(limit) {
		return nil, errors.New("expected a bounded regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(b) > limit {
		clear(b)
		return nil, errors.New("file is unreadable or exceeds the size limit")
	}
	return b, nil
}

func backupSafeDir(path string, uid int) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || !ok || int(sys.Uid) != uid || st.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("unsafe manager directory %s", path)
	}
	return nil
}

func collectBackup(nativeRoot, adapterRoot string, uid int) (backupManifest, error) {
	m := backupManifest{Format: 1, SourceVersion: version, Created: time.Now().UTC()}
	for _, root := range []string{nativeRoot, adapterRoot} {
		if err := backupSafeDir(root, uid); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return backupManifest{}, err
		}
		dirs, err := os.ReadDir(root)
		if err != nil {
			return backupManifest{}, err
		}
		for _, d := range dirs {
			if !safeName.MatchString(d.Name()) {
				continue // manager scratch dirs are dot-prefixed
			}
			if d.Type()&os.ModeSymlink != 0 {
				return backupManifest{}, fmt.Errorf("refusing symbolic link %s", d.Name())
			}
			if !d.IsDir() {
				continue
			}
			dir := filepath.Join(root, d.Name())
			if err := backupSafeDir(dir, uid); err != nil {
				return backupManifest{}, err
			}
			b, err := backupReadFile(filepath.Join(dir, "config.json"), backupMaxConfigSize)
			if err != nil {
				// Native deletion intentionally retains an empty directory.
				// Ignore only empty tombstones, never a partial configuration.
				if os.IsNotExist(err) {
					if entries, e := os.ReadDir(dir); e == nil && len(entries) == 0 {
						continue
					}
				}
				return backupManifest{}, fmt.Errorf("could not read configuration for %s: %w", d.Name(), err)
			}
			if len(m.Native)+len(m.FRP) >= backupMaxConfigs {
				clear(b)
				return backupManifest{}, errors.New("too many tunnel configurations")
			}
			if root == nativeRoot {
				var c Config
				err = backupDecodeJSON(b, &c)
				if err == nil && c.Name != d.Name() {
					err = errors.New("configuration name differs from directory")
				}
				if err == nil {
					m.Native = append(m.Native, c)
				}
			} else {
				var f FRPConfig
				err = backupDecodeJSON(b, &f)
				if err == nil && f.Name != d.Name() {
					err = errors.New("configuration name differs from directory")
				}
				if err == nil {
					m.FRP = append(m.FRP, f)
				}
			}
			clear(b)
			if err != nil {
				return backupManifest{}, fmt.Errorf("could not decode configuration for %s: %w", d.Name(), err)
			}
		}
	}
	return m, m.validate()
}

// Write only a new file, mode 0600. Neither an existing file nor a symbolic
// link is followed/replaced, and a failed write leaves no partial archive.
func saveBackup(path string, data []byte) error {
	if len(data) > backupMaxSize {
		return errors.New("archive too large")
	}
	if err := backupPathAbsent(path); err != nil {
		return err
	}
	// The temporary file contains only authenticated ciphertext and is
	// created mode 0600. A crash before rename cannot expose a partial
	// archive under the requested name.
	f, err := os.CreateTemp(filepath.Dir(path), ".mekrov-backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
}

// System integration is injectable only in tests. Restoration stages every
// configuration and generated unit before installing any of them. There is
// deliberately no merge/overwrite or automatic start/enable on restore.
type backupRestoreTarget struct {
	nativeRoot, frpRoot, unitRoot string
	uid, gid, unitGID             int
	checkUnit                     func(string) error
	verifyFRP                     func(FRPConfig, string) error
	reload                        func() error
}

type backupStage struct {
	from, to string
}

func backupPathAbsent(path string) error {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return fmt.Errorf("restore conflict: %s already exists (nothing overwritten)", path)
}

func backupStageFile(dir, final string, data []byte, uid, gid int, mode os.FileMode) (stage backupStage, err error) {
	f, err := os.CreateTemp(dir, ".restore-*")
	if err != nil {
		return stage, err
	}
	p := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(p)
		}
	}()
	if err = f.Chown(uid, gid); err != nil {
		return stage, err
	}
	if err = f.Chmod(mode); err != nil {
		return stage, err
	}
	if _, err = f.Write(data); err != nil {
		return stage, err
	}
	if err = f.Sync(); err != nil {
		return stage, err
	}
	if err = f.Close(); err != nil {
		return stage, err
	}
	return backupStage{from: p, to: final}, nil
}

func backupSetPermissions(dir string, uid, gid int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, f := range entries {
		if !f.Type().IsRegular() {
			return errors.New("unexpected staged file")
		}
		p := filepath.Join(dir, f.Name())
		if err = os.Chown(p, uid, gid); err != nil {
			return err
		}
		if err = os.Chmod(p, 0640); err != nil {
			return err
		}
	}
	if err = os.Chown(dir, uid, gid); err != nil {
		return err
	}
	return os.Chmod(dir, 0750)
}

func restoreBackup(m backupManifest, t backupRestoreTarget) (err error) {
	if err := m.validate(); err != nil {
		return err
	}
	for _, root := range []string{t.nativeRoot, t.frpRoot, t.unitRoot} {
		if err := backupSafeDir(root, t.uid); err != nil {
			return fmt.Errorf("install Mekrov first; destination unavailable: %w", err)
		}
	}
	// No services should be running or loaded under the imported names.
	check := func(root, name, service string) error {
		if err := backupPathAbsent(filepath.Join(root, name)); err != nil {
			return err
		}
		if err := backupPathAbsent(filepath.Join(t.unitRoot, service)); err != nil {
			return err
		}
		return t.checkUnit(service)
	}
	for _, c := range m.Native {
		if err := check(t.nativeRoot, c.Name, unit(c.Name)); err != nil {
			return err
		}
	}
	for _, f := range m.FRP {
		if err := check(t.frpRoot, f.Name, frpUnit(f.Name)); err != nil {
			return err
		}
	}
	var staged, installed []backupStage
	defer func() {
		for _, s := range staged {
			_ = os.RemoveAll(s.from)
		}
		if err == nil || len(installed) == 0 {
			return
		}
		var failed []string
		for i := len(installed) - 1; i >= 0; i-- {
			if e := os.RemoveAll(installed[i].to); e != nil {
				failed = append(failed, installed[i].to)
			}
		}
		if e := t.reload(); e != nil {
			failed = append(failed, "systemd reload")
		}
		if len(failed) != 0 {
			err = fmt.Errorf("%w; rollback incomplete: %s", err, strings.Join(failed, ", "))
		}
	}()
	stageDir := func(root, name string) (string, error) {
		p, e := os.MkdirTemp(root, ".restore-*")
		if e == nil {
			staged = append(staged, backupStage{from: p, to: filepath.Join(root, name)})
		}
		return p, e
	}
	stageUnit := func(name, contents string) error {
		s, e := backupStageFile(t.unitRoot, filepath.Join(t.unitRoot, name), []byte(contents), t.uid, t.unitGID, 0644)
		if e == nil {
			staged = append(staged, s)
		}
		return e
	}
	for _, c := range m.Native {
		p, e := stageDir(t.nativeRoot, c.Name)
		if e != nil {
			return e
		}
		if e = writeConfig(filepath.Join(p, "config.json"), c); e != nil {
			return e
		}
		if e = backupSetPermissions(p, t.uid, t.gid); e != nil {
			return e
		}
		if e = stageUnit(unit(c.Name), unitText(c)); e != nil {
			return e
		}
	}
	for _, f := range m.FRP {
		p, e := stageDir(t.frpRoot, f.Name)
		if e != nil {
			return e
		}
		if e = writeFRPFiles(f, p, f.bindHost()); e != nil {
			return e
		}
		if e = t.verifyFRP(f, p); e != nil {
			return e
		}
		// Validate a temporary FRP file with staged certificate paths,
		// then regenerate the final file with the production paths.
		final := filepath.Join(t.frpRoot, f.Name)
		if e = os.WriteFile(filepath.Join(p, "config.toml"), []byte(frpToml(f, final, f.bindHost())), 0600); e != nil {
			return e
		}
		if e = backupSetPermissions(p, t.uid, t.gid); e != nil {
			return e
		}
		if e = stageUnit(frpUnit(f.Name), frpUnitText(f, frpBinary(f.Role), final)); e != nil {
			return e
		}
	}
	// Linux atomic no-replace semantics close the conflict race after the
	// preflight, including a symlink appearing at a destination.
	for _, s := range staged {
		if err := unix.Renameat2(unix.AT_FDCWD, s.from, unix.AT_FDCWD, s.to, unix.RENAME_NOREPLACE); err != nil {
			return fmt.Errorf("could not install %s: %w", s.to, err)
		}
		installed = append(installed, s)
	}
	if err := t.reload(); err != nil {
		return fmt.Errorf("could not register restored service units: %w", err)
	}
	return nil
}

func systemBackupRestoreTarget() (backupRestoreTarget, error) {
	g, err := user.LookupGroup(serviceGroup)
	if err != nil {
		return backupRestoreTarget{}, errors.New("Mekrov service group missing; install Mekrov first")
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return backupRestoreTarget{}, errors.New("invalid Mekrov service group")
	}
	return backupRestoreTarget{
		nativeRoot: configRoot, frpRoot: frpRoot, unitRoot: unitRoot, uid: 0, gid: gid,
		checkUnit: func(name string) error {
			out, err := runCmd("systemctl", "show", "--property=LoadState", "--property=ActiveState", "--", name)
			// Some systemd releases return nonzero for unknown units, but
			// still emit both properties. Exact not-found/inactive is safe.
			props := map[string]string{}
			for _, l := range strings.Split(out, "\n") {
				if k, v, ok := strings.Cut(l, "="); ok {
					props[k] = v
				}
			}
			if props["LoadState"] != "not-found" || props["ActiveState"] != "inactive" {
				if err != nil && props["LoadState"] == "" {
					return fmt.Errorf("cannot check service state for %s", name)
				}
				return fmt.Errorf("service %s already exists or is active; restore refused", name)
			}
			return nil
		},
		verifyFRP: func(f FRPConfig, p string) error {
			if _, err := runCmd(frpBinary(f.Role), "verify", "-c", filepath.Join(p, "config.toml")); err != nil {
				// Never display raw FRP verification errors that could carry secrets.
				return fmt.Errorf("FRP component rejected staged settings for %s", f.Name)
			}
			return nil
		},
		reload: func() error { return sys("daemon-reload") },
	}, nil
}

func backupPassword(label string) ([]byte, error) {
	// Don't accept piped credentials or command arguments. This must be an
	// interactive terminal with password echo suppressed.
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, errors.New("an interactive terminal is required for the passphrase")
	}
	fmt.Print(color("  › ", "blue", true) + label + " (hidden): ")
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	return pw, err
}

func backupMenu() error {
	if err := ensureRoot(); err != nil {
		return err
	}
	title("BACKUP & RESTORE", "Portable encrypted configurations")
	text("  AES-256-GCM · Argon2id · native + FRP", "ice")
	opt(1, "↑", "Create encrypted backup", "All managed tunnel credentials and settings")
	opt(2, "↓", "Restore encrypted backup", "New names only · services remain stopped")
	opt(0, "×", "Back", "")
	v, err := choose("Select [0–2]", "0", "0", "1", "2")
	if err != nil || v == "0" {
		return err
	}
	if v == "1" {
		m, err := collectBackup(configRoot, frpRoot, 0)
		if err != nil {
			return err
		}
		fmt.Printf("  %d native · %d FRP configurations\n", len(m.Native), len(m.FRP))
		path, err := prompt("Backup file", filepath.Join("/root", "Mekrov-"+time.Now().Format("20060102-150405")+".mkbackup"))
		if err != nil {
			return err
		}
		pw, err := backupPassword("Passphrase (at least 12 bytes)")
		defer clear(pw)
		if err != nil {
			return err
		}
		again, err := backupPassword("Repeat passphrase")
		defer clear(again)
		if err != nil {
			return err
		}
		if !bytes.Equal(pw, again) {
			return errors.New("passphrases do not match")
		}
		blob, err := encryptBackup(m, pw)
		if err != nil {
			return err
		}
		if err = saveBackup(path, blob); err != nil {
			return err
		}
		text("  Encrypted backup created: "+path, "green")
		text("  Store separately from the passphrase; it cannot be recovered.", "dim")
		pause()
		return nil
	}
	path, err := prompt("Backup file path", "")
	if err != nil {
		return err
	}
	blob, err := backupReadFile(path, backupMaxSize)
	if err != nil {
		return err
	}
	pw, err := backupPassword("Passphrase")
	defer clear(pw)
	if err != nil {
		return err
	}
	m, err := decryptBackup(blob, pw)
	if err != nil {
		return err
	}
	fmt.Printf("  Backup: %s · %d native · %d FRP\n", m.Created.Format(time.RFC3339), len(m.Native), len(m.FRP))
	for _, c := range m.Native {
		fmt.Println("  Native:", c.Name, c.Role)
	}
	for _, f := range m.FRP {
		fmt.Println("  FRP:   ", f.Name, f.Role)
	}
	text("  No existing tunnel is overwritten. No service is started or enabled.", "dim")
	text("  Review IP addresses, available ports and local target services before starting.", "gold")
	if !confirm("Restore configurations and recreate service units?") {
		return nil
	}
	t, err := systemBackupRestoreTarget()
	if err != nil {
		return err
	}
	if err = restoreBackup(m, t); err != nil {
		return err
	}
	text("  Restore complete. Start required tunnels from Manage Tunnels / FRP.", "green")
	pause()
	return nil
}
