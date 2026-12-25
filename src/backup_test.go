package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func backupFixture(t *testing.T) backupManifest {
	t.Helper()
	c, err := newServer("native1", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 25001, 25002, 25003)
	if err != nil {
		t.Fatal(err)
	}
	c.MaxStreams = 512
	f, err := newFRP("adapter1", "127.0.0.1", "tcp", "tcp", 26001, 26002, 26003)
	if err != nil {
		t.Fatal(err)
	}
	return backupManifest{Format: 1, SourceVersion: version, Created: time.Now().UTC(), Native: []Config{c}, FRP: []FRPConfig{f}}
}

func TestBackupEncryptedRoundTrip(t *testing.T) {
	m := backupFixture(t)
	pw := []byte("correct horse battery staple")
	blob, err := encryptBackup(m, pw)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte(m.Native[0].Token)) || bytes.Contains(blob, []byte(m.FRP[0].KeyPEM)) || bytes.Contains(blob, []byte(m.Native[0].Name)) {
		t.Fatal("plaintext credential or configuration present in encrypted file")
	}
	m2, err := decryptBackup(blob, pw)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(m)
	b2, _ := json.Marshal(m2)
	if !bytes.Equal(b1, b2) {
		t.Fatal("configuration was not preserved")
	}
	if _, err = decryptBackup(blob, []byte("incorrect passphrase")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	for _, idx := range []int{0, len(backupMagic), len(backupMagic) + backupSaltSize, len(blob) - 1} {
		tampered := bytes.Clone(blob)
		tampered[idx] ^= 0x80
		if _, err := decryptBackup(tampered, pw); err == nil {
			t.Fatalf("tampering accepted at offset %d", idx)
		}
	}
	if _, err := decryptBackup(blob[:len(blob)-10], pw); err == nil {
		t.Fatal("truncated backup accepted")
	}
	if _, err := encryptBackup(m, []byte("short")); err == nil {
		t.Fatal("short passphrase accepted")
	}
	blob2, err := encryptBackup(m, pw)
	if err != nil || bytes.Equal(blob, blob2) {
		t.Fatal("salt/nonce was not randomized")
	}
}

func backupTestTarget(t *testing.T) backupRestoreTarget {
	t.Helper()
	base := t.TempDir()
	paths := []string{filepath.Join(base, "native"), filepath.Join(base, "frp"), filepath.Join(base, "units")}
	for _, p := range paths {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return backupRestoreTarget{nativeRoot: paths[0], frpRoot: paths[1], unitRoot: paths[2], uid: os.Geteuid(), gid: os.Getegid(), unitGID: os.Getegid(), checkUnit: func(string) error { return nil }, verifyFRP: func(FRPConfig, string) error { return nil }, reload: func() error { return nil }}
}

func TestBackupRestorePortable(t *testing.T) {
	m := backupFixture(t)
	dst := backupTestTarget(t)
	var checked, verified, reloaded int
	dst.checkUnit = func(string) error { checked++; return nil }
	dst.verifyFRP = func(f FRPConfig, path string) error {
		verified++
		b, err := os.ReadFile(filepath.Join(path, "config.toml"))
		if err != nil || !bytes.Contains(b, []byte(filepath.Join(path, "cert.pem"))) {
			return errors.New("staged FRP certificate path missing")
		}
		return nil
	}
	dst.reload = func() error { reloaded++; return nil }
	if err := restoreBackup(m, dst); err != nil {
		t.Fatal(err)
	}
	if checked != 2 || verified != 1 || reloaded != 1 {
		t.Fatalf("wrong validation/reload counts: %d %d %d", checked, verified, reloaded)
	}
	for _, item := range []struct {
		path string
		mode os.FileMode
	}{
		{filepath.Join(dst.nativeRoot, m.Native[0].Name), 0750},
		{filepath.Join(dst.nativeRoot, m.Native[0].Name, "config.json"), 0640},
		{filepath.Join(dst.frpRoot, m.FRP[0].Name, "key.pem"), 0640},
		{filepath.Join(dst.frpRoot, m.FRP[0].Name, "cert.pem"), 0640},
		{filepath.Join(dst.frpRoot, m.FRP[0].Name, "config.toml"), 0640},
		{filepath.Join(dst.unitRoot, unit(m.Native[0].Name)), 0644},
		{filepath.Join(dst.unitRoot, frpUnit(m.FRP[0].Name)), 0644},
	} {
		st, err := os.Stat(item.path)
		if err != nil || st.Mode().Perm() != item.mode {
			t.Fatalf("invalid permissions for %s: %v", item.path, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(dst.frpRoot, m.FRP[0].Name, "config.toml"))
	if err != nil || !bytes.Contains(b, []byte(filepath.Join(dst.frpRoot, m.FRP[0].Name, "cert.pem"))) || bytes.Contains(b, []byte(".restore-")) {
		t.Fatal("FRP final configuration did not switch to production paths")
	}
	if err := os.Mkdir(filepath.Join(dst.nativeRoot, "deleted-tunnel"), 0700); err != nil {
		t.Fatal(err)
	}
	restored, err := collectBackup(dst.nativeRoot, dst.frpRoot, dst.uid)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored.Native, m.Native) || !reflect.DeepEqual(restored.FRP, m.FRP) {
		t.Fatal("restored credentials or settings differ from original")
	}
	if err := restoreBackup(m, dst); err == nil {
		t.Fatal("existing configuration overwritten")
	}
}

func TestBackupRestoreRefusesUnsafePaths(t *testing.T) {
	m := backupFixture(t)
	dst := backupTestTarget(t)
	bad := m
	bad.Native = append([]Config(nil), m.Native...)
	bad.Native[0].Name = "../../outside"
	if err := restoreBackup(bad, dst); err == nil {
		t.Fatal("path traversal accepted")
	}
	bad = m
	bad.FRP = append(append([]FRPConfig(nil), m.FRP...), m.FRP[0])
	if err := restoreBackup(bad, dst); err == nil {
		t.Fatal("duplicate native/FRP instance accepted")
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dst.nativeRoot, m.Native[0].Name)); err != nil {
		t.Fatal(err)
	}
	if err := restoreBackup(m, dst); err == nil {
		t.Fatal("destination symlink accepted")
	}
	if _, err := collectBackup(dst.nativeRoot, dst.frpRoot, dst.uid); err == nil {
		t.Fatal("source symlink accepted")
	}
	if err := os.Remove(filepath.Join(dst.nativeRoot, m.Native[0].Name)); err != nil {
		t.Fatal(err)
	}
	dst.checkUnit = func(string) error { return errors.New("active or existing service") }
	if err := restoreBackup(m, dst); err == nil {
		t.Fatal("existing service accepted")
	}
}

func TestBackupRestoreRollback(t *testing.T) {
	m := backupFixture(t)
	dst := backupTestTarget(t)
	reloads := 0
	dst.reload = func() error {
		reloads++
		if reloads == 1 {
			return errors.New("simulated reload failure")
		}
		return nil
	}
	if err := restoreBackup(m, dst); err == nil || !strings.Contains(err.Error(), "simulated reload failure") {
		t.Fatalf("expected simulated error, got %v", err)
	}
	if reloads != 2 {
		t.Fatalf("expected rollback daemon reload, got %d", reloads)
	}
	for _, p := range []string{dst.nativeRoot, dst.frpRoot, dst.unitRoot} {
		if entries, err := os.ReadDir(p); err != nil || len(entries) != 0 {
			t.Fatalf("rollback did not clean up %s: %v", p, entries)
		}
	}
	// Stage validation failed; no destination changes should be visible.
	dst.verifyFRP = func(FRPConfig, string) error { return errors.New("verify failed") }
	if err := restoreBackup(m, dst); err == nil {
		t.Fatal("FRP validation failure not propagated")
	}
	for _, p := range []string{dst.nativeRoot, dst.frpRoot, dst.unitRoot} {
		if entries, err := os.ReadDir(p); err != nil || len(entries) != 0 {
			t.Fatalf("staging failure did not clean up %s: %v", p, entries)
		}
	}
}

func TestBackupFileSafety(t *testing.T) {
	p := filepath.Join(t.TempDir(), "data.mkbackup")
	if err := saveBackup(p, []byte("encrypted")); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("backup file permissions")
	}
	if err := saveBackup(p, []byte("replace")); err == nil {
		t.Fatal("overwrote backup")
	}
	if _, err := backupReadFile(p, 2); err == nil {
		t.Fatal("oversized backup accepted")
	}
	link := p + ".link"
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := backupReadFile(link, 1024); err == nil {
		t.Fatal("symlink followed")
	}
	if err := saveBackup(link, []byte("replace")); err == nil {
		t.Fatal("symlink target overwritten")
	}
}

func TestBackupRestoreMixedRolesTUN(t *testing.T) {
	m := backupFixture(t)
	s, err := newServer("overlay1", "127.0.0.1", "reverse", "tun", "stability", "mekrov-tcp", 25004, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	s.TunnelMTU = 1280
	link, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(link)
	if err != nil {
		t.Fatal(err)
	}
	c.Name = "overlay-client"
	m.Native = append(m.Native, s, c)
	flink, err := frpLink(m.FRP[0])
	if err != nil {
		t.Fatal(err)
	}
	fc, err := parseFRPLink(flink)
	if err != nil {
		t.Fatal(err)
	}
	fc.Name = "adapter-client"
	m.FRP = append(m.FRP, fc)
	// Compare sorted file discovery order, and actually verify both FRP
	// roles using the official component when it is available locally.
	dst := backupTestTarget(t)
	base := os.Getenv("MEKROV_FRP_TEST_DIR")
	if base != "" {
		dst.verifyFRP = func(f FRPConfig, path string) error {
			roleBin := "frpc"
			if f.Role == "server" {
				roleBin = "frps"
			}
			_, err := runCmd(filepath.Join(base, roleBin), "verify", "-c", filepath.Join(path, "config.toml"))
			return err
		}
	}
	if err := restoreBackup(m, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst.frpRoot, fc.Name, "key.pem")); !os.IsNotExist(err) {
		t.Fatal("client restored a server private key file")
	}
	copy, err := collectBackup(dst.nativeRoot, dst.frpRoot, dst.uid)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range copy.Native {
		if n.Name == c.Name && (!reflect.DeepEqual(n, c) || n.KeyPEM != "" || n.NoisePrivate != "") {
			t.Fatal("TUN client credentials or overlay settings changed")
		}
	}
	if len(copy.Native) != 3 || len(copy.FRP) != 2 {
		t.Fatal("some restored configs missing")
	}
}
