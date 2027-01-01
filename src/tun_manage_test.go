package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func tunManageFixture(t *testing.T, name, mode string) Config {
	t.Helper()
	c, err := newServer(name, "192.0.2.1", "reverse", mode, "stability", "mekrov-tcp", 8443, 2443, 3000)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "tun" {
		prepareTunForward(&c, "tcp", 2443, 3000)
	}
	return c
}

func TestTUNManageMenuIndependentOfDevice(t *testing.T) {
	called := 0
	out := uiInput(t, "3\n", func() {
		if err := privateMenuWithManage(func() error { called++; return nil }); err != nil {
			t.Fatal(err)
		}
	})
	if called != 1 || !strings.Contains(out, "Manage TUN") || !strings.Contains(out, "logs") || !strings.Contains(strings.Join(strings.Fields(out), " "), "delete selected") {
		t.Fatalf("TUN management was not reachable: called=%d output=%q", called, out)
	}
}

func TestTUNManageSelectionExcludesOtherModes(t *testing.T) {
	server := tunManageFixture(t, "tun-alpha", "tun")
	client := server
	client.Name, client.Role = "tun-beta", "client"
	other := tunManageFixture(t, "regular-tcp", "tcp")
	configs := map[string]Config{"tun-alpha": server, "tun-beta": client, "regular-tcp": other, "wrong-name": server}
	got := tunManageCandidates([]string{"regular-tcp", "tun-alpha", "missing", "wrong-name", "tun-beta", "../unsafe"}, func(n string) (Config, error) {
		if c, ok := configs[n]; ok {
			return c, nil
		}
		return Config{}, errors.New("not found")
	})
	if len(got) != 2 || got[0].Name != server.Name || got[1].Name != client.Name {
		t.Fatalf("bad filtered candidates: %+v", got)
	}
	out := uiInput(t, "2\n", func() {
		n, err := selectTUN(got)
		if err != nil || n != client.Name {
			t.Fatalf("selected %q: %v", n, err)
		}
	})
	if strings.Contains(out, "regular-tcp") || !strings.Contains(out, "tun-alpha") || !strings.Contains(out, "tun-beta") || !strings.Contains(out, "TCP forwarding") {
		t.Fatal(out)
	}
	out = uiInput(t, "\n", func() {
		n, err := selectTUN(nil)
		if err != nil || n != "" {
			t.Fatalf("no TUN was treated as selectable: %q, %v", n, err)
		}
	})
	if !strings.Contains(out, "No configured TUN tunnels") {
		t.Fatal(out)
	}
}

func TestTUNManageDeleteConfirmation(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{"other-tunnel\n", false},
		{"\n", false},
		{"tun-alpha\nn\n", false},
		{"tun-alpha\ny\n", true},
	} {
		called := 0
		out := uiInput(t, tc.input, func() {
			deleted, err := confirmDeleteTUN("tun-alpha", func(n string) error {
				called++
				if n != "tun-alpha" {
					t.Fatalf("wrong tunnel: %q", n)
				}
				return nil
			})
			if err != nil || deleted != tc.want {
				t.Fatalf("delete=%v want=%v err=%v", deleted, tc.want, err)
			}
		})
		if (called == 1) != tc.want || !strings.Contains(out, "tun-alpha") || !strings.Contains(out, "exact tunnel name") {
			t.Fatalf("invalid confirmation: called=%d, output=%s", called, out)
		}
	}
}

func writeTUNDeleteFixture(t *testing.T, dir, name, mode string) (string, string, []byte, []byte) {
	t.Helper()
	c := tunManageFixture(t, name, mode)
	cf, uf := filepath.Join(dir, name+".json"), filepath.Join(dir, unit(name))
	if err := writeConfig(cf, c); err != nil {
		t.Fatal(err)
	}
	ub := []byte(unitText(c))
	if err := os.WriteFile(uf, ub, 0644); err != nil {
		t.Fatal(err)
	}
	cb, err := os.ReadFile(cf)
	if err != nil {
		t.Fatal(err)
	}
	return cf, uf, cb, ub
}

func TestDeleteSelectedTUNOnly(t *testing.T) {
	dir := t.TempDir()
	cf, uf, cb, _ := writeTUNDeleteFixture(t, dir, "tun-alpha", "tun")
	of, ou, ob, ub := writeTUNDeleteFixture(t, dir, "tun-other", "tun")
	backup := filepath.Join(dir, "backup.json")
	var calls [][]string
	err := deleteTUNFiles("tun-alpha", cf, uf, func(n string) (string, error) {
		if n != "tun-alpha" {
			t.Fatal(n)
		}
		return backup, os.WriteFile(backup, cb, 0600)
	}, func(args ...string) error { calls = append(calls, append([]string(nil), args...)); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, [][]string{{"disable", "--now", unit("tun-alpha")}, {"daemon-reload"}}) {
		t.Fatal(calls)
	}
	for _, p := range []string{cf, uf} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("selected file still present: %s (%v)", p, err)
		}
	}
	for p, want := range map[string][]byte{of: ob, ou: ub, backup: cb} {
		got, err := os.ReadFile(p)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("untouched/backup file changed: %s (%v)", p, err)
		}
	}
}

func TestDeleteTUNFailureRetainsConfigAndUnit(t *testing.T) {
	for _, step := range []string{"backup", "disable", "daemon-reload"} {
		t.Run(step, func(t *testing.T) {
			dir := t.TempDir()
			cf, uf, cb, ub := writeTUNDeleteFixture(t, dir, "tun-alpha", "tun")
			failOnce := true
			calls := 0
			err := deleteTUNFiles("tun-alpha", cf, uf, func(string) (string, error) {
				if step == "backup" {
					return "", errors.New("backup failure")
				}
				return "backup", nil
			}, func(args ...string) error {
				calls++
				if step == args[0] && failOnce {
					failOnce = false
					return errors.New("systemctl failure")
				}
				return nil
			})
			if err == nil || step == "backup" && calls != 0 {
				t.Fatalf("incorrect failure handling: %v calls=%d", err, calls)
			}
			for p, want := range map[string][]byte{cf: cb, uf: ub} {
				got, err := os.ReadFile(p)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("configuration/unit lost or changed: %s (%v)", p, err)
				}
			}
		})
	}
}

func TestDeleteTUNRefusesWrongModeOrUnit(t *testing.T) {
	for _, which := range []string{"mode", "unit", "symlink"} {
		t.Run(which, func(t *testing.T) {
			dir := t.TempDir()
			mode := "tun"
			if which == "mode" {
				mode = "tcp"
			}
			cf, uf, _, _ := writeTUNDeleteFixture(t, dir, "tun-alpha", mode)
			if which == "unit" {
				if err := os.WriteFile(uf, []byte(unitText(tunManageFixture(t, "another", "tun"))), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if which == "symlink" {
				if err := os.Rename(uf, uf+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(uf+".real", uf); err != nil {
					t.Fatal(err)
				}
			}
			err := deleteTUNFiles("tun-alpha", cf, uf, func(string) (string, error) { t.Fatal("backup on wrong instance"); return "", nil }, func(...string) error { t.Fatal("systemctl on wrong instance"); return nil })
			if err == nil {
				t.Fatal("wrong instance accepted")
			}
			if _, err := os.Stat(cf); err != nil {
				t.Fatal("wrong config deleted", err)
			}
		})
	}
}
