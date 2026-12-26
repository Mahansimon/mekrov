package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNewCoreNamePreservesExisting(t *testing.T) {
	configs, units := t.TempDir(), t.TempDir()
	taken := func(n string) (bool, error) { return nameTakenAt(n, configs, units) }
	original := filepath.Join(configs, "mekrov", "config.json")
	if e := os.MkdirAll(filepath.Dir(original), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(original, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(units, unit("mekrov-2")), []byte("existing unit"), 0600); e != nil {
		t.Fatal(e)
	}
	var n string
	out := uiInput(t, "mekrov\n\n", func() {
		var e error
		n, e = chooseNewCoreName("mekrov", taken, true)
		if e != nil {
			t.Fatal(e)
		}
	})
	if n != "mekrov-3" || !strings.Contains(out, "already in use") {
		t.Fatalf("got %q / %s", n, out)
	}
	if e := validateNewName("mekrov", taken); e == nil {
		t.Fatal("existing name allowed")
	}
	if e := validateNewName("mekrov-2", taken); e == nil {
		t.Fatal("existing unit allowed")
	}
	b, e := os.ReadFile(original)
	if e != nil || string(b) != "existing" {
		t.Fatal("existing config changed")
	}
	long := strings.Repeat("x", 48)
	got, e := nextCoreName(long, func(n string) (bool, error) { return n == long, nil })
	if e != nil || !safeName.MatchString(got) || !strings.HasSuffix(got, "-2") {
		t.Fatalf("long alias: %s %v", got, e)
	}
	if got, e = chooseNewCoreName("new", taken, true); e != nil || got != "new" {
		t.Fatalf("first link: %s %v", got, e)
	}
}

func TestIndependentReversePairNames(t *testing.T) {
	configs, units := t.TempDir(), t.TempDir()
	taken := func(n string) (bool, error) { return nameTakenAt(n, configs, units) }
	path := func(n string) string { return filepath.Join(configs, n, "config.json") }
	load := func(n string) (Config, error) { return loadConfig(path(n)) }
	target := echoTCP(t)
	startPair := func(existing []string) (*Engine, *Engine, Config, int) {
		control, pub := freePort(t, false), freePort(t, false)
		s, e := newServer("mekrov", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, pub, target)
		if e != nil {
			t.Fatal(e)
		}
		s.ListenHost = "127.0.0.1"
		link, e := makePair(s)
		if e != nil {
			t.Fatal(e)
		}
		c, e := parsePair(link)
		if e != nil {
			t.Fatal(e)
		}
		if e = checkPairReuse(c, "", existing, load); e != nil {
			t.Fatal(e)
		}
		before := c
		uiInput(t, "\n", func() {
			c.Name, e = chooseNewCoreName(c.Name, taken, true)
			if e != nil {
				t.Fatal(e)
			}
		})
		expected := before
		expected.Name = c.Name
		if !reflect.DeepEqual(expected, c) {
			t.Fatal("alias modified peer settings")
		}
		c.ListenHost = "127.0.0.1"
		a, e := NewEngine(s)
		if e != nil {
			t.Fatal(e)
		}
		b, e := NewEngine(c)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
		if e = a.Start(); e != nil {
			t.Fatal(e)
		}
		if e = b.Start(); e != nil {
			t.Fatal(e)
		}
		waitOnline(t, a, b)
		if e = writeConfig(path(c.Name), c); e != nil {
			t.Fatal(e)
		}
		return a, b, c, pub
	}
	a, b, c1, p1 := startPair(nil)
	flows := openCapacity(t, p1, 4)
	original, e := os.ReadFile(path(c1.Name))
	if e != nil {
		t.Fatal(e)
	}
	_, _, c2, p2 := startPair([]string{c1.Name})
	if c1.Name != "mekrov" || c2.Name != "mekrov-2" {
		t.Fatalf("names: %s %s", c1.Name, c2.Name)
	}
	second := openCapacity(t, p2, 4)
	for i, c := range flows {
		if e = capacityEcho(c, i+90); e != nil {
			t.Fatal(e)
		}
	}
	for i, c := range second {
		if e = capacityEcho(c, i+100); e != nil {
			t.Fatal(e)
		}
	}
	if a.Status().Active == "" || b.Status().Active == "" {
		t.Fatal("first peer lost")
	}
	current, e := os.ReadFile(path(c1.Name))
	if e != nil || !reflect.DeepEqual(original, current) {
		t.Fatal("first config changed")
	}
	if e = checkPairReuse(c1, "", []string{c1.Name, c2.Name}, load); e == nil {
		t.Fatal("duplicate pair allowed")
	}
	if e = checkPairReuse(c1, c1.Name, []string{c1.Name, c2.Name}, load); e != nil {
		t.Fatal(e)
	}
	// Additional peers use separate local names and the same backend;
	// verify every previously opened connection after each new pair.
	existing := []string{c1.Name, c2.Name}
	all := append(flows, second...)
	for i := 3; i <= 5; i++ {
		_, _, c, p := startPair(existing)
		if want := fmt.Sprintf("mekrov-%d", i); c.Name != want {
			t.Fatalf("want %s, got %s", want, c.Name)
		}
		existing = append(existing, c.Name)
		all = append(all, openCapacity(t, p, 4)...)
		for j, conn := range all {
			if e = capacityEcho(conn, i*100+j); e != nil {
				t.Fatalf("existing connection %d failed with %d pairs: %v", j, i, e)
			}
		}
	}
}
