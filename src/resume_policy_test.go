package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestResumePolicyAutoPairAndExplicitOptOut(t *testing.T) {
	control, published, target := freePort(t, false), freePort(t, false), freePort(t, false)
	s, e := newServer("resume-policy", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
	if e != nil {
		t.Fatal(e)
	}
	if s.ResumeTCP != nil {
		t.Fatal("new configs must leave policy AUTO")
	}
	raw, e := json.Marshal(s)
	if e != nil || bytes.Contains(raw, []byte("resumeTCP")) {
		t.Fatalf("default bool unexpectedly serialized: %v", e)
	}
	link, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(link)
	if e != nil || c.ResumeTCP != nil {
		t.Fatalf("default pair should retain AUTO: %v", e)
	}
	engine, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	st := engine.Status()
	if st.NativeResume == nil || st.NativeResume.Policy != "auto" || st.NativeResume.Supported != (engine.resume != nil) {
		t.Fatalf("default AUTO policy invalid: %+v", st.NativeResume)
	}
	// AUTO may intentionally remain unavailable on a memory-starved host;
	// the actual native stress fixture separately requires all four negotiated.
	avail, total, ok := hostMemory()
	if ok {
		avail, total = effectiveMemory(avail, total)
		if avail >= 128*1024*1024 && min(uint64(96*1024*1024), min(avail/16, total/24)) >= 8*1024*1024 && engine.resume == nil {
			t.Fatal("eligible AUTO not initialized")
		}
	}

	engine.Close()
	for _, value := range []bool{false, true} {
		s.ResumeTCP = pointer(value)
		raw, e = json.Marshal(s)
		if e != nil {
			t.Fatal(e)
		}
		var loaded Config
		if e = json.Unmarshal(raw, &loaded); e != nil || loaded.ResumeTCP == nil || *loaded.ResumeTCP != value {
			t.Fatalf("config roundtrip %v", e)
		}
		link, e = makePair(s)
		if e != nil {
			t.Fatal(e)
		}
		c, e = parsePair(link)
		if e != nil || c.ResumeTCP != nil {
			t.Fatalf("local-only setting leaked into backward-compatible pairing: %v", e)
		}
		if !value {
			engine, e := NewEngine(loaded)
			if e != nil {
				t.Fatal(e)
			}
			defer engine.Close()
			st := engine.Status()
			if engine.resume != nil || st.NativeResume == nil || st.NativeResume.Policy != "disabled" || st.NativeResume.Supported {
				t.Fatalf("explicit opt-out ignored: %+v", st.NativeResume)
			}
		}
	}
}
func TestResumeAnalyticsCountersLiveOnly(t *testing.T) {
	r := &resumeReadings{Policy: "auto", Supported: true, NegotiatedLanes: 3, OnlineLanes: 4, AcceptedRecoveryAttachments: 17, SafeClassicFallbacks: 2}
	raw, e := json.Marshal(Stats{NativeResume: r})
	if e != nil || !bytes.Contains(raw, []byte("native_tcp_resume")) {
		t.Fatalf("live status did not include counters: %v", e)
	}
	history, e := json.Marshal(analyticsPoint{NativeResume: r})
	if e != nil || bytes.Contains(history, []byte("resume")) {
		t.Fatalf("unexpected historical resume counter: %s %v", history, e)
	}
}
