package main

import (
	"io"
	"testing"
	"time"

	rp "mekrov.local/engine/internal/resumeprototype"
)

// Authenticated peer can abandon fallback before sending classic opTCP.
// Every such pending stream must still own a bounded header slot, whether
// setup is busy or logical budget is exhausted. No backend starts.
func TestResumeFallbackPendingHeaderBound(t *testing.T) {
	for _, mode := range []string{"setup-busy", "reserve-busy"} {
		t.Run(mode, func(t *testing.T) {
			a, b, _ := capacityPairModeBeforeStart(t, "mekrov-tcp", 128, "fixed", func(a, b *Engine) {
				a.c.ResumeTCP, b.c.ResumeTCP = pointer(true), pointer(true)
				a.initResume()
				b.initResume()
				if mode == "reserve-busy" {
					b.resume.budget = rp.NewBudget(rp.Block)
				}
			})
			waitLanes(t, a, 4)
			waitLanes(t, b, 4)
			until := time.Now().Add(4 * time.Second)
			for time.Now().Before(until) && (!a.resumeReady() || !b.resumeReady()) {
				time.Sleep(10 * time.Millisecond)
			}
			if !a.resumeReady() || !b.resumeReady() {
				t.Fatal("not negotiated")
			}
			if mode == "setup-busy" {
				for i := 0; i < cap(b.resume.setup); i++ {
					b.resume.setup <- struct{}{}
				}
				defer func() {
					for len(b.resume.setup) > 0 {
						<-b.resume.setup
					}
				}()
			}
			const n = 8
			var pending []Stream
			defer func() {
				for _, s := range pending {
					s.Close()
				}
			}()
			for i := 0; i < n; i++ {
				st, l, e := a.openTCPPeer(a.awaitLink())
				if e != nil {
					t.Fatal(e)
				}
				pending = append(pending, st)
				st.SetDeadline(time.Now().Add(2 * time.Second))
				state := a.resumeForLink(l)
				if state == nil {
					t.Fatal("selected lane not negotiated")
				}
				seq := state.seq.Add(1)
				id, e := rp.NewBinding(state.scope, seq)
				if e != nil {
					t.Fatal(e)
				}
				if e = writeAll(st, makeResumeHeader(opResumeOpen, id, seq, 1)); e != nil {
					t.Fatal(e)
				}
				var ack [1]byte
				if _, e = io.ReadFull(st, ack[:]); e != nil || ack[0] != 3 {
					t.Fatalf("expected fallback status: %v %v", ack, e)
				}
			}
			if got := len(b.headerSem); got < n {
				t.Fatalf("%d abandoned fallback headers only retained %d slots", n, got)
			}
			if got := b.gate.Snapshot().Used; got != 0 {
				t.Fatalf("fallback should not dial/admit: %d", got)
			}
			for _, s := range pending {
				_ = s.Close()
			}
			until = time.Now().Add(2 * time.Second)
			for time.Now().Before(until) && len(b.headerSem) > 0 {
				time.Sleep(time.Millisecond)
			}
			if got := len(b.headerSem); got != 0 {
				t.Fatalf("fallback header leak: %d", got)
			}
		})
	}
}
