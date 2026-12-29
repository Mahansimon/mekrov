package main

import (
	"net"
	"testing"
	"time"

	rp "mekrov.local/engine/internal/resumeprototype"
)

func TestResumeAsymmetricBudgetClassicFallback(t *testing.T) {
	for _, where := range []string{"backend", "listener"} {
		t.Run(where, func(t *testing.T) {
			a, b, p := capacityPairModeBeforeStart(t, "mekrov-tcp", 128, "fixed", func(a, b *Engine) {
				// Test helper builds engines with defaults. Explicitly initialize only
				// this isolated fixture and simulate an asymmetrical replay budget.
				a.c.ResumeTCP, b.c.ResumeTCP = pointer(true), pointer(true)
				a.initResume()
				b.initResume()
				if where == "backend" {
					b.resume.budget = rp.NewBudget(8 * rp.Block)
				} else {
					a.resume.budget = rp.NewBudget(8 * rp.Block)
				}
			})
			waitLanes(t, a, 4)
			waitLanes(t, b, 4)
			until := time.Now().Add(5 * time.Second)
			for time.Now().Before(until) && (!a.resumeReady() || !b.resumeReady()) {
				time.Sleep(10 * time.Millisecond)
			}
			if !a.resumeReady() || !b.resumeReady() {
				t.Fatal("not negotiated")
			}
			first, err := net.Dial("tcp", addrFor("127.0.0.1", p))
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			if e := capacityEcho(first, 1); e != nil {
				t.Fatal(e)
			}
 if a.resumeFallback.Load()!=0{t.Fatal("first flow should retain logical admission")}
			second, err := net.Dial("tcp", addrFor("127.0.0.1", p))
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			if e := capacityEcho(second, 2); e != nil {
				t.Fatal(e)
			}
			for i := 0; i < 5; i++ {
				if e := capacityEcho(first, 10+i); e != nil {
					t.Fatal(e)
				}
				if e := capacityEcho(second, 100+i); e != nil {
					t.Fatal(e)
				}
			}
			if len := a.resumeFallback.Load(); len == 0 {
				t.Fatal("no explicit classic fallback counter")
			}
		})
	}
}
