package main

import (
	"testing"
	"time"
)

func TestNativeResumeAckPolicyUsesActualReceiveRate(t *testing.T) {
	for _, x := range []struct {
		rate, rtt int64
		fast      bool
	}{{0, 90, false}, {15000, 90, false}, {44999, 100, false}, {45000, 120, true}, {100000, 150, true}, {100000, 151, false}, {100000, 0, false}, {100000, 1000, false}} {
		b, d := nativeResumeAckPolicy(x.rate, x.rtt, true)
		if x.fast {
			if b != 64*1024 || d != 80*time.Millisecond {
				t.Fatal(x, b, d)
			}
		} else {
			if b != 128*1024 || d != 200*time.Millisecond {
				t.Fatal(x, b, d)
			}
		}
	}
}

func TestAckPolicyWholeGroupVeto(t *testing.T) {
	b, d := nativeResumeAckPolicy(100000, 90, false)
	if b != 128*1024 || d != 200*time.Millisecond {
		t.Fatal(b, d)
	}
}
