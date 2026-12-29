package main

import (
	"testing"
)

// Run through the actual Mekrov TCP engine, not merely a local yamux fixture.
// A closed native lane drops its map references before waiting for a replacement.
func TestNativeCarrierShutdownReclaimsAllMuxStreams(t *testing.T) {
	a, b, port := capacityPair(t, "mekrov-tcp", 256)
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	cs := openCapacity(t, port, 32)
	a.mu.Lock()
	lane := a.tcpLanes[0]
	a.mu.Unlock()
	if lane == nil {
		t.Fatal("native lane missing")
	}
	old := lane.s.(*yamSession).Session
	before := old.NumStreams()
	if before == 0 {
		t.Fatal("fixture did not put a stream on the selected lane")
	}
	lane.s.Close()
	if after := old.NumStreams(); after != 0 {
		t.Fatalf("closed lane retained %d/%d streams", after, before)
	}
	t.Logf("native lane closed with %d active streams; tracked after Close()=0", before)
	for _, c := range cs {
		_ = c.Close()
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
}
