package resumeprototype

import (
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"
)

func TestPiggybackCumulativeACKAndImmediateFIN(t *testing.T) {
	app, local := pair(t)
	id := binding()
	h := Hooks{AutoComplete: true, Piggyback: true, AckBatch: 128 * 1024, AckDelay: 200 * time.Millisecond, BulkBatch: 4, BulkWireLimit: 16*1024 - 12}
	budget := NewBudget(h.scratchCharge() + 8*Block)
	f, e := NewFlowWithHooks(local, id, budget, 8*Block, 2*time.Second, h)
	if e != nil {
		t.Fatal(e)
	}
	defer stop(t, f)
	lane, peer := pair(t)
	done := make(chan error, 1)
	go func() { done <- f.RunLane(context.Background(), id, lane) }()
	peer.SetDeadline(time.Now().Add(2 * time.Second))
	app.SetDeadline(time.Now().Add(2 * time.Second))
	if e = writeFrame(peer, dataFrame, 0, []byte("request")); e != nil {
		t.Fatal(e)
	}
	var request [7]byte
	if _, e = io.ReadFull(app, request[:]); e != nil || string(request[:]) != "request" {
		t.Fatalf("request %q %v", request, e)
	}
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		_, _, rx, _, _ := f.Snapshot()
		if rx == 7 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, e = app.Write([]byte("reply")); e != nil {
		t.Fatal(e)
	}
	var hdr [11]byte
	if _, e = io.ReadFull(peer, hdr[:]); e != nil {
		t.Fatal(e)
	}
	if hdr[0] != dataAckFrame || binary.BigEndian.Uint64(hdr[1:9]) != 0 || binary.BigEndian.Uint16(hdr[9:11]) != 5 {
		t.Fatalf("expected piggyback DATA, got %v", hdr)
	}
	var ack [8]byte
	if _, e = io.ReadFull(peer, ack[:]); e != nil || binary.BigEndian.Uint64(ack[:]) != 7 {
		t.Fatalf("piggyback ack %v %v", ack, e)
	}
	var reply [5]byte
	if _, e = io.ReadFull(peer, reply[:]); e != nil || string(reply[:]) != "reply" {
		t.Fatalf("reply %q %v", reply, e)
	}
	if e = writeFrame(peer, ackFrame, 5, nil); e != nil {
		t.Fatal(e)
	}
	if e = writeFrame(peer, dataFrame, 7, []byte("x")); e != nil {
		t.Fatal(e)
	}
	var x [1]byte
	if _, e = io.ReadFull(app, x[:]); e != nil || x[0] != 'x' {
		t.Fatal(e)
	}
	start := time.Now()
	if _, e = io.ReadFull(peer, hdr[:]); e != nil {
		t.Fatal(e)
	}
	if hdr[0] != ackFrame || binary.BigEndian.Uint64(hdr[1:9]) != 8 || time.Since(start) > time.Second {
		t.Fatalf("timer ACK %v", hdr)
	}
	if e = writeFrame(peer, finFrame, 8, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadFull(peer, hdr[:]); e != nil || hdr[0] != ackFinFrame || binary.BigEndian.Uint64(hdr[1:9]) != 8 {
		t.Fatalf("FIN ack %v %v", hdr, e)
	}
	peer.Close()
	wait(t, done)
}
