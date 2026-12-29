package resumeprototype

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

// Both TCP half-closes are fully committed and ACKFIN has been sent, but
// peer DONE never arrives (e.g. peer's terminal stream Reset wins the race).
// This completed application flow must not occupy a detached grace slot.
func TestCompletedFlowOnLostDoneReclaimsWithoutGrace(t *testing.T) {
	app, local := pair(t)
	id := binding()
	budget := NewBudget(8 * Block)
	f, e := NewFlowWithHooks(local, id, budget, 2*Block, 2*time.Second, Hooks{AutoComplete: true, BulkBatch: 1})
	if e != nil {
		t.Fatal(e)
	}
	defer stop(t, f)
	app.SetDeadline(time.Now().Add(time.Second))
	if e = writeAll(app, []byte("request")); e != nil {
		t.Fatal(e)
	}
	if e = app.CloseWrite(); e != nil {
		t.Fatal(e)
	}
	lane, peer := pair(t)
	peer.SetDeadline(time.Now().Add(time.Second))
	done := make(chan error, 1)
	go func() { done <- f.RunLane(context.Background(), id, lane) }()
	var h [11]byte
	var n int
	var got []byte
	for {
		if _, e = io.ReadFull(peer, h[:]); e != nil {
			t.Fatal(e)
		}
		kind, off := h[0], binary.BigEndian.Uint64(h[1:9])
		n = int(binary.BigEndian.Uint16(h[9:]))
		if n > 0 {
			p := make([]byte, n)
			if _, e = io.ReadFull(peer, p); e != nil {
				t.Fatal(e)
			}
			got = append(got, p...)
		}
		if kind == finFrame {
			if off != 7 {
				t.Fatalf("FIN offset %d", off)
			}
			break
		}
	}
	if string(got) != "request" {
		t.Fatalf("request %q", got)
	}
	if e = writeFrame(peer, ackFinFrame, 7, nil); e != nil {
		t.Fatal(e)
	}
	if e = writeFrame(peer, dataFrame, 0, []byte("reply")); e != nil {
		t.Fatal(e)
	}
	if e = writeFrame(peer, finFrame, 5, nil); e != nil {
		t.Fatal(e)
	}
	reply, e := io.ReadAll(app)
	if e != nil || string(reply) != "reply" {
		t.Fatalf("reply %q %v", reply, e)
	}
	ackFinSeen, doneSeen := false, false
	for !doneSeen {
		if _, e = io.ReadFull(peer, h[:]); e != nil {
			t.Fatal(e)
		}
		switch h[0] {
		case ackFinFrame:
			ackFinSeen = true
		case doneFrame:
			doneSeen = true
		}
	}
	if !ackFinSeen {
		t.Fatal("terminal ACKFIN was not sent")
	}
	// Deliberately omit peer DONE, then cut only the stream.
	peer.Close()
	select {
	case e := <-done:
		if !errors.Is(e, ErrComplete) {
			t.Fatalf("completed detach: %v", e)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("completed flow entered detach grace")
	}
	select {
	case <-f.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("terminal logical slot not reclaimed")
	}
	if used, _ := budget.Stats(); used != 0 {
		t.Fatal("terminal budget leaked", used)
	}
}
