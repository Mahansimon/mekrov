package resumeprototype

import (
	"context"
	"net"
	"testing"
	"time"
)

// A congested lane must not consume global send-clock turns while it
// cannot reserve its own payload budget. Cancellation while awaiting the
// clock must return the unsent reservation without a span or a leak.
func TestLaneCreditPrecedesGlobalPacing(t *testing.T) { testLaneCreditPrecedesGlobalPacing(t, false) }
func TestInteractiveTailFallsBackWhenShortReserveTooSmall(t *testing.T) {
	testLaneCreditPrecedesGlobalPacing(t, true)
}
func testLaneCreditPrecedesGlobalPacing(t *testing.T, interactive bool) {
	app, local := net.Pipe()
	defer app.Close()
	b := NewBudget(16 * Block)
	credit := NewLaneCredit(Block, 1024)
	if ok, e := credit.Acquire(context.Background(), Block, false, nil, time.Time{}); e != nil || !ok {
		t.Fatal(ok, e)
	}
	paced := make(chan struct{}, 1)
	id := binding()
	f, e := NewFlowWithHooks(local, id, b, 4*Block, 2*time.Second, Hooks{AutoComplete: true, BulkBatch: 1, InteractiveTail: interactive, PaceControl: func(ctx context.Context, n int, interrupt <-chan struct{}, deadline time.Time) (bool, error) {
		paced <- struct{}{}
		<-ctx.Done()
		return false, ctx.Err()
	}})
	if e != nil {
		t.Fatal(e)
	}
	defer stop(t, f)
	app.SetWriteDeadline(time.Now().Add(time.Second))
	if e := writeAll(app, make([]byte, Block)); e != nil {
		t.Fatal(e)
	}
	lane, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f.RunLane(ctx, id, &creditConn{lane, credit}) }()
	until := time.Now().Add(time.Second)
	for credit.Stats().Waiters == 0 {
		select {
		case <-paced:
			t.Fatal("global pacing consumed despite exhausted lane")
		default:
		}
		if time.Now().After(until) {
			t.Fatal("did not wait for lane credit")
		}
		time.Sleep(time.Millisecond)
	}
	if !credit.release(Block, false) {
		t.Fatal("release old credit")
	}
	select {
	case <-paced:
	case <-time.After(time.Second):
		t.Fatal("ready lane did not reach pacer")
	}
	if credit.Stats().BulkUsed != Block {
		t.Fatal("reservation missing", credit.Stats())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancel blocked")
	}
	v := credit.Stats()
	if v.BulkUsed != 0 || v.Waiters != 0 || v.Faults != 0 {
		t.Fatal("unsent reservation leaked", v)
	}
}
