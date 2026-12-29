package resumeprototype

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestLaneCreditReserveShrinkAndInterrupt(t *testing.T) {
	c := NewLaneCredit(2*Block, 1024)
	ctx := context.Background()
	if ok, e := c.Acquire(ctx, 2*Block, false, nil, time.Time{}); e != nil || !ok {
		t.Fatal(ok, e)
	}
	c.SetBulkLimit(Block)
	if ok, e := c.Acquire(ctx, 256, true, nil, time.Time{}); e != nil || !ok {
		t.Fatal(ok, e)
	}
	v := c.Stats()
	if v.BulkUsed != 2*Block || v.BulkLimit != Block || v.ShortUsed != 256 {
		t.Fatal(v)
	}
	interrupt := make(chan struct{})
	close(interrupt)
	if ok, e := c.Acquire(ctx, 1, false, interrupt, time.Time{}); e != nil || ok {
		t.Fatal(ok, e)
	}
	if ok, e := c.Acquire(ctx, 1, false, nil, time.Now().Add(5*time.Millisecond)); e != nil || ok {
		t.Fatal(ok, e)
	}
	if !c.release(Block, false) || !c.release(Block, false) || !c.release(256, true) {
		t.Fatal(c.Stats())
	}
	if v = c.Stats(); v.BulkUsed != 0 || v.ShortUsed != 0 || v.Faults != 0 || v.BulkPeak != 2*Block {
		t.Fatal(v)
	}
}
func TestLaneCreditCumulativeACKClipsCurrentAttachment(t *testing.T) {
	c := NewLaneCredit(2*Block, 1024)
	ctx := context.Background()
	for _, v := range []struct {
		n     int
		short bool
	}{{100, false}, {20, true}} {
		if ok, e := c.Acquire(ctx, v.n, v.short, nil, time.Time{}); e != nil || !ok {
			t.Fatal(ok, e)
		}
	}
	f := &Flow{credit: c, changed: make(chan struct{}), txOffered: 220, txAck: 90}
	f.chargeSpan(100, 100, false)
	f.chargeSpan(200, 20, true)
	// ACK from previous carrier, current carrier has nothing at offsets <=100.
	if e := f.acknowledged(99, false); e != nil {
		t.Fatal(e)
	}
	if v := c.Stats(); v.BulkUsed != 100 || v.ShortUsed != 20 {
		t.Fatal(v)
	}
	if e := f.acknowledged(150, false); e != nil {
		t.Fatal(e)
	}
	if v := c.Stats(); v.BulkUsed != 50 || v.ShortUsed != 20 {
		t.Fatal(v)
	}
	if e := f.acknowledged(210, false); e != nil {
		t.Fatal(e)
	}
	if v := c.Stats(); v.BulkUsed != 0 || v.ShortUsed != 10 {
		t.Fatal(v)
	}
	if e := f.acknowledged(200, false); e != nil {
		t.Fatal(e)
	} // duplicate old ACK
	if v := c.Stats(); v.ShortUsed != 10 {
		t.Fatal(v)
	}
	if !f.releaseAllCredit() {
		t.Fatal(c.Stats())
	}
	if v := c.Stats(); v.BulkUsed != 0 || v.ShortUsed != 0 || v.Faults != 0 {
		t.Fatal(v)
	}
}

type creditConn struct {
	net.Conn
	credit *LaneCredit
}

func (c *creditConn) ResumeLaneCredit() *LaneCredit { return c.credit }
func readCreditFrame(t *testing.T, c net.Conn) (byte, uint64, []byte) {
	t.Helper()
	var h [11]byte
	if _, e := io.ReadFull(c, h[:]); e != nil {
		t.Fatal(e)
	}
	n := int(binary.BigEndian.Uint16(h[9:]))
	p := make([]byte, n)
	if _, e := io.ReadFull(c, p); e != nil {
		t.Fatal(e)
	}
	return h[0], binary.BigEndian.Uint64(h[1:9]), p
}

// A full lane must not prevent the send worker from emitting application
// ACK while it waits on DATA credit. Detach must reclaim old charge even
// without ACK; new attachment retransmits/charges remaining offset only.
func TestLaneCreditControlProgressAndDetachReplay(t *testing.T) {
	app, local := pair(t)
	id := binding()
	budget := NewBudget(16 * Block)
	f, e := NewFlowWithHooks(local, id, budget, 4*Block, 2*time.Second, Hooks{AutoComplete: true, AckDelay: 20 * time.Millisecond, AckBatch: 128 * 1024, BulkBatch: 1})
	if e != nil {
		t.Fatal(e)
	}
	defer stop(t, f)
	app.SetDeadline(time.Now().Add(2 * time.Second))
	if e := writeAll(app, make([]byte, 2*Block)); e != nil {
		t.Fatal(e)
	}
	lane, peer := pair(t)
	peer.SetDeadline(time.Now().Add(2 * time.Second))
	old := NewLaneCredit(Block, 1024)
	done := make(chan error, 1)
	go func() { done <- f.RunLane(context.Background(), id, &creditConn{lane, old}) }()
	kind, off, p := readCreditFrame(t, peer)
	if kind != dataFrame || off != 0 || len(p) != Block {
		t.Fatalf("first DATA %d %d %d", kind, off, len(p))
	}
	if v := old.Stats(); v.BulkUsed != Block {
		t.Fatal(v)
	}
	// Peer sends inbound data while deliberately withholding outbound ACK.
	if e := writeFrame(peer, dataFrame, 0, []byte("x")); e != nil {
		t.Fatal(e)
	}
	var got [1]byte
	if _, e := io.ReadFull(app, got[:]); e != nil || got[0] != 'x' {
		t.Fatal(e)
	}
	kind, off, p = readCreditFrame(t, peer)
	if kind != ackFrame || off != 1 || len(p) != 0 {
		t.Fatalf("ACK blocked by bulk credit: %d %d %d", kind, off, len(p))
	}
	if e := writeFrame(peer, ackFrame, Block, nil); e != nil {
		t.Fatal(e)
	}
	kind, off, p = readCreditFrame(t, peer)
	if kind != dataFrame || off != Block || len(p) != Block {
		t.Fatalf("second DATA %d %d %d", kind, off, len(p))
	}
	peer.Close()
	wait(t, done)
	if v := old.Stats(); v.BulkUsed != 0 || v.ShortUsed != 0 || v.Faults != 0 {
		t.Fatal("old carrier leaked", v)
	}
	lane, peer = pair(t)
	peer.SetDeadline(time.Now().Add(2 * time.Second))
	fresh := NewLaneCredit(Block, 1024)
	go func() { done <- f.RunLane(context.Background(), id, &creditConn{lane, fresh}) }()
	kind, off, p = readCreditFrame(t, peer)
	if kind != ackFrame || off != 1 {
		t.Fatalf("reattach ACK %d %d", kind, off)
	}
	kind, off, p = readCreditFrame(t, peer)
	if kind != dataFrame || off != Block || len(p) != Block {
		t.Fatalf("replayed DATA %d %d %d", kind, off, len(p))
	}
	if v := fresh.Stats(); v.BulkUsed != Block {
		t.Fatal(v)
	}
	if e := writeFrame(peer, ackFrame, 2*Block, nil); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) && fresh.Stats().BulkUsed != 0 {
		time.Sleep(time.Millisecond)
	}
	if v := fresh.Stats(); v.BulkUsed != 0 || v.Faults != 0 {
		t.Fatal(v)
	}
	peer.Close()
	wait(t, done)
}
func TestLaneCreditConcurrentDetachReclaimsAll(t *testing.T) {
	const count = 16
	credit := NewLaneCredit(4*Block, 1024)
	budget := NewBudget(count*overhead + count*4*Block)
	var flows []*Flow
	var peers []net.Conn
	var dones []chan error
	for i := 0; i < count; i++ {
		app, local := pair(t)
		id := binding()
		f, e := NewFlow(local, id, budget, 4*Block, 2*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		flows = append(flows, f)
		lane, peer := pair(t)
		peers = append(peers, peer)
		done := make(chan error, 1)
		dones = append(dones, done)
		go func() { done <- f.RunLane(context.Background(), id, &creditConn{lane, credit}) }()
		go app.Write(make([]byte, 4*Block))
	}
	for _, f := range flows {
		defer stop(t, f)
	}
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) && credit.Stats().BulkUsed < 4*Block {
		time.Sleep(time.Millisecond)
	}
	if v := credit.Stats(); v.BulkUsed != 4*Block || v.BulkPeak > v.BulkLimit {
		t.Fatal(v)
	}
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Add(1)
		go func() { defer wg.Done(); p.Close() }()
	}
	wg.Wait()
	for _, done := range dones {
		wait(t, done)
	}
	if v := credit.Stats(); v.BulkUsed != 0 || v.ShortUsed != 0 || v.Faults != 0 {
		t.Fatal(v)
	}
}

func TestLaneCreditFIFOAndCancellation(t *testing.T) {
	c := NewLaneCredit(2*Block, 1024)
	ctx := context.Background()
	if ok, e := c.Acquire(ctx, 2*Block, false, nil, time.Time{}); e != nil || !ok {
		t.Fatal(ok, e)
	}
	first, second := make(chan bool, 1), make(chan bool, 1)
	cancelHead, stopHead := context.WithCancel(ctx)
	defer stopHead()
	go func() { ok, _ := c.Acquire(cancelHead, 2*Block, false, nil, time.Time{}); first <- ok }()
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) && c.Stats().Waiters < 1 {
		time.Sleep(time.Millisecond)
	}
	go func() { ok, _ := c.Acquire(ctx, Block, false, nil, time.Now().Add(time.Second)); second <- ok }()
	until = time.Now().Add(time.Second)
	for time.Now().Before(until) && c.Stats().Waiters < 2 {
		time.Sleep(time.Millisecond)
	}
	if c.Stats().Waiters != 2 {
		t.Fatal("not queued")
	}
	// One block becomes available, but smaller later waiter cannot bypass head.
	if !c.release(Block, false) {
		t.Fatal(c.Stats())
	}
	select {
	case <-second:
		t.Fatal("later bulk writer bypassed FIFO")
	case <-time.After(5 * time.Millisecond):
	}
	// Short reserve is independent.
	if ok, e := c.Acquire(ctx, 128, true, nil, time.Time{}); e != nil || !ok {
		t.Fatal(ok, e)
	}
	if !c.release(128, true) {
		t.Fatal(c.Stats())
	}
	// Cancel head; available block now grants second without waiting for more ACK.
	stopHead()
	if ok := <-first; ok {
		t.Fatal("cancelled head granted")
	}
	if ok := <-second; !ok {
		t.Fatal("second waiter not awakened")
	}
	if !c.release(2*Block, false) {
		t.Fatal(c.Stats())
	}
	if v := c.Stats(); v.BulkUsed != 0 || v.ShortUsed != 0 || v.Waiters != 0 || v.Faults != 0 {
		t.Fatal(v)
	}
}

func TestLaneCreditCancelGrantRaceNoLeak(t *testing.T) {
	for i := 0; i < 100; i++ {
		c := NewLaneCredit(Block, 128)
		ctx := context.Background()
		if ok, e := c.Acquire(ctx, Block, false, nil, time.Time{}); e != nil || !ok {
			t.Fatal(ok, e)
		}
		interrupt := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			ok, e := c.Acquire(ctx, Block, false, interrupt, time.Now().Add(time.Second))
			if ok && !c.release(Block, false) {
				e = ErrProtocol
			}
			done <- e
		}()
		until := time.Now().Add(time.Second)
		for time.Now().Before(until) && c.Stats().Waiters < 1 {
			time.Sleep(time.Microsecond)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); close(interrupt) }()
		go func() { defer wg.Done(); c.release(Block, false) }()
		wg.Wait()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		if v := c.Stats(); v.BulkUsed != 0 || v.Waiters != 0 || v.Faults != 0 {
			t.Fatalf("iter %d: %+v", i, v)
		}
	}
}
