package resumeprototype

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func pair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	a, e := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if e != nil {
		t.Fatal(e)
	}
	b, e := l.AcceptTCP()
	if e != nil {
		a.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}
func binding() Binding { var id Binding; rand.Read(id.Scope[:]); rand.Read(id.Stream[:]); return id }

type breakConn struct {
	net.Conn
	remaining, payload int
	peer               *Flow
	start              uint64
}

func (c *breakConn) Write(p []byte) (int, error) {
	// writeFrame writes an 11-byte header separately. Count only DATA payload,
	// not cumulative ACK traffic, to ensure the forced cut is during data.
	if c.payload == 0 {
		if len(p) != 11 {
			return 0, ErrProtocol
		}
		c.payload = int(binary.BigEndian.Uint16(p[9:]))
		return c.Conn.Write(p)
	}
	if len(p) > c.remaining {
		n, e := c.Conn.Write(p[:c.remaining])
		// Make the first already-completed payload observable before injecting a
		// hard RST; otherwise a fast close can discard all pending TCP bytes.
		until := time.Now().Add(2 * time.Second)
		for time.Now().Before(until) {
			_, _, rx, _, _ := c.peer.Snapshot()
			if rx > c.start {
				break
			}
			time.Sleep(time.Millisecond)
		}
		c.Conn.Close()
		if e != nil {
			return n, e
		}
		return n, io.ErrClosedPipe
	}
	n, e := c.Conn.Write(p)
	c.payload -= n
	c.remaining -= n
	return n, e
}
func attach(t *testing.T, a, b *Flow, id Binding, cut int) (context.CancelFunc, <-chan error, <-chan error) {
	t.Helper()
	x, y := pair(t)
	ctx, cancel := context.WithCancel(context.Background())
	left, right := make(chan error, 1), make(chan error, 1)
	var lane net.Conn = x
	if cut > 0 {
		_, _, start, _, _ := b.Snapshot()
		lane = &breakConn{Conn: x, remaining: cut, peer: b, start: start}
	}
	go func() { left <- a.RunLane(ctx, id, lane) }()
	go func() { right <- b.RunLane(ctx, id, y) }()
	return cancel, left, right
}
func wait(t *testing.T, c <-chan error) error {
	t.Helper()
	select {
	case e := <-c:
		return e
	case <-time.After(5 * time.Second):
		t.Fatal("lane stalled")
		return nil
	}
}
func stop(t *testing.T, a *Flow) {
	t.Helper()
	a.Close()
	select {
	case <-a.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup stalled")
	}
}
func TestBreakInsideFrameBidirectionalTCP(t *testing.T) {
	for run := 0; run < 4; run++ {
		t.Run(string(rune('a'+run)), func(t *testing.T) {
			l, aSock := pair(t)
			r, bSock := pair(t)
			id := binding()
			budget := NewBudget(2*overhead + 12*Block)
			a, e := NewFlow(aSock, id, budget, 8*Block, 3*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			b, e := NewFlow(bSock, id, budget, 8*Block, 3*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer stop(t, a)
			defer stop(t, b)
			wantA, wantB := make([]byte, 512*1024+53), make([]byte, 256*1024+13)
			rand.Read(wantA)
			rand.Read(wantB)
			type result struct {
				data []byte
				err  error
			}
			ra, rb := make(chan result, 1), make(chan result, 1)
			wa, wb := make(chan error, 1), make(chan error, 1)
			l.SetDeadline(time.Now().Add(10 * time.Second))
			r.SetDeadline(time.Now().Add(10 * time.Second))
			go func() {
				e := writeAll(l, wantA)
				if e == nil {
					e = l.CloseWrite()
				}
				wa <- e
			}()
			go func() {
				e := writeAll(r, wantB)
				if e == nil {
					e = r.CloseWrite()
				}
				wb <- e
			}()
			go func() { v, e := io.ReadAll(l); ra <- result{v, e} }()
			go func() { v, e := io.ReadAll(r); rb <- result{v, e} }()
			// Actual carrier sockets fail during a write, not merely after transfer.
			for i := 0; i < 3; i++ {
				cancel, la, lb := attach(t, a, b, id, Block*(i+3)+73)
				wait(t, la)
				wait(t, lb)
				cancel()
				if i == 0 {
					_, _, rx, _, _ := b.Snapshot()
					if rx == 0 || rx >= uint64(len(wantA)) {
						t.Fatalf("failure not mid-flow: %d", rx)
					}
				}
				time.Sleep(time.Duration(i+1) * 20 * time.Millisecond)
			}
			cancel, la, lb := attach(t, a, b, id, 0)
			if e := wait(t, wa); e != nil {
				t.Fatal(e)
			}
			if e := wait(t, wb); e != nil {
				t.Fatal(e)
			}
			for _, x := range []struct {
				c    chan result
				want []byte
			}{{ra, wantB}, {rb, wantA}} {
				select {
				case got := <-x.c:
					if got.err != nil || !bytes.Equal(got.data, x.want) {
						t.Fatalf("integrity got %d want %d err %v", len(got.data), len(x.want), got.err)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("application read timed out")
				}
			}
			cancel()
			wait(t, la)
			wait(t, lb)
			stop(t, a)
			stop(t, b)
			used, peak := budget.Stats()
			if used != 0 || peak > 2*overhead+12*Block {
				t.Fatalf("budget %d peak %d", used, peak)
			}
		})
	}
}
func TestDetachedGraceAndBoundedBackpressure(t *testing.T) {
	a, l := pair(t)
	budget := NewBudget(overhead + 2*Block)
	id := binding()
	f, e := NewFlow(l, id, budget, 2*Block, 200*time.Millisecond)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { defer close(done); a.Write(make([]byte, 4*1024*1024)) }()
	<-f.Done()
	_, _, _, q, err := f.Snapshot()
	if !errors.Is(err, ErrGrace) || q != 0 {
		t.Fatalf("reason %v queue %d", err, q)
	}
	used, peak := budget.Stats()
	if used != 0 || peak != overhead+2*Block {
		t.Fatalf("budget %d peak %d", used, peak)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("local writer did not unblock")
	}
	x, _ := pair(t)
	if err = f.RunLane(context.Background(), id, x); !errors.Is(err, ErrGrace) {
		t.Fatal(err)
	}
}
func TestBindingAndConcurrentAttachRejected(t *testing.T) {
	_, l := pair(t)
	b := NewBudget(1 << 20)
	id := binding()
	f, e := NewFlow(l, id, b, 4*Block, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer stop(t, f)
	bad := id
	bad.Scope[0] ^= 1
	x, _ := pair(t)
	if e := f.RunLane(context.Background(), bad, x); !errors.Is(e, ErrBinding) {
		t.Fatal(e)
	}
	bad = id
	bad.Stream[0] ^= 1
	x, _ = pair(t)
	if e := f.RunLane(context.Background(), bad, x); !errors.Is(e, ErrBinding) {
		t.Fatal(e)
	}
	x, y := pair(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.RunLane(ctx, id, x) }()
	var h [11]byte
	y.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := io.ReadFull(y, h[:]); e != nil {
		t.Fatal(e)
	}
	x2, _ := pair(t)
	if e := f.RunLane(ctx, id, x2); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	cancel()
	wait(t, done)
}
func TestProtocolGapFailsClosed(t *testing.T) {
	_, l := pair(t)
	id := binding()
	b := NewBudget(1 << 20)
	f, e := NewFlow(l, id, b, Block, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer stop(t, f)
	x, y := pair(t)
	done := make(chan error, 1)
	go func() { done <- f.RunLane(context.Background(), id, x) }()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); io.Copy(io.Discard, y) }()
	if e := writeFrame(y, dataFrame, 42, []byte{1, 2, 3}); e != nil {
		t.Fatal(e)
	}
	if e := wait(t, done); !errors.Is(e, ErrProtocol) {
		t.Fatal(e)
	}
	wg.Wait()
}

// Exercise committed-offset replay directly: duplicate full frames, overlap,
// and repeated final FIN on new carriers after lost acknowledgement.
func TestDuplicateAndOverlapAndFinReplay(t *testing.T) {
	app, local := pair(t)
	app.SetReadDeadline(time.Now().Add(5 * time.Second))
	id := binding()
	budget := NewBudget(overhead + Block)
	f, e := NewFlow(local, id, budget, Block, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer stop(t, f)
	type result struct {
		data []byte
		err  error
	}
	got := make(chan result, 1)
	go func() { v, e := io.ReadAll(app); got <- result{v, e} }()
	var drain sync.WaitGroup
	x, y := pair(t)
	done := make(chan error, 1)
	go func() { done <- f.RunLane(context.Background(), id, x) }()
	drain.Add(1)
	go func() { defer drain.Done(); io.Copy(io.Discard, y) }()
	if e = writeFrame(y, dataFrame, 0, []byte("abcdef")); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_, _, rx, _, _ := f.Snapshot()
		if rx == 6 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	_, _, rx, _, _ := f.Snapshot()
	if rx != 6 {
		t.Fatalf("expected 6 committed, got %d", rx)
	}
	y.Close()
	wait(t, done)
	drain.Wait()
	x, y = pair(t)
	go func() { done <- f.RunLane(context.Background(), id, x) }()
	drain.Add(1)
	go func() { defer drain.Done(); io.Copy(io.Discard, y) }()
	for _, frame := range []struct {
		off uint64
		p   string
	}{{0, "abcdef"}, {4, "efgh"}, {8, "ij"}} {
		if e = writeFrame(y, dataFrame, frame.off, []byte(frame.p)); e != nil {
			t.Fatal(e)
		}
	}
	if e = writeFrame(y, finFrame, 10, nil); e != nil {
		t.Fatal(e)
	}
	select {
	case v := <-got:
		if v.err != nil || string(v.data) != "abcdefghij" {
			t.Fatalf("got %q error %v", v.data, v.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing EOF")
	}
	y.Close()
	wait(t, done)
	drain.Wait()
	x, y = pair(t)
	go func() { done <- f.RunLane(context.Background(), id, x) }()
	y.SetDeadline(time.Now().Add(time.Second))
	var h [11]byte
	if _, e = io.ReadFull(y, h[:]); e != nil {
		t.Fatal(e)
	}
	if h[0] != ackFinFrame || binary.BigEndian.Uint64(h[1:9]) != 10 {
		t.Fatalf("unexpected resumed ACKFIN: %v", h)
	}
	if e = writeFrame(y, finFrame, 10, nil); e != nil {
		t.Fatal(e)
	}
	y.Close()
	wait(t, done)
}

func TestGlobalBudgetAcrossBlockedFlows(t *testing.T) {
	const count = 16
	capacity := count*overhead + 4*Block
	budget := NewBudget(capacity)
	var flows []*Flow
	var apps []*net.TCPConn
	for i := 0; i < count; i++ {
		app, local := pair(t)
		f, e := NewFlow(local, binding(), budget, 4*Block, 3*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		flows = append(flows, f)
		apps = append(apps, app)
	}
	for _, f := range flows {
		defer stop(t, f)
	}
	for _, app := range apps {
		go app.Write(make([]byte, 128*1024))
	}
	// No carriers: stalled peers remain bounded even when all apps demand data.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		used, _ := budget.Stats()
		if used == capacity {
			break
		}
		time.Sleep(time.Millisecond)
	}
	used, peak := budget.Stats()
	if used != capacity || peak != capacity {
		t.Fatalf("used=%d peak=%d capacity=%d", used, peak, capacity)
	}
	_, local := pair(t)
	if _, e := NewFlow(local, binding(), budget, Block, time.Second); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	for _, f := range flows {
		_, _, _, q, _ := f.Snapshot()
		if q > 4*Block {
			t.Fatalf("per-flow overrun: %d", q)
		}
		stop(t, f)
	}
	used, peak = budget.Stats()
	if used != 0 || peak != capacity {
		t.Fatalf("final used=%d peak=%d", used, peak)
	}
}
