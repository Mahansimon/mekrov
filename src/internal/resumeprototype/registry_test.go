package resumeprototype

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegistryExactlyOneDialAndGeneration(t *testing.T) {
	raw := binding()
	budget := NewBudget(overhead + Block)
	r := NewRegistry(raw.Scope, 1, budget, Block, 200*time.Millisecond)
	defer r.Close()
	id, e := NewBinding(raw.Scope, 1)
	if e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	_, local := pair(t)
	dial := func(context.Context) (net.Conn, error) { calls.Add(1); return local, nil }
	f, e := r.Open(id, 1, dial)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.Open(id, 1, dial); !errors.Is(e, ErrReplay) {
		t.Fatal(e)
	}
	// Wrong peer and unknown ID cannot re-enter dial path.
	wrong := id
	wrong.Scope[0] ^= 1
	if _, e = r.Open(wrong, 1, dial); !errors.Is(e, ErrBinding) {
		t.Fatal(e)
	}
	x, _ := pair(t)
	if e = r.Attach(context.Background(), id, 2, 1, x); !errors.Is(e, ErrBinding) {
		t.Fatal(e)
	}
	x, y := pair(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Attach(ctx, id, 1, 1, x) }()
	var h [11]byte
	y.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = y.Read(h[:]); e != nil {
		t.Fatal(e)
	}
	x2, _ := pair(t)
	if e = r.Attach(ctx, id, 1, 2, x2); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	cancel()
	wait(t, done)
	x2, _ = pair(t)
	if e = r.Attach(context.Background(), id, 1, 1, x2); !errors.Is(e, ErrReplay) {
		t.Fatal(e)
	}
	<-f.Done()
	if _, e = r.Open(id, 1, dial); !errors.Is(e, ErrReplay) {
		t.Fatal(e)
	}
	if calls.Load() != 1 {
		t.Fatalf("dial count %d", calls.Load())
	}
}
func TestRegistryFailedOpenNeverRedials(t *testing.T) {
	raw := binding()
	b := NewBudget(overhead + Block)
	r := NewRegistry(raw.Scope, 2, b, Block, time.Second)
	defer r.Close()
	id, _ := NewBinding(raw.Scope, 1)
	var calls atomic.Int32
	dial := func(context.Context) (net.Conn, error) { calls.Add(1); return nil, errors.New("backend unavailable") }
	if _, e := r.Open(id, 1, dial); e == nil {
		t.Fatal("failed dial was accepted")
	}
	if _, e := r.Open(id, 1, dial); !errors.Is(e, ErrReplay) {
		t.Fatal(e)
	}
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
}
func TestRegistryShutdownCancelsPendingOpenAndBlockedFlows(t *testing.T) {
	raw := binding()
	budget := NewBudget(8*overhead + 8*Block)
	r := NewRegistry(raw.Scope, 8, budget, Block, 5*time.Second)
	var flows []*Flow
	for i := uint64(1); i <= 4; i++ {
		id, _ := NewBinding(raw.Scope, i)
		app, local := pair(t)
		f, e := r.Open(id, i, func(context.Context) (net.Conn, error) { return local, nil })
		if e != nil {
			t.Fatal(e)
		}
		flows = append(flows, f)
		go app.Write(make([]byte, 128*1024))
	}
	id, _ := NewBinding(raw.Scope, 5)
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, e := r.Open(id, 5, func(ctx context.Context) (net.Conn, error) { close(started); <-ctx.Done(); return nil, ctx.Err() })
		done <- e
	}()
	<-started
	closed := make(chan struct{})
	go func() { r.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("registry shutdown stalled")
	}
	if e := <-done; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	for _, f := range flows {
		<-f.Done()
	}
	if used, _ := budget.Stats(); used != 0 {
		t.Fatal(used)
	}
}
func TestOpenReplayWindowConcurrentAndOutOfOrder(t *testing.T) {
	raw := binding()
	budget := NewBudget(128*overhead + Block)
	r := NewRegistry(raw.Scope, 128, budget, Block, time.Second)
	defer r.Close()
	// Deliberate out-of-order attempts, with many colliding retries. Each
	// sequence has exactly one accepted dial, regardless of differing nonce.
	const n = 64
	var calls [n + 1]atomic.Int32
	var wg sync.WaitGroup
	failed := errors.New("test dial failure")
	for i := n; i >= 1; i-- {
		seq := uint64(i)
		for attempt := 0; attempt < 4; attempt++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				id, _ := NewBinding(raw.Scope, seq)
				_, e := r.Open(id, seq, func(context.Context) (net.Conn, error) { calls[seq].Add(1); return nil, failed })
				if !errors.Is(e, ErrReplay) && !errors.Is(e, failed) {
					t.Errorf("seq %d: %v", seq, e)
				}
			}()
		}
	}
	wg.Wait()
	for i := 1; i <= n; i++ {
		if calls[i].Load() != 1 {
			t.Fatalf("seq %d dial count %d", i, calls[i].Load())
		}
	}
	// A bounded advance overwrites old ring slot, but high water still
	// rejects old requests forever, not just while their entries are live.
	seq := uint64(OpenReplayWindow + 1)
	id, _ := NewBinding(raw.Scope, seq)
	_, e := r.Open(id, seq, func(context.Context) (net.Conn, error) { return nil, failed })
	if !errors.Is(e, failed) {
		t.Fatal(e)
	}
	old, _ := NewBinding(raw.Scope, 1)
	if _, e = r.Open(old, 1, func(context.Context) (net.Conn, error) { t.Fatal("old ID redialed"); return nil, failed }); !errors.Is(e, ErrReplay) {
		t.Fatal(e)
	}
	tooFar := seq + OpenReplayWindow + 1
	id, _ = NewBinding(raw.Scope, tooFar)
	if _, e = r.Open(id, tooFar, func(context.Context) (net.Conn, error) { return nil, failed }); !errors.Is(e, failed) {
		t.Fatal(e)
	}
	old, _ = NewBinding(raw.Scope, seq)
	if _, e = r.Open(old, seq, func(context.Context) (net.Conn, error) { t.Fatal("old ID redialed"); return nil, failed }); !errors.Is(e, ErrReplay) {
		t.Fatal(e)
	}
}
