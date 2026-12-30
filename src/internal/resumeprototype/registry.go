package resumeprototype

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var ErrReplay = errors.New("old OPEN or ATTACH generation")
var ErrCapacity = errors.New("logical flow registry full")

const OpenReplayWindow = 4096

// Registry is scoped to one authenticated peer and process incarnation.
// Fixed-size seen ring + high water permanently reject duplicate/older OPENs.
// An authenticated sender can skip unused sequence numbers; the ring remains
// bounded and any delayed sequence outside the rear window fails closed.
type Registry struct {
	mu           sync.Mutex
	scope        [32]byte
	high         uint64
	seen         [OpenReplayWindow]uint64
	max, used    int
	budget       *Budget
	window       int
	grace        time.Duration
	hooks        Hooks
	ctx          context.Context
	cancel       context.CancelFunc
	entries      map[uint64]*registryEntry
	reservations map[*Reservation]bool
	closed       bool
	allowReplace atomic.Bool
	wg           sync.WaitGroup
}
type registryEntry struct {
	id         Binding
	flow       *Flow
	generation uint64
	attached   bool
	cancel     context.CancelFunc
	retired    chan struct{}
}
type Reservation struct {
	r       *Registry
	seq     uint64
	id      Binding
	claimed bool
}

func NewRegistry(scope [32]byte, max int, b *Budget, window int, grace time.Duration) *Registry {
	return NewRegistryWithHooks(scope, max, b, window, grace, Hooks{})
}
func NewRegistryWithHooks(scope [32]byte, max int, b *Budget, window int, grace time.Duration, h Hooks) *Registry {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Registry{hooks: h, scope: scope, max: max, budget: b, window: window, grace: grace, ctx: ctx, cancel: cancel, entries: make(map[uint64]*registryEntry), reservations: make(map[*Reservation]bool)}
	r.allowReplace.Store(h.AllowReplace)
	return r
}
func NewBinding(scope [32]byte, seq uint64) (Binding, error) {
	id := Binding{Scope: scope}
	binary.BigEndian.PutUint64(id.Stream[:8], seq)
	_, err := io.ReadFull(rand.Reader, id.Stream[8:])
	return id, err
}
func (r *Registry) validate(id Binding, seq uint64) error {
	if r.closed || id.Scope != r.scope || id.Scope == ([32]byte{}) || id.Stream == ([16]byte{}) || binary.BigEndian.Uint64(id.Stream[:8]) != seq {
		return ErrBinding
	}
	if seq == 0 || (seq <= r.high && r.high-seq >= OpenReplayWindow) || r.seen[seq%OpenReplayWindow] == seq || r.entries[seq] != nil {
		return ErrReplay
	}
	return nil
}
func (r *Registry) reserve() *Reservation {
	if r.closed || r.used >= r.max || !r.budget.admit(r.hooks.scratchCharge()) {
		return nil
	}
	token := &Reservation{r: r}
	r.reservations[token] = true
	r.used++
	return token
}

// ReserveSlot allocates scratch admission before creating an OPEN sequence.
func (r *Registry) ReserveSlot() (*Reservation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	token := r.reserve()
	if token == nil {
		return nil, ErrCapacity
	}
	return token, nil
}
func (r *Registry) claim(token *Reservation, id Binding, seq uint64) {
	r.seen[seq%OpenReplayWindow] = seq
	if seq > r.high {
		r.high = seq
	}
	token.seq, token.id, token.claimed = seq, id, true
	r.entries[seq] = &registryEntry{id: id}
}
func (t *Reservation) Claim(id Binding, seq uint64) error {
	r := t.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.reservations[t] || t.claimed {
		return ErrBinding
	}
	if err := r.validate(id, seq); err != nil {
		return err
	}
	r.claim(t, id, seq)
	return nil
}

// ReserveOpen is the receiving side preflight. It marks an OPEN sequence
// before allowing commit and does not create a backend socket.
func (r *Registry) ReserveOpen(id Binding, seq uint64) (*Reservation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.validate(id, seq); err != nil {
		return nil, err
	}
	token := r.reserve()
	if token == nil {
		return nil, ErrCapacity
	}
	r.claim(token, id, seq)
	return token, nil
}
func (r *Registry) releaseReservation(t *Reservation) {
	if r.reservations[t] {
		delete(r.reservations, t)
		if t.claimed {
			delete(r.entries, t.seq)
		}
		r.used--
		r.budget.releaseScratch(r.hooks.scratchCharge())
	}
}
func (t *Reservation) Release() { r := t.r; r.mu.Lock(); r.releaseReservation(t); r.mu.Unlock() }
func (r *Registry) releaseEntry(seq uint64) {
	r.mu.Lock()
	delete(r.entries, seq)
	r.used--
	r.mu.Unlock()
}

// Commit is the only backend-dial entry point and is invoked once per
// generation-independent OPEN identity after explicit preflight.
func (t *Reservation) Commit(dial func(context.Context) (net.Conn, error)) (*Flow, error) {
	r := t.r
	r.mu.Lock()
	if r.closed || !t.claimed || !r.reservations[t] {
		r.mu.Unlock()
		return nil, ErrBinding
	}
	delete(r.reservations, t)
	entry := r.entries[t.seq]
	r.wg.Add(1)
	r.mu.Unlock()
	defer r.wg.Done()
	conn, err := dial(r.ctx)
	if err != nil {
		r.budget.releaseScratch(r.hooks.scratchCharge())
		r.releaseEntry(t.seq)
		return nil, err
	}
	f, err := newFlowReserved(conn, t.id, r.budget, r.window, r.grace, r.hooks)
	if err != nil {
		conn.Close()
		r.budget.releaseScratch(r.hooks.scratchCharge())
		r.releaseEntry(t.seq)
		return nil, err
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		f.Close()
		<-f.Done()
		r.releaseEntry(t.seq)
		return nil, ErrBinding
	}
	entry.flow = f
	r.wg.Add(1)
	r.mu.Unlock()
	go func() { defer r.wg.Done(); <-f.Done(); r.releaseEntry(t.seq) }()
	return f, nil
}
func (r *Registry) Open(id Binding, seq uint64, dial func(context.Context) (net.Conn, error)) (*Flow, error) {
	token, err := r.ReserveOpen(id, seq)
	if err != nil {
		return nil, err
	}
	defer token.Release()
	return token.Commit(dial)
}
func (r *Registry) Attach(ctx context.Context, id Binding, seq, generation uint64, l io.ReadWriteCloser) error {
	return r.AttachReady(ctx, id, seq, generation, l, nil)
}
func (r *Registry) AttachReady(ctx context.Context, id Binding, seq, generation uint64, l io.ReadWriteCloser, ready func(error) error) error {
	// Experimental: a higher authenticated generation may ask an old
	// attachment to retire, but cannot start new workers until both old
	// workers have stopped. Never close the application socket to migrate.
	for {
		r.mu.Lock()
		entry := r.entries[seq]
		var err error
		switch {
		case r.closed || entry == nil || entry.id != id || entry.flow == nil:
			err = ErrBinding
		case entry.attached:
			err = ErrBusy
			if r.allowReplace.Load() && generation > entry.generation && entry.cancel != nil {
				cancel, retired := entry.cancel, entry.retired
				r.mu.Unlock()
				cancel()
				timer := time.NewTimer(500 * time.Millisecond)
				select {
				case <-retired:
					timer.Stop()
					continue
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
				if ready != nil {
					_ = ready(ErrBusy)
				}
				l.Close()
				return ErrBusy
			}
		case generation == 0 || generation <= entry.generation:
			err = ErrReplay
		}
		if err != nil {
			r.mu.Unlock()
			if ready != nil {
				_ = ready(err)
			}
			l.Close()
			return err
		}
		attachmentCtx, cancel := context.WithCancel(ctx)
		entry.generation = generation
		entry.attached = true
		entry.cancel = cancel
		entry.retired = make(chan struct{})
		f := entry.flow
		r.wg.Add(1)
		r.mu.Unlock()
		defer func() {
			cancel()
			r.mu.Lock()
			entry.attached = false
			entry.cancel = nil
			close(entry.retired)
			entry.retired = nil
			r.mu.Unlock()
			r.wg.Done()
		}()
		if ready != nil {
			if err := ready(nil); err != nil {
				l.Close()
				return err
			}
		}
		return f.RunLane(attachmentCtx, id, l)
	}
}

// Pause at most limit recently active attachments on the named carrier.
// Does not close their local TCP sockets or create replacement backend dials.
func (r *Registry) PauseActiveLane(lane int, now time.Time, limit int) int {
	if limit <= 0 {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0
	}
	n := 0
	for _, entry := range r.entries {
		if !entry.attached || entry.cancel == nil || entry.flow == nil {
			continue
		}
		f := entry.flow
		f.mu.Lock()
		l, ok := f.lane.(interface{ ResumeLaneIndex() int })
		age := now.Sub(f.rxLastAt)
		eligible := ok && l.ResumeLaneIndex() == lane && f.running && !f.closing && !f.txFin && !f.rxFin && !f.selectivePaused &&
			((f.rx >= 16*1024 && age >= time.Second && age <= 4*time.Second) ||
				(f.txRead > f.txAck && now.Sub(f.lastProgress) >= time.Second && now.Sub(f.lastProgress) <= 4*time.Second))
		if eligible {
			f.selectivePaused = true
		}
		f.mu.Unlock()
		if eligible {
			entry.cancel()
			n++
			if n >= limit {
				break
			}
		}
	}
	return n
}
func (r *Registry) Close() {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		r.cancel()
		for t := range r.reservations {
			r.releaseReservation(t)
		}
		// Do not hold registry lock through socket closure.
		flows := make([]*Flow, 0, len(r.entries))
		for _, entry := range r.entries {
			if entry.flow != nil {
				flows = append(flows, entry.flow)
			}
		}
		r.mu.Unlock()
		for _, f := range flows {
			f.Close()
		}
	} else {
		r.mu.Unlock()
	}
	r.wg.Wait()
}

func (r *Registry) EnableSelectiveReplace() { r.allowReplace.Store(true) }
