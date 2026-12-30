// Package resumeprototype implements an isolated experiment; it does not
// register any Mekrov wire opcode or alter the deployed protocol.
package resumeprototype

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const Block = 4096
const overhead = 3 * Block

var ErrBinding = errors.New("unknown or foreign flow")
var ErrBusy = errors.New("flow already attached")
var ErrProtocol = errors.New("invalid resume frame")
var ErrComplete = errors.New("logical flow complete")
var ErrGrace = errors.New("detached flow grace expired")

// Binding must be derived by the authenticated caller; this package has no
// authentication or backend-dial entry point.
type Binding struct {
	Scope  [32]byte
	Stream [16]byte
}

type Budget struct {
	mu              sync.Mutex
	max, used, peak int
	replay          int
	pressured       atomic.Bool
	changed         chan struct{}
}

func NewBudget(max int) *Budget { return &Budget{max: max, changed: make(chan struct{})} }

// Future buffering is reduced when shared replay memory approaches saturation.
// Hysteresis avoids repeatedly changing the queue limit.
func (b *Budget) updatePressureLocked() {
	// Scratch alone must not throttle one active download among many idle flows.
	if b.used >= b.max*3/4 && b.replay >= min(8*1024*1024, b.max/8) {
		b.pressured.Store(true)
	} else if b.used <= b.max*2/3 || b.replay <= min(4*1024*1024, b.max/16) {
		b.pressured.Store(false)
	}
}
func (b *Budget) notify() { close(b.changed); b.changed = make(chan struct{}) }
func (b *Budget) reserve(ctx context.Context, n int, wait bool) bool {
	for {
		b.mu.Lock()
		if n <= b.max-b.used {
			b.used += n
			b.replay += n
			b.updatePressureLocked()
			if b.used > b.peak {
				b.peak = b.used
			}
			b.mu.Unlock()
			return true
		}
		c := b.changed
		b.mu.Unlock()
		if !wait {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-c:
		}
	}
}

// admit charges scratch buffers while leaving at least one replay block
// available for existing flows (unless their own replay allocations consume it).
func (b *Budget) admit(charge int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if charge+Block > b.max-b.used {
		return false
	}
	b.used += charge
	b.updatePressureLocked()
	if b.used > b.peak {
		b.peak = b.used
	}
	return true
}
func (b *Budget) release(n int)        { b.releaseParts(n, 0) }
func (b *Budget) releaseScratch(n int) { b.releaseParts(0, n) }
func (b *Budget) releaseParts(replay, scratch int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= replay + scratch
	b.replay -= replay
	b.updatePressureLocked()
	b.notify()
}
func (b *Budget) Stats() (used, peak int) { b.mu.Lock(); defer b.mu.Unlock(); return b.used, b.peak }

type segment struct {
	off  uint64
	data []byte
}

// Hooks account only unique committed bytes and pace each transmitted DATA
// frame (including a replay), without touching application flow identity.
type Hooks struct {
	Pace                 func(context.Context, int) error
	PaceControl          func(context.Context, int, <-chan struct{}, time.Time) (bool, error)
	PaceClassControl     func(context.Context, int, bool, <-chan struct{}, time.Time) (bool, error)
	AckBatch             int
	AckDelay             time.Duration
	AckPolicy            func() (int, time.Duration) // optional local ACK granularity; no wire change
	BulkBatch            int
	BulkWireLimit        int
	AdaptiveReplayWindow bool // native opt-in: bounded future buffering under shared budget pressure
	InteractiveTail      bool // native opt-in: bounded initial response may use short credit
	Piggyback            bool
	Acked                func(int)
	Received             func(int)
	AutoComplete         bool
	AllowReplace         bool
	HalfIdle             time.Duration
}

func (h Hooks) ackPolicy() (int, time.Duration) {
	if h.AckPolicy != nil {
		return h.AckPolicy()
	}
	return h.AckBatch, h.AckDelay
}
func (h Hooks) scratchCharge() int {
	if h.AutoComplete {
		extra := 0
		if h.Piggyback {
			extra = 8
		}
		return 2*Block + max(1, h.BulkBatch)*(Block+11) + extra
	}
	return overhead
}

type Flow struct {
	credit                               *LaneCredit
	creditSpans                          []creditSpan
	charge                               int
	control                              chan struct{}
	reportedAck                          uint64
	reportedFin                          bool
	pendingSince                         time.Time
	hooks                                Hooks
	peerDone                             bool
	attachments                          uint64
	lastProgress                         time.Time
	rxLastAt                             time.Time
	selectivePaused                      bool
	mu                                   sync.Mutex
	changed                              chan struct{}
	local                                net.Conn
	lane                                 io.ReadWriteCloser
	id                                   Binding
	budget                               *Budget
	window                               int
	grace                                time.Duration
	ctx                                  context.Context
	cancel                               context.CancelFunc
	done                                 chan struct{}
	readerDone                           chan struct{}
	running, closing                     bool
	deadline                             time.Time
	reason                               error
	queue                                []segment
	txRead, txAck, txOffered, rx         uint64
	txFin, txFinAck, rxFin, txFinOffered bool
}

func NewFlow(local net.Conn, id Binding, b *Budget, window int, grace time.Duration) (*Flow, error) {
	return NewFlowWithHooks(local, id, b, window, grace, Hooks{})
}
func NewFlowWithHooks(local net.Conn, id Binding, b *Budget, window int, grace time.Duration, h Hooks) (*Flow, error) {
	if id.Scope == ([32]byte{}) || id.Stream == ([16]byte{}) || window < Block || window%Block != 0 || grace <= 0 || b.max < h.scratchCharge()+Block {
		return nil, ErrProtocol
	}
	if !b.admit(h.scratchCharge()) {
		return nil, ErrBusy
	}
	return newFlowReserved(local, id, b, window, grace, h)
}
func newFlowReserved(local net.Conn, id Binding, b *Budget, window int, grace time.Duration, h Hooks) (*Flow, error) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &Flow{charge: h.scratchCharge(), control: make(chan struct{}), hooks: h, lastProgress: time.Now(), local: local, id: id, budget: b, window: window, grace: grace, ctx: ctx, cancel: cancel, done: make(chan struct{}), readerDone: make(chan struct{}), changed: make(chan struct{}), deadline: time.Now().Add(grace)}
	go f.source()
	go f.watch()
	return f, nil
}
func (f *Flow) notify() { close(f.changed); f.changed = make(chan struct{}) }
func (f *Flow) fail(err error) {
	f.mu.Lock()
	if f.closing {
		f.mu.Unlock()
		return
	}
	f.closing = true
	f.reason = err
	f.cancel()
	l := f.lane
	f.notify()
	f.mu.Unlock()
	f.local.Close()
	if l != nil {
		l.Close()
	}
}
func (f *Flow) Close()                   { f.fail(context.Canceled) }
func (f *Flow) Done() <-chan struct{}    { return f.done }
func (f *Flow) Context() context.Context { return f.ctx }
func (f *Flow) Complete() bool           { f.mu.Lock(); defer f.mu.Unlock(); return f.txFinAck && f.rxFin }
func (f *Flow) Finish()                  { f.fail(ErrComplete) }
func (f *Flow) Snapshot() (sent, ack, received uint64, queued int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.txRead, f.txAck, f.rx, len(f.queue) * Block, f.reason
}
func (f *Flow) watch() {
	for {
		f.mu.Lock()
		if f.closing {
			f.mu.Unlock()
			break
		}
		deadline := f.deadline
		if f.hooks.HalfIdle > 0 && (f.txFin || f.rxFin) {
			d := f.lastProgress.Add(f.hooks.HalfIdle)
			if deadline.IsZero() || d.Before(deadline) {
				deadline = d
			}
		}
		c := f.changed
		f.mu.Unlock()
		if deadline.IsZero() {
			<-c
			continue
		}
		t := time.NewTimer(time.Until(deadline))
		select {
		case <-c:
			t.Stop()
		case <-t.C:
			f.mu.Lock()
			expired := !f.deadline.IsZero() && !time.Now().Before(f.deadline)
			if f.hooks.HalfIdle > 0 && (f.txFin || f.rxFin) && !time.Now().Before(f.lastProgress.Add(f.hooks.HalfIdle)) {
				expired = true
			}
			f.mu.Unlock()
			if expired {
				f.fail(ErrGrace)
			}
		}
	}
	<-f.readerDone
	for {
		f.mu.Lock()
		if !f.running {
			n := len(f.queue) * Block
			f.queue = nil
			f.mu.Unlock()
			f.budget.releaseParts(n, f.charge)
			close(f.done)
			return
		}
		c := f.changed
		f.mu.Unlock()
		<-c
	}
}
func (f *Flow) source() {
	defer close(f.readerDone)
	scratch := make([]byte, Block)
	for {
		f.mu.Lock()
		if f.closing {
			f.mu.Unlock()
			return
		}
		window := f.window
		if f.hooks.AdaptiveReplayWindow && f.budget.pressured.Load() {
			window = min(window, 128*1024)
		}
		if len(f.queue)*Block >= window {
			c := f.changed
			f.mu.Unlock()
			<-c
			continue
		}
		f.mu.Unlock()
		n, err := f.local.Read(scratch)
		var data []byte
		if n > 0 {
			if !f.budget.reserve(f.ctx, Block, true) {
				return
			}
			data = make([]byte, Block)
			copy(data, scratch[:n])
		}
		f.mu.Lock()
		if f.closing {
			f.mu.Unlock()
			if n > 0 {
				f.budget.release(Block)
			}
			return
		}
		if n > 0 {
			f.queue = append(f.queue, segment{f.txRead, data[:n]})
			f.txRead += uint64(n)
		}
		if n > 0 || err == io.EOF {
			f.lastProgress = time.Now()
		}
		if err == io.EOF {
			f.txFin = true
		}
		f.notify()
		f.mu.Unlock()
		if err != nil {
			if err != io.EOF {
				f.fail(err)
			}
			return
		}
	}
}

const (
	dataFrame    byte = 1
	ackFrame     byte = 2
	finFrame     byte = 3
	ackFinFrame  byte = 4
	doneFrame    byte = 5
	dataAckFrame byte = 6
)

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, e := w.Write(p)
		if e != nil {
			return e
		}
		if n <= 0 || n > len(p) {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
func writeFrame(w io.Writer, kind byte, off uint64, p []byte) error {
	var h [11]byte
	h[0] = kind
	binary.BigEndian.PutUint64(h[1:9], off)
	binary.BigEndian.PutUint16(h[9:], uint16(len(p)))
	if e := writeAll(w, h[:]); e != nil {
		return e
	}
	return writeAll(w, p)
}
func (f *Flow) acknowledged(off uint64, fin bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if off > f.txOffered || (fin && (!f.txFinOffered || off != f.txRead)) {
		return ErrProtocol
	}
	if off < f.txAck {
		return nil
	}
	if !f.releaseAckCredit(off) {
		return ErrProtocol
	}
	if off > f.txAck {
		if f.hooks.Acked != nil {
			f.hooks.Acked(int(off - f.txAck))
		}
		f.lastProgress = time.Now()
	}
	f.txAck = off
	for len(f.queue) > 0 && f.queue[0].off+uint64(len(f.queue[0].data)) <= off {
		f.queue[0] = segment{}
		f.queue = f.queue[1:]
		f.budget.release(Block)
	}
	if fin {
		if !f.txFinAck {
			f.lastProgress = time.Now()
		}
		f.txFinAck = true
	}
	f.notify()
	return nil
}

// A pending ACK wakes a paced sender immediately once, then only on a
// full cumulative batch or FIN. No independent writer can interleave frames.
func (f *Flow) notifyControl() {
	first := f.pendingSince.IsZero()
	if first {
		f.pendingSince = time.Now()
	}
	batch, _ := f.hooks.ackPolicy()
	if first || f.rxFin != f.reportedFin || batch <= 0 || f.rx-f.reportedAck >= uint64(batch) {
		close(f.control)
		f.control = make(chan struct{})
	}
}
func (f *Flow) receive(l io.ReadWriteCloser) error {
	var h [11]byte
	buf := make([]byte, Block)
	for {
		if _, e := io.ReadFull(l, h[:]); e != nil {
			return e
		}
		kind, off, n := h[0], binary.BigEndian.Uint64(h[1:9]), int(binary.BigEndian.Uint16(h[9:]))
		isData := kind == dataFrame || kind == dataAckFrame
		if n > Block || isData != (n > 0) || off+uint64(n) < off || (kind == dataAckFrame && !f.hooks.Piggyback) {
			return ErrProtocol
		}
		var ack [8]byte
		if kind == dataAckFrame {
			if _, e := io.ReadFull(l, ack[:]); e != nil {
				return e
			}
		}
		if _, e := io.ReadFull(l, buf[:n]); e != nil {
			return e
		}
		if kind == dataAckFrame {
			if e := f.acknowledged(binary.BigEndian.Uint64(ack[:]), false); e != nil {
				return e
			}
		}
		switch kind {
		case ackFrame, ackFinFrame:
			if e := f.acknowledged(off, kind == ackFinFrame); e != nil {
				return e
			}
		case dataFrame, dataAckFrame:
			f.mu.Lock()
			rx, fin := f.rx, f.rxFin
			f.mu.Unlock()
			if off > rx || (fin && off+uint64(n) > rx) {
				return ErrProtocol
			}
			if end := off + uint64(n); end > rx {
				p := buf[int(rx-off):n]
				if e := writeAll(f.local, p); e != nil {
					f.fail(e)
					return e
				}
				f.mu.Lock()
				f.rx = end
				f.rxLastAt = time.Now()
				f.notifyControl()
				f.lastProgress = time.Now()
				if f.hooks.Received != nil {
					f.hooks.Received(len(p))
				}
				f.notify()
				f.mu.Unlock()
			}
		case finFrame:
			f.mu.Lock()
			rx, fin := f.rx, f.rxFin
			f.mu.Unlock()
			if off != rx {
				return ErrProtocol
			}
			if !fin {
				w, ok := f.local.(interface{ CloseWrite() error })
				if !ok {
					f.fail(ErrProtocol)
					return ErrProtocol
				}
				if e := w.CloseWrite(); e != nil {
					f.fail(e)
					return e
				}
				f.mu.Lock()
				f.rxFin = true
				f.notifyControl()
				f.lastProgress = time.Now()
				f.notify()
				f.mu.Unlock()
			}
		case doneFrame:
			f.mu.Lock()
			if !f.hooks.AutoComplete || off != f.rx || !f.rxFin || !f.txFinAck {
				f.mu.Unlock()
				return ErrProtocol
			}
			f.peerDone = true
			f.notify()
			f.mu.Unlock()
		default:
			return ErrProtocol
		}
	}
}
func (f *Flow) ackReported(rx uint64, fin bool) {
	f.mu.Lock()
	f.reportedAck = rx
	f.reportedFin = fin
	if f.rx == rx && f.rxFin == fin {
		f.pendingSince = time.Time{}
	} else {
		f.pendingSince = time.Now()
	}
	f.mu.Unlock()
}

// Full blocks from backlogged downloads remain BULK. A bounded tail may
// use the existing independent short credit, without increasing its size.
func interactiveFrame(n int, pending uint64, offset uint64) bool {
	return n > 0 && (n <= 1024 || (offset < Block && uint64(n) <= Block-offset && pending <= Block))
}
func (f *Flow) send(ctx context.Context, l io.ReadWriteCloser, first bool) error {
	batch := 1
	if f.hooks.AutoComplete {
		batch = max(1, f.hooks.BulkBatch)
	}
	extra := 0
	if f.hooks.Piggyback {
		extra = 8
	}
	buf := make([]byte, batch*(Block+11)+extra)
	wireLimit := len(buf)
	if f.hooks.BulkWireLimit > 0 {
		wireLimit = min(wireLimit, f.hooks.BulkWireLimit)
	}
	var next, lastAck uint64
	ackSent, lastFin, finSent, doneSent := f.hooks.AutoComplete && first, false, false, false
	preferData, forceACK := false, false
	for {
		f.mu.Lock()
		if f.closing {
			f.mu.Unlock()
			return context.Canceled
		}
		rx, rxFin := f.rx, f.rxFin
		pending := lastAck != rx || lastFin != rxFin
		ackBatch, ackDelay := f.hooks.ackPolicy()
		var due time.Time
		if pending && !f.pendingSince.IsZero() && ackDelay > 0 {
			due = f.pendingSince.Add(ackDelay)
		}
		urgent := !ackSent || lastFin != rxFin
		wantAck := urgent || (pending && (ackBatch <= 0 || rx-lastAck >= uint64(ackBatch) || due.IsZero() || !time.Now().Before(due)))
		if next < f.txAck {
			next = f.txAck
		}
		// A nonterminal cumulative ACK may share an outgoing DATA write. If
		// pacing cannot grant a bounded turn, fall back to the standalone ACK.
		piggy := f.hooks.Piggyback && pending && !urgent && !rxFin && next < f.txRead && !forceACK
		if wantAck && (!preferData || urgent) && !piggy {
			f.mu.Unlock()
			kind := ackFrame
			if rxFin {
				kind = ackFinFrame
			}
			if e := writeFrame(l, kind, rx, nil); e != nil {
				return e
			}
			lastAck, lastFin, ackSent = rx, rxFin, true
			preferData = true
			f.ackReported(rx, rxFin)
			forceACK = false
			continue
		}
		if f.hooks.AutoComplete && f.txFinAck && f.rxFin {
			if !doneSent {
				off := f.txRead
				f.mu.Unlock()
				if e := writeFrame(l, doneFrame, off, nil); e != nil {
					return e
				}
				doneSent = true
				continue
			}
			if f.peerDone {
				f.mu.Unlock()
				return ErrComplete
			}
		}
		if next < f.txAck {
			next = f.txAck
		}
		n, wire, frames := 0, 0, 0
		for _, seg := range f.queue {
			off := next + uint64(n)
			if off < seg.off || off >= seg.off+uint64(len(seg.data)) {
				continue
			}
			part := seg.data[int(off-seg.off):]
			if frames > 0 && len(part) <= 1024 {
				break
			}
			if frames >= batch {
				break
			}
			extension := 0
			kind := dataFrame
			if frames == 0 && piggy {
				extension = 8
				kind = dataAckFrame
			}
			room := wireLimit - wire - 11 - extension
			if room <= 0 {
				break
			}
			partial := len(part) > room
			if partial {
				part = part[:room]
			}
			buf[wire] = kind
			binary.BigEndian.PutUint64(buf[wire+1:wire+9], off)
			binary.BigEndian.PutUint16(buf[wire+9:wire+11], uint16(len(part)))
			if extension > 0 {
				binary.BigEndian.PutUint64(buf[wire+11:wire+19], rx)
			}
			copy(buf[wire+11+extension:], part)
			wire += 11 + extension + len(part)
			n += len(part)
			frames++
			if len(part) <= 1024 || partial {
				break
			}
		}
		if n > 0 {
			control := f.control
			credit := f.credit
			nativeShort := n <= 1024 || (f.hooks.InteractiveTail && interactiveFrame(n, f.txRead-next, next) && (credit == nil || credit.shortLimit >= n))
			f.mu.Unlock()
			// A lane that cannot admit another frame must not consume the shared
			// pacing turn. Reserve bounded per-lane credit first, then pace.
			// Until a span is committed, every interrupt refunds that reservation.
			ackDue := due
			if piggy && wantAck {
				ackDue = time.Now().Add(10 * time.Millisecond)
			}
			if preferData && wantAck && !piggy {
				ackDue = due.Add(ackDelay)
				control = nil
			}
			interrupted := func() {
				if piggy && wantAck {
					forceACK = true
				}
				preferData = false
			}
			short := nativeShort
			if credit != nil {
				ok, e := credit.Acquire(ctx, n, short, control, ackDue)
				if e != nil {
					return e
				}
				if !ok {
					interrupted()
					continue
				}
			}
			refund := func() bool {
				return credit == nil || credit.release(n, short)
			}
			if f.hooks.PaceControl != nil || f.hooks.PaceClassControl != nil {
				var ok bool
				var e error
				if f.hooks.PaceClassControl != nil {
					ok, e = f.hooks.PaceClassControl(ctx, n, short, control, ackDue)
				} else {
					ok, e = f.hooks.PaceControl(ctx, n, control, ackDue)
				}
				if e != nil || !ok {
					if !refund() {
						return ErrProtocol
					}
					if e != nil {
						return e
					}
					interrupted()
					continue
				}
			} else if f.hooks.Pace != nil {
				if e := f.hooks.Pace(ctx, n); e != nil {
					if !refund() {
						return ErrProtocol
					}
					return e
				}
			}
			// ACK may have arrived during pace/credit wait, including a late
			// cumulative ACK from an earlier carrier. Do not charge a stale buffer.
			f.mu.Lock()
			if f.closing || f.txAck > next {
				closed := f.closing
				f.mu.Unlock()
				if credit != nil && !credit.release(n, short) {
					return ErrProtocol
				}
				if closed {
					return context.Canceled
				}
				continue
			}
			f.chargeSpan(next, n, short)
			if offered := next + uint64(n); offered > f.txOffered {
				f.txOffered = offered
			}
			f.mu.Unlock()

			if f.hooks.AutoComplete {
				if w, ok := l.(interface{ WriteInteractive([]byte) (int, error) }); ok && short && n > 1024 {
					written, e := w.WriteInteractive(buf[:wire])
					if e != nil {
						return e
					}
					if written != wire {
						return io.ErrShortWrite
					}
				} else if e := writeAll(l, buf[:wire]); e != nil {
					return e
				}
			} else if e := writeFrame(l, dataFrame, next, buf[11:11+n]); e != nil {
				return e
			}
			if piggy {
				lastAck, lastFin, ackSent = rx, false, true
				f.ackReported(rx, false)
				forceACK = false
			}
			next += uint64(n)
			preferData = false
			continue
		}
		if wantAck {
			preferData = false
			f.mu.Unlock()
			continue
		}
		if f.txFin && !f.txFinAck && !finSent && next == f.txRead {
			f.txFinOffered = true
			f.mu.Unlock()
			if e := writeFrame(l, finFrame, next, nil); e != nil {
				return e
			}
			finSent = true
			continue
		}
		c := f.changed
		f.mu.Unlock()
		if pending && !due.IsZero() {
			timer := time.NewTimer(time.Until(due))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-c:
				timer.Stop()
			case <-timer.C:
			}
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c:
		}
	}
}

// RunLane requires the same authenticated binding on every attachment. An
// incomplete lane frame cannot be delivered. Every local socket is retained,
// never re-created. Caller must cancel on carrier health failure.
func (f *Flow) RunLane(carrierCtx context.Context, id Binding, l io.ReadWriteCloser) error {
	f.mu.Lock()
	if id != f.id {
		f.mu.Unlock()
		l.Close()
		return ErrBinding
	}
	if f.closing {
		e := f.reason
		f.mu.Unlock()
		l.Close()
		return e
	}
	if f.running {
		f.mu.Unlock()
		l.Close()
		return ErrBusy
	}
	if !f.deadline.IsZero() && !time.Now().Before(f.deadline) {
		f.mu.Unlock()
		l.Close()
		f.fail(ErrGrace)
		return ErrGrace
	}
	var carrierDone <-chan struct{}
	if provider, ok := l.(interface{ ResumeCarrierDone() <-chan struct{} }); ok {
		carrierDone = provider.ResumeCarrierDone()
	}
	f.running = true
	f.attachments++
	first := f.attachments == 1
	f.lane = l
	if provider, ok := l.(interface{ ResumeLaneCredit() *LaneCredit }); ok {
		f.credit = provider.ResumeLaneCredit()
	}
	f.deadline = time.Time{}
	f.notify()
	f.mu.Unlock()
	ctx, cancel := context.WithCancel(carrierCtx)
	errs := make(chan error, 2)
	go func() { errs <- f.send(ctx, l, first) }()
	go func() { errs <- f.receive(l) }()
	var err error
	remaining := 2
	select {
	case err = <-errs:
		remaining--
	case <-ctx.Done():
		err = ctx.Err()
	case <-carrierDone:
		err = io.ErrClosedPipe
	case <-f.ctx.Done():
		err = f.ctx.Err()
	}
	if errors.Is(err, ErrProtocol) || errors.Is(err, ErrComplete) {
		f.fail(err)
	}
	f.mu.Lock()
	f.deadline = time.Now().Add(f.grace)
	f.notify()
	f.mu.Unlock()
	cancel()
	l.Close()
	for i := 0; i < remaining; i++ {
		if e := <-errs; errors.Is(e, ErrProtocol) || errors.Is(e, ErrComplete) {
			f.fail(e)
		}
	}
	// The old carrier can lose the final DONE after both endpoints have
	// already delivered and acknowledged the complete TCP half-closes.
	// In that precise state there is no application data left to recover.
	// Waiting for a reattach/grace would retain thousands of finished slots.
	// Check after both workers retire so their final ACK/FIN state is stable.
	f.mu.Lock()
	terminal := !f.closing && f.hooks.AutoComplete && f.txFinAck && f.rxFin && f.reportedFin
	f.mu.Unlock()
	if terminal {
		f.fail(ErrComplete)
	}
	f.mu.Lock()
	ok := f.releaseAllCredit()
	f.running = false
	f.lane = nil
	f.notify()
	f.mu.Unlock()
	if !ok {
		f.fail(ErrProtocol)
		return ErrProtocol
	}
	if terminal {
		return ErrComplete
	}
	return err
}
