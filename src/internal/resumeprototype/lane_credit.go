package resumeprototype

import (
	"container/list"
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// LaneCredit is local to one physical carrier incarnation and one send
// direction. Unlike kernel write completion, credit returns only when a
// logical destination acknowledges committed payload, or the attachment's
// workers have retired and its replay responsibility moves elsewhere.
type LaneCredit struct {
	waiters               atomic.Int64
	mu                    sync.Mutex
	bulkLimit, shortLimit int
	bulkUsed, shortUsed   int
	bulkPeak, shortPeak   int
	faults                uint64
	bulkQueue, shortQueue list.List
}
type LaneCreditStats struct {
	Waiters                                    int64
	BulkUsed, BulkLimit, ShortUsed, ShortLimit int
	BulkPeak, ShortPeak                        int
	Faults                                     uint64
}
type laneWaiter struct {
	n       int
	short   bool
	ready   chan struct{}
	elem    *list.Element // guarded by credit.mu; nil once granted/removed
	granted bool
}

// One sender per attached flow; registry is capped at 4096 logical flows,
// so this is additionally a hard queue bound per physical lane.
const maxLaneCreditWaiters = 4096

func NewLaneCredit(bulk, short int) *LaneCredit {
	if bulk < 1 {
		bulk = 1
	}
	if short < 1 {
		short = 1
	}
	return &LaneCredit{bulkLimit: bulk, shortLimit: short}
}
func (c *LaneCredit) queue(short bool) *list.List {
	if short {
		return &c.shortQueue
	}
	return &c.bulkQueue
}
func (c *LaneCredit) fits(n int, short bool) bool {
	if short {
		return n <= c.shortLimit-c.shortUsed
	}
	return n <= c.bulkLimit-c.bulkUsed
}
func (c *LaneCredit) charge(n int, short bool) {
	if short {
		c.shortUsed += n
		if c.shortUsed > c.shortPeak {
			c.shortPeak = c.shortUsed
		}
	} else {
		c.bulkUsed += n
		if c.bulkUsed > c.bulkPeak {
			c.bulkPeak = c.bulkUsed
		}
	}
}

// Only the head of each FIFO class may acquire released credit. This
// prevents a fast bulk writer from repeatedly overtaking slower flows.
func (c *LaneCredit) grant(short bool) {
	q := c.queue(short)
	for elem := q.Front(); elem != nil; elem = q.Front() {
		w := elem.Value.(*laneWaiter)
		if !c.fits(w.n, short) {
			return
		}
		q.Remove(elem)
		w.elem = nil
		w.granted = true
		c.charge(w.n, short)
		close(w.ready)
	}
}
func (c *LaneCredit) SetBulkLimit(n int) {
	if n < 1 {
		n = 1
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n != c.bulkLimit {
		c.bulkLimit = n
		c.grant(false)
	}
}
func (c *LaneCredit) Stats() LaneCreditStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return LaneCreditStats{Waiters: c.waiters.Load(), BulkUsed: c.bulkUsed, BulkLimit: c.bulkLimit, ShortUsed: c.shortUsed, ShortLimit: c.shortLimit, BulkPeak: c.bulkPeak, ShortPeak: c.shortPeak, Faults: c.faults}
}
func (c *LaneCredit) releaseLocked(n int, short bool) bool {
	if n < 0 || (short && n > c.shortUsed) || (!short && n > c.bulkUsed) {
		c.faults++
		return false
	}
	if short {
		c.shortUsed -= n
	} else {
		c.bulkUsed -= n
	}
	c.grant(short)
	return true
}

// Cancellation/interrupt racing with a grant returns that exact grant and
// advances FIFO. No worker can leave a node or credit behind.
func (c *LaneCredit) cancelWaiter(w *laneWaiter) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if w.elem != nil {
		c.queue(w.short).Remove(w.elem)
		w.elem = nil
		c.grant(w.short)
		return true
	}
	if w.granted {
		w.granted = false
		return c.releaseLocked(w.n, w.short)
	}
	return false
}

// Acquire is interruptible by inbound ACK/FIN state changes or an ACK
// deadline. The one full-duplex send worker must be able to emit control
// even while its outbound DATA budget is exhausted. Separate queues avoid
// bulk exhausting the short reserve or preventing small app writes.
func (c *LaneCredit) Acquire(ctx context.Context, n int, short bool, interrupt <-chan struct{}, deadline time.Time) (bool, error) {
	if n <= 0 {
		return false, ErrProtocol
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return false, nil
	}
	select {
	case <-interrupt:
		return false, nil
	default:
	}
	c.mu.Lock()
	q := c.queue(short)
	if q.Len() == 0 && c.fits(n, short) {
		c.charge(n, short)
		c.mu.Unlock()
		return true, nil
	}
	if c.bulkQueue.Len()+c.shortQueue.Len() >= maxLaneCreditWaiters {
		c.mu.Unlock()
		return false, ErrCapacity
	}
	w := &laneWaiter{n: n, short: short, ready: make(chan struct{})}
	w.elem = q.PushBack(w)
	c.waiters.Add(1)
	c.mu.Unlock()
	defer c.waiters.Add(-1)
	var deadlineC <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		deadlineC = timer.C
	}
	stop := false
	var err error
	select {
	case <-ctx.Done():
		stop = true
		err = ctx.Err()
	case <-interrupt:
		stop = true
	case <-deadlineC:
		stop = true
	case <-w.ready:
	}
	// If grant and interruption become ready together, prefer control/cancel.
	if !stop {
		if err = ctx.Err(); err != nil {
			stop = true
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			stop = true
		}
		select {
		case <-interrupt:
			stop = true
		default:
		}
	}
	if stop {
		if !c.cancelWaiter(w) {
			return false, ErrProtocol
		}
		return false, err
	}
	return true, nil
}
func (c *LaneCredit) release(n int, short bool) bool {
	if n == 0 {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.releaseLocked(n, short)
}

type creditSpan struct {
	start, end uint64
	short      bool
}

// All following helpers run under Flow.mu. Spans are only for the current
// attachment; cumulative ACKs from a previous lane may advance past them,
// but cannot release uncharged bytes.
func (f *Flow) chargeSpan(start uint64, n int, short bool) {
	if f.credit == nil || n <= 0 {
		return
	}
	end := start + uint64(n)
	if len(f.creditSpans) > 0 {
		last := &f.creditSpans[len(f.creditSpans)-1]
		if last.end == start && last.short == short {
			last.end = end
			return
		}
	}
	f.creditSpans = append(f.creditSpans, creditSpan{start, end, short})
}
func (f *Flow) releaseAckCredit(off uint64) bool {
	if f.credit == nil {
		return true
	}
	for len(f.creditSpans) > 0 {
		span := &f.creditSpans[0]
		if off <= span.start {
			return true
		}
		end := min(off, span.end)
		if !f.credit.release(int(end-span.start), span.short) {
			return false
		}
		span.start = end
		if span.start < span.end {
			return true
		}
		f.creditSpans[0] = creditSpan{}
		f.creditSpans = f.creditSpans[1:]
	}
	return true
}
func (f *Flow) releaseAllCredit() bool {
	if f.credit == nil {
		return true
	}
	ok := true
	for _, span := range f.creditSpans {
		if !f.credit.release(int(span.end-span.start), span.short) {
			ok = false
		}
	}
	f.creditSpans = nil
	f.credit = nil
	return ok
}
