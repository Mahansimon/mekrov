package main

import (
	"fmt"
	"sync"
	"time"
)

// Six fixed five-second bins, with conservative upper bounds for successful
// latency samples. Only totals are retained, never stream identifiers or data.
const stageBins = 6
const stageBinWidth = 5 * time.Second

var stageBounds = [...]time.Duration{time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond, 350 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}

type stageBin struct {
	epoch  int64
	counts [len(stageBounds) + 1]uint64
	failed uint64
}

type stageHistogram struct {
	mu   sync.Mutex
	bins [stageBins]stageBin
}

type stageReading struct {
	OK         uint64   `json:"ok"`
	Failed     uint64   `json:"failed"`
	P95UpperMs *float64 `json:"p95_upper_ms,omitempty"`
}

func (h *stageHistogram) observe(now time.Time, elapsed time.Duration, ok bool) {
	epoch := now.UnixNano() / int64(stageBinWidth)
	i := int(uint64(epoch) % stageBins)
	h.mu.Lock()
	defer h.mu.Unlock()
	b := &h.bins[i]
	if b.epoch != epoch {
		*b = stageBin{epoch: epoch}
	}
	if !ok {
		b.failed++
		return
	}
	for i, bound := range stageBounds {
		if elapsed <= bound {
			b.counts[i]++
			return
		}
	}
	b.counts[len(stageBounds)]++
}

func (h *stageHistogram) read(now time.Time) *stageReading {
	epoch := now.UnixNano() / int64(stageBinWidth)
	var counts [len(stageBounds) + 1]uint64
	var r stageReading
	h.mu.Lock()
	for _, b := range h.bins {
		if b.epoch > epoch || b.epoch <= epoch-stageBins {
			continue
		}
		r.Failed += b.failed
		for i, n := range b.counts {
			counts[i] += n
			r.OK += n
		}
	}
	h.mu.Unlock()
	if r.OK+r.Failed == 0 {
		return nil
	}
	// ceil(0.95*N); avoid overflow on large counts.
	target := r.OK - r.OK/20
	var n uint64
	for i, v := range counts {
		n += v
		if target > 0 && n >= target {
			if i < len(stageBounds) {
				r.P95UpperMs = pointer(float64(stageBounds[i]) / float64(time.Millisecond))
			}
			break
		}
	}
	return &r
}

type nativeStageReadings struct {
	Open          *stageReading `json:"open_attempt,omitempty"`
	Confirm       *stageReading `json:"backend_confirmation,omitempty"`
	Dial          *stageReading `json:"local_backend_dial,omitempty"`
	FirstResponse *stageReading `json:"first_backend_byte,omitempty"`
}

// Passive response timing samples a native TCP backend's first byte only
// when the first client-data write has started. It includes local socket
// queueing/backend/upstream work, not the tunnel transfer time. Server-first
// or one-way flows are not recorded as failures.
type firstBackendByte struct {
	mu        sync.Mutex
	start     time.Time
	seen      bool
	histogram *stageHistogram
}

func (f *firstBackendByte) writeAt(now time.Time) {
	f.mu.Lock()
	if !f.seen && f.start.IsZero() {
		f.start = now
	}
	f.mu.Unlock()
}
func (f *firstBackendByte) readAt(now time.Time) {
	f.mu.Lock()
	if f.seen {
		f.mu.Unlock()
		return
	}
	f.seen = true
	start := f.start
	f.mu.Unlock()
	if !start.IsZero() && !now.Before(start) {
		f.histogram.observe(now, now.Sub(start), true)
	}
}
func (f *firstBackendByte) write() { f.writeAt(time.Now()) }
func (f *firstBackendByte) read()  { f.readAt(time.Now()) }

func nativeStageStart(l *link) time.Time {
	if l != nil && l.ep.Transport == "mekrov-tcp" {
		return time.Now()
	}
	return time.Time{}
}

func (h *stageHistogram) finish(start time.Time, ok bool) {
	if !start.IsZero() {
		now := time.Now()
		h.observe(now, now.Sub(start), ok)
	}
}

func stageDisplay(label string, r *stageReading) string {
	if r == nil {
		return ""
	}
	p := "—"
	if r.P95UpperMs != nil {
		p = fmt.Sprintf("≤%.0f ms", *r.P95UpperMs)
	} else if r.OK > 0 {
		p = ">16000 ms"
	}
	return fmt.Sprintf("  %s P95 %s · ok %d · failed %d", label, p, r.OK, r.Failed)
}

// Compare complete samples from the same sockets only. A replacement, counter
// reset, missing observation, or long sampling gap invalidates the interval.
type nativeTCPInterval struct {
	mu             sync.Mutex
	prev           [tcpLaneCount]nativeTCPSocketReading
	at, measuredAt time.Time
	recent         *float64
	seconds        float64
}
type nativeTCPSocketReading struct {
	l             *link
	sent, retrans uint64
}

func (r *nativeTCPInterval) observe(now time.Time, next [tcpLaneCount]nativeTCPSocketReading, known bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	elapsed := now.Sub(r.at)
	valid := known && elapsed >= time.Second && elapsed <= 15*time.Second
	var sent, retrans uint64
	for i, v := range next {
		p := r.prev[i]
		if p.l != v.l || v.sent < p.sent || v.retrans < p.retrans {
			valid = false
			continue
		}
		if v.l != nil {
			ds, dr := v.sent-p.sent, v.retrans-p.retrans
			if ds > ^uint64(0)-sent || dr > ^uint64(0)-retrans {
				valid = false
				continue
			}
			sent += ds
			retrans += dr
		}
	}
	r.recent = nil
	if valid && sent > 0 {
		r.recent = pointer(float64(retrans) * 100 / float64(sent))
		r.seconds = elapsed.Seconds()
		r.measuredAt = now
	}
	r.at, r.prev = now, next
	if !known {
		r.at = time.Time{}
	}
}

func (r *nativeTCPInterval) read(now time.Time) (*float64, float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.recent == nil || now.Before(r.measuredAt) || now.Sub(r.measuredAt) > 10*time.Second {
		return nil, 0
	}
	return r.recent, r.seconds
}

func (e *Engine) nativeTCPMetricsLoop() {
	tick := time.NewTicker(stageBinWidth)
	defer tick.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-tick.C:
			e.mu.Lock()
			lanes := e.tcpLanes
			if l := e.links["mekrov-tcp"]; l != nil && !l.lane.Multi {
				lanes = [tcpLaneCount]*link{l}
			}
			e.mu.Unlock()
			var sample [tcpLaneCount]nativeTCPSocketReading
			known, count := true, 0
			for i, l := range lanes {
				if l == nil {
					continue
				}
				l.mu.Lock()
				online := l.online
				l.mu.Unlock()
				if !online {
					continue
				}
				count++
				if p, ok := carrierTCPSample(l.s); ok {
					sample[i] = nativeTCPSocketReading{l: l, sent: p.sent, retrans: p.retrans}
				} else {
					known = false
				}
			}
			e.nativeRetrans.observe(time.Now(), sample, known && count > 0)
		}
	}
}
