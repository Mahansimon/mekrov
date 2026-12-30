package main

import (
	"context"
	"sync/atomic"
	"time"
)

// fairPacer shapes the aggregate payload rate in one direction. Every
// backlogged stream submits at most one bounded chunk at a time; the turn
// channel queues blocked writers, and is released BEFORE any potentially
// slow socket write. No queue of payload copies and no per-user identity.
type fairPacer struct {
	turn           chan struct{}
	bulkTurn       chan struct{}
	shortTurn      chan struct{}
	waiters        atomic.Int64
	measuredKbps   atomic.Int64
	receivedKbps   atomic.Int64
	fastAckPath    atomic.Bool
	pathClear      atomic.Bool
	probeMs        atomic.Int64
	trialBase      atomic.Int64
	next           time.Time // accessed only while holding turn
	bytesPerSecond atomic.Int64
}

func newFairPacer(mbps int) *fairPacer {
	if mbps <= 0 {
		return nil
	}
	p := newAutoFairPacer()
	p.setMbps(mbps)
	return p
}

func newAutoFairPacer() *fairPacer {
	return &fairPacer{turn: make(chan struct{}, 1), bulkTurn: make(chan struct{}, 1), shortTurn: make(chan struct{}, 1)}
}
func (p *fairPacer) setMbps(mbps int)         { p.bytesPerSecond.Store(int64(mbps) * 1000000 / 8) }
func (p *fairPacer) mbps() int                { b := p.bytesPerSecond.Load(); return int((b*8 + 999999) / 1000000) }
func (p *fairPacer) setRateMbps(mbps float64) { p.bytesPerSecond.Store(int64(mbps * 1000000 / 8)) }
func (p *fairPacer) exactMbps() float64       { return float64(p.bytesPerSecond.Load()*8) / 1000000 }

const fairChunk = muxFramePayload

func (p *fairPacer) wait(ctx context.Context, n int) error {
	_, err := p.waitInterruptible(ctx, n, nil, time.Time{})
	return err
}
func (p *fairPacer) waitInterruptible(ctx context.Context, n int, interrupt <-chan struct{}, deadline time.Time) (bool, error) {
	return p.waitInterruptibleClass(ctx, n, interrupt, deadline, 1024)
}
func (p *fairPacer) waitResumeInterruptible(ctx context.Context, n int, short bool, interrupt <-chan struct{}, deadline time.Time) (bool, error) {
	limit := 0
	if short {
		limit = 4096
	}
	return p.waitInterruptibleClass(ctx, n, interrupt, deadline, limit)
}
func (p *fairPacer) waitInterruptibleClass(ctx context.Context, n int, interrupt <-chan struct{}, deadline time.Time, smallMax int) (bool, error) {
	var deadlineC <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		deadlineC = t.C
	}
	if p == nil || n <= 0 || p.bytesPerSecond.Load() == 0 {
		return ctx.Err() == nil, ctx.Err()
	}
	// A single candidate per class competes for the SAME rate clock. A short
	// request never queues behind hundreds of waiting bulk writers, and a
	// flood of short requests cannot bypass a waiting bulk candidate. The
	// per-stream copy worker still serializes its own chunks.
	class := p.bulkTurn
	if n <= smallMax {
		class = p.shortTurn
	}
	p.waiters.Add(1)
	defer p.waiters.Add(-1)
	select {
	case class <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	case <-interrupt:
		return false, nil
	case <-deadlineC:
		return false, nil
	}
	defer func() { <-class }()
	// Get a turn without holding application writes or reads behind a blocked socket.
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	case <-interrupt:
		return false, nil
	case <-deadlineC:
		return false, nil
	}
	defer func() { <-p.turn }()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	rate := p.bytesPerSecond.Load()
	if rate <= 0 {
		p.next = time.Time{}
		return true, nil
	}
	now := time.Now()
	// Bound idle-time burst to four chunks. This also lets high-rate pacing
	// absorb scheduler timer overshoot without unlimited catch-up bursts.
	burst := time.Duration(int64(time.Second) * 4 * fairChunk / rate)
	earliest := now.Add(-burst)
	if p.next.Before(earliest) {
		p.next = earliest
	}
	duration := time.Duration(int64(time.Second) * int64(n) / rate)
	target := p.next.Add(duration)
	if delay := time.Until(target); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return false, ctx.Err()
		case <-interrupt:
			return false, nil
		case <-deadlineC:
			return false, nil
		}
	}
	p.next = target
	return true, nil
}
