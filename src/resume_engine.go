package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	rp "mekrov.local/engine/internal/resumeprototype"
)

const (
	opResumeCapability byte = 0xf0
	opResumeAttach     byte = 0xf1
	opResumeOpen       byte = 0xf2
	opResumeSelective  byte = 0xf3
	resumeVersion      byte = 3
	resumeGrace             = 12 * time.Second
	resumeWindow            = 512 * 1024
)

type resumeLaneCredit = rp.LaneCredit

// Credit is application-ACKed flight, not socket/TCP write acceptance.
func resumeCreditLimit(rate float64) int {
	if rate <= 0 {
		return 512 * 1024
	}
	return min(1024*1024, max(128*1024, int(rate*12500)))
}

// More frequent cumulative ACKs release the existing bounded flight credit
// faster on a proven active high-rate receiving path, instead of enlarging
// the amount of outstanding data. Revert to the established low-rate policy
// as soon as delivery or probe conditions deteriorate.
func nativeResumeAckPolicy(receivedKbps, probeMS int64, healthy bool) (int, time.Duration) {
	if healthy && receivedKbps >= 45000 && probeMS > 0 && probeMS <= 150 {
		return 64 * 1024, 80 * time.Millisecond
	}
	return 128 * 1024, 200 * time.Millisecond
}
func (e *Engine) resumeAckPolicy() (int, time.Duration) {
	if e.autoSend == nil {
		return nativeResumeAckPolicy(0, 0, false)
	}
	return nativeResumeAckPolicy(e.autoSend.receivedKbps.Load(), e.autoSend.probeMs.Load(), e.autoSend.fastAckPath.Load())
}
func resumeRegistryLimit(c Config) int {
	if capacityMode(c) == "auto" {
		return 4096
	}
	return min(c.MaxStreams, 4096)
}

func (e *Engine) currentResumeCreditLimit() int {
	rate := float64(e.c.FairRateMbps)
	if e.autoSend != nil {
		rate = e.autoSend.exactMbps()
	}
	return resumeCreditLimit(rate)
}

// Rate changes shrink only future admission; committed frames are never
// discarded or revoked. Called from the native latency controller.
func (e *Engine) refreshResumeCredits() {
	if e.resume == nil {
		return
	}
	limit := e.currentResumeCreditLimit()
	e.mu.Lock()
	e.resume.mu.Lock()
	for _, l := range e.tcpLanes {
		if l != nil && l.resumeCredit != nil {
			l.resumeCredit.SetBulkLimit(limit)
		}
	}
	e.resume.mu.Unlock()
	e.mu.Unlock()
}

// A flow blocked on application flight credit still represents send-clock
// demand. Report only negotiated native lanes; classic pacing is unchanged.
func (e *Engine) resumeCreditWaiting(current [tcpLaneCount]*link) bool {
	if e.resume == nil {
		return false
	}
	e.resume.mu.Lock()
	defer e.resume.mu.Unlock()
	for _, l := range current {
		if l != nil && l.resumeCredit != nil && l.resumeCredit.Stats().Waiters > 0 {
			return true
		}
	}
	return false
}

type resumeEngine struct {
	limit          int
	changed        chan struct{}
	mu             sync.Mutex
	epoch          [16]byte
	state          *resumeState
	budget         *rp.Budget
	recover        chan struct{}
	selectiveMoves atomic.Uint64
	setup          chan struct{}
	closed         bool
}
type resumeState struct {
	group     [16]byte
	scope     [32]byte
	reg       *rp.Registry
	seq       atomic.Uint64
	selective atomic.Bool
}

// Live-only runtime counters, not a persisted analytics sample.
type resumeReadings struct {
	LaneCreditWaiters           int64  `json:"lane_credit_waiters"`
	LaneBulkFlightBytes         int    `json:"lane_bulk_flight_bytes"`
	LaneBulkTargetBytes         int    `json:"lane_bulk_target_bytes"`
	LaneShortFlightBytes        int    `json:"lane_short_flight_bytes"`
	LaneShortReserveBytes       int    `json:"lane_short_reserve_bytes"`
	LaneCreditFaults            uint64 `json:"lane_credit_faults"`
	Policy                      string `json:"policy"`
	Supported                   bool   `json:"supported"`
	NegotiatedLanes             int    `json:"negotiated_lanes"`
	OnlineLanes                 int    `json:"online_lanes"`
	AcceptedRecoveryAttachments uint64 `json:"accepted_recovery_attachments"`
	SafeClassicFallbacks        uint64 `json:"safe_classic_fallbacks"`
	ReplayPayloadBytes          int    `json:"charged_payload_bytes"`
	ReplayPayloadLimit          int    `json:"payload_limit_bytes"`
}

// Status owns Engine.mu; lock resume.mu only, in the established order.
func (e *Engine) resumeReadingsLocked() *resumeReadings {
	if e.c.Mode != "tcp" || !hasRoute(e.c, "mekrov-tcp") {
		return nil
	}
	p := &resumeReadings{Policy: "auto", Supported: e.resume != nil, AcceptedRecoveryAttachments: e.resumeRecovered.Load(), SafeClassicFallbacks: e.resumeFallback.Load()}
	if e.c.ResumeTCP != nil {
		if *e.c.ResumeTCP {
			p.Policy = "enabled"
		} else {
			p.Policy = "disabled"
		}
	}
	if e.resume != nil {
		e.resume.mu.Lock()
		defer e.resume.mu.Unlock()
		p.ReplayPayloadBytes, _ = e.resume.budget.Stats()
		p.ReplayPayloadLimit = e.resume.limit
	}
	for _, l := range e.tcpLanes {
		if l == nil || !l.state().Online {
			continue
		}
		select {
		case <-l.s.Done():
			continue
		default:
		}
		p.OnlineLanes++
		if e.resume != nil && e.resume.state != nil && e.resume.state.group == l.lane.Group && l.resumeScope == e.resume.state.scope {
			p.NegotiatedLanes++
			if l.resumeCredit != nil {
				v := l.resumeCredit.Stats()
				p.LaneBulkFlightBytes += v.BulkUsed
				p.LaneBulkTargetBytes += v.BulkLimit
				p.LaneShortFlightBytes += v.ShortUsed
				p.LaneShortReserveBytes += v.ShortLimit
				p.LaneCreditFaults += v.Faults
				p.LaneCreditWaiters += v.Waiters
			}
		}
	}
	return p
}
func (e *Engine) initResume() {
	avail, total, ok := hostMemory()
	if !ok {
		return
	}
	avail, total = effectiveMemory(avail, total)
	// A per-engine bounded payload budget, not a host-global ceiling.
	// Do not negotiate if memory headroom is already scarce.
	if avail < 128*1024*1024 {
		return
	}
	limit := min(uint64(96*1024*1024), min(avail/16, total/24))
	if limit < 8*1024*1024 {
		return
	}
	r := &resumeEngine{limit: int(limit), changed: make(chan struct{}), budget: rp.NewBudget(int(limit)), recover: make(chan struct{}, 32), setup: make(chan struct{}, 128)}
	if _, err := rand.Read(r.epoch[:]); err != nil {
		return
	}
	e.resume = r
}
func (r *resumeEngine) close() {
	r.mu.Lock()
	r.closed = true
	close(r.changed)
	r.changed = make(chan struct{})
	s := r.state
	r.state = nil
	r.mu.Unlock()
	if s != nil {
		s.reg.Close()
	}
}
func (e *Engine) resumeReady() bool {
	if e.resume == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resume.mu.Lock()
	defer e.resume.mu.Unlock()
	state := e.resume.state
	if state == nil {
		return false
	}
	n := 0
	for _, l := range e.tcpLanes {
		if l != nil {
			if l.resumeScope != state.scope {
				return false
			}
			n++
		}
	}
	return n > 0
}
func (e *Engine) resumeForLink(l *link) *resumeState {
	if e.resume == nil || l == nil || !l.lane.Multi || l.ep.Transport != "mekrov-tcp" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resume.mu.Lock()
	defer e.resume.mu.Unlock()
	s := e.resume.state
	if e.resume.closed || s == nil || s.group != e.tcpGroup || e.tcpLanes[l.lane.Index] != l || l.resumeScope != s.scope {
		return nil
	}
	return s
}
func resumeScope(group, init, resp [16]byte) [32]byte {
	var v [48]byte
	copy(v[:16], group[:])
	copy(v[16:32], init[:])
	copy(v[32:], resp[:])
	return sha256.Sum256(v[:])
}
func (e *Engine) installResume(l *link, scope [32]byte) bool {
	r := e.resume
	if r == nil || !l.lane.Multi || l.ep.Transport != "mekrov-tcp" {
		return false
	}
	e.mu.Lock()
	r.mu.Lock()
	if r.closed || e.ctx.Err() != nil || e.tcpGroup != l.lane.Group || e.tcpLanes[l.lane.Index] != l {
		r.mu.Unlock()
		e.mu.Unlock()
		return false
	}
	old := r.state
	if old != nil && old.group == l.lane.Group && old.scope == scope {
		if l.resumeCredit == nil || l.resumeScope != scope {
			l.resumeCredit = rp.NewLaneCredit(e.currentResumeCreditLimit(), 16*1024)
		}
		l.resumeScope = scope
		close(r.changed)
		r.changed = make(chan struct{})
		r.mu.Unlock()
		e.mu.Unlock()
		return true
	}
	// New incarnation only on the primary authenticated lane.
	if old != nil && old.scope != scope && l.lane.Index != 0 {
		r.mu.Unlock()
		e.mu.Unlock()
		return false
	}
	pacer, tx, rx := e.fairUp, &e.up, &e.down
	if !e.listenerSide() {
		pacer, tx, rx = e.fairDown, &e.down, &e.up
	}
	if e.autoSend != nil {
		pacer = e.autoSend
	}
	hooks := rp.Hooks{PaceClassControl: pacer.waitResumeInterruptible, InteractiveTail: true, AdaptiveReplayWindow: true, AckBatch: 128 * 1024, AckDelay: 200 * time.Millisecond, AckPolicy: e.resumeAckPolicy, BulkBatch: 4, BulkWireLimit: muxFramePayload, Piggyback: true, Acked: func(n int) { tx.Add(uint64(n)) }, Received: func(n int) { rx.Add(uint64(n)) }, AutoComplete: true, HalfIdle: tcpHalfCloseIdle}
	state := &resumeState{group: l.lane.Group, scope: scope, reg: rp.NewRegistryWithHooks(scope, resumeRegistryLimit(e.c), r.budget, resumeWindow, resumeGrace, hooks)}
	r.state = state
	l.resumeCredit = rp.NewLaneCredit(e.currentResumeCreditLimit(), 16*1024)
	l.resumeScope = scope
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
	e.mu.Unlock()
	if old != nil {
		e.startTask(old.reg.Close)
	}
	return true
}
func (e *Engine) resumeProbe(ctx context.Context, l *link) {
	// Probe only disposable streams. A legacy peer rejects the unknown opcode;
	// ordinary data connections remain unchanged.
	for attempt := 0; attempt < 3 && ctx.Err() == nil; attempt++ {
		pc, cancel := context.WithTimeout(ctx, 2*time.Second)
		st, err := l.s.Open(pc)
		if err == nil {
			st.SetDeadline(time.Now().Add(2 * time.Second))
			var req [18]byte
			req[0], req[1] = opResumeCapability, resumeVersion
			copy(req[2:], e.resume.epoch[:])
			var answer [17]byte
			err = writeAll(st, req[:])
			if err == nil {
				_, err = io.ReadFull(st, answer[:])
			}
			st.Close()
			if err == nil && answer[0] == resumeVersion {
				var remote [16]byte
				copy(remote[:], answer[1:])
				if remote != ([16]byte{}) && e.installResume(l, resumeScope(l.lane.Group, e.resume.epoch, remote)) {
					cancel()
					if l.lane.Index == 0 {
						e.probeSelective(ctx, l)
					}
					return
				}
			} else if (err == nil && answer[0] != 0x7f) || errors.Is(err, io.EOF) {
				cancel()
				return
			}
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(attempt+1) * 200 * time.Millisecond):
		}
	}
}
func (e *Engine) resumeDispatch(s Stream, l *link, op byte, releaseHeader func()) {
	defer releaseHeader()
	if l == nil || !l.lane.Multi || l.ep.Transport != "mekrov-tcp" || e.listenerSide() {
		return
	}
	if op == opResumeCapability {
		var h [17]byte
		if _, err := io.ReadFull(s, h[:]); err != nil || h[0] != resumeVersion {
			return
		}
		// Keep capability reply within the bounded authenticated header pool.
		var remote [16]byte
		copy(remote[:], h[1:])
		if remote == ([16]byte{}) {
			return
		}
		if !e.installResume(l, resumeScope(l.lane.Group, remote, e.resume.epoch)) {
			var wait [17]byte
			wait[0] = 0x7f
			_ = writeAll(s, wait[:])
			return
		}
		var reply [17]byte
		reply[0] = resumeVersion
		copy(reply[1:], e.resume.epoch[:])
		_ = writeAll(s, reply[:])
		return
	}
	state := e.resumeForLink(l)
	if state == nil {
		return
	}
	if op == opResumeSelective {
		var req [1]byte
		if _, err := io.ReadFull(s, req[:]); err != nil || req[0] != 1 {
			return
		}
		state.reg.EnableSelectiveReplace()
		state.selective.Store(true)
		_ = writeAll(s, []byte{1})
		return
	}
	var h [32]byte
	if _, err := io.ReadFull(s, h[:]); err != nil {
		return
	}
	id := rp.Binding{Scope: state.scope}
	copy(id.Stream[:], h[16:])
	seq, gen := binary.BigEndian.Uint64(h[:8]), binary.BigEndian.Uint64(h[8:16])
	select {
	case e.resume.setup <- struct{}{}:
		releaseHeader()
	default:
		if op == opResumeOpen && gen == 1 {
			e.resumeClassicFallback(s, l, releaseHeader)
		} else {
			_ = writeAll(s, []byte{2})
		}
		return
	}
	pending := true
	release := func() {
		if pending {
			<-e.resume.setup
			pending = false
		}
	}
	defer release()
	if op == opResumeOpen {
		if gen != 1 {
			_ = writeAll(s, []byte{0})
			return
		}
		// Reserve logical resources and gate before committing a backend dial.
		token, err := state.reg.ReserveOpen(id, seq)
		if err != nil {
			if errors.Is(err, rp.ErrCapacity) {
				// Reacquire a finite header slot before advertising classic fallback.
				// If pool is full, reject while still holding bounded setup admission.
				select {
				case e.headerSem <- struct{}{}:
					headPending := true
					done := func() {
						if headPending {
							<-e.headerSem
							headPending = false
						}
					}
					defer done()
					release()
					e.resumeClassicFallback(s, l, done)
				default:
					_ = writeAll(s, []byte{2})
				}
			} else {
				_ = writeAll(s, []byte{0})
			}
			return
		}
		defer token.Release()
		if !e.acquireDataUnderPressure(e.ctx) {
			e.rejectCapacity("peer data capacity reached")
			_ = writeAll(s, []byte{2})
			return
		}
		gateOwned := true
		defer func() {
			if gateOwned {
				e.gate.Release()
			}
		}()
		// The OPEN request commits one backend dial after admission. The
		// receiving endpoint never emits fallback status after this point.
		f, err := token.Commit(func(ctx context.Context) (net.Conn, error) {
			start := nativeStageStart(l)
			c, x := dialManagedBackend(ctx, addrFor(e.c.TargetHost, e.c.TargetPort), true)
			e.nativeDial.finish(start, x == nil)
			if x != nil && e.ctx.Err() == nil {
				e.recordError("backend", "Local target TCP connection failed: "+x.Error())
			}
			if x == nil {
				c = &resumeBackendConn{Conn: c, first: &firstBackendByte{histogram: &e.nativeFirstResponse}}
			}
			return c, x
		})
		if err != nil {
			_ = writeAll(s, []byte{0})
			return
		}
		gateOwned = false
		e.connections.Add(1)
		e.total.Add(1)
		e.startTask(func() { <-f.Done(); e.gate.Release(); e.connections.Add(-1) })
	}
	// Every generation (including OPEN's first attachment) gets explicit ACK.
	lane := newResumeLane(e, l, s)
	_ = state.reg.AttachReady(e.ctx, id, seq, gen, lane, func(err error) error {
		release()
		code := byte(1)
		if err != nil {
			code = 0
			if errors.Is(err, rp.ErrBusy) {
				code = 2
			}
		}
		if x := writeAll(s, []byte{code}); x != nil {
			return x
		}
		if err == nil {
			if op == opResumeAttach && gen > 1 {
				e.resumeRecovered.Add(1)
			}
			s.SetDeadline(time.Time{})
		}
		return nil
	})
}

// Explicit preflight refusal is the only post-probe classic fallback. Both
// ends know no logical backend OPEN was attempted and no app bytes were read.
func (e *Engine) resumeClassicFallback(s Stream, l *link, releaseHeader func()) {
	defer releaseHeader()
	if writeAll(s, []byte{3}) != nil {
		return
	}
	var op [1]byte
	if _, err := io.ReadFull(s, op[:]); err != nil || op[0] != opTCP {
		return
	}
	releaseHeader()
	e.resumeFallback.Add(1)
	if !e.acquireDataUnderPressure(e.ctx) {
		e.rejectCapacity("peer data capacity reached")
		_ = writeAll(s, []byte{2})
		return
	}
	defer e.gate.Release()
	e.handleStream(s, opTCP, l)
}

// Records the first actual backend write/read solely on the retained local
// socket; duplicate replay frames are discarded before calling Write.
type resumeBackendConn struct {
	net.Conn
	first *firstBackendByte
}

func (c *resumeBackendConn) Write(p []byte) (int, error) {
	if len(p) > 0 {
		c.first.write()
	}
	return c.Conn.Write(p)
}
func (c *resumeBackendConn) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if n > 0 {
		c.first.read()
	}
	return n, e
}
func (c *resumeBackendConn) CloseWrite() error { return closeWriteTCP(c.Conn) }

// Abortive close wakes blocked mux reads/writes. No carrier reset.
type resumeLane struct {
	Stream
	credit *rp.LaneCredit
	e      *Engine
	l      *link
}

func newResumeLane(e *Engine, l *link, s Stream) *resumeLane {
	var credit *rp.LaneCredit
	if e.resume != nil && l != nil {
		e.resume.mu.Lock()
		credit = l.resumeCredit
		e.resume.mu.Unlock()
	}
	return &resumeLane{Stream: s, e: e, l: l, credit: credit}
}
func (s *resumeLane) ResumeLaneIndex() int {
	if s.l == nil {
		return -1
	}
	return int(s.l.lane.Index)
}
func (s *resumeLane) ResumeLaneCredit() *rp.LaneCredit { return s.credit }
func (s *resumeLane) ResumeCarrierDone() <-chan struct{} {
	if s.l == nil {
		return nil
	}
	return s.l.s.Done()
}
func (s *resumeLane) WriteInteractive(p []byte) (int, error) {
	if w, ok := s.Stream.(interface{ WriteInteractive([]byte) (int, error) }); ok {
		return w.WriteInteractive(p)
	}
	return s.Stream.Write(p)
}
func (s *resumeLane) Read(p []byte) (int, error) {
	n, e := s.Stream.Read(p)
	if n > 0 {
		s.l.lastInbound.Store(time.Since(s.e.started).Nanoseconds() + 1)
	}
	return n, e
}
func (s *resumeLane) Close() error {
	_ = s.SetDeadline(time.Now())
	if r, ok := s.Stream.(interface{ ResetContext(context.Context) error }); ok {
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		return r.ResetContext(ctx)
	}
	return s.Stream.Close()
}
func makeResumeHeader(op byte, id rp.Binding, seq, gen uint64) []byte {
	var h [33]byte
	h[0] = op
	binary.BigEndian.PutUint64(h[1:9], seq)
	binary.BigEndian.PutUint64(h[9:17], gen)
	copy(h[17:], id.Stream[:])
	return h[:]
}
func (e *Engine) resumeOutgoing(state *resumeState, c net.Conn, l *link, s Stream, confirmed func()) bool {
	token, err := state.reg.ReserveSlot()
	if err != nil {
		e.resumeFallback.Add(1)
		return false
	}
	defer token.Release()
	seq := state.seq.Add(1)
	id, err := rp.NewBinding(state.scope, seq)
	if err != nil {
		return false
	}
	if err = token.Claim(id, seq); err != nil {
		return false
	}
	s.SetDeadline(time.Now().Add(8 * time.Second))
	start := nativeStageStart(l)
	if err = writeAll(s, makeResumeHeader(opResumeOpen, id, seq, 1)); err != nil {
		e.nativeConfirm.finish(start, false)
		return true
	}
	var ack [1]byte
	_, err = io.ReadFull(s, ack[:])
	if err == nil && ack[0] == 3 {
		e.resumeFallback.Add(1)
		return false
	} // explicit refusal before any socket read/dial
	if err != nil || ack[0] != 1 {
		e.nativeConfirm.finish(start, false)
		if e.ctx.Err() == nil {
			if err != nil {
				e.recordError("forwarding", "Peer did not confirm backend connection: "+err.Error())
			} else if ack[0] == 2 {
				e.rejectCapacity("remote peer data limit reached")
			} else {
				e.recordError("forwarding", "Peer rejected backend connection; check target service and port at the other end")
			}
		}
		return true
	}
	// The only successful reply is emitted after the backend dial, while
	// local application bytes remain untouched. Commit local ownership now.
	e.nativeConfirm.finish(start, true)
	f, err := token.Commit(func(context.Context) (net.Conn, error) { return c, nil })
	if err != nil {
		return true
	} // ambiguous backend OPEN: never replay
	defer func() { f.Close(); <-f.Done() }()
	stop := context.AfterFunc(e.ctx, f.Close)
	defer stop()
	s.SetDeadline(time.Time{})
	confirmed()
	e.connections.Add(1)
	e.total.Add(1)
	defer e.connections.Add(-1)
	_ = state.reg.Attach(e.ctx, id, seq, 1, newResumeLane(e, l, s))
	gen := uint64(1)
	for f.Context().Err() == nil && e.ctx.Err() == nil {
		// Only retry attachments to the same authenticated process incarnation.
		if !e.resumeStillCurrent(state) {
			return true
		}
		attemptCtx, cancel := context.WithTimeout(f.Context(), 2*time.Second)
		next, selected, ok := e.resumeRecoverOpen(attemptCtx, state)
		if !ok {
			cancel()
			if !resumePause(f.Context(), 75*time.Millisecond+time.Duration(seq%13)*15*time.Millisecond) {
				return true
			}
			continue
		}
		gen++
		next.SetDeadline(time.Now().Add(2 * time.Second))
		err := writeAll(next, makeResumeHeader(opResumeAttach, id, seq, gen))
		var response [1]byte
		if err == nil {
			_, err = io.ReadFull(next, response[:])
		}
		cancel()
		<-e.resume.recover
		if err == nil && response[0] == 1 {
			next.SetDeadline(time.Time{})
			e.resumeRecovered.Add(1)
			_ = state.reg.Attach(e.ctx, id, seq, gen, newResumeLane(e, selected, next))
			continue
		}
		_ = newResumeLane(e, selected, next).Close()
		if err == nil && response[0] == 0 && f.Complete() {
			f.Finish()
			return true
		}
		if err == nil && response[0] == 0 {
			return true
		} // unknown peer flow never reopened
		if !resumePause(f.Context(), 75*time.Millisecond+time.Duration(seq%13)*15*time.Millisecond) {
			return true
		}
	}
	return true
}
func resumePause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
func (e *Engine) resumeStillCurrent(state *resumeState) bool {
	e.resume.mu.Lock()
	defer e.resume.mu.Unlock()
	return !e.resume.closed && e.resume.state == state
}
func (e *Engine) resumeRecoverOpen(ctx context.Context, state *resumeState) (Stream, *link, bool) {
	select {
	case e.resume.recover <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, false
	}
	e.mu.Lock()
	e.resume.mu.Lock()
	var best *link
	cost := int64(1 << 62)
	bestQuality := 3
	if e.resume.state == state && e.tcpGroup == state.group {
		for _, l := range e.tcpLanes {
			if l == nil || l.resumeScope != state.scope || !l.state().Online {
				continue
			}
			select {
			case <-l.s.Done():
				continue
			default:
			}
			n := l.openings.Load()
			if y, ok := l.s.(*yamSession); ok {
				n += int64(y.Session.NumStreams())
			}
			q := e.resumeRecoveryQuality(l, time.Now())
			if q < bestQuality || (q == bestQuality && n < cost) {
				best, cost, bestQuality = l, n, q
			}
		}
	}
	if best != nil {
		best.openings.Add(1)
	}
	changed := e.resume.changed
	e.resume.mu.Unlock()
	e.mu.Unlock()
	if best == nil {
		<-e.resume.recover
		select {
		case <-ctx.Done():
		case <-changed:
		}
		return nil, nil, false
	}
	start := nativeStageStart(best)
	s, err := best.s.Open(ctx)
	if err == nil {
		if w, ok := s.(interface{ WaitEstablished(context.Context) error }); ok {
			err = w.WaitEstablished(ctx)
		}
	}
	e.nativeOpen.finish(start, err == nil)
	best.openings.Add(-1)
	if err != nil {
		if s != nil {
			_ = newResumeLane(e, best, s).Close()
		}
		<-e.resume.recover
		return nil, nil, false
	}
	return s, best, true
}

// The current Resume recovery route used to select by load alone.
// Existing health observations must outrank stream count.
func (e *Engine) resumeRecoveryQuality(l *link, now time.Time) int {
	st := l.state()
	if st.Error != "" {
		return 2
	}
	elapsed := now.Sub(e.started)
	if started := l.probeStarted.Load(); started > 0 && elapsed-time.Duration(started-1) > max(350*time.Millisecond, time.Duration(st.RTT*2*float64(time.Millisecond))) {
		return 1
	}
	if at := l.kernelStallAt.Load(); at > 0 && elapsed-time.Duration(at-1) < 3*time.Second {
		return 1
	}
	if w := l.peerWindow.Load(); w > 0 && w < 16*1024 && l.queuedTCP.Load() > 16*1024 {
		return 1
	}
	if v, ok := freshProbeRTT(st); ok && v > max(800, st.RTT*1.6) {
		return 1
	}
	return 0
}

// Experiment only: only the OPEN initiator may proactively pause a flow.
// Two independent local signs of one stalled lane and a recently healthy
// alternative are required. No entire carrier can be closed here.
func (e *Engine) resumeSelectiveLoop() {
	tick := time.NewTicker(400 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case now := <-tick.C:
			e.mu.Lock()
			e.resume.mu.Lock()
			state := e.resume.state
			var suspect *link
			healthy := 0
			if state != nil && state.selective.Load() && !e.resume.closed && state.group == e.tcpGroup {
				for _, l := range e.tcpLanes {
					if l == nil || l.resumeScope != state.scope || !l.state().Online {
						continue
					}
					select {
					case <-l.s.Done():
						continue
					default:
					}
					st := l.state()
					elapsed := now.Sub(e.started)
					started, last := l.probeStarted.Load(), l.lastInbound.Load()
					age := elapsed - time.Duration(started-1)
					if started > 0 && age >= 1200*time.Millisecond && last > 0 && elapsed-time.Duration(last-1) >= 900*time.Millisecond {
						if suspect == nil {
							suspect = l
						}
						continue
					}
					if v, ok := freshProbeRTT(st); ok && v < 450 && e.resumeRecoveryQuality(l, now) == 0 {
						healthy++
					}
				}
			}
			e.resume.mu.Unlock()
			e.mu.Unlock()
			if suspect == nil || healthy < 2 || state == nil {
				continue
			}
			// One small batch per tick. The previously paused flow is never selected twice.
			n := state.reg.PauseActiveLane(int(suspect.lane.Index), now, 4)
			if n > 0 {
				e.resume.selectiveMoves.Add(uint64(n))
			}
		}
	}
}

// Keep Resume v3 unchanged for older binaries. The disposable feature
// probe is accepted only after normal authenticated Resume negotiation.
// An old peer closes this unknown operation; it never enables migration.
func (e *Engine) probeSelective(ctx context.Context, l *link) {
	state := e.resumeForLink(l)
	if state == nil || state.selective.Load() {
		return
	}
	pc, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	st, err := l.s.Open(pc)
	if err != nil {
		return
	}
	defer st.Close()
	st.SetDeadline(time.Now().Add(2 * time.Second))
	if err = writeAll(st, []byte{opResumeSelective, 1}); err != nil {
		return
	}
	var reply [1]byte
	if _, err = io.ReadFull(st, reply[:]); err == nil && reply[0] == 1 && e.resumeStillCurrent(state) {
		state.selective.Store(true)
	}
}
