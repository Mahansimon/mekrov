package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type RouteState struct {
	PeerWindowKiB *float64  `json:"peer_window_kib,omitempty"`
	TCPPathRTTMs  *float64  `json:"tcp_path_rtt_ms,omitempty"`
	TCPRetransPct *float64  `json:"tcp_retrans_bytes_pct,omitempty"`
	TCPNotSentKiB *float64  `json:"tcp_notsent_kib,omitempty"`
	Lanes         int       `json:"lanes,omitempty"`
	LaneTarget    int       `json:"lane_target,omitempty"`
	Transport     string    `json:"transport"`
	Address       string    `json:"address"`
	Online        bool      `json:"online"`
	RTT           float64   `json:"rtt_ms"`
	Jitter        float64   `json:"jitter_ms"`
	Loss          float64   `json:"probe_loss_pct"`
	Error         string    `json:"error,omitempty"`
	Sent          uint64    `json:"sent"`
	Failed        uint64    `json:"failed"`
	History       []float64 `json:"history_ms,omitempty"`
	PeerState     string    `json:"peer_state,omitempty"`
	LastFailure   string    `json:"last_failure,omitempty"`
	LastFailureAt string    `json:"last_failure_at,omitempty"`
}
type Stats struct {
	TCPMemoryMiB         *uint64      `json:"tcp_memory_mib,omitempty"`
	TCPPressureMiB       *uint64      `json:"tcp_pressure_mib,omitempty"`
	TCPBudgetGuard       bool         `json:"tcp_budget_guard,omitempty"`
	UDPMemoryMiB         *uint64      `json:"udp_memory_mib,omitempty"`
	UDPBudgetMiB         *uint64      `json:"udp_budget_mib,omitempty"`
	UDPBudgetGuard       bool         `json:"udp_budget_guard,omitempty"`
	UDPHostRXErrors      *uint64      `json:"udp_host_rx_errors,omitempty"`
	UDPHostTXErrors      *uint64      `json:"udp_host_tx_errors,omitempty"`
	UDPHostMemErrors     *uint64      `json:"udp_host_mem_errors,omitempty"`
	PendingOpens         int          `json:"pending_opens,omitempty"`
	PendingOpenLimit     int          `json:"pending_open_limit,omitempty"`
	Name                 string       `json:"name"`
	Role                 string       `json:"role"`
	Direction            string       `json:"direction"`
	Mode                 string       `json:"mode"`
	Profile              string       `json:"profile"`
	Active               string       `json:"active"`
	Routes               []RouteState `json:"routes"`
	Connections          int64        `json:"connections"`
	StreamLimit          int          `json:"stream_limit,omitempty"`
	StreamSlotsUsed      int          `json:"stream_slots_used,omitempty"`
	CapacityRejected     uint64       `json:"capacity_rejected,omitempty"`
	CapacityPolicy       string       `json:"capacity_policy,omitempty"`
	CapacityBudget       int          `json:"capacity_budget,omitempty"`
	CapacityReason       string       `json:"capacity_reason,omitempty"`
	CapacityMemoryMiB    uint64       `json:"capacity_memory_mib,omitempty"`
	CapacityFDUsed       uint64       `json:"capacity_fd_used,omitempty"`
	CapacityFDLimit      uint64       `json:"capacity_fd_limit,omitempty"`
	CapacityCPU          float64      `json:"capacity_cpu_pct,omitempty"`
	CapacityCPUKnown     bool         `json:"capacity_cpu_known,omitempty"`
	FairRateMbps         int          `json:"fair_rate_mbps,omitempty"`
	AutoPaceMbps         int          `json:"auto_pace_mbps,omitempty"`
	AutoPaceWaiters      int64        `json:"auto_pace_waiters,omitempty"`
	AutoPaceTrialBase    int          `json:"auto_pace_trial_base,omitempty"`
	AutoPacePathClear    bool         `json:"auto_pace_path_clear,omitempty"`
	AutoPaceMeasuredMbps float64      `json:"auto_pace_measured_mbps,omitempty"`
	RecoveryPreserved    uint64       `json:"recovery_preserved,omitempty"`
	OpenRetryRecovered   uint64       `json:"open_retry_recovered,omitempty"`
	Total                uint64       `json:"total_connections"`
	Upload               uint64       `json:"upload_bytes"`
	Download             uint64       `json:"download_bytes"`
	Drops                uint64       `json:"udp_drops"`
	Switches             uint64       `json:"switches"`
	LastError            string       `json:"last_error,omitempty"`
	Forced               string       `json:"forced,omitempty"`
	FailoverHistory      []string     `json:"failover_history,omitempty"`
	Uptime               int64        `json:"uptime_seconds"`
	PeerState            string       `json:"peer_state,omitempty"`
	LastFailure          string       `json:"last_failure,omitempty"`
	LastFailureAt        string       `json:"last_failure_at,omitempty"`
	LastConnectedAt      string       `json:"last_connected_at,omitempty"`
}
type link struct {
	lane         laneIdentity
	openings     atomic.Int64
	peerWindow   atomic.Uint32
	queuedTCP    atomic.Uint32
	ep           Endpoint
	s            Session
	mu           sync.Mutex
	rtt, jitter  float64
	recent       []bool
	history      []float64
	sent, failed uint64
	lastErr      string
	closeReason  string
	online       bool
	pings        map[uint64]chan time.Time
	seq          atomic.Uint64
	lastInbound  atomic.Int64 // monotonic elapsed nanoseconds since engine start
	probeStarted atomic.Int64 // same monotonic clock; zero when no probe is waiting
}

func (l *link) state() RouteState {
	l.mu.Lock()
	defer l.mu.Unlock()
	loss := 0.0
	if len(l.recent) > 0 {
		for _, failed := range l.recent {
			if failed {
				loss++
			}
		}
		loss = loss * 100 / float64(len(l.recent))
	}
	return RouteState{Transport: l.ep.Transport, Address: l.ep.Address, Online: l.online, RTT: l.rtt, Jitter: l.jitter, Loss: loss, Error: l.lastErr, Sent: l.sent, Failed: l.failed, History: append([]float64(nil), l.history...)}
}
func (l *link) score(profile string) float64 {
	select {
	case <-l.s.Done():
		return math.MaxFloat64
	default:
	}
	s := l.state()
	if !s.Online {
		return math.MaxFloat64
	}
	r := s.RTT
	if r == 0 {
		r = 500
	}
	v := r + s.Jitter*2 + s.Loss*20
	if l.ep.Transport == "kcp" {
		v += 3
	} // prefer lower overhead unless measured quality favors FEC
	if profile == "gaming" && l.s.Datagrams() {
		v *= 0.75
	}
	return v
}

type udpKey struct {
	l  *link
	id uint64
}
type udpFlow struct {
	l    *link
	id   uint64
	addr *net.UDPAddr
	last atomic.Int64
	st   Stream
	mu   sync.Mutex
}
type remoteFlow struct {
	c    *net.UDPConn
	last atomic.Int64
}
type Engine struct {
	c                                Config
	ctx                              context.Context
	cancel                           context.CancelFunc
	started                          time.Time
	mu                               sync.Mutex
	links                            map[string]*link
	tcpLanes                         [tcpLaneCount]*link
	tcpGroup                         [16]byte
	errors                           map[string]string
	peerEvents                       map[string]peerHistory
	lastFailure                      peerFailure
	lastConnected                    time.Time
	active                           string
	forced                           string
	history                          []string
	acceptors                        []Acceptor
	tcp                              net.Listener
	udp                              *net.UDPConn
	api                              net.Listener
	tun                              io.ReadWriteCloser
	tunWrite                         sync.Mutex
	tunProxy                         *localForwarder
	connections                      atomic.Int64
	total, up, down, drops, switches atomic.Uint64
	gate                             *adaptiveGate
	fairUp, fairDown                 *fairPacer
	autoSend                         *fairPacer
	recoveryPreserved                atomic.Uint64
	openRetryRecovered               atomic.Uint64
	authSem                          chan struct{}
	headerSem                        chan struct{}
	pendingOpen                      chan struct{}
	apiSem                           chan struct{}
	benchSem                         chan struct{}
	tunSem                           chan struct{}
	capacityRejected                 atomic.Uint64
	capacityLogAt                    atomic.Int64
	flowMu                           sync.Mutex
	flows                            map[string]*udpFlow
	lookup                           map[udpKey]*udpFlow
	remote                           map[udpKey]*remoteFlow
	flowID                           atomic.Uint64
	wg                               sync.WaitGroup
	closeOnce                        sync.Once
}

func NewEngine(c Config) (*Engine, error) {
	if e := c.Validate(); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(context.Background())
	engine := &Engine{c: c, ctx: ctx, cancel: cancel, started: time.Now(), links: map[string]*link{}, errors: map[string]string{}, peerEvents: map[string]peerHistory{}, gate: newAdaptiveGate(c), fairUp: newFairPacer(c.FairRateMbps), fairDown: newFairPacer(c.FairRateMbps), authSem: make(chan struct{}, 32), headerSem: make(chan struct{}, max(256, min(c.MaxStreams*2, 4096))), apiSem: make(chan struct{}, 16), benchSem: make(chan struct{}, 2), tunSem: make(chan struct{}, 16), flows: map[string]*udpFlow{}, lookup: map[udpKey]*udpFlow{}, remote: map[udpKey]*remoteFlow{}}
	if c.Mode == "tcp" && hasRoute(c, "mekrov-tcp") {
		engine.pendingOpen = make(chan struct{}, min(256, max(32, c.MaxStreams/2)))
	}
	if c.FairRateMbps == 0 && c.Mode == "tcp" && c.MaxStreams >= 128 {
		engine.autoSend = newAutoFairPacer()
	}
	return engine, nil
}
func (e *Engine) listenerSide() bool {
	return e.c.Mode != "tun" && (e.c.Role == "server" && e.c.Direction == "reverse" || e.c.Role == "client" && e.c.Direction == "direct")
}
func (e *Engine) startTask(f func()) { e.wg.Add(1); go func() { defer e.wg.Done(); f() }() }
func (e *Engine) Start() error {
	var sampler *resourceSampler
	// Fixed admission limits must remain fixed, but native adaptive pacing
	// still needs the resource telemetry before probing a higher rate.
	if capacityMode(e.c) == "auto" || (e.autoSend != nil && hasRoute(e.c, "mekrov-tcp")) {
		sampler = &resourceSampler{}
		e.gate.Update(sampler.Read())
	}
	if e.c.Mode == "tun" && e.tun == nil {
		d, err := openTunnelDevice(e.c)
		if err != nil {
			return err
		}
		e.tun = d
	}

	if e.c.Role == "server" {
		for _, ep := range e.c.Endpoints {
			a, err := listenTransport(e.c, ep)
			if err != nil {
				e.recordError(ep.Transport, err.Error())
				if len(e.c.Endpoints) == 1 {
					e.Close()
					return fmt.Errorf("%s listener: %w", ep.Transport, err)
				}
				// recordError above already records a redacted diagnostic.
				continue
			}
			e.acceptors = append(e.acceptors, a)
			x := ep
			e.startTask(func() { e.acceptLoop(x, a) })
		}
		if len(e.acceptors) == 0 {
			e.Close()
			return errors.New("all configured listeners failed")
		}
	} else {
		for _, ep := range e.c.Endpoints {
			x := ep
			e.startTask(func() { e.dialLoop(x) })
		}
	}
	if e.listenerSide() {
		bind := addrFor(publishedHost(e.c), e.c.ServicePort)
		if e.c.Mode == "tcp" {
			ln, err := net.Listen("tcp", bind)
			if err != nil {
				e.Close()
				return err
			}
			e.tcp = ln
			e.startTask(e.tcpLoop)
		} else {
			a, err := net.ResolveUDPAddr("udp", bind)
			if err != nil {
				e.Close()
				return err
			}
			u, err := net.ListenUDP("udp", a)
			if err != nil {
				e.Close()
				return err
			}
			e.udp = u
			e.startTask(e.udpLoop)
		}
	}
	if e.c.Mode == "tun" {
		if e.c.TUNForward != "" {
			p, err := startTUNForward(e)
			if err != nil {
				e.Close()
				return fmt.Errorf("TUN forwarding: %w", err)
			}
			e.tunProxy = p
		}
		e.startTask(e.tunLoop)
	}
	if sampler != nil {
		e.startTask(func() { e.capacityLoop(sampler) })
	}
	e.startTask(e.expireFlows)
	if e.autoSend != nil {
		e.startTask(e.latencyPacingLoop)
	}
	return nil
}
func (e *Engine) recordError(ep, msg string) {
	now := time.Now()
	msg = cleanPeerError(e.c, msg)
	e.mu.Lock()
	e.errors[ep] = msg
	h := e.peerEvents[ep]
	h.failure = peerFailure{message: msg, at: now}
	// Bound repeated connection-retry logs, but never suppress state changes.
	emit := h.loggedAt.IsZero() || now.Sub(h.loggedAt) >= 10*time.Second
	if emit {
		h.loggedAt = now
	}
	e.peerEvents[ep] = h
	e.lastFailure = peerFailure{message: ep + ": " + msg, at: now}
	e.mu.Unlock()
	if emit && e.ctx.Err() == nil {
		log.Printf("Peer route %s: %s", ep, msg)
	}
}
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		e.cancel()
		for _, a := range e.acceptors {
			a.Close()
		}
		if e.tcp != nil {
			e.tcp.Close()
		}
		if e.udp != nil {
			e.udp.Close()
		}
		if e.api != nil {
			e.api.Close()
		}
		if e.tunProxy != nil {
			e.tunProxy.Close()
		}
		if e.tun != nil {
			e.tun.Close()
		}
		e.mu.Lock()
		sessions := make(map[Session]bool)
		for _, l := range e.links {
			sessions[l.s] = true
		}
		for _, l := range e.tcpLanes {
			if l != nil {
				sessions[l.s] = true
			}
		}
		e.mu.Unlock()
		for session := range sessions {
			session.Close()
		}
		e.flowMu.Lock()
		for k, f := range e.flows {
			delete(e.flows, k)
			delete(e.lookup, udpKey{f.l, f.id})
			e.gate.Release()
			f.mu.Lock()
			if f.st != nil {
				f.st.Close()
			}
			f.mu.Unlock()
		}
		for k, r := range e.remote {
			delete(e.remote, k)
			e.gate.Release()
			r.c.Close()
		}
		e.flowMu.Unlock()
	})
}
func (e *Engine) Wait() { e.wg.Wait() }
func (e *Engine) acceptLoop(ep Endpoint, a Acceptor) {
	for {
		s, err := a.Accept(e.ctx)
		if err != nil {
			if e.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			e.recordError(ep.Transport, err.Error())
			time.Sleep(100 * time.Millisecond)
			continue
		}
		// Bound unauthenticated sessions; authentication must finish before registration.
		select {
		case e.authSem <- struct{}{}:
			e.startTask(func() {
				id, err := authenticateLane(e.ctx, s, e.c.Token, true, e.parallelTCP(ep), laneIdentity{})
				<-e.authSem
				if err != nil {
					e.recordError(ep.Transport, err.Error())
					s.Close()
					return
				}
				e.serveLinkLane(ep, s, id)
			})
		default:
			s.Close()
			e.recordError(ep.Transport, "handshake capacity reached")
		}
	}
}

// Preserve single-carrier operation for other transport modes, legacy
// peers and deliberately tiny tunnels. Parallelism is bounded, not multiplied
// by the number of users. Existing data streams stay on their original lane.
func (e *Engine) parallelTCP(ep Endpoint) bool {
	return ep.Transport == "mekrov-tcp" && e.c.Mode == "tcp" && e.c.MaxStreams >= 128
}
func (e *Engine) dialLoop(ep Endpoint) {
	if !e.parallelTCP(ep) {
		e.dialLane(ep, laneIdentity{}, false)
		return
	}
	id := laneIdentity{Multi: true}
	if _, err := rand.Read(id.Group[:]); err != nil {
		e.recordError(ep.Transport, err.Error())
		return
	}
	e.dialLane(ep, id, true)
}
func (e *Engine) dialLane(ep Endpoint, id laneIdentity, primary bool) {
	retry := 300 * time.Millisecond
	startedExtras := false
	requested := id
	legacyFallback := false
	for e.ctx.Err() == nil {
		ctx, cancel := context.WithTimeout(e.ctx, connectTimeout(e.c))
		session, err := dialTransport(ctx, e.c, ep)
		cancel()
		if err == nil {
			_, err = authenticateLane(e.ctx, session, e.c.Token, false, id.Multi, id)
			if err == nil {
				retry = 300 * time.Millisecond
				if primary && id.Multi && !startedExtras {
					startedExtras = true
					for i := byte(1); i < tcpLaneCount; i++ {
						next := id
						next.Index = i
						e.startTask(func() { e.dialLane(ep, next, false) })
					}
				}
				e.serveLinkLane(ep, session, id)
				if legacyFallback {
					id = requested
					legacyFallback = false
				}
			} else {
				session.Close()
				// Old peers reject protocol v2. Negotiate the legacy carrier
				// only before any extra lane has been successfully scheduled.
				if primary && !startedExtras && id.Multi {
					id = laneIdentity{}
					legacyFallback = true
				}
			}
		}
		if err != nil && e.ctx.Err() == nil {
			e.recordError(ep.Transport, err.Error())
		}
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(retry):
		}
		if retry < 3*time.Second {
			retry *= 2
		}
	}
}
func (e *Engine) serveLink(ep Endpoint, s Session) { e.serveLinkLane(ep, s, laneIdentity{}) }
func (e *Engine) serveLinkLane(ep Endpoint, s Session, id laneIdentity) {
	if e.ctx.Err() != nil {
		s.Close()
		return
	}
	l := &link{ep: ep, s: s, lane: id, online: true, pings: map[uint64]chan time.Time{}}
	var old []*link
	e.mu.Lock()
	wasOnline := e.links[ep.Transport] != nil
	if id.Multi {
		if e.tcpGroup != id.Group {
			if id.Index != 0 {
				e.mu.Unlock()
				s.Close()
				return
			}
			// Only a primary authenticated lane may establish a new group.
			for _, previous := range e.tcpLanes {
				if previous != nil {
					old = append(old, previous)
				}
			}
			if p := e.links[ep.Transport]; p != nil && !p.lane.Multi {
				old = append(old, p)
			}
			e.tcpLanes = [tcpLaneCount]*link{}
			e.tcpGroup = id.Group
			delete(e.links, ep.Transport)
			wasOnline = false
		}
		if prev := e.tcpLanes[id.Index]; prev != nil {
			old = append(old, prev)
		}
		e.tcpLanes[id.Index] = l
		if rep := e.links[ep.Transport]; rep == nil || rep.lane.Index == id.Index {
			e.links[ep.Transport] = l
		}
	} else {
		if ep.Transport == "mekrov-tcp" {
			for _, previous := range e.tcpLanes {
				if previous != nil {
					old = append(old, previous)
				}
			}
			e.tcpLanes = [tcpLaneCount]*link{}
			e.tcpGroup = [16]byte{}
		}
		if prev := e.links[ep.Transport]; prev != nil && !prev.lane.Multi {
			old = append(old, prev)
		}
		e.links[ep.Transport] = l
	}
	delete(e.errors, ep.Transport)
	h := e.peerEvents[ep.Transport]
	h.connected = true
	e.peerEvents[ep.Transport] = h
	if !wasOnline || !id.Multi {
		e.lastConnected = time.Now()
	}
	e.mu.Unlock()
	for _, previous := range old {
		previous.s.Close()
	}
	if id.Multi {
		log.Printf("Connected: peer authenticated over %s lane %d/%d", ep.Transport, id.Index+1, tcpLaneCount)
	} else {
		log.Printf("Connected: peer authenticated over %s", ep.Transport)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	defer s.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); e.probeLoop(ctx, l) }()
	if s.Datagrams() {
		wg.Add(1)
		go func() { defer wg.Done(); e.datagramLoop(ctx, l) }()
	}
	if _, ok := s.(*dtlsSession); !ok {
		wg.Add(1)
		go func() { defer wg.Done(); e.streamLoop(ctx, l) }()
	}
	select {
	case <-e.ctx.Done():
	case <-s.Done():
	case <-ctx.Done():
	}
	cancel()
	s.Close()
	l.mu.Lock()
	l.online = false
	failure := l.closeReason
	l.mu.Unlock()
	e.mu.Lock()
	current := e.links[ep.Transport] == l
	laneRemoved := false
	if id.Multi && e.tcpGroup == id.Group && e.tcpLanes[id.Index] == l {
		e.tcpLanes[id.Index] = nil
		laneRemoved = true
		if current {
			delete(e.links, ep.Transport)
			for _, candidate := range e.tcpLanes {
				if candidate != nil && candidate.state().Online {
					e.links[ep.Transport] = candidate
					break
				}
			}
		}
		current = e.links[ep.Transport] == nil
	} else if current {
		delete(e.links, ep.Transport)
	}
	e.mu.Unlock()
	if laneRemoved && !current && e.ctx.Err() == nil {
		reason := failure
		if reason == "" {
			reason = "peer connection closed"
		}
		log.Printf("Carrier lane %d/%d disconnected; remaining carriers online: %s", id.Index+1, tcpLaneCount, cleanPeerError(e.c, reason))
	}
	if current {
		if e.ctx.Err() != nil {
			log.Printf("Disconnected: %s service stopping", ep.Transport)
		} else {
			reason := "peer connection closed; waiting to reconnect"
			if failure != "" {
				reason = failure
			}
			e.recordError(ep.Transport, reason)
			log.Printf("Disconnected: %s — %s", ep.Transport, cleanPeerError(e.c, reason))
		}
	}
	wg.Wait()
}
func (e *Engine) probeLoop(ctx context.Context, l *link) {
	fail := 0
	for {
		if wnd, q, known := carrierWindowSample(l.s); known {
			l.peerWindow.Store(wnd)
			l.queuedTCP.Store(q)
		} else {
			l.peerWindow.Store(0)
			l.queuedTCP.Store(0)
		}
		start := time.Now()
		l.probeStarted.Store(time.Since(e.started).Nanoseconds() + 1)
		err := e.ping(ctx, l)
		l.probeStarted.Store(0)
		rtt := float64(time.Since(start)) / float64(time.Millisecond)
		l.mu.Lock()
		l.sent++
		l.recent = append(l.recent, err != nil)
		sample := rtt
		if err != nil {
			sample = -1
		}
		l.history = append(l.history, sample)
		if len(l.history) > 15 {
			l.history = l.history[len(l.history)-15:]
		}
		if len(l.recent) > 20 {
			l.recent = l.recent[len(l.recent)-20:]
		}
		if err != nil {
			l.failed++
			l.lastErr = cleanPeerError(e.c, err.Error())
			fail++
		} else {
			if l.rtt == 0 {
				l.rtt = rtt
			} else {
				l.jitter = .8*l.jitter + .2*math.Abs(l.rtt-rtt)
				l.rtt = .8*l.rtt + .2*rtt
			}
			l.lastErr = ""
			fail = 0
		}
		l.mu.Unlock()
		if fail >= 3 {
			// Recent authenticated inbound payload is positive carrier evidence;
			// do not reset every active stream solely due to a delayed probe.
			if e.recentInbound(l) && ctx.Err() == nil {
				e.recoveryPreserved.Add(1)
				e.recordError(l.ep.Transport, "Health probe delayed; authenticated inbound traffic is active, keeping peer connected")
				fail = 0
			} else {
				// A congested or older peer can reject application probe streams while
				// the authenticated multiplexed connection itself remains healthy.
				// Native yamux control frames are not subject to stream admission.
				if y, ok := l.s.(*yamSession); ok && ctx.Err() == nil {
					recheck, stop := context.WithTimeout(ctx, max(5*time.Second, 2*healthTimeout(e.c)))
					_, muxErr := y.Session.PingContext(recheck)
					stop()
					if muxErr == nil {
						e.recoveryPreserved.Add(1)
						e.recordError(l.ep.Transport, "Health probe delayed; authenticated mux control responded, keeping peer connected")
						fail = 0
						continue
					} else {
						err = muxErr
					}
				}
				if ctx.Err() != nil {
					return
				}
				reason := "peer connection closed after three health probes failed: " + cleanPeerError(e.c, err.Error())
				l.mu.Lock()
				l.closeReason = reason
				l.mu.Unlock()
				e.recordError(l.ep.Transport, reason)
				l.s.Close()
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(healthInterval(e.c)):
		}
	}
}

// Only recently received data counts, not queued local writes or stale
// byte counters. If the evidence disappears, normal probe failure recovery
// resumes. There is no unconditional suppression of genuine disconnections.
func (e *Engine) recentInbound(l *link) bool {
	last := l.lastInbound.Load()
	if last <= 0 {
		return false
	}
	select {
	case <-l.s.Done():
		return false
	default:
	}
	age := time.Since(e.started) - time.Duration(last-1)
	window := max(5*time.Second, 2*(healthInterval(e.c)+healthTimeout(e.c)))
	return age >= 0 && age <= window
}

func (e *Engine) ping(ctx context.Context, l *link) error {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout(e.c))
	defer cancel()
	if y, ok := l.s.(*yamSession); ok {
		// The authenticated mux ping gets its independent control queue and
		// needs neither an application stream nor remote data admission.
		_, err := y.Session.PingContext(ctx)
		return err
	}
	if l.s.Datagrams() {
		id := l.seq.Add(1)
		ch := make(chan time.Time, 1)
		l.mu.Lock()
		l.pings[id] = ch
		l.mu.Unlock()
		defer func() { l.mu.Lock(); delete(l.pings, id); l.mu.Unlock() }()
		if err := l.s.SendDatagram(hdr(dgPing, id, nil)); err != nil {
			return err
		}
		select {
		case <-ch:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-l.s.Done():
			return net.ErrClosed
		}
	}
	st, err := l.s.Open(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	st.SetDeadline(time.Now().Add(healthTimeout(e.c)))
	if err = writeAll(st, []byte{opPing}); err != nil {
		return err
	}
	var b [1]byte
	if _, err = io.ReadFull(st, b[:]); err != nil {
		return err
	}
	if b[0] != opPing {
		return errors.New("invalid probe response")
	}
	return nil
}
func (e *Engine) choose() *link {
	e.mu.Lock()
	defer e.mu.Unlock()
	var best *link
	score := math.MaxFloat64
	for _, l := range e.links {
		if e.c.Mode == "tcp" {
			if _, ok := l.s.(*dtlsSession); ok {
				continue
			}
		}
		v := l.score(e.c.Profile)
		if v < score {
			best = l
			score = v
		}
	}
	if best == nil {
		return nil
	}
	if f := e.links[e.forced]; f != nil && f.score(e.c.Profile) < math.MaxFloat64 {
		best = f
	} else if cur := e.links[e.active]; cur != nil && cur.score(e.c.Profile) <= score*1.15 {
		best = cur
	}
	if e.active != best.ep.Transport {
		if e.active != "" {
			e.switches.Add(1)
			e.history = append(e.history, time.Now().Format(time.RFC3339)+" "+e.active+" → "+best.ep.Transport)
			if len(e.history) > 20 {
				e.history = e.history[len(e.history)-20:]
			}
		}
		e.active = best.ep.Transport
	}
	return best
}
func (e *Engine) reserveTCPLink(base, excluded *link) *link {
	if base == nil {
		return nil
	}
	if !base.lane.Multi {
		select {
		case <-base.s.Done():
			return nil
		default:
		}
		return base
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var best *link
	bestCost := math.MaxFloat64
	bestQuality := 3
	for _, l := range e.tcpLanes {
		if l == nil || l == excluded {
			continue
		}
		select {
		case <-l.s.Done():
			continue
		default:
		}
		state := l.state()
		if !state.Online {
			continue
		}
		// Count pending opens as well as running streams, and favor a lane
		// with recent successful probes. No per-user identity is necessary.
		count := float64(l.openings.Load())
		if y, ok := l.s.(*yamSession); ok {
			count += float64(y.Session.NumStreams())
		}
		cost := count + state.Loss*5 + state.RTT/20
		quality := 0
		// Avoid giving a new stream to a lane whose authenticated probe
		// is already abnormally late, without closing established streams.
		if started := l.probeStarted.Load(); started > 0 {
			age := time.Since(e.started) - time.Duration(started-1)
			if age > max(350*time.Millisecond, time.Duration(state.RTT*2*float64(time.Millisecond))) {
				quality = 1
				cost += min(1000, 100+float64(age.Milliseconds())/4)
			}
		}
		if w := l.peerWindow.Load(); w > 0 && w < 16*1024 && l.queuedTCP.Load() > 16*1024 {
			quality = 1
			cost += 5000
		}
		if state.Error != "" {
			quality = 2
			cost += 10000
		}
		// A healthy carrier wins over a suspect one regardless of its
		// active stream count. If every lane is suspect, retain best effort.
		if quality < bestQuality || (quality == bestQuality && cost < bestCost) {
			bestQuality = quality
			bestCost = cost
			best = l
		}
	}
	if best != nil {
		best.openings.Add(1)
	}
	return best
}

// A failed mux OPEN carries no application operation or user bytes. Try
// exactly one other live lane within the existing total setup budget,
// never replaying an established stream or a backend request.
func (e *Engine) openTCPPeer(base *link) (Stream, *link, error) {
	if base == nil {
		return nil, nil, errors.New("no authenticated peer")
	}
	overall := time.Now().Add(8 * time.Second)
	var excluded *link
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		l := e.reserveTCPLink(base, excluded)
		if l == nil {
			if last != nil {
				return nil, nil, last
			}
			return nil, nil, errors.New("no available TCP carrier")
		}
		deadline := overall
		if attempt == 0 && l.lane.Multi {
			// Reserve time for an alternate only when another carrier is
			// actually online. A single legacy carrier keeps its old timeout.
			e.mu.Lock()
			alternates := 0
			for _, other := range e.tcpLanes {
				if other != nil && other != l && other.state().Online {
					select {
					case <-other.s.Done():
					default:
						alternates++
					}
				}
			}
			e.mu.Unlock()
			if alternates > 0 {
				// Reserve a usable share of the total budget for a genuinely
				// responsive alternate. The first attempt waits 2–4 seconds
				// based on measured mux RTT, never at the expense of retry.
				firstBudget := min(4*time.Second, max(2*time.Second, time.Duration(l.state().RTT*4*float64(time.Millisecond))))
				deadline = minTime(overall, time.Now().Add(firstBudget))
			}
		}
		ctx, cancel := context.WithDeadline(e.ctx, deadline)
		s, err := l.s.Open(ctx)
		if err == nil && l.lane.Multi {
			// Yamux Open returns after the SYN is written, not after its ACK.
			// Do not send the backend op until the peer has accepted this
			// stream. A stalled lane can then be abandoned without replay.
			if w, ok := s.(interface{ WaitEstablished(context.Context) error }); ok {
				err = w.WaitEstablished(ctx)
				if err != nil {
					cleanup, stop := context.WithTimeout(context.Background(), 250*time.Millisecond)
					if r, ok := s.(interface{ ResetContext(context.Context) error }); ok {
						_ = r.ResetContext(cleanup)
					} else {
						_ = s.Close()
					}
					stop()
					s = nil
				}
			}
		}
		cancel()
		if l.lane.Multi {
			l.openings.Add(-1)
		}
		if err == nil {
			if attempt > 0 {
				e.openRetryRecovered.Add(1)
			}
			return s, l, nil
		}
		last = err
		if !l.lane.Multi || e.ctx.Err() != nil || time.Until(overall) <= 0 {
			break
		}
		excluded = l
	}
	return nil, nil, last
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func (e *Engine) awaitLink() *link {
	until := time.NewTimer(3 * time.Second)
	defer until.Stop()
	for {
		if l := e.choose(); l != nil {
			return l
		}
		select {
		case <-e.ctx.Done():
			return nil
		case <-until.C:
			return nil
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func (e *Engine) capacityLoop(sampler *resourceSampler) {
	prev := e.gate.Snapshot()
	lastLog := time.Now()
	log.Printf("Adaptive capacity: %s (%s)", prev.description(), prev.Reason)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-tick.C:
			e.gate.Update(sampler.Read())
			cur := e.gate.Snapshot()
			if cur.Reason != prev.Reason || math.Abs(float64(cur.Limit-prev.Limit)) >= 128 || (cur.Limit != prev.Limit && time.Since(lastLog) >= 10*time.Second) {
				lastLog = time.Now()
				log.Printf("Adaptive capacity: %s (%s); existing flows unchanged", cur.description(), cur.Reason)
				prev = cur
			}
		}
	}
}
func (e *Engine) rejectCapacity(reason string) {
	n := e.capacityRejected.Add(1)
	now := time.Now().UnixNano()
	last := e.capacityLogAt.Load()
	if (last == 0 || now-last >= int64(10*time.Second)) && e.capacityLogAt.CompareAndSwap(last, now) && e.ctx.Err() == nil {
		v := e.gate.Snapshot()
		log.Printf("Capacity: %s (%d/%d data slots used, rejected %d; %s); established peer is not reset", reason, v.Used, v.Limit, n, v.Reason)
	}
}
func (e *Engine) acquireDataUnderPressure(ctx context.Context) bool {
	if e.gate.Acquire() {
		return true
	}
	if !e.gate.Snapshot().TCPGuard {
		return false
	}
	timer := time.NewTimer(1500 * time.Millisecond)
	defer timer.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return false
		case <-tick.C:
			if e.gate.Acquire() {
				return true
			}
		}
	}
}
func (e *Engine) tcpLoop() {
	for {
		c, err := e.tcp.Accept()
		if err != nil {
			return
		}
		// Limit the unfinished stream setup workload. Once this local
		// queue is full, the kernel accept backlog provides backpressure
		// instead of accumulating thousands of sockets/goroutines.
		if e.pendingOpen != nil {
			select {
			case e.pendingOpen <- struct{}{}:
			case <-e.ctx.Done():
				c.Close()
				return
			}
		}
		releasePending := func() {
			if e.pendingOpen != nil {
				<-e.pendingOpen
			}
		}
		if e.acquireDataUnderPressure(e.ctx) {
			e.startTask(func() {
				defer e.gate.Release()
				pending := true
				defer func() {
					if pending {
						releasePending()
					}
				}()
				defer c.Close()
				l := e.awaitLink()
				if l == nil {
					if e.ctx.Err() == nil {
						e.recordError("forwarding", "Incoming connection could not be forwarded: no authenticated peer")
					}
					return
				}
				s, selected, err := e.openTCPPeer(l)
				l = selected
				if err != nil {
					if e.ctx.Err() == nil {
						e.recordError("forwarding", "Cannot open peer stream: "+err.Error())
					}
					return
				}
				established := false
				defer func() {
					if established {
						s.Close()
					} else if r, ok := s.(interface{ Reset() error }); ok {
						_ = r.Reset()
					} else {
						s.Close()
					}
				}()
				s.SetDeadline(time.Now().Add(8 * time.Second))
				if writeAll(s, []byte{opTCP}) != nil {
					return
				}
				var ack [1]byte
				if _, err = io.ReadFull(s, ack[:]); err != nil || ack[0] != 1 {
					if e.ctx.Err() == nil {
						if err != nil {
							e.recordError("forwarding", "Peer did not confirm backend connection: "+err.Error())
						} else if ack[0] == 2 {
							e.rejectCapacity("remote peer data limit reached")
						} else {
							e.recordError("forwarding", "Peer rejected backend connection; check target service and port at the other end")
						}
					}
					return
				}
				s.SetDeadline(time.Time{})
				established = true
				releasePending()
				pending = false
				e.bridge(c, s, true, l)
			})
		} else {
			releasePending()
			e.rejectCapacity("incoming connection limit reached")
			c.Close()
		}
	}
}

const tcpHalfCloseIdle = 2 * time.Minute

// closeWriteTCP propagates a FIN without discarding the other direction.
func closeWriteTCP(v io.ReadWriteCloser) error {
	if c, ok := v.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return v.Close()
}

// abortBridge cancels both blocked directions and explicitly resets only the
// failed stream when the multiplexer supports it. The peer carrier is untouched.
func abortBridge(a, b io.ReadWriteCloser) {
	for _, w := range []io.ReadWriteCloser{a, b} {
		if d, ok := w.(interface{ SetDeadline(time.Time) error }); ok {
			_ = d.SetDeadline(time.Now())
		}
	}
	for _, w := range []io.ReadWriteCloser{a, b} {
		if r, ok := w.(interface{ Reset() error }); ok {
			_ = r.Reset()
		} else {
			_ = w.Close()
		}
	}
}

func (e *Engine) bridge(a io.ReadWriteCloser, b io.ReadWriteCloser, localInitiator bool, l *link) {
	e.bridgeWithIdle(a, b, localInitiator, l, tcpHalfCloseIdle)
}

// A clean EOF is a half-close, not a connection failure. Once either side
// finishes writing, bound only the *inactivity* of the remaining response,
// not its total duration. On cancel/error, wake both copy workers before
// releasing the admission slot.
func (e *Engine) bridgeWithIdle(a io.ReadWriteCloser, b io.ReadWriteCloser, localInitiator bool, l *link, halfIdle time.Duration) {
	e.connections.Add(1)
	e.total.Add(1)
	defer e.connections.Add(-1)
	noteInbound := func() {
		if l != nil {
			l.lastInbound.Store(time.Since(e.started).Nanoseconds() + 1)
		}
	}
	up := bridgeDirection{count: &e.up, pacer: e.fairUp}
	down := bridgeDirection{count: &e.down, pacer: e.fairDown}
	if localInitiator {
		if l != nil && l.lane.Multi && e.autoSend != nil {
			up.pacer = e.autoSend
		}
		down.noteInbound = noteInbound
		runBridge(e.ctx, a, b, up, down, halfIdle)
	} else {
		if l != nil && l.lane.Multi && e.autoSend != nil {
			down.pacer = e.autoSend
		}
		up.noteInbound = noteInbound
		runBridge(e.ctx, a, b, down, up, halfIdle)
	}
}

// A data direction is optional: the TUN forwarding proxy uses this same
// lifecycle without double-counting forwarded payload in native statistics.
type bridgeDirection struct {
	count       *atomic.Uint64
	pacer       *fairPacer
	noteInbound func()
}

func runBridge(parent context.Context, a, b io.ReadWriteCloser, aToB, bToA bridgeDirection, halfIdle time.Duration) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	results := make(chan error, 2)
	started := time.Now()
	var lastProgress atomic.Int64
	touch := func() { lastProgress.Store(time.Since(started).Nanoseconds()) }
	copyFn := func(dst, src io.ReadWriteCloser, direction bridgeDirection) {
		bufSize := 2 * muxFramePayload
		if direction.pacer != nil {
			bufSize = fairChunk
		}
		buf := make([]byte, bufSize)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if direction.noteInbound != nil {
					direction.noteInbound()
				}
				touch()
				if x := direction.pacer.wait(ctx, n); x != nil {
					results <- x
					return
				}
				if x := writeAll(dst, buf[:n]); x != nil {
					results <- x
					return
				}
				if direction.count != nil {
					direction.count.Add(uint64(n))
				}
				touch()
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					touch()
					results <- closeWriteTCP(dst)
				} else {
					results <- err
				}
				return
			}
		}
	}
	go copyFn(b, a, aToB)
	go copyFn(a, b, bToA)
	completed := 0
	aborted := false
	select {
	case err := <-results:
		completed++
		aborted = err != nil
	case <-ctx.Done():
		aborted = true
	}
	if !aborted {
		// If more response data arrives, the next wake recalculates the
		// remaining idle allowance using measured progress.
		timer := time.NewTimer(halfIdle)
		for completed < 2 && !aborted {
			select {
			case err := <-results:
				completed++
				aborted = err != nil
			case <-ctx.Done():
				aborted = true
			case <-timer.C:
				idle := time.Since(started) - time.Duration(lastProgress.Load())
				if idle >= halfIdle {
					aborted = true
				} else {
					timer.Reset(halfIdle - idle)
				}
			}
		}
		timer.Stop()
	}
	if aborted {
		cancel()
		abortBridge(a, b)
	} else {
		_ = a.Close()
		_ = b.Close()
	}
	for completed < 2 {
		<-results
		completed++
	}
}
func (e *Engine) streamLoop(ctx context.Context, l *link) {
	for {
		s, err := l.s.Accept(ctx)
		if err != nil {
			return
		}
		select {
		case e.headerSem <- struct{}{}:
			e.startTask(func() { defer s.Close(); e.dispatchStream(s, l) })
		case <-ctx.Done():
			s.Close()
			return
		}
	}
}

// Read the authenticated operation header in a short, separately bounded
// pool. Long-lived data flows must never starve ping or management requests.
func (e *Engine) dispatchStream(s Stream, l *link) {
	s.SetDeadline(time.Now().Add(8 * time.Second))
	var h [1]byte
	_, err := io.ReadFull(s, h[:])
	if err != nil {
		<-e.headerSem
		return
	}
	if h[0] == opPing {
		defer func() { <-e.headerSem }()
		// A bounded one-byte response, independent of data admission.
		s.SetDeadline(time.Now().Add(healthTimeout(e.c)))
		_ = writeAll(s, []byte{opPing})
		return
	}
	var slots chan struct{}
	switch h[0] {
	case opTCP, opUDP:
		admitted := false
		if h[0] == opTCP {
			admitted = e.acquireDataUnderPressure(e.ctx)
		} else {
			admitted = e.gate.Acquire()
		}
		if admitted {
			<-e.headerSem
			defer e.gate.Release()
			e.handleStream(s, h[0], l)
		} else {
			defer func() { <-e.headerSem }()
			e.rejectCapacity("peer data capacity reached")
			_ = writeAll(s, []byte{2})
		}
		return
	case opBench:
		slots = e.benchSem
	case opTUN:
		slots = e.tunSem
	default:
		<-e.headerSem
		return
	}
	select {
	case slots <- struct{}{}:
		<-e.headerSem
		defer func() { <-slots }()
		e.handleStream(s, h[0], l)
	default:
		defer func() { <-e.headerSem }()
		e.rejectCapacity("peer stream limit reached")
		if h[0] == opTCP || h[0] == opUDP || h[0] == opTUN {
			_ = writeAll(s, []byte{2}) // old peers also reject any non-one acknowledgement
		}
	}
}
func (e *Engine) handleStream(s Stream, op byte, l *link) {
	s.SetDeadline(time.Now().Add(8 * time.Second))
	switch op {
	case opBench:
		e.handleBench(s)
		return
	case opTUN:
		e.handleTUN(s)
	case opTCP:
		if e.listenerSide() || e.c.Mode != "tcp" {
			writeAll(s, []byte{0})
			return
		}
		c, err := dialManagedBackend(e.ctx, addrFor(e.c.TargetHost, e.c.TargetPort), l != nil && l.ep.Transport == "mekrov-tcp")
		if err != nil {
			if e.ctx.Err() == nil {
				e.recordError("backend", "Local target TCP connection failed: "+err.Error())
			}
			writeAll(s, []byte{0})
			return
		}
		defer c.Close()
		if writeAll(s, []byte{1}) != nil {
			return
		}
		s.SetDeadline(time.Time{})
		e.bridge(c, s, false, l)
	case opUDP:
		if e.listenerSide() || e.c.Mode != "udp" {
			writeAll(s, []byte{0})
			return
		}
		remote, err := net.ResolveUDPAddr("udp", addrFor(e.c.TargetHost, e.c.TargetPort))
		if err != nil {
			return
		}
		u, err := net.DialUDP("udp", nil, remote)
		if err != nil {
			return
		}
		defer u.Close()
		if writeAll(s, []byte{1}) != nil {
			return
		}
		s.SetDeadline(time.Time{})
		e.bridgeUDPStream(s, u, l)
	}
}
func (e *Engine) bridgeUDPStream(s Stream, u *net.UDPConn, l *link) {
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			b, err := readPacket(s)
			if err != nil {
				return
			}
			if l != nil {
				l.lastInbound.Store(time.Since(e.started).Nanoseconds() + 1)
			}
			u.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err = u.Write(b); err != nil {
				return
			}
			e.up.Add(uint64(len(b)))
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		b := make([]byte, 65507)
		for {
			u.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, err := u.Read(b)
			if err != nil {
				return
			}
			if err = writePacket(s, b[:n]); err != nil {
				return
			}
			e.down.Add(uint64(n))
		}
	}()
	select {
	case <-done:
	case <-e.ctx.Done():
	}
	s.Close()
	u.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}
func (e *Engine) udpLoop() {
	buf := make([]byte, 65507)
	for {
		n, a, err := e.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		l := e.choose()
		if l == nil {
			e.drops.Add(1)
			continue
		}
		key := a.String()
		e.flowMu.Lock()
		f := e.flows[key]
		if f != nil && f.l != l {
			delete(e.lookup, udpKey{f.l, f.id})
			delete(e.flows, key)
			e.gate.Release()
			f.mu.Lock()
			if f.st != nil {
				f.st.Close()
			}
			f.mu.Unlock()
			f = nil
		}
		if f == nil && e.gate.Acquire() {
			f = &udpFlow{l: l, id: e.flowID.Add(1), addr: a}
			e.flows[key] = f
			e.lookup[udpKey{l, f.id}] = f
			e.total.Add(1)
		}
		e.flowMu.Unlock()
		if f == nil {
			e.rejectCapacity("UDP flow capacity reached")
			e.drops.Add(1)
			continue
		}
		f.last.Store(time.Now().UnixNano())
		if l.s.Datagrams() {
			if n > maxDatagram {
				e.drops.Add(1)
				continue
			}
			if err = l.s.SendDatagram(hdr(dgData, f.id, buf[:n])); err != nil {
				e.drops.Add(1)
			} else {
				e.up.Add(uint64(n))
			}
		} else {
			// Stream fallback preserves UDP datagram boundaries; not a gaming-grade
			// unreliable carrier. Do not retry stale packets after a stream failure.
			f.mu.Lock()
			if f.st == nil {
				ctx, cancel := context.WithTimeout(e.ctx, 2*time.Second)
				st, er := l.s.Open(ctx)
				cancel()
				if er == nil {
					st.SetDeadline(time.Now().Add(5 * time.Second))
					er = writeAll(st, []byte{opUDP})
					var ack [1]byte
					if er == nil {
						_, er = io.ReadFull(st, ack[:])
						if ack[0] != 1 {
							er = errors.New("UDP target rejected")
						}
					}
					if er == nil {
						st.SetDeadline(time.Time{})
						f.st = st
						e.startTask(func() { e.udpStreamReplies(f, st) })
					} else {
						st.Close()
					}
				}
			}
			if f.st != nil {
				if err = writePacket(f.st, buf[:n]); err != nil {
					f.st.Close()
					f.st = nil
					e.drops.Add(1)
				} else {
					e.up.Add(uint64(n))
				}
			} else {
				e.drops.Add(1)
			}
			f.mu.Unlock()
		}
	}
}
func (e *Engine) udpStreamReplies(f *udpFlow, s Stream) {
	defer s.Close()
	for {
		b, err := readPacket(s)
		if err != nil {
			return
		}
		if f.l != nil {
			f.l.lastInbound.Store(time.Since(e.started).Nanoseconds() + 1)
		}
		if _, err = e.udp.WriteToUDP(b, f.addr); err != nil {
			return
		}
		f.last.Store(time.Now().UnixNano())
		e.down.Add(uint64(len(b)))
	}
}
func (e *Engine) datagramLoop(ctx context.Context, l *link) {
	for {
		b, err := l.s.RecvDatagram(ctx)
		if err != nil {
			return
		}
		typ, id, p, ok := datagram(b)
		if !ok {
			e.drops.Add(1)
			continue
		}
		if typ == dgData || typ == dgReply {
			l.lastInbound.Store(time.Since(e.started).Nanoseconds() + 1)
		}
		switch typ {
		case dgPing:
			l.s.SendDatagram(hdr(dgPong, id, nil))
		case dgPong:
			l.mu.Lock()
			if ch := l.pings[id]; ch != nil {
				select {
				case ch <- time.Now():
				default:
				}
			}
			l.mu.Unlock()
		case dgReply:
			if !e.listenerSide() || e.c.Mode != "udp" || e.udp == nil {
				continue
			}
			e.flowMu.Lock()
			f := e.lookup[udpKey{l, id}]
			e.flowMu.Unlock()
			if f != nil {
				if _, err = e.udp.WriteToUDP(p, f.addr); err == nil {
					e.down.Add(uint64(len(p)))
					f.last.Store(time.Now().UnixNano())
				}
			}
		case dgData:
			if !e.listenerSide() && e.c.Mode == "udp" {
				e.remoteDatagram(l, id, p)
			}
		}
	}
}
func (e *Engine) remoteDatagram(l *link, id uint64, p []byte) {
	key := udpKey{l, id}
	e.flowMu.Lock()
	f := e.remote[key]
	if f == nil && e.gate.Acquire() {
		a, err := net.ResolveUDPAddr("udp", addrFor(e.c.TargetHost, e.c.TargetPort))
		if err == nil {
			c, err := net.DialUDP("udp", nil, a)
			if err == nil {
				f = &remoteFlow{c: c}
				f.last.Store(time.Now().UnixNano())
				e.remote[key] = f
				e.startTask(func() { e.remoteReplies(key, f) })
			}
		}
		if f == nil {
			e.gate.Release()
		}
	}
	e.flowMu.Unlock()
	if f == nil {
		e.drops.Add(1)
		return
	}
	f.last.Store(time.Now().UnixNano())
	f.c.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := f.c.Write(p); err == nil {
		e.up.Add(uint64(len(p)))
	}
}
func (e *Engine) remoteReplies(key udpKey, f *remoteFlow) {
	defer f.c.Close()
	defer func() {
		e.flowMu.Lock()
		if e.remote[key] == f {
			delete(e.remote, key)
			e.gate.Release()
		}
		e.flowMu.Unlock()
	}()
	p := make([]byte, 65507)
	for {
		f.c.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := f.c.Read(p)
		if err != nil {
			return
		}
		if n > maxDatagram {
			e.drops.Add(1)
			continue
		}
		if key.l.s.SendDatagram(hdr(dgReply, key.id, p[:n])) != nil {
			return
		}
		e.down.Add(uint64(n))
		f.last.Store(time.Now().UnixNano())
	}
}
func (e *Engine) expireFlows() {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-tick.C:
			cutoff := time.Now().Add(-30 * time.Second).UnixNano()
			e.flowMu.Lock()
			for k, f := range e.flows {
				if f.last.Load() < cutoff {
					delete(e.flows, k)
					e.gate.Release()
					delete(e.lookup, udpKey{f.l, f.id})
					f.mu.Lock()
					if f.st != nil {
						f.st.Close()
					}
					f.mu.Unlock()
				}
			}
			for k, f := range e.remote {
				if f.last.Load() < cutoff {
					delete(e.remote, k)
					e.gate.Release()
					f.c.Close()
				}
			}
			e.flowMu.Unlock()
		}
	}
}
func (e *Engine) Status() Stats {
	chosen := e.choose()
	e.mu.Lock()
	defer e.mu.Unlock()
	active := ""
	if chosen != nil && e.links[chosen.ep.Transport] == chosen && chosen.state().Online {
		active = chosen.ep.Transport
	}
	s := Stats{Name: e.c.Name, Role: e.c.Role, Direction: e.c.Direction, Mode: e.c.Mode, Profile: e.c.Profile, Active: active, Connections: e.connections.Load(), Total: e.total.Load(), Upload: e.up.Load(), Download: e.down.Load(), Drops: e.drops.Load(), Switches: e.switches.Load(), Uptime: int64(time.Since(e.started).Seconds())}
	v := e.gate.Snapshot()
	s.StreamLimit = v.Limit
	s.StreamSlotsUsed = v.Used
	s.CapacityPolicy = v.Mode
	s.CapacityBudget = v.Budget
	s.CapacityReason = v.Reason
	s.CapacityMemoryMiB = v.MemoryMiB
	s.CapacityFDUsed = v.FDUsed
	s.CapacityFDLimit = v.FDLimit
	s.CapacityCPU = v.CPU
	s.CapacityCPUKnown = v.CPUKnown
	if v.TCP.Known {
		used, pressure := v.TCP.megabytes()
		s.TCPMemoryMiB = &used
		s.TCPPressureMiB = &pressure
		s.TCPBudgetGuard = v.TCPGuard
	}
	if v.UDP.Known {
		used, limit := v.UDP.megabytes()
		s.UDPMemoryMiB, s.UDPBudgetMiB = &used, &limit
	}
	s.UDPBudgetGuard = v.UDPGuard
	if v.UDP.BufferErrorsKnown {
		s.UDPHostRXErrors, s.UDPHostTXErrors = pointer(v.UDP.RcvbufErrors), pointer(v.UDP.SndbufErrors)
	}
	if v.UDP.MemErrorsKnown {
		s.UDPHostMemErrors = pointer(v.UDP.MemErrors)
	}
	if e.pendingOpen != nil {
		s.PendingOpens = len(e.pendingOpen)
		s.PendingOpenLimit = cap(e.pendingOpen)
	}
	s.CapacityRejected = e.capacityRejected.Load()
	s.FairRateMbps = e.c.FairRateMbps
	if e.autoSend != nil {
		s.AutoPaceMbps = e.autoSend.mbps()
		s.AutoPaceWaiters = e.autoSend.waiters.Load()
		s.AutoPaceTrialBase = int(e.autoSend.trialBase.Load())
		s.AutoPacePathClear = e.autoSend.pathClear.Load()
		s.AutoPaceMeasuredMbps = float64(e.autoSend.measuredKbps.Load()) / 1000
	}
	s.RecoveryPreserved = e.recoveryPreserved.Load()
	s.OpenRetryRecovered = e.openRetryRecovered.Load()
	s.Forced = e.forced
	s.FailoverHistory = append([]string(nil), e.history...)
	s.PeerState = peerState(active != "", !e.lastConnected.IsZero())
	s.LastConnectedAt = stateTimestamp(e.lastConnected)
	s.LastFailure = e.lastFailure.message
	s.LastFailureAt = stateTimestamp(e.lastFailure.at)
	for _, ep := range e.c.Endpoints {
		h := e.peerEvents[ep.Transport]
		r := RouteState{Transport: ep.Transport, Address: ep.Address, Error: e.errors[ep.Transport]}
		if l := e.links[ep.Transport]; l != nil {
			r = l.state()
			paths := []Session{l.s}
			if l.lane.Multi {
				paths = nil
				r.LaneTarget = tcpLaneCount
				r.Sent = 0
				r.Failed = 0
				r.RTT = 0
				r.Jitter = 0
				r.Loss = 0
				var observed, rttCount float64
				for _, lane := range e.tcpLanes {
					if lane == nil {
						continue
					}
					state := lane.state()
					if !state.Online {
						continue
					}
					r.Lanes++
					paths = append(paths, lane.s)
					r.Sent += state.Sent
					r.Failed += state.Failed
					if state.RTT > 0 {
						r.RTT += state.RTT
						r.Jitter += state.Jitter
						rttCount++
					}
					if state.Sent > 0 {
						weight := float64(min(uint64(20), state.Sent))
						r.Loss += state.Loss * weight
						observed += weight
					}
				}
				if rttCount > 0 {
					r.RTT /= rttCount
					r.Jitter /= rttCount
				}
				if observed > 0 {
					r.Loss /= observed
				}
			}
			addTCPPathMetrics(&r, paths)
		}
		r.PeerState = peerState(r.Online, h.connected)
		r.LastFailure = h.failure.message
		r.LastFailureAt = stateTimestamp(h.failure.at)
		s.Routes = append(s.Routes, r)
		if s.LastError == "" && r.Error != "" {
			s.LastError = r.Error
		}
	}
	return s
}
func (e *Engine) handleBench(s Stream) {
	var h [4]byte
	if _, err := io.ReadFull(s, h[:]); err != nil {
		return
	}
	n := int64(binary.BigEndian.Uint32(h[:]))
	if n < 1 || n > 8<<20 {
		return
	}
	s.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.CopyN(io.Discard, s, n); err != nil {
		return
	}
	if writeAll(s, []byte{1}) != nil {
		return
	}
	buf := make([]byte, 32*1024)
	for n > 0 {
		a := int64(len(buf))
		if a > n {
			a = n
		}
		if writeAll(s, buf[:a]) != nil {
			return
		}
		n -= a
	}
}

type BenchResult struct {
	Transport    string  `json:"transport"`
	UploadMbps   float64 `json:"upload_mbps"`
	DownloadMbps float64 `json:"download_mbps"`
	RTT          float64 `json:"probe_rtt_ms"`
	Error        string  `json:"error,omitempty"`
}

func (e *Engine) Benchmark() BenchResult {
	l := e.choose()
	if l == nil {
		return BenchResult{Error: "no authenticated route"}
	}
	if _, ok := l.s.(*dtlsSession); ok {
		return BenchResult{Transport: l.ep.Transport, Error: "throughput benchmark is stream-only; datagram health measured separately"}
	}
	ctx, cancel := context.WithTimeout(e.ctx, 15*time.Second)
	defer cancel()
	s, err := l.s.Open(ctx)
	if err != nil {
		return BenchResult{Error: err.Error()}
	}
	defer s.Close()
	s.SetDeadline(time.Now().Add(15 * time.Second))
	const n = 4 << 20
	var h [5]byte
	h[0] = opBench
	binary.BigEndian.PutUint32(h[1:], n)
	if err = writeAll(s, h[:]); err != nil {
		return BenchResult{Error: err.Error()}
	}
	b := make([]byte, 32*1024)
	start := time.Now()
	for i := 0; i < n; i += len(b) {
		if err = writeAll(s, b); err != nil {
			return BenchResult{Error: err.Error()}
		}
	}
	var ack [1]byte
	if _, err = io.ReadFull(s, ack[:]); err != nil || ack[0] != 1 {
		return BenchResult{Error: "benchmark upload failed"}
	}
	up := float64(n) * 8 / time.Since(start).Seconds() / 1e6
	start = time.Now()
	if _, err = io.CopyN(io.Discard, s, n); err != nil {
		return BenchResult{Error: err.Error()}
	}
	return BenchResult{Transport: l.ep.Transport, UploadMbps: up, DownloadMbps: float64(n) * 8 / time.Since(start).Seconds() / 1e6, RTT: l.state().RTT}
}
func (e *Engine) LocalAPI(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	os.Chmod(path, 0600)
	e.startManagementListener(ln)
	return nil
}
func (e *Engine) startManagementListener(ln net.Listener) {
	e.api = ln
	e.startTask(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case e.apiSem <- struct{}{}:
				e.startTask(func() {
					defer func() { <-e.apiSem }()
					defer c.Close()
					c.SetDeadline(time.Now().Add(20 * time.Second))
					e.handleAPI(c)
				})
			default:
				c.Close()
			}
		}
	})
}

func (e *Engine) handleAPI(c io.ReadWriter) {
	var req struct {
		Action string `json:"action"`
		Route  string `json:"route"`
	}
	if json.NewDecoder(io.LimitReader(c, 1024)).Decode(&req) != nil {
		return
	}
	if req.Action == "benchmark" {
		json.NewEncoder(c).Encode(e.Benchmark())
	} else if req.Action == "route" {
		e.mu.Lock()
		if req.Route == "" {
			e.forced = ""
		} else if l := e.links[req.Route]; l != nil && l.state().Online {
			e.forced = req.Route
		}
		e.mu.Unlock()
		json.NewEncoder(c).Encode(e.Status())
	} else {
		json.NewEncoder(c).Encode(e.Status())
	}
}
