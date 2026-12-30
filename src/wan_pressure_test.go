package main

// Opt-in local WAN-like fixture: real loopback TCP connections, a shared
// paced 35/8 Mbps link, propagation delay, and ordered delivery stalls on
// just one connection. It is not packet loss emulation or a production test.
import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type wanFrame struct {
	b  []byte
	at time.Time
}

// Freeze the traffic shaper in the fixture itself so changes to the
// production pacer don't silently change the simulated network.
type wanFixturePacer struct {
	turn chan struct{}
	rate atomic.Int64
	next time.Time
}

func newWANFixturePacer(mbps int) *wanFixturePacer {
	p := &wanFixturePacer{turn: make(chan struct{}, 1)}
	p.setMbps(mbps)
	return p
}
func (p *wanFixturePacer) setMbps(mbps int) { p.rate.Store(int64(mbps) * 125000) }
func (p *wanFixturePacer) wait(ctx context.Context, n int) error {
	select {
	case p.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.turn }()
	rate := p.rate.Load()
	if rate <= 0 {
		return ctx.Err()
	}
	now := time.Now()
	earliest := now.Add(-time.Duration(int64(time.Second) * 4 * int64(16*1024-12) / rate))
	if p.next.Before(earliest) {
		p.next = earliest
	}
	target := p.next.Add(time.Duration(int64(time.Second) * int64(n) / rate))
	if delay := time.Until(target); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	p.next = target
	return nil
}

type wanRelay struct {
	ln       net.Listener
	target   string
	ctx      context.Context
	cancel   context.CancelFunc
	enabled  atomic.Bool
	delayMS  atomic.Int64
	epoch    time.Time
	ids      atomic.Int32
	down, up *wanFixturePacer
}

func newWANRelay(t *testing.T, target string) *wanRelay {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &wanRelay{ln: ln, target: target, ctx: ctx, cancel: cancel, down: newWANFixturePacer(35), up: newWANFixturePacer(8)}
	r.delayMS.Store(75)
	t.Cleanup(func() { cancel(); ln.Close() })
	go func() {
		for {
			a, e := ln.Accept()
			if e != nil {
				return
			}
			id := r.ids.Add(1)
			go func() {
				b, e := net.DialTimeout("tcp", target, 2*time.Second)
				if e != nil {
					a.Close()
					return
				}
				done := make(chan struct{}, 2)
				go func() { r.pipe(a, b, id, r.down); done <- struct{}{} }()
				go func() { r.pipe(b, a, id, r.up); done <- struct{}{} }()
				select {
				case <-done:
				case <-ctx.Done():
				}
				a.Close()
				b.Close()
			}()
		}
	}()
	return r
}
func (r *wanRelay) sleep(d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-r.ctx.Done():
		return false
	}
}
func (r *wanRelay) pipe(src, dst net.Conn, id int32, p *wanFixturePacer) {
	queue := make(chan wanFrame, 48)
	go func() {
		defer close(queue)
		buf := make([]byte, 16*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				f := wanFrame{append([]byte(nil), buf[:n]...), time.Now()}
				select {
				case queue <- f:
				case <-r.ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for f := range queue {
		if !r.sleep(time.Until(f.at.Add(time.Duration(r.delayMS.Load()) * time.Millisecond))) {
			return
		}
		if r.enabled.Load() {
			// One carrier intermittently waits behind an ordered delivery stall.
			// Shared pacing ensures multiple carriers cannot multiply test bandwidth.
			if id == 1 {
				elapsed := time.Since(r.epoch)
				phase := elapsed % (7 * time.Second)
				if phase > 3*time.Second && phase < 5300*time.Millisecond {
					if !r.sleep(5300*time.Millisecond - phase) {
						return
					}
				}
			}
		}
		if p.wait(r.ctx, len(f.b)) != nil {
			return
		}
		if writeAll(dst, f.b) != nil {
			return
		}
	}
}
func wanBackend(t *testing.T) int {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { ln.Close() })
	data := bytes.Repeat([]byte{0x5a}, 64*1024)
	small := bytes.Repeat([]byte{0x5b}, 4096)
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				var v [1]byte
				for {
					if _, e := io.ReadFull(c, v[:]); e != nil {
						return
					}
					if v[0] == 1 {
						if writeAll(c, data) != nil {
							return
						}
					} else if v[0] == 2 {
						if writeAll(c, small) != nil {
							return
						}
					} else {
						if writeAll(c, v[:]) != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}
func TestWANPeakPressure(t *testing.T) {
	if os.Getenv("MEKROV_WAN_TEST") != "1" {
		t.Skip("opt-in local WAN-like pressure fixture")
	}
	const users = 90
	slots := 1700
	if raw := os.Getenv("MEKROV_WAN_SLOTS"); raw != "" {
		n, e := strconv.Atoi(raw)
		if e != nil || n < users || n > 3000 {
			t.Fatal("invalid fixture slots")
		}
		slots = n
	}
	drop := os.Getenv("MEKROV_WAN_RATE_DROP") == "1"
	dropKbps := 11000
	if raw := os.Getenv("MEKROV_WAN_DROP_KBPS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 250 || n > 35000 {
			t.Fatal("bad drop rate")
		}
		dropKbps = n
	}
	shortRequest := byte(0)
	shortResponse := []byte{0}
	if os.Getenv("MEKROV_WAN_INTERACTIVE_4K") == "1" {
		shortRequest = 2
		shortResponse = bytes.Repeat([]byte{0x5b}, 4096)
	}
	seconds := 30
	if raw := os.Getenv("MEKROV_WAN_SECONDS"); raw != "" {
		n, e := strconv.Atoi(raw)
		if e != nil || n < 30 || n > 120 {
			t.Fatal("invalid fixture duration")
		}
		seconds = n
	}
	recoverRate := drop && seconds >= 60 && os.Getenv("MEKROV_WAN_RATE_RECOVER") == "1"
	initialDelayMS := 75
	if raw := os.Getenv("MEKROV_WAN_DELAY_MS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 25 || n > 250 {
			t.Fatal("bad fixture delay")
		}
		initialDelayMS = n
	}
	recoveryDelayMS := initialDelayMS
	recoveryMinMbps := 0
	if raw := os.Getenv("MEKROV_WAN_RECOVERY_DELAY_MS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 25 || n > 250 || !recoverRate {
			t.Fatal("invalid recovery delay fixture")
		}
		recoveryDelayMS = n
	}
	if raw := os.Getenv("MEKROV_WAN_RECOVERY_MIN_MBPS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 || !recoverRate || seconds < 90 {
			t.Fatal("invalid recovery throughput assertion")
		}
		recoveryMinMbps = n
	}
	control, published, target := freePort(t, false), freePort(t, false), wanBackend(t)
	relay := newWANRelay(t, addrFor("127.0.0.1", control))
	relay.delayMS.Store(int64(initialDelayMS))
	initialDown := 35
	if raw := os.Getenv("MEKROV_WAN_DOWN_MBPS"); raw != "" {
		n, e := strconv.Atoi(raw)
		if e != nil || n < 5 || n > 100 {
			t.Fatal("invalid fixture rate")
		}
		initialDown = n
		relay.down.setMbps(n)
	}
	s, e := newServer("wan-test", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
	if e != nil {
		t.Fatal(e)
	}
	s.ListenHost = "127.0.0.1"
	resumeOff := os.Getenv("MEKROV_WAN_RESUME_OFF") == "1" || os.Getenv("MEKROV_WAN_RESUME") == "0"
	if resumeOff {
		s.ResumeTCP = pointer(false)
	} else {
		s.ResumeTCP = nil
	}
	s.MaxStreams = 2048
	s.CapacityMode = "fixed"
	if slots > 2048 {
		s.CapacityMode = "auto"
	}
	pair, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(pair)
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	c.ResumeTCP = s.ResumeTCP
	c.MaxStreams = 2048
	c.CapacityMode = s.CapacityMode
	c.Endpoints[0].Address = relay.ln.Addr().String()
	a, e := NewEngine(s)
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	waitOnline(t, a, b)
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	if !resumeOff {
		until := time.Now().Add(10 * time.Second)
		for !a.resumeReady() || !b.resumeReady() {
			if time.Now().After(until) {
				t.Fatal("AUTO resume not negotiated")
			}
			time.Sleep(20 * time.Millisecond)
		}
		as, bs := a.Status().NativeResume, b.Status().NativeResume
		if a.c.ResumeTCP != nil || b.c.ResumeTCP != nil || as == nil || bs == nil || as.Policy != "auto" || bs.Policy != "auto" || as.NegotiatedLanes != 4 || bs.NegotiatedLanes != 4 {
			t.Fatalf("AUTO fixture did not negotiate all lanes: a=%+v b=%+v", as, bs)
		}
	} else if a.resume != nil || b.resume != nil {
		t.Fatal("explicit classic/off comparator didn't disable resume")
	}
	time.Sleep(time.Second)
	if !resumeOff && (!a.resumeReady() || !b.resumeReady()) {
		t.Fatal("resume not ready")
	}
	all := make([]net.Conn, slots)
	t.Cleanup(func() {
		for _, c := range all {
			if c != nil {
				c.Close()
			}
		}
	})
	var startWG sync.WaitGroup
	errs := make(chan error, slots)
	for w := 0; w < 96; w++ {
		startWG.Add(1)
		go func(w int) {
			defer startWG.Done()
			for i := w; i < slots; i += 96 {
				c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", published), 3*time.Second)
				if e != nil {
					errs <- e
					continue
				}
				all[i] = c
				c.SetDeadline(time.Now().Add(8 * time.Second))
				var v [1]byte
				if e = writeAll(c, []byte{0}); e == nil {
					_, e = io.ReadFull(c, v[:])
				}
				if e != nil || v[0] != 0 {
					errs <- fmt.Errorf("open %d %v", i, e)
				}
				c.SetDeadline(time.Time{})
			}
		}(w)
	}
	startWG.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if t.Failed() {
		return
	}
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	t.Logf("established %d, carrier TCP connections %d", slots, relay.ids.Load())
	relay.epoch = time.Now()
	relay.enabled.Store(os.Getenv("MEKROV_WAN_NO_STALL") != "1")
	if drop {
		go func() {
			if relay.sleep(8 * time.Second) {
				relay.down.rate.Store(int64(dropKbps) * 125)
				if recoverRate && relay.sleep(32*time.Second) {
					relay.down.setMbps(35)
					relay.delayMS.Store(int64(recoveryDelayMS))
				}
			}
		}()
	}
	until := time.Now().Add(time.Duration(seconds) * time.Second)
	sampleStop := make(chan struct{})
	var recoveryPeakKbps atomic.Int64
	var creditObserved atomic.Bool
	var sampleWG sync.WaitGroup
	sampleWG.Add(1)
	go func() {
		defer sampleWG.Done()
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sampleStop:
				return
			case <-ticker.C:
				sa, sb := a.Status(), b.Status()
				if recoverRate && time.Since(relay.epoch) >= 60*time.Second {
					x := b.autoSend.measuredKbps.Load()
					if x > recoveryPeakKbps.Load() {
						recoveryPeakKbps.Store(x)
					}
				}
				if sb.NativeResume != nil && sb.NativeResume.LaneBulkFlightBytes > 0 && sb.NativeResume.LaneBulkTargetBytes > 0 {
					creditObserved.Store(true)
				}
				t.Logf("Credit sample a=%+v b=%+v", sa.NativeResume, sb.NativeResume)
				t.Logf("loaded sample %.1fs: caps listener=%d backend=%d Mbps waiters=%d/%d measured delivery=%.1f/%.1f Mbps · backend path-clear=%t probe-ms=%d trial-base=%d", time.Since(relay.epoch).Seconds(), sa.AutoPaceMbps, sb.AutoPaceMbps, sa.AutoPaceWaiters, sb.AutoPaceWaiters, float64(a.autoSend.measuredKbps.Load())/1000, float64(b.autoSend.measuredKbps.Load())/1000, b.autoSend.pathClear.Load(), b.autoSend.probeMs.Load(), b.autoSend.trialBase.Load())
			}
		}
	}()
	defer func() { close(sampleStop); sampleWG.Wait() }()
	var bulkBytes atomic.Uint64
	var bulkErrors atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < users; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := all[i]
			buf := make([]byte, 64*1024)
			want := bytes.Repeat([]byte{0x5a}, len(buf))
			for time.Now().Before(until) {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				if e := writeAll(c, []byte{1}); e != nil {
					if bulkErrors.Add(1) <= 3 {
						t.Logf("bulk sender failed at %.1fs: %v", time.Since(relay.epoch).Seconds(), e)
					}
					return
				}
				if _, e := io.ReadFull(c, buf); e != nil || !bytes.Equal(buf, want) {
					if bulkErrors.Add(1) <= 3 {
						t.Logf("bulk receiver failed at %.1fs: %v", time.Since(relay.epoch).Seconds(), e)
					}
					return
				}
				bulkBytes.Add(uint64(len(buf)))
			}
		}(i)
	}
	var shortRTT []float64
	var phases [3][]float64
	shortErrors := 0
	for time.Now().Before(until) {
		started := time.Now()
		c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", published), 3*time.Second)
		if e == nil {
			c.SetDeadline(time.Now().Add(8 * time.Second))
			v := make([]byte, len(shortResponse))
			e = writeAll(c, []byte{shortRequest})
			if e == nil {
				_, e = io.ReadFull(c, v)
				if e == nil && !bytes.Equal(v, shortResponse) {
					e = fmt.Errorf("incorrect response")
				}
			}
			c.Close()
		}
		if e != nil {
			shortErrors++
			t.Logf("short request failed at %.1fs after %s: %v", started.Sub(relay.epoch).Seconds(), time.Since(started), e)
		} else {
			sample := float64(time.Since(started)) / float64(time.Millisecond)
			shortRTT = append(shortRTT, sample)
			phase := 0
			if drop && started.Sub(relay.epoch) >= 8*time.Second {
				phase = 1
			}
			if recoverRate && started.Sub(relay.epoch) >= 40*time.Second {
				phase = 2
			}
			phases[phase] = append(phases[phase], sample)
		}
		time.Sleep(150 * time.Millisecond)
	}
	wg.Wait()
	sort.Float64s(shortRTT)
	p50, p95 := 0.0, 0.0
	if len(shortRTT) > 0 {
		p50 = shortRTT[len(shortRTT)/2]
		p95 = shortRTT[min(len(shortRTT)-1, len(shortRTT)*95/100)]
	}
	for i, p := range phases {
		if len(p) > 0 {
			sort.Float64s(p)
			t.Logf("Phase %d: n=%d p50_ms=%.1f p95_ms=%.1f", i, len(p), p[len(p)/2], p[min(len(p)-1, len(p)*95/100)])
		}
	}
	sa, sb := a.Status(), b.Status()
	if !resumeOff && (sa.NativeResume.LaneCreditFaults != 0 || sb.NativeResume.LaneCreditFaults != 0) {
		t.Fatal("lane credit accounting fault")
	}
	if !resumeOff && !creditObserved.Load() {
		t.Fatal("WAN did not exercise lane credit")
	}
	t.Logf("Credit final listener=%+v backend=%+v", sa.NativeResume, sb.NativeResume)
	if !resumeOff {
		t.Logf("selective moves: %d recovered: %d", a.resume.selectiveMoves.Load(), a.resumeRecovered.Load())
		if drop && relay.enabled.Load() && a.resume.selectiveMoves.Load() == 0 {
			t.Error("selective migration was not exercised")
		}
		if !relay.enabled.Load() && a.resume.selectiveMoves.Load() != 0 {
			t.Error("healthy lanes were moved")
		}
		if a.resumeRecovered.Load() < a.resume.selectiveMoves.Load() {
			t.Error("some moved flows did not reattach")
		}

	}

	t.Logf("WAN fixture: %d bytes; bulk_errors=%d; short_ok=%d short_errors=%d p50_ms=%.1f p95_ms=%.1f; slots=%d/%d; carrier_reconnect=%t, total_tcp_carriers=%d", bulkBytes.Load(), bulkErrors.Load(), len(shortRTT), shortErrors, p50, p95, sa.StreamSlotsUsed, sb.StreamSlotsUsed, sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB, relay.ids.Load())
	if recoveryMinMbps > 0 && recoveryPeakKbps.Load() < int64(recoveryMinMbps)*1000 {
		t.Errorf("recovery delivery peaked at %.1f Mbps, expected at least %d", float64(recoveryPeakKbps.Load())/1000, recoveryMinMbps)
	}
	minBytes := uint64(60_000_000)
	if drop || initialDown < 25 {
		minBytes = 20_000_000
	}
	if os.Getenv("MEKROV_WAN_ASSERT") == "1" && (bulkErrors.Load() > 0 || shortErrors > 0 || sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB || len(shortRTT) < 5 || bulkBytes.Load() < minBytes) {
		t.Fatal("WAN fixture regression")
	}
}
