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
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type wanFrame struct {
	b  []byte
	at time.Time
}

type wanRelay struct {
	ln       net.Listener
	target   string
	ctx      context.Context
	cancel   context.CancelFunc
	enabled  atomic.Bool
	epoch    time.Time
	ids      atomic.Int32
	down, up *fairPacer
}

func newWANRelay(t *testing.T, target string) *wanRelay {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &wanRelay{ln: ln, target: target, ctx: ctx, cancel: cancel, down: newFairPacer(35), up: newFairPacer(8)}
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
func (r *wanRelay) pipe(src, dst net.Conn, id int32, p *fairPacer) {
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
		if !r.sleep(time.Until(f.at.Add(75 * time.Millisecond))) {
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
	const slots = 1700
	control, published, target := freePort(t, false), freePort(t, false), wanBackend(t)
	relay := newWANRelay(t, addrFor("127.0.0.1", control))
	s, e := newServer("wan-test", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
	if e != nil {
		t.Fatal(e)
	}
	s.ListenHost = "127.0.0.1"
	s.MaxStreams = 2048
	s.CapacityMode = "fixed"
	pair, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(pair)
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	c.MaxStreams = 2048
	c.CapacityMode = "fixed"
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
	time.Sleep(time.Second)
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
	relay.enabled.Store(true)
	until := time.Now().Add(30 * time.Second)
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
					bulkErrors.Add(1)
					return
				}
				if _, e := io.ReadFull(c, buf); e != nil || !bytes.Equal(buf, want) {
					bulkErrors.Add(1)
					return
				}
				bulkBytes.Add(uint64(len(buf)))
			}
		}(i)
	}
	var shortRTT []float64
	shortErrors := 0
	for time.Now().Before(until) {
		started := time.Now()
		c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", published), 3*time.Second)
		if e == nil {
			c.SetDeadline(time.Now().Add(8 * time.Second))
			var v [1]byte
			e = writeAll(c, []byte{0})
			if e == nil {
				_, e = io.ReadFull(c, v[:])
				if v[0] != 0 {
					e = fmt.Errorf("incorrect response")
				}
			}
			c.Close()
		}
		if e != nil {
			shortErrors++
		} else {
			shortRTT = append(shortRTT, float64(time.Since(started))/float64(time.Millisecond))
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
	sa, sb := a.Status(), b.Status()
	t.Logf("WAN fixture: %d bytes; bulk_errors=%d; short_ok=%d short_errors=%d p50_ms=%.1f p95_ms=%.1f; slots=%d/%d; carrier_reconnect=%t, total_tcp_carriers=%d", bulkBytes.Load(), bulkErrors.Load(), len(shortRTT), shortErrors, p50, p95, sa.StreamSlotsUsed, sb.StreamSlotsUsed, sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB, relay.ids.Load())
	if os.Getenv("MEKROV_WAN_ASSERT") == "1" && (bulkErrors.Load() > 0 || shortErrors > 0 || sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB || len(shortRTT) < 5 || bulkBytes.Load() < 60_000_000) {
		t.Fatal("WAN fixture regression")
	}
}
