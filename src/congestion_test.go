package main

// Local reproducible saturated carrier test. This is not a WAN benchmark.
// net.Pipe plus bounded, paced writes simulates one shared 6 Mbps link,
// without kernel buffering hiding queue delays. Every byte is checked.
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

// A writer throttled to a known bitrate; the mutex also prevents independent
// callers from multiplying the link's capacity. The actual engine's yamux
// framing/Noise carrier shares the same single serialized writer.
type congestedConn struct {
	net.Conn
	rate int64
	mu   sync.Mutex
	next time.Time
}

func (c *congestedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next = c.next.Add(time.Duration(int64(time.Second) * int64(len(p)) / c.rate))
	now := time.Now()
	if c.next.Before(now) {
		c.next = now
	}
	if delay := time.Until(c.next); delay > 0 {
		time.Sleep(delay)
	}
	return c.Conn.Write(p)
}

func TestCongestedMuxNinetyUsers(t *testing.T) {
	if os.Getenv("MEKROV_CONGESTION_TEST") == "" {
		t.Skip("opt-in deterministic bottleneck test")
	}
	setting := func(key string, fallback int) int {
		if raw := os.Getenv(key); raw != "" {
			n, e := strconv.Atoi(raw)
			if e != nil || n <= 0 {
				t.Fatalf("invalid %s", key)
			}
			return n
		}
		return fallback
	}
	const users = 90
	total := setting("MEKROV_CONGESTION_SESSIONS", users)
	if total < users || total > 3000 {
		t.Fatal("invalid session count")
	}
	mbps := setting("MEKROV_CONGESTION_MBPS", 6)
	seconds := setting("MEKROV_CONGESTION_SECONDS", 12)
	rawA, rawB := net.Pipe()
	defer rawA.Close()
	defer rawB.Close()
	aConn := &congestedConn{Conn: rawA, rate: int64(mbps) * 125000, next: time.Now()}
	bConn := &congestedConn{Conn: rawB, rate: int64(mbps) * 125000, next: time.Now()}
	var carrierA, carrierB net.Conn = aConn, bConn
	if os.Getenv("MEKROV_CONGESTION_NOISE") != "" {
		server, err := newServer("congestion", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2053, 2053)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := makePair(server)
		if err != nil {
			t.Fatal(err)
		}
		client, err := parsePair(pair)
		if err != nil {
			t.Fatal(err)
		}
		type result struct {
			conn net.Conn
			err  error
		}
		ready := make(chan result, 1)
		go func() { c, e := noiseHandshake(aConn, server, true); ready <- result{c, e} }()
		carrierB, err = noiseHandshake(bConn, client, false)
		if err != nil {
			t.Fatal(err)
		}
		r := <-ready
		if r.err != nil {
			t.Fatal(r.err)
		}
		carrierA = r.conn
	}
	a, e := wrapYam(carrierA, true, Config{MaxStreams: total + 100})
	if e != nil {
		t.Fatal(e)
	}
	b, e := wrapYam(carrierB, false, Config{MaxStreams: total + 100})
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var readBytes atomic.Uint64
	var readOK atomic.Int64
	var workers sync.WaitGroup
	errs := make(chan error, users*2)
	streams := make([]Stream, 0, total)
	peers := make([]Stream, 0, total)
	for i := 0; i < total; i++ {
		s, err := a.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		p, err := b.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, s)
		peers = append(peers, p)
	}
	start := make(chan struct{})
	for i := 0; i < users; i++ {
		workers.Add(2)
		go func(i int) {
			defer workers.Done()
			<-start
			pattern := bytes.Repeat([]byte{byte(i%251 + 1)}, 32*1024)
			for ctx.Err() == nil {
				if _, err := streams[i].Write(pattern); err != nil {
					if ctx.Err() == nil {
						errs <- fmt.Errorf("writer %d: %w", i, err)
					}
					return
				}
			}
		}(i)
		go func(i int) {
			defer workers.Done()
			<-start
			pattern := bytes.Repeat([]byte{byte(i%251 + 1)}, 4096)
			buf := make([]byte, len(pattern))
			first := true
			for ctx.Err() == nil {
				if _, err := io.ReadFull(peers[i], buf); err != nil {
					if ctx.Err() == nil {
						errs <- fmt.Errorf("reader %d: %w", i, err)
					}
					return
				}
				if !bytes.Equal(pattern, buf) {
					errs <- fmt.Errorf("corruption %d", i)
					return
				}
				readBytes.Add(uint64(len(buf)))
				if first {
					readOK.Add(1)
					first = false
				}
			}
		}(i)
	}
	close(start)
	time.Sleep(time.Second)
	var interactive []float64
	shortFailed := 0
	shortDone := make(chan struct{})
	go func() {
		defer close(shortDone)
		for n := 0; n < 4 && ctx.Err() == nil; n++ {
			begin := time.Now()
			cctx, stop := context.WithTimeout(ctx, 10*time.Second)
			ack := make(chan error, 1)
			go func() {
				p, err := b.Accept(cctx)
				if err != nil {
					ack <- err
					return
				}
				defer p.Close()
				_ = p.SetDeadline(time.Now().Add(10 * time.Second))
				var one [1]byte
				if _, err = io.ReadFull(p, one[:]); err == nil {
					_, err = p.Write(one[:])
				}
				ack <- err
			}()
			var responseElapsed time.Duration
			s, err := a.Open(cctx)
			if err == nil {
				_ = s.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err = s.Write([]byte{231}); err == nil {
					var reply [1]byte
					_, err = io.ReadFull(s, reply[:])
					if err == nil && reply[0] != 231 {
						err = fmt.Errorf("wrong interactive reply")
					}
				}
				responseElapsed = time.Since(begin)
				_ = s.Close()
			}
			if err == nil {
				select {
				case err = <-ack:
				case <-cctx.Done():
					err = cctx.Err()
				}
			}
			stop()
			if err != nil {
				if ctx.Err() == nil {
					shortFailed++
					t.Logf("interactive probe failed: %v", err)
				}
				break
			}
			interactive = append(interactive, float64(responseElapsed)/float64(time.Millisecond))
			select {
			case <-ctx.Done():
				return
			case <-time.After(150 * time.Millisecond):
			}
		}
	}()
	var samples []float64
	fail := 0
	started := time.Now()
	deadline := started.Add(time.Duration(seconds) * time.Second)
	for time.Now().Before(deadline) {
		before := time.Now()
		_, err := a.(*yamSession).Session.Ping()
		if err != nil {
			fail++
			t.Logf("probe failed: %v", err)
			break
		}
		samples = append(samples, float64(time.Since(before))/float64(time.Millisecond))
		time.Sleep(150 * time.Millisecond)
	}
	elapsed := time.Since(started)
	alive := true
	select {
	case <-a.Done():
		alive = false
	default:
	}
	select {
	case <-b.Done():
		alive = false
	default:
	}
	cancel()
	a.Close()
	b.Close()
	workers.Wait()
	<-shortDone
	close(errs)
	sort.Float64s(samples)
	p50, p95 := 0.0, 0.0
	if len(samples) > 0 {
		p50 = samples[len(samples)/2]
		p95 = samples[min(len(samples)-1, len(samples)*95/100)]
	}
	sort.Float64s(interactive)
	shortP95 := 0.0
	if len(interactive) > 0 {
		shortP95 = interactive[len(interactive)-1]
	}
	t.Logf("congested sessions=%d users=%d active=%d verified_bytes=%d probes=%d failed=%d p50_ms=%.1f p95_ms=%.1f interactive=%d interactive_failed=%d interactive_max_ms=%.1f carrier_alive=%t duration=%s", total, users, readOK.Load(), readBytes.Load(), len(samples), fail, p50, p95, len(interactive), shortFailed, shortP95, alive, elapsed)
	for err := range errs {
		t.Error(err)
	}
	if os.Getenv("MEKROV_CONGESTION_ASSERT") != "" && (fail > 0 || !alive || readOK.Load() != users || p95 > 900 || shortFailed > 0 || len(interactive) < 4 || shortP95 > 1500 || readBytes.Load() < 5_000_000) {
		t.Fatal("latency, progress or carrier stability regression")
	}
}
