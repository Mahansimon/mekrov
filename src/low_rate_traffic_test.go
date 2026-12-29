package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// This loopback relay models a large capacity reduction, not packet loss
// or a production WAN. The fixture's rate clock is separate from the engine.
func TestLowRateLiveTraffic(t *testing.T) {
	if os.Getenv("MEKROV_LOW_RATE_TEST") != "1" {
		t.Skip("opt-in low bandwidth fixture")
	}
	control, published, target := freePort(t, false), freePort(t, false), wanBackend(t)
	relay := newWANRelay(t, addrFor("127.0.0.1", control))
	relay.down.setMbps(12)
	s, err := newServer("lowrate", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", control, published, target)
	if err != nil {
		t.Fatal(err)
	}
	s.ListenHost = "127.0.0.1"
	s.MaxStreams = 1024
	s.CapacityMode = "auto"
	pair, err := makePair(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parsePair(pair)
	if err != nil {
		t.Fatal(err)
	}
	c.ListenHost = "127.0.0.1"
	c.MaxStreams = 1024
	c.CapacityMode = "auto"
	c.Endpoints[0].Address = relay.ln.Addr().String()
	a, err := NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEngine(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
	if err = a.Start(); err != nil {
		t.Fatal(err)
	}
	if err = b.Start(); err != nil {
		t.Fatal(err)
	}
	waitLanes(t, a, 4)
	waitLanes(t, b, 4)
	const slots = 120
	var all [slots]net.Conn
	t.Cleanup(func() {
		for _, c := range all {
			if c != nil {
				c.Close()
			}
		}
	})
	var setup sync.WaitGroup
	var setupErrors atomic.Int64
	for i := range all {
		setup.Add(1)
		go func(i int) {
			defer setup.Done()
			c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", published), 3*time.Second)
			if e != nil {
				setupErrors.Add(1)
				return
			}
			all[i] = c
			c.SetDeadline(time.Now().Add(8 * time.Second))
			var v [1]byte
			if e = writeAll(c, []byte{0}); e == nil {
				_, e = io.ReadFull(c, v[:])
			}
			if e != nil || v[0] != 0 {
				setupErrors.Add(1)
			}
			c.SetDeadline(time.Time{})
		}(i)
	}
	setup.Wait()
	if setupErrors.Load() > 0 {
		t.Fatal("setup failed", setupErrors.Load())
	}
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	epoch := time.Now()
	until := epoch.Add(42 * time.Second)
	var bulkErr, bulkBytes atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			want := bytes.Repeat([]byte{0x5a}, 64*1024)
			buf := make([]byte, len(want))
			for time.Now().Before(until) {
				c.SetDeadline(time.Now().Add(20 * time.Second))
				if e := writeAll(c, []byte{1}); e != nil {
					bulkErr.Add(1)
					return
				}
				if _, e := io.ReadFull(c, buf); e != nil || !bytes.Equal(buf, want) {
					bulkErr.Add(1)
					return
				}
				bulkBytes.Add(int64(len(buf)))
			}
		}(all[i])
	}
	go func() {
		time.Sleep(5 * time.Second)
		relay.down.rate.Store(187500)
		time.Sleep(22 * time.Second)
		relay.down.setMbps(12)
	}()
	var shortOK, shortErr int
	var slowMax time.Duration
	for time.Now().Before(until) {
		start := time.Now()
		conn, e := net.DialTimeout("tcp", addrFor("127.0.0.1", published), 3*time.Second)
		if e == nil {
			conn.SetDeadline(time.Now().Add(8 * time.Second))
			var v [1]byte
			e = writeAll(conn, []byte{2})
			if e == nil {
				_, e = io.ReadFull(conn, v[:])
			}
			conn.Close()
			if e == nil && v[0] != 2 {
				e = io.ErrUnexpectedEOF
			}
		}
		if e != nil {
			shortErr++
		} else {
			shortOK++
			if d := time.Since(start); d > slowMax {
				slowMax = d
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	wg.Wait()
	sa, sb := a.Status(), b.Status()
	t.Logf("low-rate: %d bytes; bulk errors=%d, short ok=%d errors=%d max=%s reconnect=%t, carriers=%d", bulkBytes.Load(), bulkErr.Load(), shortOK, shortErr, slowMax, sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB, relay.ids.Load())
	if bulkErr.Load() != 0 || shortErr != 0 || shortOK < 10 || sa.LastConnectedAt != firstA || sb.LastConnectedAt != firstB {
		t.Fatal("low bandwidth traffic regression")
	}
}
