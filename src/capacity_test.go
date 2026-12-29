package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func capacityPair(t *testing.T, carrier string, limit int) (*Engine, *Engine, int) {
	t.Helper()
	return capacityPairMode(t, carrier, limit, "fixed")
}
func capacityPairMode(t *testing.T, carrier string, limit int, mode string) (*Engine, *Engine, int) {
	t.Helper()
	return capacityPairModeBeforeStart(t, carrier, limit, mode, nil)
}
func capacityPairModeBeforeStart(t *testing.T, carrier string, limit int, mode string, prepare func(*Engine, *Engine)) (*Engine, *Engine, int) {
	t.Helper()
	control, published, target := freePort(t, isUDPTransport(carrier)), freePort(t, false), echoTCP(t)
	s, e := newServer("capacity", "127.0.0.1", "reverse", "tcp", "balanced", carrier, control, published, target)
	if e != nil {
		t.Fatal(e)
	}
	s.ListenHost = "127.0.0.1"
	s.MaxStreams = limit
	s.CapacityMode = mode
	s.HealthIntervalSec = 1
	s.HealthTimeoutSec = 1
	link, e := makePair(s)
	if e != nil {
		t.Fatal(e)
	}
	c, e := parsePair(link)
	if e != nil {
		t.Fatal(e)
	}
	c.ListenHost = "127.0.0.1"
	c.MaxStreams = limit
	c.CapacityMode = mode
	c.HealthIntervalSec = 1
	c.HealthTimeoutSec = 1
	a, e := NewEngine(s)
	if e != nil {
		t.Fatal(e)
	}
	b, e := NewEngine(c)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close(); b.Close(); a.Wait(); b.Wait() })
	if prepare != nil {
		prepare(a, b)
	}
	if e = a.Start(); e != nil {
		t.Fatal(e)
	}
	if e = b.Start(); e != nil {
		t.Fatal(e)
	}
	waitOnline(t, a, b)
	return a, b, published
}
func openCapacity(t *testing.T, published, n int) []net.Conn {
	t.Helper()
	var cs []net.Conn
	t.Cleanup(func() {
		for _, c := range cs {
			c.Close()
		}
	})
	for i := 0; i < n; i++ {
		c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", published), 3*time.Second)
		if e != nil {
			t.Fatalf("connection %d: %v", i, e)
		}
		cs = append(cs, c)
		if e = capacityEcho(c, i); e != nil {
			t.Fatalf("echo %d: %v", i, e)
		}
	}
	return cs
}
func capacityEcho(c net.Conn, i int) error {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b := []byte("capacity-" + strconv.Itoa(i))
	if _, e := c.Write(b); e != nil {
		return e
	}
	out := make([]byte, len(b))
	if _, e := io.ReadFull(c, out); e != nil {
		return e
	}
	if !bytes.Equal(b, out) {
		return io.ErrUnexpectedEOF
	}
	c.SetDeadline(time.Time{})
	return nil
}

// The pre-fix server consumed a slot for its authenticated carrier itself.
// Seven actual connections then starved the old 8-slot control plane.
func TestCapacityHealthRegression(t *testing.T) {
	a, b, p := capacityPair(t, "mekrov-tcp", 8)
	cs := openCapacity(t, p, 7)
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	time.Sleep(8 * time.Second)
	for i, c := range cs {
		if e := capacityEcho(c, i); e != nil {
			t.Fatalf("established session %d lost: %v", i, e)
		}
	}
	if a.Status().Active == "" || b.Status().Active == "" || a.Status().LastConnectedAt != firstA || b.Status().LastConnectedAt != firstB {
		t.Fatalf("authenticated carrier changed under capacity: server=%+v client=%+v", a.Status(), b.Status())
	}
}
func checkCapacityAPI(t *testing.T, e *Engine) {
	t.Helper()
	_ = capacityAPI(t, e, true)
}
func capacityAPI(t *testing.T, e *Engine, full bool) Stats {
	t.Helper()
	if e.api == nil {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		e.startManagementListener(ln)
	}
	conn, err := net.DialTimeout("tcp", e.api.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if err = json.NewEncoder(conn).Encode(map[string]string{"action": "status"}); err != nil {
		t.Fatal(err)
	}
	var status Stats
	if err = json.NewDecoder(conn).Decode(&status); err != nil {
		t.Fatalf("management API starved: %v", err)
	}
	if (full && status.StreamSlotsUsed != status.StreamLimit) || status.Active == "" {
		t.Fatalf("expected online peer and valid capacity: %+v", status)
	}
	return status
}
func rejectExtra(t *testing.T, p int) {
	t.Helper()
	c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", p), time.Second)
	if e != nil {
		return
	}
	defer c.Close()
	if e = capacityEcho(c, 999); e == nil {
		t.Fatal("over-capacity stream admitted")
	}
}
func TestCapacityAtLimitAndManagement(t *testing.T) {
	for _, carrier := range []string{"mekrov-tcp", "quic", "wss"} {
		t.Run(carrier, func(t *testing.T) {
			a, b, p := capacityPair(t, carrier, 8)
			cs := openCapacity(t, p, 8)
			firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
			checkCapacityAPI(t, a)
			checkCapacityAPI(t, b)
			rejectExtra(t, p)
			time.Sleep(4 * time.Second)
			checkCapacityAPI(t, a)
			checkCapacityAPI(t, b)
			for i, c := range cs {
				if e := capacityEcho(c, i); e != nil {
					t.Fatal(e)
				}
			}
			if a.Status().LastConnectedAt != firstA || b.Status().LastConnectedAt != firstB || a.Status().CapacityRejected == 0 {
				t.Fatal("capacity rejection must not reset route")
			}
		})
	}
}
func TestCapacityReal512(t *testing.T) {
	if os.Getenv("MEKROV_CAPACITY_TEST") != "1" {
		t.Skip("set MEKROV_CAPACITY_TEST=1")
	}
	a, b, p := capacityPair(t, "mekrov-tcp", 512)
	cs := openCapacity(t, p, 512)
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	checkCapacityAPI(t, a)
	checkCapacityAPI(t, b)
	for i := 0; i < 16; i++ {
		rejectExtra(t, p)
	}
	until := time.Now().Add(60 * time.Second)
	var wg sync.WaitGroup
	errs := make(chan error, len(cs))
	var total atomic.Uint64
	for i, c := range cs {
		wg.Add(1)
		go func(i int, c net.Conn) {
			defer wg.Done()
			block := bytes.Repeat([]byte{byte(i%251 + 1)}, 4096)
			got := make([]byte, len(block))
			for time.Now().Before(until) {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, e := c.Write(block); e != nil {
					errs <- fmt.Errorf("session %d: %w", i, e)
					return
				}
				if _, e := io.ReadFull(c, got); e != nil {
					errs <- fmt.Errorf("session %d: %w", i, e)
					return
				}
				if !bytes.Equal(block, got) {
					errs <- fmt.Errorf("session %d corrupt", i)
					return
				}
				total.Add(uint64(len(block)))
				time.Sleep(200 * time.Millisecond)
			}
		}(i, c)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			checkCapacityAPI(t, a)
			checkCapacityAPI(t, b)
			rejectExtra(t, p)
			if a.Status().LastConnectedAt != firstA || b.Status().LastConnectedAt != firstB {
				t.Fatal("carrier reconnected under load")
			}
		case <-done:
			close(errs)
			for e := range errs {
				t.Error(e)
			}
			if a.Status().LastConnectedAt != firstA || b.Status().LastConnectedAt != firstB {
				t.Fatal("carrier reconnected under load")
			}
			t.Logf("512 established sessions retained for 60s; %d bytes each way; %d rejected extra connections; no carrier reconnection", total.Load(), a.Status().CapacityRejected)
			return
		}
	}
}

// A reconnect storm can consume capacity even while CPU and RAM are free if
// terminal streams fail to release admission slots. Exercise thousands of
// short connections while keeping existing streams alive, then check exact
// slot reclamation and payload integrity before and after the burst.
func TestPeakChurnReclaimsSlots(t *testing.T) {
	const held, workers, iterations = 256, 32, 100
	a, b, p := capacityPair(t, "mekrov-tcp", 512)
	cs := openCapacity(t, p, held)
	firstA, firstB := a.Status().LastConnectedAt, b.Status().LastConnectedAt
	var wg sync.WaitGroup
	failures := make(chan error, workers)
	var finished atomic.Int64
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				c, err := net.DialTimeout("tcp", addrFor("127.0.0.1", p), 3*time.Second)
				if err == nil {
					err = capacityEcho(c, worker*iterations+i)
					_ = c.Close()
				}
				if err != nil {
					failures <- fmt.Errorf("worker %d iteration %d: %w", worker, i, err)
					return
				}
				finished.Add(1)
			}
		}(worker)
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	if finished.Load() != workers*iterations {
		t.Fatalf("only %d churn connections completed", finished.Load())
	}
	for i, c := range cs {
		if err := capacityEcho(c, i); err != nil {
			t.Fatalf("retained stream %d failed: %v", i, err)
		}
	}
	waitSlots := func(want int) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) && (a.gate.Snapshot().Used != want || b.gate.Snapshot().Used != want) {
			time.Sleep(25 * time.Millisecond)
		}
		if a.gate.Snapshot().Used != want || b.gate.Snapshot().Used != want {
			t.Fatalf("slot reclamation: want %d, got %d/%d", want, a.gate.Snapshot().Used, b.gate.Snapshot().Used)
		}
	}
	waitSlots(held)
	if a.Status().LastConnectedAt != firstA || b.Status().LastConnectedAt != firstB {
		t.Fatal("carrier reconnected during churn")
	}
	for _, c := range cs {
		_ = c.Close()
	}
	waitSlots(0)
	t.Logf("verified %d burst connections, %d retained streams, all data slots released, no carrier reconnect", finished.Load(), held)
}
