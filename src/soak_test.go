package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMekrovSoak(t *testing.T) {
	sec, _ := strconv.Atoi(os.Getenv("MEKROV_SOAK_SECONDS"))
	if sec <= 0 {
		t.Skip("set MEKROV_SOAK_SECONDS")
	}
	if sec > 600 {
		sec = 600
	}
	a, b, p := makeEngines(t, "mekrov-tcp", "tcp", "reverse")
	var wg sync.WaitGroup
	errCh := make(chan error, 100)
	var ok atomic.Uint64
	var transferred atomic.Uint64
	start := time.Now()
	until := start.Add(time.Duration(sec+2) * time.Second)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, e := net.DialTimeout("tcp", addrFor("127.0.0.1", p), 5*time.Second)
			if e != nil {
				errCh <- e
				return
			}
			defer c.Close()
			data := bytes.Repeat([]byte{byte(i%251 + 1)}, 8192)
			got := make([]byte, len(data))
			first := time.Now()
			for time.Now().Before(until) {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, e = c.Write(data); e != nil {
					errCh <- e
					return
				}
				if _, e = io.ReadFull(c, got); e != nil {
					errCh <- e
					return
				}
				if !bytes.Equal(data, got) {
					errCh <- io.ErrUnexpectedEOF
					return
				}
				transferred.Add(uint64(len(data)))
				time.Sleep(50 * time.Millisecond)
			}
			if time.Since(first) < time.Duration(sec)*time.Second {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			ok.Add(1)
		}(i)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			t.Logf("soak %ds active=%d transferred=%d routes=%v", int(time.Since(start).Seconds()), a.connections.Load(), transferred.Load(), a.Status().Routes)
		case <-done:
			close(errCh)
			for e := range errCh {
				t.Error(e)
			}
			if ok.Load() != 100 {
				t.Errorf("only %d users successful", ok.Load())
			}
			t.Logf("100 users %ds actual verified each direction=%d bytes average %.1f Mbps server=%+v client=%+v", sec, transferred.Load(), float64(transferred.Load())*8/time.Since(start).Seconds()/1e6, a.Status(), b.Status())
			return
		}
	}
}
