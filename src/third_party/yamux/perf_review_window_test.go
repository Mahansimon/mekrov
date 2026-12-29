package yamux

import (
	"bytes"
	"fmt"
	"io"
	"testing"
	"time"
)

// Verify actual per-stream credit and receive allocation with a deliberately
// stopped application reader. Different windows on paired ends must not break
// the protocol. A larger window explicitly admits more queued memory; a blocked
// receiver cannot safely be assumed to drain it promptly.
func TestPerfReviewWindowCredit(t *testing.T) {
	for _, win := range []uint32{512 * 1024, 4 * 1024 * 1024} {
		t.Run(fmt.Sprintf("receiver=%d", win), func(t *testing.T) {
			c1, c2 := testConnPipe(t)
			cf, sf := testConfNoKeepAlive(), testConfNoKeepAlive()
			cf.MaxStreamWindowSize = 512 * 1024
			sf.MaxStreamWindowSize = win
			cf.MaxFramePayload = 16*1024 - 12
			sf.MaxFramePayload = 16*1024 - 12
			cf.ReserveFrameHeadroom = true
			sf.ReserveFrameHeadroom = true
			c, s := testClientServerConfig(t, c1, c2, cf, sf)
			w, e := c.OpenStream()
			if e != nil {
				t.Fatal(e)
			}
			r, e := s.AcceptStream()
			if e != nil {
				t.Fatal(e)
			}
			defer w.Close()
			defer r.Close()
			w.SetWriteDeadline(time.Now().Add(3 * time.Second))
			data := bytes.Repeat([]byte{0x5a}, int(win))
			if n, e := w.Write(data); e != nil || n != len(data) {
				t.Fatalf("write %d %v", n, e)
			}
			deadline := time.Now().Add(2 * time.Second)
			var queued, capacity int
			var remaining uint32
			for {
				r.recvLock.Lock()
				if r.recvBuf != nil {
					queued = r.recvBuf.Len()
					capacity = r.recvBuf.Cap()
				}
				remaining = r.recvWindow
				r.recvLock.Unlock()
				if queued == len(data) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("buffered %d of %d", queued, len(data))
				}
				time.Sleep(time.Millisecond)
			}
			if remaining != 0 {
				t.Fatalf("credit not exhausted: %d", remaining)
			}
			t.Logf("stopped receiver: payload=%d bytes, backing capacity=%d bytes, credit=%d; 1700 fully stopped readers payload=%.1f MiB", queued, capacity, remaining, float64(1700*queued)/(1024*1024))
			w.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			if n, e := w.Write([]byte{1}); e == nil || n != 0 {
				t.Fatalf("exceeded peer flow-control credit %d %v", n, e)
			}
			w.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, e = io.ReadFull(r, data); e != nil {
				t.Fatal(e)
			}
			for _, b := range data {
				if b != 0x5a {
					t.Fatal("data changed")
				}
			}
			if n, e := w.Write([]byte{0x73}); e != nil || n != 1 {
				t.Fatalf("credit not restored %d %v", n, e)
			}
			var b [1]byte
			if _, e = io.ReadFull(r, b[:]); e != nil || b[0] != 0x73 {
				t.Fatalf("post-drain echo mismatch %v", e)
			}
		})
	}
}
