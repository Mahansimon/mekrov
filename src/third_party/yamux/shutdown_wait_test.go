package yamux

import (
	"bytes"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

// Simulate the interval between announcing session shutdown and the
// receive loop completing. Data already delivered by the receiver is
// still readable; write-window waiters must stop without waiting for
// per-stream retirement.
func TestShutdownWaitDoesNotSpinOrLoseBufferedData(t *testing.T) {
	sess := &Session{shutdownCh: make(chan struct{}), recvDoneCh: make(chan struct{}), config: DefaultConfig()}
	r := newStream(sess, 1, streamEstablished)
	w := newStream(sess, 2, streamEstablished)
	atomic.StoreUint32(&w.sendWindow, 0)
	close(sess.shutdownCh)
	// The buffered payload arrives while the receive loop finishes.
	got := make(chan error, 1)
	go func() {
		var b [4]byte
		_, err := io.ReadFull(r, b[:])
		if err == nil && string(b[:]) != "last" {
			err = io.ErrUnexpectedEOF
		}
		got <- err
	}()
	wrote := make(chan error, 1)
	go func() { _, err := w.Write([]byte("x")); wrote <- err }()
	select {
	case e := <-wrote:
		if e != ErrSessionShutdown {
			t.Fatalf("write: %v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("write waits for retirement")
	}
	select {
	case e := <-got:
		t.Fatalf("read returned before receive completed: %v", e)
	case <-time.After(20 * time.Millisecond):
	}
	r.recvLock.Lock()
	r.recvBuf = bytes.NewBufferString("last")
	r.recvLock.Unlock()
	close(sess.recvDoneCh)
	select {
	case e := <-got:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("buffered read hung")
	}
	var p [1]byte
	if n, e := r.Read(p[:]); n != 0 || e != io.EOF {
		t.Fatalf("drain: %d %v", n, e)
	}
}

func TestShutdownReadDeadlineStillAppliesBeforeReceiverExit(t *testing.T) {
	sess := &Session{shutdownCh: make(chan struct{}), recvDoneCh: make(chan struct{}), config: DefaultConfig()}
	r := newStream(sess, 1, streamEstablished)
	close(sess.shutdownCh)
	if e := r.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); e != nil {
		t.Fatal(e)
	}
	var b [1]byte
	if n, e := r.Read(b[:]); n != 0 || e != ErrTimeout {
		t.Fatalf("deadline: %d %v", n, e)
	}
	close(sess.recvDoneCh)
	if e := r.SetReadDeadline(time.Time{}); e != nil {
		t.Fatal(e)
	}
	if n, e := r.Read(b[:]); n != 0 || e != io.EOF {
		t.Fatalf("read after receiver completion: %d %v", n, e)
	}
}
