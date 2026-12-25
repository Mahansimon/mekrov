package yamux

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestIsolatedPendingOpenKeepsExistingStream(t *testing.T) {
	x, y := net.Pipe()
	cfg := DefaultConfig()
	cfg.EnableKeepAlive = false
	cfg.PriorityControl = true
	cfg.IsolateStreamOpenTimeout = true
	cfg.StreamOpenTimeout = 120 * time.Millisecond
	cfg.ConnectionWriteTimeout = time.Second
	cfg.SendQueueSize = 8
	a, err := Client(x, cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Server(y, cfg.Clone())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()
	live, err := a.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := b.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	defer remote.Close()
	// Second stream's remote application deliberately doesn't accept it.
	doomed, err := a.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if a.IsClosed() || b.IsClosed() {
		t.Fatal("one stalled open destroyed an established carrier")
	}
	a.streamLock.Lock()
	pending := len(a.inflight)
	_, exists := a.streams[doomed.id]
	a.streamLock.Unlock()
	if pending != 0 || exists || len(a.synCh) != 0 {
		t.Fatalf("pending open leaked: %d %v slots=%d", pending, exists, len(a.synCh))
	}
	done := make(chan error, 1)
	go func() { _, e := live.Write([]byte("still alive")); done <- e }()
	read := make([]byte, 11)
	_ = remote.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := io.ReadFull(remote, read); e != nil || string(read) != "still alive" {
		t.Fatalf("existing stream lost: %q %v", read, e)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if _, err = a.PingContext(context.Background()); err != nil {
		t.Fatal(err)
	}
}
