package resumeprototype

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type blockedDestination struct {
	net.Conn
	started              chan struct{}
	closed               chan struct{}
	writeOnce, closeOnce sync.Once
}

func (c *blockedDestination) Write(p []byte) (int, error) {
	c.writeOnce.Do(func() { close(c.started) })
	<-c.closed
	return 0, io.ErrClosedPipe
}
func (c *blockedDestination) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type doneCarrier struct {
	net.Conn
	done <-chan struct{}
}

func (c *doneCarrier) ResumeCarrierDone() <-chan struct{} { return c.done }

// Destination Write can remain blocked even though the carrier and its
// sender are idle. Physical session shutdown must start detached grace;
// expiry closes local socket and retires both workers.
func TestPhysicalCarrierDoneStartsGraceDuringBlockedDestination(t *testing.T) {
	_, local := pair(t)
	blocked := &blockedDestination{Conn: local, started: make(chan struct{}), closed: make(chan struct{})}
	id := binding()
	budget := NewBudget(8 * Block)
	f, e := NewFlowWithHooks(blocked, id, budget, 2*Block, 120*time.Millisecond, Hooks{AutoComplete: true, BulkBatch: 1})
	if e != nil {
		t.Fatal(e)
	}
	defer stop(t, f)
	lane, peer := pair(t)
	physicalDone := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- f.RunLane(context.Background(), id, &doneCarrier{lane, physicalDone}) }()
	peer.SetDeadline(time.Now().Add(time.Second))
	if e = writeFrame(peer, dataFrame, 0, []byte("blocked")); e != nil {
		t.Fatal(e)
	}
	select {
	case <-blocked.started:
	case <-time.After(time.Second):
		t.Fatal("destination not blocked")
	}
	close(physicalDone)
	select {
	case <-f.Done():
	case <-time.After(time.Second):
		t.Fatal("physical carrier shutdown did not start detached grace")
	}
	wait(t, done)
	if _, _, _, _, e = f.Snapshot(); !errors.Is(e, ErrGrace) {
		t.Fatalf("expected grace expiry, got %v", e)
	}
	if used, _ := budget.Stats(); used != 0 {
		t.Fatal("leaked payload budget", used)
	}
}
