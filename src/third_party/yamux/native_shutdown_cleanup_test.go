package yamux

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"
)

// A real local carrier is closed while half-closed streams retain buffered
// data and their close timers. A retained stream must still drain unread
// payload and EOF, but the retired session must not pin all its siblings.
func TestNativeShutdownReclaimsResources(t *testing.T) {
	const count = 128
	cfg := testConfNoKeepAlive()
	cfg.AcceptBacklog = count + 4
	cfg.ConnectionWriteTimeout = 2 * time.Second
	cfg.StreamCloseTimeout = 15 * time.Second
	cfg.IsolateStreamOpenTimeout = true
	cfg.ReserveFrameHeadroom = true
	cfg.ReleaseClosedSessionResources = true
	ca, cb := testConnPipe(t)
	client, server := testClientServerConfig(t, ca, cb, cfg.Clone(), cfg.Clone())
	data := bytes.Repeat([]byte("abcdefgh"), 1024)
	streams := make([]*Stream, 0, count)
	var timers []*time.Timer
	for i := 0; i < count; i++ {
		c, err := client.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		s, err := server.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s.stateLock.Lock()
		if s.closeTimer == nil {
			s.stateLock.Unlock()
			t.Fatal("expected active close timer")
		}
		timers = append(timers, s.closeTimer)
		s.stateLock.Unlock()
		streams = append(streams, s)
	}
	// An unaccepted SYN occupies the inbound queue, too.
	if _, err := client.OpenStream(); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	// The old engine still owns all unread buffer references via its map.
	retainedBytes := 0
	server.streamLock.Lock()
	remaining := len(server.streams)
	for _, s := range server.streams {
		s.recvLock.Lock()
		if s.recvBuf != nil {
			retainedBytes += s.recvBuf.Cap()
		}
		s.recvLock.Unlock()
	}
	server.streamLock.Unlock()
	pendingTimers := 0
	storedTimers := 0
	for i, s := range streams {
		s.stateLock.Lock()
		if s.closeTimer != nil {
			storedTimers++
		}
		s.stateLock.Unlock()
		// Stop reports whether the callback was still scheduled when Close returned.
		// Calling it also cleans the fixture immediately on baseline failure.
		if timers[i].Stop() {
			pendingTimers++
		}
	}
	t.Logf("after real session.Close(): tracked=%d pending_accept=%d retained_recv_capacity_bytes=%d stored_close_timers=%d still_scheduled_callbacks=%d", remaining, len(server.acceptCh), retainedBytes, storedTimers, pendingTimers)
	got, err := io.ReadAll(streams[0])
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("buffered payload/EOF changed: len=%d err=%v", len(got), err)
	}
	t.Logf("retained stream drained %d exact bytes to EOF", len(got))
	if remaining != 0 || len(server.acceptCh) != 0 || pendingTimers != 0 || storedTimers != 0 {
		t.Error("dead carrier still retains closed streams or timer callbacks")
	}
}

// Force an OpenStream between the initial shutdown check and map registration.
// Closing concurrently must not insert into detached bookkeeping or hang.
func TestNativeShutdownConcurrentOpen(t *testing.T) {
	cfg := testConfNoKeepAlive()
	cfg.IsolateStreamOpenTimeout = true
	cfg.ReserveFrameHeadroom = true
	cfg.ReleaseClosedSessionResources = true
	ca, cb := testConnPipe(t)
	client, _ := testClientServerConfig(t, ca, cb, cfg.Clone(), cfg.Clone())
	client.streamLock.Lock()
	openErr := make(chan error, 1)
	go func() { _, err := client.OpenStream(); openErr <- err }()
	until := time.Now().Add(time.Second)
	for len(client.synCh) == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if len(client.synCh) == 0 {
		client.streamLock.Unlock()
		t.Fatal("open did not acquire SYN credit")
	}
	closed := make(chan struct{})
	go func() { client.Close(); close(closed) }()
	select {
	case <-client.shutdownCh:
	case <-time.After(time.Second):
		client.streamLock.Unlock()
		t.Fatal("close did not announce shutdown")
	}
	client.streamLock.Unlock()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("close hung")
	}
	select {
	case err := <-openErr:
		if err != ErrSessionShutdown {
			t.Fatalf("open error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("open hung")
	}
	if n := client.NumStreams(); n != 0 {
		t.Fatalf("stale stream registered: %d", n)
	}
}

// Native concurrent Open/Accept/Close is exercised against a real local mux.
func TestNativeShutdownConcurrentOpenAccept(t *testing.T) {
	cfg := testConfNoKeepAlive()
	cfg.IsolateStreamOpenTimeout = true
	cfg.ReserveFrameHeadroom = true
	cfg.ReleaseClosedSessionResources = true
	ca, cb := testConnPipe(t)
	client, server := testClientServerConfig(t, ca, cb, cfg.Clone(), cfg.Clone())
	var tasks sync.WaitGroup
	for i := 0; i < 32; i++ {
		tasks.Add(2)
		go func() {
			defer tasks.Done()
			s, e := client.OpenStream()
			if e == nil {
				_ = s.Close()
			}
		}()
		go func() {
			defer tasks.Done()
			s, e := server.AcceptStream()
			if e == nil {
				_ = s.Close()
			}
		}()
	}
	client.Close()
	server.Close()
	done := make(chan struct{})
	go func() { tasks.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent open/accept hung on shutdown")
	}
	if client.NumStreams() != 0 || server.NumStreams() != 0 {
		t.Fatalf("retained streams: %d/%d", client.NumStreams(), server.NumStreams())
	}
}

// Normal FIN/FIN completion releases the timer but preserves the response
// even if the receiving application waits until after both FINs to read.
func TestNativeShutdownGracefulFIN(t *testing.T) {
	cfg := testConfNoKeepAlive()
	cfg.StreamCloseTimeout = 15 * time.Second
	cfg.ReleaseClosedSessionResources = true
	ca, cb := testConnPipe(t)
	client, server := testClientServerConfig(t, ca, cb, cfg.Clone(), cfg.Clone())
	c, e := client.OpenStream()
	if e != nil {
		t.Fatal(e)
	}
	s, e := server.AcceptStream()
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("buffered before both fins")
	if _, e = c.Write(data); e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s.stateLock.Lock()
	timer := s.closeTimer
	s.stateLock.Unlock()
	if timer == nil {
		t.Fatal("expected timer")
	}
	if e = c.Close(); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Second)
	for server.NumStreams() != 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if server.NumStreams() != 0 {
		t.Fatal("graceful FIN did not release stream")
	}
	s.stateLock.Lock()
	stored := s.closeTimer
	s.stateLock.Unlock()
	if stored != nil || timer.Stop() {
		t.Fatal("graceful close retained timer")
	}
	got, e := io.ReadAll(s)
	if e != nil || !bytes.Equal(got, data) {
		t.Fatalf("buffered data/EOF failed: %q %v", got, e)
	}
}

// Timer expiry on an otherwise healthy carrier still resets the retired
// stream (stopping the timer from its own callback is safe).
func TestNativeShutdownCloseTimeoutStillResets(t *testing.T) {
	cfg := testConfNoKeepAlive()
	cfg.StreamCloseTimeout = 25 * time.Millisecond
	cfg.ReleaseClosedSessionResources = true
	ca, cb := testConnPipe(t)
	client, server := testClientServerConfig(t, ca, cb, cfg.Clone(), cfg.Clone())
	c, e := client.OpenStream()
	if e != nil {
		t.Fatal(e)
	}
	s, e := server.AcceptStream()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Second)
	for (client.NumStreams() != 0 || server.NumStreams() != 0) && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if client.NumStreams() != 0 || server.NumStreams() != 0 {
		t.Fatal("close timeout failed to retire stream")
	}
	if _, e = c.Write([]byte("late")); e != ErrConnectionReset {
		t.Fatalf("expected RST, got %v", e)
	}
	if _, e = client.Ping(); e != nil {
		t.Fatalf("shared carrier was affected: %v", e)
	}
	s.stateLock.Lock()
	stored := s.closeTimer
	s.stateLock.Unlock()
	if stored != nil {
		t.Fatal("fired close timer retained")
	}
}
