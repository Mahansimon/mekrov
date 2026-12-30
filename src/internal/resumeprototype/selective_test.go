package resumeprototype

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A higher authenticated generation must retire BOTH old attachment
// workers before sending on the new lane. Old data unacknowledged at
// migration is replayed, never opens a second backend socket.
func TestSelectiveReplacementPreservesBackend(t *testing.T) {
	raw := binding()
	id, _ := NewBinding(raw.Scope, 1)
	budget := NewBudget(32 * Block)
	r := NewRegistryWithHooks(raw.Scope, 4, budget, 8*Block, 3*time.Second, Hooks{AllowReplace: true})
	defer r.Close()
	app, local := pair(t)
	app.SetDeadline(time.Now().Add(3 * time.Second))
	var dials atomic.Int32
	f, e := r.Open(id, 1, func(context.Context) (net.Conn, error) { dials.Add(1); return local, nil })
	if e != nil {
		t.Fatal(e)
	}
	defer stop(t, f)
	old, oldPeer := pair(t)
	oldPeer.SetDeadline(time.Now().Add(2 * time.Second))
	oldDone := make(chan error, 1)
	go func() { oldDone <- r.Attach(context.Background(), id, 1, 1, old) }()
	kind, _, _ := readCreditFrame(t, oldPeer)
	if kind != ackFrame {
		t.Fatal(kind)
	}
	payload := bytes.Repeat([]byte{0x61}, Block)
	if _, e = app.Write(payload); e != nil {
		t.Fatal(e)
	}
	kind, off, p := readCreditFrame(t, oldPeer)
	if kind != dataFrame || off != 0 || !bytes.Equal(p, payload) {
		t.Fatal("old data")
	}
	// An unauthenticated binding is rejected without disturbing old lane.
	wrong := id
	wrong.Stream[15] ^= 1
	bad, _ := pair(t)
	if e = r.Attach(context.Background(), wrong, 1, 2, bad); !errors.Is(e, ErrBinding) {
		t.Fatal(e)
	}
	select {
	case <-oldDone:
		t.Fatal("wrong binding retired old lane")
	default:
	}
	fresh, freshPeer := pair(t)
	freshPeer.SetDeadline(time.Now().Add(2 * time.Second))
	newDone := make(chan error, 1)
	go func() { newDone <- r.Attach(context.Background(), id, 1, 2, fresh) }()
	kind, _, _ = readCreditFrame(t, freshPeer)
	if kind != ackFrame {
		t.Fatal(kind)
	}
	wait(t, oldDone)
	kind, off, p = readCreditFrame(t, freshPeer)
	if kind != dataFrame || off != 0 || !bytes.Equal(p, payload) {
		t.Fatal("replay does not match")
	}
	if e = writeFrame(freshPeer, ackFrame, Block, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = app.Write([]byte("next")); e != nil {
		t.Fatal(e)
	}
	kind, off, p = readCreditFrame(t, freshPeer)
	if kind != dataFrame || off != Block || string(p) != "next" {
		t.Fatal("continued data", kind, off, string(p))
	}
	if dials.Load() != 1 {
		t.Fatal("backend redial")
	}
	f.Close()
	wait(t, newDone)
}
