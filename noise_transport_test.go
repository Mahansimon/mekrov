package main

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type tapConn struct {
	net.Conn
	mu   sync.Mutex
	data bytes.Buffer
}

func (t *tapConn) Write(p []byte) (int, error) {
	t.mu.Lock()
	t.data.Write(p)
	t.mu.Unlock()
	return t.Conn.Write(p)
}
func TestMekrovTCPv2Encrypted(t *testing.T) {
	c, e := newServer("lab", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 8443, 2053, 2053)
	if e != nil {
		t.Fatal(e)
	}
	l, _ := makePair(c)
	client, _ := parsePair(l)
	if client.NoisePrivate != "" || client.NoisePublic != c.NoisePublic {
		t.Fatal("key disclosure or mismatch")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tapped := &tapConn{Conn: b}
	type result struct {
		conn net.Conn
		err  error
	}
	ready := make(chan result, 1)
	go func() { r, err := noiseHandshake(a, c, true); ready <- result{r, err} }()
	cl, e := noiseHandshake(tapped, client, false)
	if e != nil {
		t.Fatal(e)
	}
	defer cl.Close()
	sr := <-ready
	if sr.err != nil {
		t.Fatal(sr.err)
	}
	defer sr.conn.Close()
	m := []byte("MEKROV test plaintext must not be visible on wire")
	done := make(chan error, 1)
	go func() { _, e := cl.Write(m); done <- e }()
	sr.conn.SetDeadline(time.Now().Add(3 * time.Second))
	g := make([]byte, len(m))
	if _, e = io.ReadFull(sr.conn, g); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(m, g) {
		t.Fatal("corrupt payload")
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	tapped.mu.Lock()
	contains := bytes.Contains(tapped.data.Bytes(), m)
	tapped.mu.Unlock()
	if contains {
		t.Fatal("plaintext leaked")
	}
}
