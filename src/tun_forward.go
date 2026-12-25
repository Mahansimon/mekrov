// Private overlay port forwarding is explicit and scoped to the paired peer.
// No global NAT, IP forwarding sysctls or firewall rules are installed.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

func tunPublishedSide(c Config) bool {
	return c.Role == "server" && c.Direction == "reverse" || c.Role == "client" && c.Direction == "direct"
}
func prepareTunForward(c *Config, proto string, published, target int) {
	h := sha256.Sum256([]byte(c.Name))
	relay := 40000 + int(binary.BigEndian.Uint16(h[:2]))%20000
	for relay == target || relay == published {
		relay++
		if relay > 60000 {
			relay = 40000
		}
	}
	c.TUNForward = proto
	c.TUNRelayPort = relay
	c.ServicePort = published
	c.TargetPort = target
	// Derive a separate private address pair for this named instance.
	// If an existing interface conflicts, the actual TUN initializer refuses it.
	idx := int(binary.BigEndian.Uint16(h[2:4])) % 16384
	oct3, base := idx/64, (idx%64)*4
	a := fmt.Sprintf("10.77.%d.%d/30", oct3, base+1)
	b := fmt.Sprintf("10.77.%d.%d/30", oct3, base+2)
	v6a := fmt.Sprintf("fd77:4d45:4b52:%x::1/126", idx)
	v6b := fmt.Sprintf("fd77:4d45:4b52:%x::2/126", idx)
	if c.Role == "server" {
		c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = a, b, v6a, v6b
	} else {
		c.Overlay4, c.Peer4, c.Overlay6, c.Peer6 = b, a, v6b, v6a
	}
}

type localForwarder struct {
	ctx         context.Context
	cancel      context.CancelFunc
	ln          net.Listener
	udp         *net.UDPConn
	target      string
	mu          sync.Mutex
	connections map[net.Conn]struct{}
	flows       map[string]*udpRelay
	gate        *adaptiveGate
	once        sync.Once
	wg          sync.WaitGroup
}
type udpRelay struct {
	conn *net.UDPConn
	peer *net.UDPAddr
}

func startTUNForward(e *Engine) (*localForwarder, error) {
	c := e.c
	listen, target := "", ""
	if tunPublishedSide(c) {
		listen = addrFor(publishedHost(c), c.ServicePort)
		target = addrFor(parsedAddr(c.Peer4).String(), c.TUNRelayPort)
	} else {
		listen = addrFor(parsedAddr(c.Overlay4).String(), c.TUNRelayPort)
		target = addrFor(c.TargetHost, c.TargetPort)
	}
	return newLocalForwarderWithGate(e.ctx, c.TUNForward, listen, target, e.gate)
}
func newLocalForwarder(parent context.Context, proto, listen, target string, max int) (*localForwarder, error) {
	return newLocalForwarderWithGate(parent, proto, listen, target, newAdaptiveGate(Config{MaxStreams: max, CapacityMode: "fixed"}))
}
func newLocalForwarderWithGate(parent context.Context, proto, listen, target string, gate *adaptiveGate) (*localForwarder, error) {
	ctx, cancel := context.WithCancel(parent)
	p := &localForwarder{ctx: ctx, cancel: cancel, target: target, connections: map[net.Conn]struct{}{}, flows: map[string]*udpRelay{}, gate: gate}
	if proto == "tcp" {
		ln, e := net.Listen("tcp", listen)
		if e != nil {
			cancel()
			return nil, e
		}
		p.ln = ln
		p.wg.Add(1)
		go func() { defer p.wg.Done(); p.tcpLoop() }()
	} else if proto == "udp" {
		a, e := net.ResolveUDPAddr("udp", listen)
		if e != nil {
			cancel()
			return nil, e
		}
		u, e := net.ListenUDP("udp", a)
		if e != nil {
			cancel()
			return nil, e
		}
		p.udp = u
		p.wg.Add(1)
		go func() { defer p.wg.Done(); p.udpLoop() }()
	} else {
		cancel()
		return nil, fmt.Errorf("unsupported forwarding protocol")
	}
	return p, nil
}
func (p *localForwarder) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		c.Close()
		return false
	}
	p.connections[c] = struct{}{}
	return true
}
func (p *localForwarder) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.connections, c)
	p.mu.Unlock()
	c.Close()
}
func (p *localForwarder) tcpLoop() {
	for {
		a, e := p.ln.Accept()
		if e != nil {
			return
		}
		if p.gate.Acquire() {
			if !p.track(a) {
				p.gate.Release()
				return
			}
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer func() { p.gate.Release(); p.untrack(a) }()
				b, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(p.ctx, "tcp", p.target)
				if e != nil {
					return
				}
				if !p.track(b) {
					return
				}
				defer p.untrack(b)
				done := make(chan struct{}, 2)
				f := func(dst, src net.Conn) { io.Copy(dst, src); closeWrite(dst); done <- struct{}{} }
				go f(a, b)
				go f(b, a)
				select {
				case <-done:
				case <-p.ctx.Done():
				}
				select {
				case <-done:
				case <-p.ctx.Done():
				case <-time.After(15 * time.Second):
				}
			}()
		} else {
			a.Close()
		}
	}
}
func (p *localForwarder) udpLoop() {
	dst, e := net.ResolveUDPAddr("udp", p.target)
	if e != nil {
		return
	}
	b := make([]byte, 65507)
	for {
		n, a, e := p.udp.ReadFromUDP(b)
		if e != nil {
			return
		}
		key := a.String()
		p.mu.Lock()
		f := p.flows[key]
		if p.ctx.Err() != nil {
			p.mu.Unlock()
			return
		}
		if f == nil && p.gate.Acquire() {
			c, e := net.DialUDP("udp", nil, dst)
			if e == nil {
				f = &udpRelay{c, a}
				p.flows[key] = f
				p.wg.Add(1)
				go func() { defer p.wg.Done(); p.udpReply(key, f) }()
			} else {
				p.gate.Release()
			}
		}
		p.mu.Unlock()
		if f != nil {
			f.conn.SetWriteDeadline(time.Now().Add(time.Second))
			f.conn.Write(b[:n])
		}
	}
}
func (p *localForwarder) udpReply(key string, f *udpRelay) {
	defer f.conn.Close()
	defer func() {
		p.mu.Lock()
		if p.flows[key] == f {
			delete(p.flows, key)
			p.gate.Release()
		}
		p.mu.Unlock()
	}()
	b := make([]byte, 65507)
	for {
		f.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, e := f.conn.Read(b)
		if e != nil {
			return
		}
		if _, e = p.udp.WriteToUDP(b[:n], f.peer); e != nil {
			return
		}
	}
}
func (p *localForwarder) Close() {
	p.once.Do(func() {
		p.cancel()
		if p.ln != nil {
			p.ln.Close()
		}
		if p.udp != nil {
			p.udp.Close()
		}
		p.mu.Lock()
		for c := range p.connections {
			c.Close()
		}
		for _, f := range p.flows {
			f.conn.Close()
		}
		p.mu.Unlock()
		p.wg.Wait()
	})
}
