package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestForwardProxyTCPUDP(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		t.Run(proto, func(t *testing.T) {
			target := 0
			if proto == "tcp" {
				target = echoTCP(t)
			} else {
				target = echoUDP(t)
			}
			p, e := newLocalForwarder(context.Background(), proto, "127.0.0.1:0", addrFor("127.0.0.1", target), 64)
			if e != nil {
				t.Fatal(e)
			}
			defer p.Close()
			addr := ""
			if proto == "tcp" {
				addr = p.ln.Addr().String()
			} else {
				addr = p.udp.LocalAddr().String()
			}
			c, e := net.Dial(proto, addr)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			b := []byte("TUN port forward verified")
			if _, e = c.Write(b); e != nil {
				t.Fatal(e)
			}
			g := make([]byte, len(b))
			if _, e = io.ReadFull(c, g); e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(b, g) {
				t.Fatal("payload mismatch")
			}
		})
	}
}
func TestTUNPairingPreservesForwardPorts(t *testing.T) {
	c, e := newServer("lab", "127.0.0.1", "reverse", "tun", "stability", "mekrov-tcp", 8443, 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	prepareTunForward(&c, "udp", 2053, 2054)
	if e = c.Validate(); e != nil {
		t.Fatal(e)
	}
	l, _ := makePair(c)
	other, e := parsePair(l)
	if e != nil {
		t.Fatal(e)
	}
	if other.TUNForward != "udp" || other.ServicePort != 2053 || other.TargetPort != 2054 || other.TUNRelayPort != c.TUNRelayPort || other.Peer4 != c.Overlay4 {
		t.Fatal("forwarding fields lost in pairing")
	}
}
