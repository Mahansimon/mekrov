package main

import (
	"strings"
	"testing"
)

func TestRealPlanAllCases(t *testing.T) {
	c, e := newServer("mkvcheck-abcd1234", "127.0.0.1", "reverse", "tcp", "balanced", "mekrov-tcp", 28000, 28012, 28013)
	if e != nil {
		t.Fatal(e)
	}
	p := realPlan{1, c.Name, c.Host, 28000, c.Token, c.CertPEM, c.NoisePublic, append([]string(nil), realCases...)}
	code, e := encodeRealPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	if len(code) > 3500 {
		t.Fatal("test link too long for mobile terminal")
	}
	if strings.Contains(code, "PRIVATE KEY") {
		t.Fatal("private key leakage")
	}
	q, e := decodeRealPlan(code)
	if e != nil {
		t.Fatal(e)
	}
	ports := map[string]bool{}
	for _, kind := range q.Cases {
		if strings.HasPrefix(kind, "frp-") {
			s := realFRPConfig(q, kind, "server", c.KeyPEM)
			if e = s.validate(); e != nil {
				t.Fatal(e)
			}
			continue
		}
		s, e := realCaseConfig(q, kind, "server", c.KeyPEM, c.NoisePrivate)
		if e != nil {
			t.Fatalf("%s server: %v", kind, e)
		}
		cl, e := realCaseConfig(q, kind, "client", "", "")
		if e != nil {
			t.Fatalf("%s client: %v", kind, e)
		}
		if s.PublishHost != "127.0.0.1" || cl.NoisePrivate != "" || s.TargetPort != cl.TargetPort {
			t.Fatal("unsafe or mismatched test configuration")
		}
		for _, ep := range s.Endpoints {
			key := ep.Address
			if isUDPTransport(ep.Transport) {
				key += "udp"
			} else {
				key += "tcp"
			}
			if ports[key] {
				t.Fatalf("port conflict %s", key)
			}
			ports[key] = true
		}
	}
}
