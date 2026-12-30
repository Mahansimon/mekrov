package yamux

import "testing"

func TestExplicitInteractiveDataBound(t *testing.T) {
	cfg := DefaultConfig()
	s := &Session{config: cfg, controlCh: make(chan *sendReady, 1), interactiveCh: make(chan *sendReady, 1), sendCh: make(chan *sendReady, 1)}
	h := make(header, headerSize)
	h.encode(typeData, 0, 1, 4096)
	if s.dataWriteQueue(h, 4096, false) != s.sendCh {
		t.Fatal("ordinary 4KiB changed")
	}
	if s.dataWriteQueue(h, 4096, true) != s.interactiveCh {
		t.Fatal("hint ignored")
	}
	if s.dataWriteQueue(h, 8192, true) != s.sendCh {
		t.Fatal("bulk escaped bound")
	}
	h.encode(typePing, flagSYN, 0, 0)
	if s.dataWriteQueue(h, 0, true) != s.controlCh {
		t.Fatal("control changed")
	}
}
