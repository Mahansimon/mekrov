package yamux

import (
	"bytes"
	"io"
	"log"
	"testing"
)

// Model many short-lived streams receiving a full-sized native frame.
func BenchmarkNativeFirstFrame(b *testing.B) {
	const size = 16*1024 - 12
	payload := bytes.Repeat([]byte{0x5a}, size)
	cfg := DefaultConfig()
	cfg.ReserveFrameHeadroom = true
	sess := &Session{config: cfg, logger: log.New(io.Discard, "", 0)}
	hdr := header(make([]byte, headerSize))
	hdr.encode(typeData, 0, 1, size)
	b.ReportAllocs()
	b.SetBytes(size)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := newStream(sess, 1, streamEstablished)
		if err := s.readData(hdr, 0, bytes.NewReader(payload)); err != nil {
			b.Fatal(err)
		}
		if s.recvBuf.Len() != size {
			b.Fatal("incorrect received size")
		}
		s.writeCancel()
	}
}

func TestNativeFrameHeadroom(t *testing.T) {
	const size = 16*1024 - 12
	cfg := DefaultConfig()
	cfg.ReserveFrameHeadroom = true
	sess := &Session{config: cfg, logger: log.New(io.Discard, "", 0)}
	s := newStream(sess, 1, streamEstablished)
	defer s.writeCancel()
	payload := bytes.Repeat([]byte{0xa1}, size)
	hdr := header(make([]byte, headerSize))
	hdr.encode(typeData, 0, 1, size)
	tail := []byte{1, 2, 3}
	wire := bytes.NewReader(append(append([]byte{}, payload...), tail...))
	if err := s.readData(hdr, 0, wire); err != nil {
		t.Fatal(err)
	}
	if wire.Len() != len(tail) || !bytes.Equal(s.recvBuf.Bytes(), payload) {
		t.Fatal("frame integrity")
	}
	if s.recvBuf.Cap() >= size*2 {
		t.Fatalf("unexpected first-frame growth: %d", s.recvBuf.Cap())
	}
	if s.recvWindow != initialStreamWindow-size {
		t.Fatal("incorrect flow credit")
	}
}
