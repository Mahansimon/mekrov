package resumeprototype

import "testing"

func TestInteractiveFrameDoesNotReclassifyBulk(t *testing.T) {
	for _, tc := range []struct {
		n       int
		pending uint64
		offset  uint64
		short   bool
	}{{1, 65536, 90000, true}, {1024, 8192, 90000, true}, {4096, 4096, 0, true}, {2048, 3000, 0, true}, {4096, 4096, 8192, false}, {4096, 65536, 0, false}, {8192, 8192, 0, false}, {0, 0, 0, false}} {
		if got := interactiveFrame(tc.n, tc.pending, tc.offset); got != tc.short {
			t.Fatalf("n=%d pending=%d short=%v want %v", tc.n, tc.pending, got, tc.short)
		}
	}
}
