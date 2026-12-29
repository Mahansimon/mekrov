package main

import (
	"bytes"
	"sync"
	"testing"
)

func TestNativeBridgeBufferCacheBoundAndClearing(t *testing.T) {
	c := newNativeBridgeBufferCache(1024, 4)
	got := make([]*[]byte, 100)
	for i := range got {
		got[i] = c.get()
		copy(*got[i], bytes.Repeat([]byte{0x5a}, 1024))
	}
	var wg sync.WaitGroup
	for _, b := range got {
		wg.Add(1)
		go func(b *[]byte) { defer wg.Done(); c.put(b) }(b)
	}
	wg.Wait()
	if len(c.idle) != 4 {
		t.Fatalf("retention exceeded/failed bound: %d", len(c.idle))
	}
	for i := 0; i < 4; i++ {
		b := c.get()
		if !bytes.Equal(*b, make([]byte, 1024)) {
			t.Fatal("previous payload not cleared")
		}
	}
	if len(c.idle) != 0 {
		t.Fatal("cache accounting")
	}
}

func TestNativeBridgeBufferCacheFixedSize(t *testing.T) {
	c := newNativeBridgeBufferCache(512, 2)
	bad := make([]byte, 512, 1024)
	c.put(&bad)
	if len(c.idle) != 0 {
		t.Fatal("oversized buffer retained")
	}
	good := c.get()
	if len(*good) != 512 || cap(*good) != 512 {
		t.Fatal("incorrect buffer size")
	}
}
