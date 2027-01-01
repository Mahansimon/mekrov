package main

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

// The independent measurement helper authenticates each frame. Avoid sending a
// multi-kilobyte board in one UDP datagram: a successful 512-byte echo doesn't
// prove that the carrier transports oversized datagrams. Bound TCP frames too.
const checkReportLimit = 64 << 10
const checkReportUDPChunk = 420
const checkReportTCPChunk = 8192
const checkReportMaxParts = 192

type checkReportFragment struct {
	Version  int    `json:"fragment"`
	Sequence uint64 `json:"seq"`
	Index    int    `json:"part"`
	Count    int    `json:"parts"`
	Digest   string `json:"sha"`
	Data     []byte `json:"data"`
}

func checkReportFrames(r connectionBoardReport, udp bool) ([][]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(raw) > checkReportLimit {
		return nil, errors.New("report exceeds bounded message size")
	}
	if !udp && len(raw) < 14000 {
		return [][]byte{raw}, nil
	}
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	if _, err = w.Write(raw); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	compressed := b.Bytes()
	digest := sha256.Sum256(compressed)
	chunk := checkReportTCPChunk
	if udp {
		chunk = checkReportUDPChunk
	}
	count := (len(compressed) + chunk - 1) / chunk
	if count < 1 || count > checkReportMaxParts {
		return nil, errors.New("report fragmentation exceeds bound")
	}
	out := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		end := min(len(compressed), (i+1)*chunk)
		v := checkReportFragment{1, r.Sequence, i, count, hex.EncodeToString(digest[:]), compressed[i*chunk : end]}
		encoded, e := json.Marshal(v)
		if e != nil {
			return nil, e
		}
		out = append(out, encoded)
	}
	return out, nil
}

type checkReportAssembler struct {
	mu       sync.Mutex
	sequence uint64
	digest   string
	parts    [][]byte
	complete bool
}

func (a *checkReportAssembler) add(raw []byte) (connectionBoardReport, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var r connectionBoardReport
	var f checkReportFragment
	if json.Unmarshal(raw, &f) != nil {
		return r, false
	}
	if f.Version == 0 {
		if len(raw) > checkReportLimit || json.Unmarshal(raw, &r) != nil || r.Sequence < a.sequence || (r.Sequence == a.sequence && a.complete) {
			return r, false
		}
		a.sequence = r.Sequence
		a.complete = true
		a.parts = nil
		return r, true
	}
	if f.Version != 1 || f.Count < 1 || f.Count > checkReportMaxParts || f.Index < 0 || f.Index >= f.Count || len(f.Data) == 0 || len(f.Data) > checkReportTCPChunk || len(f.Digest) != 64 || f.Sequence < a.sequence || (f.Sequence == a.sequence && a.complete) {
		return r, false
	}
	if f.Sequence > a.sequence || f.Digest != a.digest || len(a.parts) != f.Count {
		a.sequence = f.Sequence
		a.digest = f.Digest
		a.parts = make([][]byte, f.Count)
		a.complete = false
	}
	a.parts[f.Index] = append([]byte(nil), f.Data...)
	size := 0
	for _, p := range a.parts {
		if p == nil {
			return r, false
		}
		size += len(p)
		if size > checkReportLimit+1024 {
			return r, false
		}
	}
	joined := bytes.Join(a.parts, nil)
	d := sha256.Sum256(joined)
	if hex.EncodeToString(d[:]) != a.digest {
		return r, false
	}
	z, e := zlib.NewReader(bytes.NewReader(joined))
	if e != nil {
		return r, false
	}
	decoded, e := io.ReadAll(io.LimitReader(z, checkReportLimit+1))
	z.Close()
	if e != nil || len(decoded) > checkReportLimit || json.Unmarshal(decoded, &r) != nil || r.Sequence != f.Sequence {
		return r, false
	}
	a.complete = true
	a.parts = nil
	return r, true
}
