package main

import (
	"fmt"
	"math"
	"strings"
)

// Render only independently measured directions. A failure is not a zero.
func showMeasuredBenchmark(b BenchResult) {
	heading("THROUGHPUT · MEASURED")
	valid := func(v float64) bool { return v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0) }
	maxRate := 1.0
	if valid(b.UploadMbps) {
		maxRate = max(maxRate, b.UploadMbps)
	}
	if valid(b.DownloadMbps) {
		maxRate = max(maxRate, b.DownloadMbps)
	}
	barWidth := max(1, min(30, columns()-2))
	for _, d := range []struct {
		label, tone string
		rate        float64
	}{{"↓", "ice", b.DownloadMbps}, {"↑", "gold", b.UploadMbps}} {
		if !valid(d.rate) {
			text("  "+d.label+" — not measured", "dim")
			continue
		}
		fmt.Println(color(fmt.Sprintf("  %s %.2f Mbps", d.label, d.rate), d.tone, true))
		filled := max(1, min(barWidth, int(float64(barWidth)*d.rate/maxRate)))
		fmt.Println("  " + color(strings.Repeat("━", filled), d.tone, true) + color(strings.Repeat("━", barWidth-filled), "rule", false))
	}
	if b.SampleBytes > 0 {
		fmt.Printf("  Sample: %d KiB per direction\n", b.SampleBytes/1024)
	}
	if valid(b.RTT) {
		fmt.Printf("  Probe RTT %.1f ms\n", b.RTT)
	} else {
		text("  Probe RTT — not measured", "dim")
	}
	if b.Carrier != "" {
		text("  "+safeLog(b.Carrier), "dim")
	} else if b.Transport != "" {
		text("  "+transLabel(b.Transport), "dim")
	}
	if b.Error != "" {
		text(safeLog(b.Error), "gold")
	}
	for _, line := range terminalWrap("Single-stream sample; not the backend or maximum link capacity.", max(1, columns()-2)) {
		text("  "+line, "dim")
	}
}
