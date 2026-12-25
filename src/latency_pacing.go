package main

import (
	"math"
	"time"
)

// Auto pacing caps only carrier-bound payload, across all TCP lanes combined.
// It starts unbounded and reacts to measured sustained queue delay plus
// actual carried load. It is not a fixed bandwidth restriction, does not
// change OS congestion control and does not change traffic encoding.
// Explicit operator bandwidth limits take precedence.
type latencyController struct {
	peak                     float64
	baseline                 float64
	capMbps                  int
	congested, healthy, idle int
}

func (c *latencyController) step(rtt, delivered float64, failed int, lanes int) int {
	if lanes == 0 {
		c.peak = 0
		c.baseline = 0
		c.capMbps = 0
		c.congested = 0
		c.healthy = 0
		c.idle = 0
		return 0
	}
	if delivered > c.peak {
		c.peak = delivered
	} else {
		c.peak *= 0.995
	}
	if delivered < 1 && rtt > 0 && c.baseline > 0 {
		c.baseline = 0.98*c.baseline + 0.02*rtt
	}
	if rtt > 0 && (c.baseline == 0 || rtt < c.baseline) {
		c.baseline = rtt
	}
	// One failed lane does not penalize the other working carriers.
	delayed := c.baseline > 0 && rtt > max(c.baseline*1.6, c.baseline+100)
	severe := failed >= max(2, lanes-1)
	if (delayed || severe) && delivered > 2 {
		c.congested++
		c.healthy = 0
		if c.congested >= 2 {
			// Leave headroom for ACKs, retransmits and short requests.
			floor := max(4, int(c.peak*0.60))
			target := max(floor, int(math.Floor(delivered*0.90)))
			if c.capMbps > 0 {
				target = max(floor, min(target, max(4, int(float64(c.capMbps)*0.90))))
			}
			c.capMbps = target
			c.congested = 0
		}
	} else {
		c.congested = 0
		if !delayed && !severe {
			c.healthy++
			if c.capMbps > 0 && c.healthy >= 3 && delivered >= float64(c.capMbps)*0.75 {
				c.capMbps = max(c.capMbps+2, int(float64(c.capMbps)*1.15))
				c.healthy = 0
			}
		} else {
			c.healthy = 0
		}
	}
	if c.capMbps > 0 && delivered < float64(c.capMbps)*0.30 && !delayed && !severe {
		c.idle++
		if c.idle >= 5 {
			c.capMbps = 0
			c.idle = 0
		}
	} else {
		c.idle = 0
	}
	return c.capMbps
}
func (e *Engine) latencyPacingLoop() {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	controller := latencyController{}
	lastAt := time.Now()
	last := uint64(0)
	for {
		select {
		case <-e.ctx.Done():
			return
		case now := <-tick.C:
			bytes := e.down.Load()
			if e.listenerSide() {
				bytes = e.up.Load()
			}
			elapsed := now.Sub(lastAt).Seconds()
			delivered := float64(bytes-last) * 8 / 1e6 / elapsed
			last, lastAt = bytes, now
			e.mu.Lock()
			var latency float64
			var samples, failed, lanes int
			for _, l := range e.tcpLanes {
				if l == nil {
					continue
				}
				state := l.state()
				if !state.Online {
					continue
				}
				lanes++
				if state.Error != "" {
					failed++
				}
				if state.RTT > 0 && state.Error == "" {
					latency += state.RTT
					samples++
				}
			}
			e.mu.Unlock()
			if samples > 0 {
				latency /= float64(samples)
			}
			cap := controller.step(latency, delivered, failed, lanes)
			e.autoSend.setMbps(cap)
		}
	}
}
