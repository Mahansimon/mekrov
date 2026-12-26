package main

import (
	"math"
	"sort"
	"time"
)

// Auto pacing caps only carrier-bound payload, across all TCP lanes combined.
// It starts unbounded and reacts to measured sustained queue delay plus
// actual carried load. It is not a fixed bandwidth restriction, does not
// change OS congestion control and does not change traffic encoding.
// Explicit operator bandwidth limits take precedence.
type latencyController struct {
	lastDelivered            float64
	baseline                 float64
	capMbps                  int
	congested, healthy, idle int
	lowDeliverySamples       int
}

func (c *latencyController) step(rtt, delivered float64, failed int, lanes int) int {
	return c.stepWithDemand(rtt, delivered, failed, lanes, delivered > 2)
}
func (c *latencyController) stepWithDemand(rtt, delivered float64, failed int, lanes int, demand bool) int {
	return c.stepObserved(rtt, delivered, failed, lanes, demand, false)
}
func (c *latencyController) stepObserved(rtt, delivered float64, failed int, lanes int, demand, earlyQueue bool) int {
	if lanes == 0 {
		c.lastDelivered = 0
		c.baseline = 0
		c.capMbps = 0
		c.congested = 0
		c.healthy = 0
		c.idle = 0
		c.lowDeliverySamples = 0
		return 0
	}
	if delivered >= 2 {
		c.lastDelivered = delivered
	}
	if !demand && delivered < 1 && rtt > 0 && c.baseline > 0 {
		c.baseline = 0.98*c.baseline + 0.02*rtt
	}
	if rtt > 0 && (c.baseline == 0 || rtt < c.baseline) {
		c.baseline = rtt
	}
	// One failed lane does not penalize the other working carriers.
	delayed := c.baseline > 0 && rtt > max(c.baseline*1.6, c.baseline+100)
	severe := failed >= max(2, lanes-1)
	if c.capMbps > 0 && demand && (delayed || severe) && delivered >= 2 && delivered < float64(c.capMbps)*0.90 {
		c.lowDeliverySamples++
	} else {
		c.lowDeliverySamples = 0
	}
	if (delayed || severe || earlyQueue) && demand {
		c.congested++
		c.healthy = 0
		// On rising load, act on a measured, already-queued carrier
		// instead of waiting for two completed timeout intervals.
		required := 2
		if c.capMbps == 0 && earlyQueue {
			required = 1
		}
		if c.congested >= required {
			// Follow current delivery, not a floor derived from a historical
			// peak. A route can suddenly shrink to a fraction of old capacity.
			// Once rate-limited, delivery near our OWN cap is not independent
			// evidence that path capacity has fallen again. Repeatedly taking
			// 90% of a self-imposed limit starves every bulk stream.
			if c.capMbps == 0 {
				if delivered >= 2 {
					c.capMbps = max(2, int(math.Floor(delivered*0.90)))
				} else if c.lastDelivered >= 2 {
					// Stall with actual previous delivery: one cautious
					// backoff. An unmeasurable route is not a 0-Mbps estimate.
					c.capMbps = max(2, int(c.lastDelivered*0.65))
				}
			} else if c.lowDeliverySamples >= 2 && delivered < float64(c.capMbps)*0.55 {
				// A confirmed abrupt collapse needs immediate drain room.
				// A little extra headroom on this ONE reduction releases
				// old queued bytes, without reintroducing a rate ratchet.
				c.capMbps = max(2, int(math.Floor(delivered*0.75)))
				c.lowDeliverySamples = 0
			} else if c.lowDeliverySamples >= 3 {
				// Only a sustained, material shortfall relative to the
				// applied cap justifies further reduction. Zero/near-zero
				// samples and self-limited goodput must not ratchet it down.
				c.capMbps = max(2, int(math.Floor(delivered*0.90)))
				c.lowDeliverySamples = 0
			}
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
	if c.capMbps > 0 && !demand && delivered < float64(c.capMbps)*0.30 && !delayed && !severe {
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

// A stale smoothed probe value can keep the cap low long after the path
// recovers. Use fresh raw successes from a majority of healthy lanes;
// a single ordered stall must not penalize the other working carriers.
func freshProbeRTT(s RouteState) (float64, bool) {
	if s.Error != "" {
		return 0, false
	}
	if n := len(s.History); n > 0 {
		rtt := s.History[n-1]
		return rtt, rtt > 0
	}
	return s.RTT, s.RTT > 0
}
func medianProbeRTT(samples []float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	sort.Float64s(samples)
	mid := len(samples) / 2
	if len(samples)%2 == 1 {
		return samples[mid]
	}
	return (samples[mid-1] + samples[mid]) / 2
}
func (e *Engine) latencyPacingLoop() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	controller := latencyController{}
	lastAt := time.Now()
	last := uint64(0)
	lastACK := map[*link]uint64{}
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
			if elapsed <= 0 {
				continue
			}
			appRate := float64(bytes-last) * 8 / 1e6 / elapsed
			last, lastAt = bytes, now
			e.mu.Lock()
			current := e.tcpLanes
			e.mu.Unlock()
			var probeRTTs []float64
			var failed, lanes, ackSamples, pendingSlow int
			var acked, notsent uint64
			nextACK := map[*link]uint64{}
			for _, l := range current {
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
				rtt, hasRTT := freshProbeRTT(state)
				if started := l.probeStarted.Load(); started > 0 {
					pending := float64((time.Since(e.started) - time.Duration(started-1)).Microseconds()) / 1000
					// An unfinished authenticated request is already at
					// least this old; don't treat its last successful probe
					// as current when a majority are stalled.
					if pending > max(350, controller.baseline*2) && pending > rtt {
						pendingSlow++
						rtt, hasRTT = pending, true
					}
				}
				if hasRTT {
					probeRTTs = append(probeRTTs, rtt)
				}
				if path, ok := carrierTCPSample(l.s); ok {
					notsent += uint64(path.notsent)
					nextACK[l] = path.acked
					if prev, exists := lastACK[l]; exists && path.acked >= prev && path.acked > 0 {
						acked += path.acked - prev
						ackSamples++
					}
				}
			}
			lastACK = nextACK
			latency := medianProbeRTT(probeRTTs)
			// Only deltas from a complete, unchanged set of active TCP sockets
			// are measured; replacement/unavailable counters use payload rate.
			delivered := appRate
			if lanes > 0 && ackSamples == lanes {
				delivered = float64(acked) * 8 / 1e6 / elapsed
			}
			backlogged := notsent > 16*1024 || e.autoSend.waiters.Load() > 0
			demand := backlogged || (appRate > 2 && (controller.capMbps == 0 || delivered >= float64(controller.capMbps)*0.65))
			earlyQueue := controller.capMbps == 0 && delivered >= 2 && (pendingSlow >= max(2, (lanes+1)/2) ||
				(ackSamples == lanes && lanes > 0 && notsent > 32*1024 && appRate > delivered*1.25))
			e.autoSend.measuredKbps.Store(int64(delivered * 1000))
			cap := controller.stepObserved(latency, delivered, failed, lanes, demand, earlyQueue)
			e.autoSend.setMbps(cap)
		}
	}
}
