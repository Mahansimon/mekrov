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
	lastDelivered                                                            float64
	baseline                                                                 float64
	capMbps                                                                  float64
	congested, healthy, idle                                                 int
	lowDeliverySamples                                                       int
	fractionalSamples                                                        int
	probeGoodSamples, probeTicks, probeGains, probeCooldown, probeBadSamples int
	probeBase                                                                float64
	probeDelivery, probeRTT                                                  float64
}

// A completely stalled socket does not expose a usable bandwidth estimate.
// Fractional limits are only derived from positive, independent ACK delivery
// with queue evidence. Preserve established whole-Mbps behavior above 2 Mbps.
const minMeasuredRate = 0.25

func boundedPaceRate(delivered, factor float64) float64 {
	if delivered >= 2 {
		return max(2, math.Floor(delivered*factor))
	}
	return max(minMeasuredRate, math.Floor(delivered*factor*10)/10)
}
func growPaceRate(rate float64) float64 {
	if rate < 2 {
		return math.Ceil(max(rate+0.1, rate*1.15)*10) / 10
	}
	return max(rate+2, math.Floor(rate*1.15))
}
func trialPaceRate(rate float64) float64 {
	if rate < 2 {
		return math.Ceil((rate+max(0.1, rate*0.1))*10) / 10
	}
	return rate + max(1, math.Ceil(rate*0.10))
}
func trialGain(delivery float64) float64 {
	if delivery < 2 {
		return max(0.05, delivery*0.05)
	}
	return max(0.5, delivery*0.05)
}

func (c *latencyController) step(rtt, delivered float64, failed int, lanes int) float64 {
	return c.stepWithDemand(rtt, delivered, failed, lanes, delivered > 2)
}
func (c *latencyController) stepWithDemand(rtt, delivered float64, failed int, lanes int, demand bool) float64 {
	return c.stepObserved(rtt, delivered, failed, lanes, demand, false)
}
func (c *latencyController) stepObserved(rtt, delivered float64, failed int, lanes int, demand, earlyQueue bool) float64 {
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
	if delivered >= 2 || (earlyQueue && delivered >= minMeasuredRate) {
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
	if c.capMbps > 0 && demand && (delayed || severe) && (delivered >= 2 || (earlyQueue && delivered >= minMeasuredRate)) && delivered < c.capMbps*0.90 {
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
				if delivered >= 2 || (earlyQueue && delivered >= minMeasuredRate) {
					c.capMbps = boundedPaceRate(delivered, 0.90)
				} else if c.lastDelivered >= 2 {
					// Stall with actual previous delivery: one cautious
					// backoff. An unmeasurable route is not a 0-Mbps estimate.
					c.capMbps = boundedPaceRate(c.lastDelivered, 0.65)
				}
			} else if c.lowDeliverySamples >= 2 && delivered < float64(c.capMbps)*0.55 {
				// A confirmed abrupt collapse needs immediate drain room.
				// A little extra headroom on this ONE reduction releases
				// old queued bytes, without reintroducing a rate ratchet.
				c.capMbps = boundedPaceRate(delivered, 0.75)
				c.lowDeliverySamples = 0
			} else if c.lowDeliverySamples >= 3 {
				// Only a sustained, material shortfall relative to the
				// applied cap justifies further reduction. Zero/near-zero
				// samples and self-limited goodput must not ratchet it down.
				c.capMbps = boundedPaceRate(delivered, 0.90)
				c.lowDeliverySamples = 0
			}
			c.congested = 0
		}
	} else {
		c.congested = 0
		if !delayed && !severe {
			c.healthy++
			if c.capMbps > 0 && c.healthy >= 3 && delivered >= float64(c.capMbps)*0.75 {
				c.capMbps = growPaceRate(c.capMbps)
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

// A small reversible upward experiment is permitted only with independent
// kernel evidence of headroom and sustained demand for our own rate clock.
// A permanently elevated mux RTT can otherwise pin a recovered path forever.
// Do not treat this evidence as a proof of spare bandwidth: accept the higher
// ceiling only if measured delivery increases without worsening queue/RTT.
func (c *latencyController) stepPathObserved(rtt, delivered float64, failed, lanes int, demand, earlyQueue, pathClear bool) float64 {
	if lanes == 0 {
		*c = latencyController{}
		return 0
	}
	// Two independent queued samples protect against transient low delivery
	// during a carrier replacement or a single delayed ACK interval.
	if demand && earlyQueue && delivered >= minMeasuredRate && delivered < 2 {
		c.fractionalSamples++
		if c.fractionalSamples < 2 {
			earlyQueue = false
		}
	} else {
		c.fractionalSamples = 0
	}
	if c.probeCooldown > 0 {
		c.probeCooldown--
	}
	// Independent ACK delivery plus actual pending/queued work can show a
	// sharp collapse before a complete health-probe timeout. Drain the
	// old queue immediately rather than waiting for another probe cycle.
	// Require a material shortfall relative to the CURRENT cap; near-cap
	// goodput still cannot ratchet the rate downward.
	if c.capMbps > 0 && demand && earlyQueue && delivered >= minMeasuredRate && delivered < c.capMbps*0.55 {
		if c.probeBase > 0 {
			c.finishRateProbe(false)
		}
		if delivered < float64(c.capMbps)*0.55 {
			c.capMbps = boundedPaceRate(delivered, 0.75)
			c.congested, c.healthy, c.lowDeliverySamples, c.probeGoodSamples = 0, 0, 0, 0
			c.probeCooldown = max(c.probeCooldown, 6)
		}
		return c.capMbps
	}
	if c.probeBase > 0 {
		// Roll back exactly to the pre-probe rate, not to a percentage of
		// our experimental cap. Strong collapse can then be handled by the
		// existing controller on subsequent samples.
		if !demand || failed >= max(2, lanes-1) || rtt <= 0 || rtt > max(c.probeRTT+100, c.probeRTT*1.35) || delivered < float64(c.probeBase)*0.75 {
			c.finishRateProbe(false)
			return c.capMbps
		}
		if !pathClear {
			c.probeBadSamples++
			if c.probeBadSamples >= 2 {
				c.finishRateProbe(false)
				return c.capMbps
			}
		} else {
			c.probeBadSamples = 0
		}
		c.probeTicks++
		if pathClear && delivered >= c.probeDelivery+trialGain(c.probeDelivery) && delivered >= float64(c.capMbps)*0.90 {
			c.probeGains++
		}
		if c.probeTicks >= 5 {
			c.finishRateProbe(c.probeGains >= 3)
		}
		return c.capMbps
	}
	before := c.capMbps
	cap := c.stepObserved(rtt, delivered, failed, lanes, demand, earlyQueue)
	if cap != before {
		c.probeGoodSamples = 0
		if before > 0 && cap < before {
			c.probeCooldown = max(c.probeCooldown, 6)
		}
		return cap
	}
	delayed := c.baseline > 0 && rtt > max(c.baseline*1.6, c.baseline+100)
	// The normal healthy-path recovery remains unchanged. This branch is
	// reserved for sustained moderate mux delay despite independently healthy
	// physical TCP and a backlog of paced writers. Never probe on missing
	// telemetry, failed health probes, idle traffic or severe queue delay.
	if cap > 0 && pathClear && demand && delayed && failed < max(2, lanes-1) && rtt > 0 && rtt <= max(450, c.baseline*2.5) && delivered >= float64(cap)*0.90 && c.probeCooldown == 0 {
		c.probeGoodSamples++
		if c.probeGoodSamples >= 5 {
			c.probeBase, c.probeDelivery, c.probeRTT = cap, delivered, rtt
			c.probeTicks, c.probeGains, c.probeGoodSamples, c.probeBadSamples = 0, 0, 0, 0
			c.capMbps = trialPaceRate(cap)
			return c.capMbps
		}
	} else {
		c.probeGoodSamples = 0
	}
	return cap
}

func (c *latencyController) finishRateProbe(keep bool) {
	if !keep {
		c.capMbps = c.probeBase
		c.probeCooldown = 12
	} else {
		c.probeCooldown = 2
	}
	c.probeBase, c.probeTicks, c.probeGains, c.probeGoodSamples, c.probeBadSamples = 0, 0, 0, 0, 0
	c.congested, c.healthy, c.lowDeliverySamples = 0, 0, 0
}

// Require real per-carrier measurements. Kernel min RTT is a physical path
// reference, not the higher-level mux probe's historical low-water mark.
func clearTCPPath(p carrierPathReading) bool {
	return p.minRTTMs > 0 && p.rttMs > 0 && p.rttMs <= p.minRTTMs+max(40, p.minRTTMs*0.35) && p.wnd >= 64*1024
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
	lastRx := uint64(0)
	ackGood, ackCooldown := 0, 0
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
			// Independently observe payload delivered in the opposite direction.
			// This is local application delivery, not a claimed physical capacity.
			rx := e.up.Load()
			if e.listenerSide() {
				rx = e.down.Load()
			}
			e.autoSend.receivedKbps.Store(int64(float64(rx-lastRx) * 8 / 1000 / elapsed))
			lastRx = rx
			last, lastAt = bytes, now
			e.mu.Lock()
			current := e.tcpLanes
			e.mu.Unlock()
			var probeRTTs []float64
			ackProbeGood := true
			var failed, lanes, ackSamples, pendingSlow, clearPaths, stalledPaths int
			var acked, notsent uint64
			nextACK := map[*link]uint64{}
			for _, l := range current {
				if l == nil {
					continue
				}
				state := l.state()
				elapsedNS := now.Sub(e.started)
				if last := l.lastInbound.Load(); last <= 0 || elapsedNS-time.Duration(last-1) > 500*time.Millisecond {
					ackProbeGood = false
				}
				if started := l.probeStarted.Load(); started > 0 && elapsedNS-time.Duration(started-1) > max(180*time.Millisecond, time.Duration(state.RTT*1.5*float64(time.Millisecond))) {
					ackProbeGood = false
				}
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
				if !hasRTT || rtt > 150 {
					ackProbeGood = false
				}
				if path, ok := carrierTCPSample(l.s); ok {
					notsent += uint64(path.notsent)
					if carrierSendStalled(path) {
						stalledPaths++
						l.kernelStallAt.Store(time.Since(e.started).Nanoseconds() + 1)
					} else {
						l.kernelStallAt.Store(0)
					}
					if clearTCPPath(path) && !carrierSendStalled(path) {
						clearPaths++
					}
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
			sendDemand := e.autoSend.waiters.Load() > 0 || e.resumeCreditWaiting(current)
			backlogged := notsent > 16*1024 || sendDemand
			demand := backlogged || (appRate > 2 && (controller.capMbps == 0 || delivered >= float64(controller.capMbps)*0.65))
			// Complete independent ACK samples and actual queue evidence may
			// justify immediate drainage even when a cap is already active.
			measuredQueue := ackSamples == lanes && lanes > 0 && (notsent > 32*1024 && appRate > delivered*1.25 || pendingSlow >= max(2, (lanes+1)/2) || (delivered < 2 && stalledPaths >= max(1, (lanes+1)/2)))
			earlyQueue := measuredQueue && (delivered >= 2 || (delivered >= minMeasuredRate && backlogged))
			if controller.capMbps == 0 && delivered >= 2 && pendingSlow >= max(2, (lanes+1)/2) {
				earlyQueue = true
			}
			if earlyQueue && appRate > 2 {
				demand = true
			}
			e.autoSend.measuredKbps.Store(int64(delivered * 1000))
			// The recovery probe needs complete independent TCP samples, actual
			// send-clock demand, a small kernel queue and healthy resources.
			budget := e.gate.Snapshot()
			pathClear := lanes > 0 && ackSamples == lanes && clearPaths >= max(1, lanes-1) && failed <= max(0, lanes-3) && pendingSlow <= max(0, lanes-3) && len(probeRTTs) >= max(1, lanes-1) && notsent <= 128*1024 && sendDemand && budget.CPUKnown && budget.CPU < 80 && budget.HostCPU < 90
			if delivered < 2 && ackSamples != lanes {
				delivered = 0
			}
			cap := controller.stepPathObserved(latency, delivered, failed, lanes, demand, earlyQueue, pathClear)
			// ACK speedup is restricted to a sustained, healthy *whole* four-carrier group.
			// One slow lane must veto, even if the median probe remains low.
			ackHealthy := lanes == tcpLaneCount && failed == 0 && pendingSlow == 0 && stalledPaths == 0 && ackSamples == lanes && clearPaths == lanes && len(probeRTTs) == lanes && ackProbeGood && notsent <= 128*1024
			if !ackHealthy {
				ackGood = 0
				ackCooldown = 6
				e.autoSend.fastAckPath.Store(false)
			} else {
				if ackCooldown > 0 {
					ackCooldown--
				}
				ackGood++
				e.autoSend.fastAckPath.Store(ackGood >= 3 && ackCooldown == 0)
			}
			e.autoSend.pathClear.Store(pathClear)
			e.autoSend.probeMs.Store(int64(latency))
			e.autoSend.trialBase.Store(int64(math.Ceil(controller.probeBase)))
			e.autoSend.setRateMbps(cap)
			e.refreshResumeCredits()
		}
	}
}
