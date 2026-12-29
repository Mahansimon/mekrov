# Yamux local patches
Exact upstream baseline: github.com/hashicorp/yamux v0.1.2, MPL-2.0 (LICENSE).
The original yamux wire protocol is unchanged. The local patches include:
- An opt-in caller-managed CloseWrite for a true TCP half-close, an idempotent
  Reset, and handling late FIN frames for a concurrently reset stream.
- Opt-in bounded bulk frame sizes, prioritized independent control and small
  frames, and bounded priority bursts to give bulk data continued progress.
- Context-aware stream admission, accept and ping; isolated pending-open
  timeout and balanced inflight accounting. The upstream default remains
  session-wide open timeout unless isolation is explicitly enabled.
- Combined header/payload writes with the same wire format.
- Native TCP only: reserve bounded receive-frame buffer headroom to avoid
  speculative allocation growth, and detach closed session bookkeeping/stop
  close timers while preserving readable data on retained streams.
Mekrov manages half-close inactivity and resets failed flows. See the upstream
and Mekrov-specific regression and congestion tests.
