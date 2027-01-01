# Build and verification

The Go source and automated regression tests are under `src/`. These tests
are not included in the offline installer. The only required download for
installation is the release's single `Mekrov-*.sh` file.

Build with the pinned Go 1.27.5 toolchain:

```bash
cd src
go test ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o mekrov-amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o mekrov-arm64 .
```

For FRP integration tests, obtain the official Linux FRP v0.72.1 matching the target architecture
binaries, verify their published provenance, and point
`MEKROV_FRP_TEST_DIR` at the directory containing `frpc` and `frps`.
For an optional local endurance test (not a production VPS test):

```bash
MEKROV_SOAK_SECONDS=60 MEKROV_SOAK_SESSIONS=100 go test -run TestMekrovSoak -v -timeout 120s
```

## Offline distribution

From the repository root, prepare `payload/` with the compiled Mekrov binary,
the official FRP v0.72.1 Linux binaries of the matching architecture, and the independent xDiRvs / measurement component, README, test report, build
manifest and third-party licenses. Use `python3 scripts/pack.py --arch amd64` or `python3 scripts/pack.py --arch arm64` with that architecture's payload. The packer rejects mixed ELF architectures. The
installer verifies its archive and component hashes during extraction.

For the xDiRvs adapter and Connection Test, bundle the patched upstream Linux executable as
`payload/mekrov-xdirvs` (matching architecture). Include its full AGPL-3.0
LICENSE, NOTICE, trademark policy and third-party notices, and a
`payload/XDIRVS-SOURCE.txt` pointing to the exact corresponding-source
archive provided with the binary distribution. The executive component is
separate from the MIT Mekrov source and is launched by a dedicated service;
the adapter uses only the public configuration/CLI. Do not copy upstream
AGPL implementation code into Mekrov.

Based on BackPack by Amin Mohammadi (AminMGMT)
https://github.com/AminMGMT/BackPack

The independent binary is built from upstream v2.2.0 commit
`01256adbb7d218b1de40f5e3cca0905a45aaeacb` plus the exact `scripts/backpack-mekrov-measure.patch`. The raw ICMP implementation is unchanged; the patch exposes the upstream measurement algorithms via a separate authenticated test subcommand. Include the patched source and all required dependencies in the corresponding-source archive. Installers verify the
additional binary; prior Mekrov generations without it remain valid.

## Compatibility and operational limits

FRP TCP is the new default for newly created adapters; existing QUIC/KCP
configurations retain their selected carrier. FRP services directly contact
their configured peer, so inherited HTTP/SOCKS proxy variables are cleared
only in the FRP service environment. System and user proxy settings are not
changed.

Shared settings (transport, cipher, hybrid TLS requirement, addresses and
MTU) are paired; update both ends and import a fresh link after changes.
Local runtime options may be adjusted independently.

Kernel TUN and real two-host systemd/WAN verification require Linux hosts
with the intended device access, ports and firewalls. The local test suite does not establish reliability on every WAN path,
or guarantee anonymity or uninterrupted production service.

## Third-party components

Bundled official FRP v0.72.1 binaries are available from the
[FRP project](https://github.com/fatedier/frp/releases/tag/v0.72.1).
Third-party license notices are preserved under `licenses/`.

## Adaptive-capacity pressure check

For a local, deliberately constrained Go runtime test (not a hard OS
memory limit or a real two-VPS benchmark):

```bash
cd src
GOMAXPROCS=2 GOMEMLIMIT=1400MiB MEKROV_ADAPTIVE_TEST=1 MEKROV_ADAPTIVE_SESSIONS=2048 go test -run TestAdaptiveReal1024 -v -timeout 150s
```

The test exercises actual forwarded connections from a starting quota of
512 and repeatedly checks both management endpoints. The gate's separate
unit tests inject memory/CPU/file-descriptor pressure and test accounting,
growth, and recovery. AUTO uses an implementation safety rail of 8192; do
not infer that every server can sustain that many connections.

## Operational features

- Analytics records bounded minute samples under a root-only directory. It does
  not log credentials or payload contents. Native routes expose measured
  rates and health; FRP does not expose equivalent metrics to Mekrov.
- Encrypted configuration backups use Argon2id and AES-256-GCM. Restore rejects
  collisions, recreates managed unit files, and leaves restored services stopped
  and disabled. Review addresses and ports before start; enable at boot separately.
- Updates verify exact stable-release metadata, independent Ed25519 signature, file length and SHA-256, then
  verify the contained component hashes. Installation stages binaries via a
  Linux atomic directory exchange and retains the previous binary bundle.
  Running processes are not restarted automatically; activation and rollback
  are explicit and fail closed when service generation/configuration is uncertain.
- Native TCP optional fairness is an aggregate local rate cap per direction
  shared by backlogged connections. It is not per-user identification or a
  cap on encryption/framing overhead.
- See `src/third_party/yamux/MEKROV-PATCH.md` for the local MPL-licensed
  half-close correction. Its wire protocol and pairing format are unchanged.

## Reproduce the 0.2.1 congestion check

```bash
cd src
MEKROV_CONGESTION_TEST=1 MEKROV_CONGESTION_ASSERT=1 MEKROV_CONGESTION_SESSIONS=1700 MEKROV_CONGESTION_MBPS=35 MEKROV_CONGESTION_SECONDS=35 MEKROV_CONGESTION_NOISE=1 go test -run TestCongestedMuxNinetyUsers -v -timeout 120s
```

A paced in-memory link exercises 90 continuously busy logical streams among
1,700 established streams, including the native encrypted record path.
The test verifies payload bytes, short request responses and control-probe
latency. It does not simulate physical WAN RTT, packet loss or ISP capacity.
Live Analytics reports shared carrier probe loss, not IP packet loss.

## 0.2.2 shared-path pressure and carrier isolation

```bash
cd src
go test -run 'TestParallelTCP|TestLatencyPacingMeasuredDemand' -v
MEKROV_WAN_TEST=1 MEKROV_WAN_ASSERT=1 go test -run TestWANPeakPressure -v -timeout 140s
```

The opt-in test uses actual local TCP connections, one shared 35/8 Mbps
pacer and 75 ms one-way propagation delay. It introduces intermittent
ordered-delivery stalls on one carrier only. It is not IP packet loss
emulation, and cannot determine the user's ISP capacity or public WAN RTT.
Large native TCP tunnels use up to four authenticated carriers when both
peers support the version-two lane negotiation; legacy peers retain one
carrier. Group and lane identities are authenticated. An affected carrier
cannot migrate already established TCP flows, but other carriers remain
usable. Explicit fair traffic caps take precedence over adaptive pacing.

## 0.2.3 kernel TCP memory protection

```bash
cd src
go test -run 'TestTCPMemoryBudgetFromReportedHost|TestManagedLoopbackSocketBuffersAndTransfer|TestPendingOpenBackpressure|TestTCPPressureKeepsLiveForwarding' -v
```

The auto-capacity controller reads Linux TCP memory thresholds and charged
pages, independently of total free RAM. It protects the pressure threshold,
limits unfinished stream setup and resumes admission when pressure subsides.
Explicit fixed admission remains operator-controlled. Only native local
loopback target sockets receive bounded send/receive queues; remote target
and physical carrier socket buffer settings are not overwritten. If the
kernel does not expose the memory budget or TCP_INFO field, the metrics
are unavailable rather than fabricated. This controller never writes
host-wide TCP sysctls and cannot control unrelated processes' memory usage.

## 0.2.4 reversible backend TCP memory profile

An update on an existing managed reverse native TCP client using AUTO
capacity may raise the host-wide TCP memory thresholds at runtime only,
after checking the actual thresholds and available RAM. The proposal is
bounded to a pressure threshold of at most 384 MiB and, for newly raised
values, a hard limit of at most 576 MiB, also bounded by host RAM. Existing
larger administrator values are never lowered. The original values are
saved before the write; verification and idempotence are mandatory.
Fresh installs, publishing-side hosts, and fixed-capacity configurations
are not tuned. The action does not write sysctl.d, reserve RAM, restart a
service, or change authentication, routing or pairing. A reboot restores
the host's persistent OS policy. The Software Update menu (option 4)
provides the current runtime profile and safe restore; it will refuse to
overwrite subsequent outside changes.

Tests:
```bash
cd src
go test -run 'TestTCPBudgetProfile|TestAutoProfileOnly|TestTCPGuardDoesNotRatchetWithChurn|TestTCPPressureKeepsLiveForwarding' -v
```

Profile writes and rollback are tested on temporary simulated sysctl files;
no host-wide sysctl was changed in the local test environment. The actual
VPS outcome must be verified via its kernel metrics and user traffic.

## Cross-architecture regression

To check actual mixed-architecture forwarding on an amd64 test host, build
both Linux artifacts, provide an ARM64 user-mode runner such as
`qemu-aarch64`, then run:

```bash
MEKROV_AMD64_BIN=/absolute/path/mekrov-amd64 \\
MEKROV_ARM64_BIN=/absolute/path/mekrov-arm64 \\
MEKROV_ARM64_RUNNER=/absolute/path/qemu-aarch64 \\
go test -run TestCrossArchitectureForwarding -v
```

This checks local TCP and UDP forwarding with opposite endpoint architectures
in both roles. QEMU is a test dependency, never part of either offline
installer. The target host must still have a running Linux systemd and standard
system utilities. Emulation does not prove a physical ARM host's kernel TUN
or systemd configuration.

## Peak bandwidth collapse and short-request priority

The local WAN-like fixture reproduces a changing shared bottleneck and an
ordered stall on a carrier, using an independent test shaper rather than the
production pacer. For example, from `src/`:

```bash
MEKROV_WAN_TEST=1 MEKROV_WAN_ASSERT=1 MEKROV_WAN_RATE_DROP=1 \
MEKROV_WAN_RATE_RECOVER=1 MEKROV_WAN_SECONDS=60 MEKROV_WAN_SLOTS=2600 \
go test -run TestWANPeakPressure -v -timeout 180s
```

The 0.2.7 baseline (30-second profile) reproduced multi-second short-response
latency: p50 5565.4 ms, p95 6234.8 ms, with 69,009,408 verified bulk bytes.
The final 0.2.8 60-second collapse/recovery profile used 2,600 established TCP
sessions, 90 bulk-active flows, 35→11→35 Mbps down, 8 Mbps up, simulated 150 ms
propagation and intermittent ordered stalls. It verified 124,059,648 bulk bytes,
70 short requests, zero transfer errors, and no full carrier-group reconnect.
Short-response p50 was 309.1 ms, p95 2304.3 ms; during recovery, p50 308.4 ms,
p95 323.5 ms. These are different-duration profiles; the numbers are not a
like-for-like throughput benchmark. A separate static 11 Mbps test with 2,600
sessions and 90 bulk-active flows verified 42,991,616 bulk bytes and 29 short
requests without transfer errors or a full group reconnect; p50 320.7 ms and
p95 4287.8 ms. Earlier candidates were rejected for bulk timeouts and an
adaptive-rate self-ratchet.

The controller distinguishes its own rate cap from measured carrier delivery,
leaves drain headroom during abrupt collapse, and recovers based on fresh
measurements. Short and bulk writers share one rate clock. Bounded mux write,
open, ACK and reset handling isolate congestion to the affected stream. New
streams can attempt one alternate carrier before sending any application data.
No established flow is replayed. Physical TCP RTT and application-level probe
latency are separate metrics. No kernel sysctl, session ceiling, authentication,
or wire protocol is changed.

The remaining latency tail includes simulated ordered network stalls. These are
controlled data-path measurements, not guaranteed WAN throughput or latency.

The full native engine and mux race-enabled suites, FRP integration, Go vet,
ARM64 targeted tests under QEMU, and mixed-architecture TCP/UDP forwarding
passed. An additional all-active test grew from a quota of 512 to 2,600
sessions and verified 1,259,913,216 bytes per direction over 60 seconds with
no carrier reconnect. Both offline bundles passed component SHA-256 checks.

### Second pre-release audit

Two additional deterministic regressions reproduced failures on the first
0.2.8 candidate: a late FIN on a previously looked-up, retired stream could
return a carrier protocol error, and a stalled FIN could be reported as a
successful half-close. Retired-stream FIN/ACK frames are now ignored, and
CloseWrite propagates the actual send error to the bridge. Targeted race
regressions passed 20 repetitions. The engine tested 3,200 short connections
in a 32-worker burst while retaining 256 established streams, with exact
slot reclamation and no group reconnect.

An additional pre-audit candidate run used 3,000 sessions, 90 active bulk
flows, 120 seconds of 35→11→35 Mbps shaped load and GOMEMLIMIT=1700MiB.
It verified 372,572,160 bulk bytes and 138 short requests with zero transfer
errors and no carrier-group reconnect (p50 327.1 ms, p95 2021.4 ms).
A separate 120-second endurance run maintained 1,024 long-lived sessions
and 59 short-lived connections, verified 4,985,307,136 bytes each direction
and released all data slots. A 6 Mbps single-carrier test with 2,600 mux
sessions and 90 active flows verified 22,118,400 bytes, 189 successful
control probes, four successful short requests and no carrier failure.
These controlled results do not certify operation on the actual VPS path.

After both close-handling fixes, the exact final source passed the second
full engine race-enabled suite (including FRP, 95 top-level tests), Go vet,
and the constrained 3,000-session 60-second collapse/recovery fixture.
The latter verified 119,996,416 bytes and 74 short requests with zero
transfer errors, no group reconnect, p50 308.7 ms and p95 3344.5 ms.
During recovery p50 was 308.2 ms and p95 320.7 ms. The congestion-phase
latency tail was not eliminated.
The full multiplexing-library race suite and exact final ARM64/QEMU
forwarding and half-close tests also passed, followed by mixed-architecture
TCP/UDP forwarding and fresh installer integrity checks on both architectures.

## 0.2.9 persistent-rate-ceiling recovery

Field report: 20.5 Mbps actual payload, 20 Mbps adaptive send ceiling,
29 pacing waiters, four carriers, 88.9 ms physical TCP RTT and 314.6 ms
mux probe RTT. The older controller could stay at the same cap across
80 one-second samples. The new controller conducts a reversible 10% rate
experiment only when independent TCP telemetry, demand and resource
headroom support it; it keeps a higher rate only if ACKed delivery improves
without sustained worsening of queue/RTT, otherwise restoring the previous
cap and applying a cooldown. Operator limits and existing tunnel
configuration are unchanged. Fixed quotas remain fixed.

Reproduce a persistent elevated-probe scenario locally:

```bash
MEKROV_WAN_TEST=1 MEKROV_WAN_NO_STALL=1 MEKROV_WAN_RATE_DROP=1 \
MEKROV_WAN_RATE_RECOVER=1 MEKROV_WAN_RECOVERY_DELAY_MS=150 \
MEKROV_WAN_RECOVERY_MIN_MBPS=25 MEKROV_WAN_SECONDS=120 \
MEKROV_WAN_SLOTS=2600 MEKROV_WAN_ASSERT=1 go test -run TestWANPeakPressure -v -timeout 210s
```

A prior controlled run recovered from 8 to 31.5 Mbps despite mux probe RTT
remaining near 301 ms, with 296,288,256 verified bulk bytes and 137 short
requests without transfer errors or carrier-group reconnect. A forced-stall
3,000-session run had one short-request timeout, with no bulk errors or group
reconnect. The identical rerun verified 123,404,288 bulk bytes, 82 short
requests, and no errors or group reconnect. These controlled results do not
guarantee production WAN capacity or uptime.

### Stream establishment and abrupt-load follow-up

Two deterministic regressions reproduced additional setup defects: a mux
SYN write could be treated as an established stream before the peer ACK,
and a low-load suspect lane could win over a healthy loaded lane. Wait for
the existing peer mux ACK before sending the backend operation on native
parallel lanes. On failure, cancel the unused stream within a bounded budget
and try one alternative; no application operation or payload is replayed.
A health-quality tier precedes the load score. This adds one round trip to
new native parallel stream setup, not to established data transfers.

A confirmed early physical queue/ACK collapse now triggers immediate drain
headroom rather than waiting for a further probe cycle. Near-cap self-limited
delivery still cannot ratchet the rate downward.

The reconstructed 3,000-session 60-second forced ordered-stall fixture
first had a short request timeout directly after the imposed capacity drop.
With the immediate-drain change it verified 125,501,440 bulk bytes and 52
short requests, zero transfer errors and zero group reconnect. Short-response
p50/p95 were 462.7/3988.2 ms, recovery p50/p95 459.4/482.3 ms. This evidence
is not a guarantee of zero timeouts under real WAN congestion.

The same final engine passed the extended 120-second persistent RTT
recovery fixture (2,600 sessions, 90 bulk-active flows) with 299,499,520
verified bytes and 99 short requests, zero transfer errors or carrier-group
reconnect. Measured delivery reached 31.6 Mbps with mux RTT near 301 ms.
Recovery short-response p50/p95 were 907.7/914.6 ms, reflecting the added
stream establishment RTT under the simulated 300 ms round trip. Full engine
race regression with FRP, Go vet, ARM64 targeted and mixed-architecture
forwarding tests passed.
The mux race-enabled short regression suite passed (the separate very-large transfer stress test was not rerun); acknowledgement-specific race tests passed ten repetitions.

## 0.2.10 native TCP buffer and closed-session reclamation

The native-only changes preserve the existing wire format, keys, settings and
carrier configuration. This controlled local comparison measured 3,600
connections transferring 117,878,400 verified bytes: cumulative allocation
fell from about 832 MiB to 522 MiB and Go GC cycles from 25 to 15. This is not a
claim of 37% lower live RSS or 37% greater WAN throughput. After carrier
shutdown the new native cleanup releases retired stream map/accept references
and close timers; already-held streams retain their readable buffered bytes.

The 2,600-session, 90-bulk-flow local collapse/recovery fixture (two Go worker
threads, GOMEMLIMIT=1700MiB, 35→11→35 Mbps, no forced ordered stall) verified
123,469,824 bulk bytes, 55 short requests, zero transfer errors and no full
carrier-group reconnect. Baseline 0.2.9 under the same test had one short
request timeout. Real paths can still have delay spikes or outages.

Reproduce targeted checks:

```bash
cd src
go test -race -v -run 'TestNativeFullFrameChurnAB|TestNativeCarrierShutdownReclaimsAllMuxStreams|TestParallelTCPFailureIsolation|TestPeakChurnReclaimsSlots'
(cd third_party/yamux && go test -race -short ./...)
GOMAXPROCS=2 GOMEMLIMIT=1700MiB MEKROV_WAN_TEST=1 MEKROV_WAN_SLOTS=2600 MEKROV_WAN_SECONDS=60 MEKROV_WAN_RATE_DROP=1 MEKROV_WAN_RATE_RECOVER=1 MEKROV_WAN_NO_STALL=1 MEKROV_WAN_ASSERT=1 go test -run TestWANPeakPressure -v -timeout 180s
```

## 0.2.11 listener and UDP reliability regression

- Public TCP and UDP forwarding listeners retry transient socket failures
  with bounded backoff and surface terminal failures for supervised restart.
  Carrier listeners can independently rebind while unrelated active routes
  remain connected. A transient application authentication failure no longer
  immediately disables native multi-carrier negotiation; legacy support
  is retained after bounded retries. DTLS handshakes have 32 admission workers
  rather than serially blocking the raw listener.
- UDP ingress uses per-flow bounded queues (8 packets each, 8 MiB aggregate
  queued/in-flight payload). Slow stream writes no longer block other ingress
  flows, and upload-only traffic refreshes UDP association activity. Active
  flows remain pinned to a healthy carrier; a genuinely failed carrier may
  require rebinding with a different backend UDP source port. Overload can
  still drop UDP packets rather than retaining unbounded data.
- QUIC-DATAGRAM and DTLS support logical UDP payloads up to 65,507 bytes with
  bounded authenticated fragment assembly (up to 256 partial packets, 4 MiB
  aggregate, five-second lifetime). Payloads up to 1,100 bytes retain the
  original wire encoding. Large datagrams need both peers at 0.2.11 or later;
  unreliable transport cannot guarantee delivery of every fragment.
- The synthetic injected-pressure test disables the optional pacing sampler
  before startup so live host measurements cannot overwrite test inputs.
  Production sampling and default settings are unchanged.

Targeted local regressions cover transient/permanent listener failure, endpoint
rebind while established native and alternate-route flows remain active,
multi-carrier negotiation after a single transient auth failure, bounded DTLS
handshakes, upload-only UDP for 33 seconds, slow-flow isolation, cancellation,
sticky routing/rebind, and fragmentation limits/reassembly and byte-exact
roundtrips. The local collapse/recovery fixture for 2,600 native TCP sessions
with 90 heavy flows, two Go worker lanes and GOMEMLIMIT=1700MiB verified
126,222,336 bulk bytes, 55 short requests, zero transfer errors and zero
carrier-group reconnect. These controlled tests are not WAN certification.


## Release 0.2.12 security and test coverage

See [Security hardening and migration](SECURITY-UPDATE.md) and
[Peer credentials](PEER-CREDENTIALS.md). The root MIT license applies only to
original Mekrov source; all third-party license notices remain intact.

The updater is pinned to the independently generated release public key,
recorded in `RELEASE-PUBLIC-KEY`. Sign both installer hashes together on the
maintainer's trusted signing machine with `scripts/sign_release.sh` before
publishing a release. Never add private signing keys to sources or CI.

The GitHub workflow builds and runs race regressions and FRP integration on
AMD64/ARM64, and scans reachable Go vulnerabilities. Local cross-architecture
emulation is a distinct check, not a physical ARM64 or WAN test.
