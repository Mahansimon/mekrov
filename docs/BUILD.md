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
the official FRP v0.72.1 Linux binaries of the matching architecture, README, test report, build
manifest and third-party licenses. Use `python3 scripts/pack.py --arch amd64` or `python3 scripts/pack.py --arch arm64` with that architecture's payload. The packer rejects mixed ELF architectures. The
installer verifies its archive and component hashes during extraction.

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
- Updates verify exact stable-release metadata, file length and SHA-256, then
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
