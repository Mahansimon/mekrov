<div align="center">

# Mekrov

**Independent encrypted tunnel engine · Linux CLI + optional web panel**

[فارسی](README.fa.md) · [Download](https://github.com/Mahansimon/mekrov/releases/latest) · [Build guide](docs/BUILD.md)

</div>

## Install

Linux x86_64 (amd64) or aarch64 (ARM64) · systemd. Check your server with `uname -m` and choose its matching installer.

**Online · x86_64**
```bash
curl -fL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 20 https://github.com/Mahansimon/mekrov/releases/download/v0.2.28/Mekrov-0.2.28.sh -o mekrov.sh && echo '8eadca2ac31090df8b3abb5d939d27bca72b92486b71fe7afd400ef99f7a358a  mekrov.sh' | sha256sum -c - && sudo bash mekrov.sh
```

**Online · ARM64**
```bash
curl -fL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 20 https://github.com/Mahansimon/mekrov/releases/download/v0.2.28/Mekrov-0.2.28-arm64.sh -o mekrov.sh && echo '0f80b8e88f35117e7a6cc622488126fa660565dc2eea89afc8ce4fd920682a26  mekrov.sh' | sha256sum -c - && sudo bash mekrov.sh
```

**Offline:** download one matching file, transfer it to the server and run:

- x86_64: [Mekrov-0.2.28.sh](https://github.com/Mahansimon/mekrov/releases/download/v0.2.28/Mekrov-0.2.28.sh) — `sudo bash Mekrov-0.2.28.sh`
- ARM64: [Mekrov-0.2.28-arm64.sh](https://github.com/Mahansimon/mekrov/releases/download/v0.2.28/Mekrov-0.2.28-arm64.sh) — `sudo bash Mekrov-0.2.28-arm64.sh`

All components are bundled; installation requires no network download on a Linux host with the standard system utilities and systemd. 32-bit ARM is not supported.

To open Mekrov again: `sudo mekrov`.

**0.2.28:** Animated persistent mountain wizard, stable navigation, responsive tunnel management, coherent live operational pages and accessibility fixes. Core and transport settings unchanged. [Review](docs/REVIEW-0228-WEB.md).

**0.2.27:** Web panel quality fixes: animated, lightweight high-resolution cave login, original themes, CLI-compatible tunnel-name validation and castle-passage Connection Test visualization. [Web panel](docs/WEB-PANEL.md).

**0.2.26:** Optional HTTPS Mountain Realm web panel, managed via CLI option 16.

**0.2.25:** Connection Test readiness per path, bounded startup and measurement, verified final reports and true reply/speed results. Check Port shows owning PID, executable and systemd unit; exact host and control port are displayed. [Review](docs/REVIEW-0225-CONNECTION.md).

**0.2.24:** Connection Test distinguishes 28 supported carrier/forwarding modes by TCP or UDP, offers an exact free control port, verifies complete echo/speed evidence and bounds report delivery. Home shows FRP/xDiRvs statuses; Check Port (15), Manage TUN (7 → 3), and native Benchmark lane recovery/partial measurements. Test paths do not certify public ingress or a real application backend. [Review](docs/REVIEW-0224-CONNECTION.md).

**0.2.23:** Optional original xDiRvs per-tunnel ICMP echo guard, explicit local consent, selectable test preset, progress isolated from xDiRvs speed sampling, truthful stability/speed verdicts. For an existing xDiRvs use Manage → item 9 on both hosts; disable guard before downgrade. Ethernet and native TCP unchanged. [Review](docs/REVIEW-0223-XDIRVS.md).

**0.2.22:** Single-column menu, independent temporary xDiRvs test identifier, truthful progress and independent directional speed reports, grouped final results. Production tunnel settings and carrier implementations unchanged. [Review](docs/REVIEW-0222.md).

**0.2.21:** Responsive CLI and actual BackPack v2.2.0 Connection Test measurement routines via the existing independent component. Full 60-echo stability plus sequential staged verified throughput, Gaming 300 echoes, two-sided live table. All prior production Ethernet/ICMP settings and native engine behavior remain unchanged. [Connection Test](docs/CONNECTION-TEST-REVIEW.md).

**0.2.20:** Ethernet startup cold-cache correction;  Connection Test for independent, bounded two-host verification of supported carriers, plus the optional independent Mekrov xDiRvs adapter using the unmodified upstream ICMP engine. Native TCP, Ethernet and all previous defaults remain unchanged. Actual ICMP reachability depends on both hosts and the network; no service-disruption or performance guarantee.

Based on BackPack by Amin Mohammadi (AminMGMT)
https://github.com/AminMGMT/BackPack

The xDiRvs executable is a separate AGPL-3.0 component, not MIT Mekrov source. Corresponding source and notices are provided with its distribution.

**0.2.19:** optional Ethernet (AF_PACKET/KCP) inside Mekrov TCP option 9 for dedicated IPv4 test tunnels. The default classic TCP is unchanged. Both peers must upgrade and choose the matching pairing; actual WAN behavior remains unverified. [Setup and test limits](docs/ETHERNET-REVIEW-0219.md).

**0.2.18:** prevent CPU-intensive wait loops during carrier shutdown while preserving buffered payload and existing AUTO/Resume optimizations. [Controlled outage tests](docs/SHUTDOWN-REVIEW-0218.md).

**0.2.17:** adaptive Resume acknowledgments on healthy high-throughput paths and bounded replay-memory pressure control; previous latency protection and AUTO remain unchanged. [Controlled tests](docs/SPEED-REVIEW-0217.md).

**0.2.16:** bounded native initial-response priority and responsive OPEN retry reduce software-induced delay. Existing AUTO and selective Resume remain unchanged. [Controlled tests](docs/LATENCY-REVIEW-0216.md).

**0.2.15:** selective Resume can reattach a bounded batch of recently active affected native TCP flows when one carrier stalls and healthy alternatives exist, without restarting the whole carrier. Both peers must negotiate support. Existing configurations and AUTO remain unchanged; update both hosts then restart the selected tunnel. [Local test results](docs/SELECTIVE-RESUME-REVIEW.md).

**Release verification:** 0.2.12 and later use an independent pinned Ed25519 public key for automatic online updates. For a first install or upgrade from an older version, obtain the initial checksum/public key through a trusted channel and see the [security and migration guide](docs/SECURITY-UPDATE.md).

## Connect

1. **Create Server**: choose direction, transport, control port and published/backend port. Advanced fields allow Enter to retain defaults.
2. **Create Client**: import the private pairing link generated on the server.
3. **Manage Tunnels**: view connection state, live logs and configuration; start, stop, restart, edit or remove.

For multiple reverse servers connected to one backend, import each pairing separately. If the imported name is already in use, accept the suggested local name (such as `mekrov-2`) or enter a unique name. Creation never replaces another instance. Reverse tunnels can share a local backend port; listener ports on the same address must not conflict. To update a configured peer, use Manage Tunnels → Edit Configuration.

Choose **Smart Auto** during creation to configure multiple carriers. Smart Tunneling compares live route quality and selects a healthy carrier for new connections; existing TCP flows cannot be guaranteed to survive a carrier failure. A single-carrier tunnel has no alternate route.

Keep pairing links private. Open only required ports.

## Features

- Native direct/reverse TCP and UDP forwarding, with one-link pairing.
- Mekrov TCP, TCP/TLS, WSS, HTTP/2, HTTP/3, QUIC, DTLS and KCP; Smart Tunneling, gaming profiles, TUN and FRP.
- Authenticated Noise encryption and optional TLS hybrid key exchange on supported carriers.
- Native TCP tunnels with compatible peers automatically distribute connections across up to four authenticated carriers. Adaptive pacing follows current acknowledged delivery rather than a historical peak; bounded short-request priority reduces waiting behind bulk writers. Eligible native multi-lane TCP peers negotiate Resume automatically: a retained application socket can reattach to another authenticated carrier within bounded grace (12s detached), with cumulative byte ACKs, bounded per-carrier outstanding data and fair FIFO; no process-restart recovery or guarantee of uninterrupted service. Peers without selective support retain ordinary Resume v3 if compatible; legacy peers and resource-limited flows use classic forwarding. Live Analytics distinguishes recent/cumulative retransmissions, stage latency and Resume credit/recovery.
- Resource-aware AUTO admission; measured RAM, CPU, descriptor and Linux TCP memory headroom. Bounded loopback buffers and pending stream setup protect the existing carriers without changing host sysctls. Optional per-direction shared TCP bandwidth limit.
- Live analytics and sampled history for native tunnels, diagnostics, peer recovery and encrypted portable configuration backup (native/TUN/FRP).
- Built-in stable-release update, verified offline installer and local binary rollback.

## Update

Mekrov 0.2.6 and later check a RAM-bounded **host-wide runtime TCP memory profile** after creating an eligible reverse backend and on updates. Native AUTO TCP services using any carrier, TUN with explicit TCP forwarding, and managed FRP TCP clients are eligible. The profile is host-wide, not one allocation per tunnel; the original thresholds are saved and unrelated administrator changes are not overwritten. Publishing-only hosts, native fixed-capacity sessions, pure UDP and pure TUN overlays do not trigger it. A host containing another eligible backend may still receive the shared profile. Review or restore under Update → Kernel TCP memory profile (4). By default the change is runtime-only. On an active saved profile, option 2 enables an optional boot recheck (disable with the same option). After reboot it only reapplies the already approved profile if the original thresholds are unchanged, an eligible backend still exists and fresh measurements justify exactly the same limits; UDP also requires sustained high usage. No fixed sysctl.d settings are written. Restore disables this opt-in. The profile does not guarantee latency or uptime.

**UDP:** eligible reverse AUTO clients with UDP services or UDP carriers, and managed FRP UDP clients/UDP carriers, automatically check the UDP host budget on creation and update. Only two measured near-limit samples plus safe RAM can justify a bounded one-time increase. A separate live admission guard freezes growth under high UDP occupancy for UDP services/exclusively UDP carriers, pausing new flows near exhaustion without evicting existing traffic. Live Analytics reports host memory and IPv4 UDP buffer-error counters, separately from tunnel drops. UDP profile review/restore is under Update → 5. No per-socket buffers or persistent sysctl files are changed; pure TCP paths are not affected by the UDP admission guard. See [Linux UDP memory parameters](https://docs.kernel.org/networking/ip-sysctl.html#udp-variables).

Open `sudo mekrov` → **Update**. The updater checks the latest stable GitHub release and verifies the download. An offline update uses the same installer file. Installation does not restart active tunnels. A selected service must be restarted to load the new binary; restarting an individual tunnel briefly interrupts that tunnel. No new pairing is required for unchanged settings.

AUTO capacity depends on both hosts' free resources. Established data flows are not evicted by the capacity controller. No claim is made that every server can hold 8192 flows or that every network path can remain continuously available.

See [build and test notes](docs/BUILD.md), [peer credentials](docs/PEER-CREDENTIALS.md), [security and migration](docs/SECURITY-UPDATE.md) and [third-party licenses](licenses/). Original Mekrov code: [MIT](LICENSE).

Native UDP: healthy flows stay on their carrier; overload is bounded rather than queued without limit. QUIC-DATAGRAM and DTLS can forward larger UDP packets with both peers at 0.2.11 or later. Smaller datagrams retain compatibility. Carrier failure can still require a new association.

## Optional web panel

Menu **16 → Install Web Panel**. Each server manages its own tunnels over HTTPS; the default bind is localhost. A random port and one-time password are generated. See [Web panel guide](docs/WEB-PANEL.md). Existing tunnels and menu numbers stay unchanged.
