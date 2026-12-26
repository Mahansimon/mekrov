<div align="center">

# Mekrov

**Independent encrypted tunnel engine · Linux CLI**

[فارسی](README.fa.md) · [Download](https://github.com/Mahansimon/mekrov/releases/latest) · [Build guide](docs/BUILD.md)

</div>

## Install

Linux x86_64 · systemd · run on both servers:

```bash
curl -fL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 20 https://github.com/Mahansimon/mekrov/releases/download/v0.2.5/Mekrov-0.2.5.sh -o mekrov.sh && echo 'cd36a0bba2b244cb1f7a16bfd4dc7d7c72f6423871f6de1f278f3f83bb843f56  mekrov.sh' | sha256sum -c - && sudo bash mekrov.sh
```

**Offline:** download [Mekrov-0.2.5.sh](https://github.com/Mahansimon/mekrov/releases/download/v0.2.5/Mekrov-0.2.5.sh), upload the single file and run:

```bash
sudo bash Mekrov-0.2.5.sh
```

To open Mekrov again: `sudo mekrov`.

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
- Native TCP tunnels with compatible peers automatically distribute connections across up to four authenticated carriers. Adaptive send pacing manages local queue pressure; individual flows on a failed carrier cannot migrate.
- Resource-aware AUTO admission; measured RAM, CPU, descriptor and Linux TCP memory headroom. Bounded loopback buffers and pending stream setup protect the existing carriers without changing host sysctls. Optional per-direction shared TCP bandwidth limit.
- Live analytics and sampled history for native tunnels, diagnostics, peer recovery and encrypted portable configuration backup (native/TUN/FRP).
- Built-in stable-release update, verified offline installer and local binary rollback.

## Update

On existing native reverse clients with AUTO capacity, v0.2.4 and later may apply a RAM-bounded **host-wide runtime TCP memory profile** during installation. It saves the previous thresholds and never writes persistent OS settings. Review or restore via Update → Kernel TCP memory profile (4). Publishing-side hosts, fresh installations and fixed capacity are not automatically tuned.

Open `sudo mekrov` → **Update**. The updater checks the latest stable GitHub release and verifies the download. An offline update uses the same installer file. Installation does not restart active tunnels. A selected service must be restarted to load the new binary; restarting an individual tunnel briefly interrupts that tunnel. No new pairing is required for unchanged settings.

AUTO capacity depends on both hosts' free resources. Established data flows are not evicted by the capacity controller. No claim is made that every server can hold 8192 flows or that every network path can remain continuously available.

See [build and test notes](docs/BUILD.md) and [third-party licenses](licenses/).
