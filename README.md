<div align="center">

# Mekrov

**Independent encrypted tunnel engine · Linux CLI**

[فارسی](README.fa.md) · [Releases](https://github.com/Mahansimon/mekrov/releases)

</div>

## Install

Linux x86_64 with systemd. Run on both machines:

```bash
curl -fL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 20 https://github.com/Mahansimon/mekrov/releases/download/v0.2.0-rc4/Mekrov-0.2.0-rc4.sh -o mekrov.sh && echo 'a8fcb5fe86cf23b05761242c1e3c8b839b8ab6eabb51d0c9e4aecb3dda5fa60e  mekrov.sh' | sha256sum -c - && sudo bash mekrov.sh
```

**Offline:** Upload the same single-file installer from [Releases](https://github.com/Mahansimon/mekrov/releases), then run:

```bash
sudo bash Mekrov-0.2.0-rc4.sh
```

Open the CLI again with `sudo mekrov`.

## Adaptive capacity and upgrade

The rc4 patch retains separate data, health and management admission. AUTO
capacity measures available RAM (including applicable cgroup-v2 limits and
finite Go memory budget), CPU and process file descriptors. It raises capacity
in bounded steps when resources allow and pauses new admissions under serious
pressure without evicting active connections. The 8192-flow safety rail is
not a guaranteed server capacity. A fixed quota is still selectable.

Existing rc3 configs without an explicit capacity policy automatically use
AUTO. Install on **both** hosts, then restart the selected tunnel services
from Manage Tunnels. No configuration removal or new pairing is required.
Restart briefly interrupts the selected tunnel. Installation alone does not
restart existing tunnels.

## Features

- Direct / reverse TCP and UDP port forwarding; one-link pairing.
- Mekrov TCP: Noise NKpsk0, X25519, authenticated ChaCha20-Poly1305 or AES-256-GCM records.
- TCP/TLS, WSS, HTTP/2, HTTP/3, QUIC, DTLS and KCP; optional additional Noise encryption within genuine web transports.
- Optional required hybrid X25519+ML-KEM-768 TLS key exchange; no classical-only fallback on selected TLS carriers.
- Smart transport selection, gaming profiles, benchmark, private IPv4/IPv6 TUN forwarding.
- FRP adapter, advanced creation and editing, live connection state, failure diagnostics and rollback.

## Pairing

Create the listener, select the direction, protocol, transport, ports and advanced options; press Enter to retain defaults. On the peer import the private pairing link. Changes to shared security or endpoint settings require a fresh pairing link on the peer.

**Keep pairing links private.** They include credentials. Open only required ports.

## Verification

This is a pre-release. Local tests have passed; full systemd, kernel TUN and real WAN verification is still pending. No transport guarantees invisibility to DPI.

- Listener: `sudo bash Mekrov-0.2.0-rc4.sh --test-iran`
- Peer: `sudo bash Mekrov-0.2.0-rc4.sh --test-foreign`

See [build documentation](docs/BUILD.md) and [third-party notices](licenses/).
