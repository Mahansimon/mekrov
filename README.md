<div align="center">

# Mekrov

**Independent encrypted tunnel engine · Linux CLI**

[فارسی](README.fa.md) · [Releases](https://github.com/Mahansimon/mekrov/releases)

</div>

## Install

Linux x86_64 with systemd. Run on both machines:

```bash
curl -fL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 20 https://github.com/Mahansimon/mekrov/releases/download/v0.2.0-rc3/Mekrov-0.2.0-rc3.sh -o mekrov.sh && echo 'fc78c4b4f168f884429a7557ae1aebcd91cb60073b400e29ea50aa63cf1e7111  mekrov.sh' | sha256sum -c - && sudo bash mekrov.sh
```

**Offline:** Upload the same single-file installer from [Releases](https://github.com/Mahansimon/mekrov/releases), then run:

```bash
sudo bash Mekrov-0.2.0-rc3.sh
```

Open the CLI again with `sudo mekrov`.

## Upgrade from rc2

The rc3 patch isolates the data-connection quota from health probes,
authentication and management. Existing configurations and pairing remain
compatible. Install on both endpoints, then restart the selected tunnel
service on each endpoint from Manage Tunnels. Installation alone does not
restart existing tunnels; the restart briefly interrupts the selected tunnel.
Existing configured limits are preserved. New tunnels default to 1024 data
streams; the local limit is configurable up to 2048 on each endpoint.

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

- Listener: `sudo bash Mekrov-0.2.0-rc3.sh --test-iran`
- Peer: `sudo bash Mekrov-0.2.0-rc3.sh --test-foreign`

See [build documentation](docs/BUILD.md) and [third-party notices](licenses/).
