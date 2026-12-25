<div align="center">

# Mekrov

**Independent encrypted tunnel engine · Linux CLI**

[فارسی](README.fa.md) · [Releases](https://github.com/Mahansimon/mekrov/releases)

</div>

## Install

Linux x86_64 with systemd. Run on both machines:

```bash
curl -fL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 20 https://github.com/Mahansimon/mekrov/releases/download/v0.2.0-rc2/Mekrov-0.2.0-rc2.sh -o mekrov.sh && \
echo 'af8ee8a09ff1b64aa68b2a3da3fbdf0883cd1bd25e66cf453cf8c0e1230cd059  mekrov.sh' | sha256sum -c - && \
sudo bash mekrov.sh
```

**Offline:** Upload the same single-file installer from [Releases](https://github.com/Mahansimon/mekrov/releases), then run:

```bash
sudo bash Mekrov-0.2.0-rc2.sh
```

Open the CLI again with `sudo mekrov`.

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

- Listener: `sudo bash Mekrov-0.2.0-rc2.sh --test-iran`
- Peer: `sudo bash Mekrov-0.2.0-rc2.sh --test-foreign`

See [build documentation](docs/BUILD.md) and [third-party notices](licenses/).
