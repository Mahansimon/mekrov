# Mekrov

Independent, encrypted network tunneling engine and Linux CLI manager.

> **v0.2.0-rc1 — pre-release.** Local integration and race tests passed; verification on real two-host deployments is still pending. Do not treat this as a production-certified release.

## Install

Linux x86_64 with systemd. Run on both machines:

```bash
curl -fL https://github.com/Mahansimon/mekrov/releases/download/v0.2.0-rc1/Mekrov-0.2.0-rc1.sh -o Mekrov-0.2.0-rc1.sh && \
echo '6a4b03716b7b08fa5e0657dfb4efea3cfe575b7b08eb3ad5930f1343a0a012f2  Mekrov-0.2.0-rc1.sh' | sha256sum -c - && \
sudo bash Mekrov-0.2.0-rc1.sh
```

**Offline:** Download the same single-file installer from [Releases](https://github.com/Mahansimon/mekrov/releases), upload it to your machine, and run:

```bash
sudo bash Mekrov-0.2.0-rc1.sh
```

Launch the menu again with `sudo mekrov`.

## Getting started

1. On the listening server, choose **Create Server** and select direction, protocol, transport, control port and forwarded port.
2. On the peer, choose **Create Client** and paste the private pairing link.
3. Manage, inspect and diagnose the tunnel from the menu.

Keep pairing links private; they contain credentials. Open only the required control and published ports.

## Features

- Direct and reverse TCP/UDP forwarding; one-link pairing.
- Mekrov TCP: Noise NKpsk0 encrypted record transport over TCP with pinned peer identity and authenticated records.
- TCP/TLS, WSS, HTTP/2, HTTP/3, QUIC streams/datagrams, UDP/DTLS and adaptive KCP; Smart transport selection.
- Gaming profiles, bandwidth benchmark, private TUN overlay with port forwarding.
- Separate FRP QUIC adapter (TCP/UDP forwarding).
- Systemd service lifecycle, diagnostics, port-conflict reporting and rollback.

No protocol guarantees invisibility to network inspection. FRP TCP/KCP carrier modes have not passed validation and are not enabled.

## Real two-host verification

On the listener: `sudo bash Mekrov-0.2.0-rc1.sh --test-iran`

On the peer: `sudo bash Mekrov-0.2.0-rc1.sh --test-foreign`

Paste the private test link on the peer, leave both running, then inspect the listener's RESULT. Temporary test services use a separate port range (ensure reachability) and are cleaned up afterward.

## Build from source

Go 1.27.5, Linux amd64:

```bash
go test ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o mekrov .
```

The installer includes the separately distributed official [FRP v0.72.1](https://github.com/fatedier/frp/releases/tag/v0.72.1) binaries and third-party notices. See `BUILD-MANIFEST.txt`, `TEST-REPORT.txt` and `licenses/`.
