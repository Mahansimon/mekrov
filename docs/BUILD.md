# Build and verification

The Go source and automated regression tests are under `src/`. These tests
are not included in the offline installer. The only required download for
installation is the release's single `Mekrov-*.sh` file.

Build with the pinned Go 1.27.5 toolchain:

```bash
cd src
go test ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o mekrov .
```

For FRP integration tests, obtain the official Linux amd64 FRP v0.72.1
binaries, verify their published provenance, and point
`MEKROV_FRP_TEST_DIR` at the directory containing `frpc` and `frps`.
For a sustained local connection test:

```bash
MEKROV_SOAK_SECONDS=60 go test -run TestMekrovSoak -v
```

## Offline distribution

From the repository root, prepare `payload/` with the compiled Mekrov binary,
the official FRP v0.72.1 Linux amd64 binaries, README, test report, build
manifest and third-party licenses. Run `python3 scripts/pack.py`. The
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
with the intended device access, ports and firewalls. This pre-release makes
no guarantee of DPI invisibility, anonymity or production suitability.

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
