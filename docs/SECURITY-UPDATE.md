# Security hardening and migration

- New tunnel certificates are five-year, self-signed **leaf** certificates.
  The native TLS client validates the hostname, time and exact paired
  certificate. Existing configurations remain readable; no keys are
  rewritten during installation. The software update menu warns at 30
  days and after expiry. Renew the server certificate in Edit Tunnel
  (FRP: edit and select renew-cert), then re-import the new pairing (FRP client: Edit → import-pair). Existing local forwarding settings are retained.
  The token and Noise identity remain unchanged. Plan a short TLS
  interruption when changing certificate pins.
- New DTLS tunnels use mutual certificate authentication with ECDHE and
  AES-256-GCM. The server verifies the client certificate public key
  derived via domain-separated HMAC from the pairing token; the client
  verifies the independent server certificate and its exact pin. A leaked
  token still allows impersonation of a client using that token, but not
  the paired server. This is not per-client revocation. Existing DTLS
  tunnels retain legacy PSK compatibility until an operator explicitly confirms a migration in
  Paired Settings and imports the new link on an upgraded client; no
  automatic downgrade is attempted from mutual authentication.
- Compare the full pairing fingerprint separately against the server's
  display. A checksum in a pairing link is not a signature.
- Remote benchmarks are restricted to one concurrent request and one
  admitted request per ten seconds per tunnel.
- Gaming KCP uses the 10ms update interval and fast mode, while retaining
  congestion control. Other profiles and TCP queue limits are unchanged.
  Padding content generation was reviewed and benchmarked. The faster
  zero-fill candidate was not selected for this release after a conservative
  WAN-like pressure comparison; the previous behavior is preserved.

## Independent signed release updates

From 0.2.12, Mekrov pins the maintainer's independently generated Ed25519
release public key at build time. The online updater verifies the raw
64-byte `SHA256SUMS.ed25519` signature and the exact architecture-specific
installer hash before executing a downloaded installer. No additional key
setup is required on the normal upgrade path. The signing private key is
not committed to GitHub, CI, or installed on servers. Maintain an encrypted
offline backup. CI has read-only repository permissions.

The initial upgrade from 0.2.11 (which only checks GitHub's SHA-256 asset) is
trust bootstrap: verify the independent public-key fingerprint and the
installer digest through a trusted channel, not solely through GitHub.
New offline installations should likewise verify the signature before the
first execution on a trusted machine. The installer remains fully offline.

The hex public key is recorded in `RELEASE-PUBLIC-KEY`. After obtaining the
public key via a trusted independent channel, verify the signature with OpenSSL:

```sh
python3 -c 'from pathlib import Path; k=bytes.fromhex(Path("RELEASE-PUBLIC-KEY").read_text().strip()); assert len(k)==32; Path("release-public.der").write_bytes(bytes.fromhex("302a300506032b6570032100")+k)'
openssl pkeyutl -verify -pubin -keyform DER -inkey release-public.der -rawin -in SHA256SUMS -sigfile SHA256SUMS.ed25519
sha256sum -c SHA256SUMS --ignore-missing
```

A root-owned `/etc/mekrov/update-public-key` containing a separately trusted
hex key explicitly overrides the embedded pin for operator-controlled key
rotation. Malformed or unsafe overrides fail closed rather than silently
reverting to another key. Do not copy a new trust key from the release being
verified. Never place the private key in the repository or on VPSes.
The maintainer can use `scripts/sign_release.sh` on a trusted signing machine.

## Scope and compatibility

- MIT applies to original Mekrov source; bundled / vendored third-party code
  remains under its respective licenses (see `licenses/` and Yamux license).
- Named tunnel instances have independent pairing credentials and selected
  tunnel revocation/reissue; same-listener multi-peer routing is still a
  separate architecture change (see [peer credentials](PEER-CREDENTIALS.md)).
- TCP/UDP memory-profile rechecks after reboot are opt-in and reversible.
  They recompute host safety; never force persistent sysctl.d settings.
- Existing native TCP coding/wire, health probes, queue and memory tuning
  defaults, and existing paired DTLS mode are preserved. No claim of better
  actual WAN speed or uninterrupted service.
