# Mekrov 0.2.12 validation

Base: 0.2.11, commit 395d44027711d8927cc51e9f30a3f90b5e135aa6.
The following results are controlled local tests, not production WAN certification. The integrated candidate passed its standard regression suites; after the strict stress repeat, the padding-only optimization was conservatively withheld from the stable build. The final source is revalidated through CI and release notes.

## Security and regression

- Go 1.27.5: module verification and Go vet passed.
- Final engine suite: 150 top-level tests passed under Race, including all six official FRP TCP/UDP/carrier cases; optional WAN/soak fixtures run separately below.
- Final vendored Yamux short suite: 49 top-level tests passed under Race.
- `govulncheck` v1.11.0 reported no reachable vulnerabilities at the scan time.
- DTLS concurrent 90-flow fragmented MTU fixture: original 0.2.11 failed 5/8; initial integrated candidate failed 10/20 under GOMAXPROCS=2 Race. Kernel UDP receive queue drops were measured on the shared DTLS dial socket, without engine queue drops. The bounded, grow-only receive socket fix passed 20/20 unchanged race trials, and 20/20 instrumented trials with no kernel/engine drops. No global memory/sysctl setting or test assertion changed.
- Vendored Yamux `TestHalfCloseSessionShutdown`: original failed 99/100 and initial candidate 98/100 with a single CPU under Race. The test incorrectly assumed the remote shutdown was already observed; the corrected test explicitly verifies payload delivery while checking both observed and in-flight shutdown orderings. 200/200 subtests passed under the same conditions; no Yamux production code changed.
- Signed update checks verified correct signature, replaced manifest/payload, missing/incorrect key and unsafe override rejection. The public key is pinned in the binary; the private key stays off GitHub/CI and VPSes.
- Credential rotation/reissue, selective revocation and legacy/mutual DTLS compatibility tested locally, including unrelated named tunnels remaining active. No shared-listener multi-peer routing claim.
- Kernel budget boot recheck uses temporary fixtures for host thresholds, reboot identity, deliberate operator changes and restore. Actual systemd reboot/sysctl execution on production was not performed.

## Native TCP pressure

With 90 heavy flows, 1,700 existing sessions plus a burst of 1,700 more, on a simulated stable 90 ms / 65 Mbps link, candidate established all 3,400 sessions and verified 355,205,120 bytes, 672 successful short requests, zero bulk/short errors, four carriers and no full reconnect. The short-request p95 was 2,266.5 ms. The same fixture on 0.2.11 previously passed with p95 2,097.7 ms; no claim of improvement.

With 3,000 sessions, 90 heavy flows, local 65→11→35 Mbps capacity change plus ordered stall, candidate verified 143,392,768 bulk bytes, 39 successful short requests and one short-request timeout, no bulk errors and no carrier-group reconnect (p95 of successes 4,244.7 ms). A repeated 0.2.11 reference run verified 136,773,632 bytes, 33 short successes, zero short timeout, p95 6,081.0 ms and no reconnect. These single executions are not a statistical speed result and the artificial stress fixture is not a real Iranian/foreign link. No guarantee of uninterrupted service.

KCP Gaming/Balanced mixed peers passed both role directions for KCP and KCP-lite. A 4 MiB Yamux receive window required up to 5 MiB backing allocation for a stopped reader; the current 512 KiB window is retained. Increasing TCP_NOTSENT_LOWAT from 32 to 64 KiB almost doubled the locally queued unsent bytes without a verified delivery gain. HTTP/2 control delivery requires flush; no measured reason to alter HTTP/3 flush. Defaults remain unchanged.

## Architecture and bundles

Linux AMD64 and ARM64 production-format builds passed. ARM64 binaries executed under QEMU: certificate and DTLS identity/legacy/malformed tests, signed release tests, mixed KCP profiles and exact QUIC-DATAGRAM/DTLS 65,507-byte transfers passed. Actual mixed AMD64/ARM64 TCP and datagram forwarding passed in new/new, old-AMD64/new-ARM64, and new-AMD64/old-ARM64 combinations. This is emulation, not physical VPS testing. The CI workflow requests actual AMD64 and ARM64 runners with verified FRP components, Go Vet, Race, and vulnerability scanning.

The 16 GiB Yamux large-transfer check passed both without Race (9.71 s) and with Race (81.25 s of transfer, 82.266 s total), under the original 120-second drain deadline. The full short Yamux Race suite also passed.

In a second strict 3,000-session run of the zero-fill candidate, one short timeout repeated (136,970,240 bytes, p95 5,294.8 ms, no full reconnect). Restoring the original native padding behavior alone gave 140,902,400 verified bytes, 42 short successes, zero timeout and no reconnect (p95 3,321.6 ms). This is a conservative safety decision, not statistical proof of a causal performance regression. Both native and legacy record padding retain the 0.2.11 behavior; no unproven speed claim. A 30-second 100-session soak also passed.

No production server or live tunnel settings were changed. Do not equate synthetic RTT with actual path ping; validate under real traffic after upgrade.
