# Connection Test (0.2.23 candidate)

Menu 13 starts temporary tests on the Iran/listening host. Select Full Test
or Gaming and all or selected carriers, then paste one private link on the
foreign/connecting host. The menu displays a single compact changing row for
each transport, with actual echo counts, verdicts, ping and peak speed (or
jitter and loss). The same authenticated, sequence-numbered result is sent to the foreign host from the first verified peer, even before timed echoes begin. A failed foreign startup is shown with its local reason. Live rows show real connection-attempt time, progress, and directional speed stages; every selected case stays visible on normal terminal sizes, and explicit pages cycle on shorter windows. The grouped final verdict includes MAX and AVG rates only when actually measured, with explicit reasons when speed was not run.
Failures can be expanded after the verdict and temporary instances are removed
before returning to the main menu. Normal service logs remain unchanged.

The measurement routines are **the pinned BackPack v2.2.0 implementation**:
`ctProbe`, `ctEcho` and `ctSpeed`, not the original five-probe payload ramp.
`ctProbeDial` is a small extraction of the upstream dial dependency, preserving
its algorithm; the adapter wraps the native forwarded local endpoint with
unique per-test challenge authentication and authenticated result delivery.
The xDiRvs executable adds `mekrov-measure` as a private JSON/NDJSON subcommand.
No BackPack source is linked into the native MIT Mekrov executable. Its
corresponding AGPL-3.0 source and the adapter patch are distributed separately.

Full Test runs 60 one-second random echoes on the persistent connection,
reconnecting only after loss, followed by upstream staged 4/16/32/64-stream
speed measurements with verified received bytes and peak one-second windows.
Stability cases run in parallel; speed measurements run sequentially to avoid
self-interference. The genuine upstream staged measurement is unchanged and
completed verified download/upload values are emitted independently; failure
of one direction does not erase the other measured result. The overall verdict
remains unstable if either direction fails. Gaming runs 300 echoes at 100ms intervals, without a speed
test. UDP rows show no speed in Full Test. Full Test may consume substantial
traffic; select only needed carriers or Gaming to reduce impact. A full run
can take many minutes and is bounded to 25 minutes on Iran, 28 on Kharej.

Supported cases: Mekrov TCP, TCP/TLS, WSS, HTTP/2, HTTP/3, QUIC Streams, QUIC
Datagrams, KCP+FEC, KCP-lite, DTLS; the installed FRP TCP, QUIC and KCP adapters;
optional Ethernet and xDiRvs. Existing extended TUN tests are separate.
No production tunnel configuration or general network tuning is changed.
Only an explicitly approved xDiRvs guard can create temporary scoped host firewall rules. The test-specific xDiRvs unit has a 30-minute hard bound and no restart. Its logical ID is picked from unused configured identifiers on Iran, independent of the test port range; the same ID is conveyed to the foreign peer. If the other host has a concurrent ID collision, the test reports that conflict and never removes or replaces the existing tunnel. Temporary DNS setup requires a literal xDiRvs IP. Actual peer echo, not a local service diagnostic socket, determines reachability.
Each native test still uses the selected actual carrier, never a fallback to
another transport. Raw modes must work on the hosts to pass. DOWN means no verified echo arrived during the bounded attempt, not proof of a particular route or firewall cause. The detail screen includes the control port and available sanitized local evidence. No unrelated firewall is opened automatically; the per-tunnel guard only runs after the operator chooses it.

## Build and custody

Apply `scripts/backpack-mekrov-measure.patch` to exactly upstream commit
`01256adbb7d218b1de40f5e3cca0905a45aaeacb`; build one independent executable
with the patched source and provide the complete corresponding source. Run
`MEKROV_MEASURE_TEST_BINARY=/path/to/patched/binary go test -race ./...` in
`src/` to verify the actual external measurement component on local carriers.
The local regression results are not a WAN certification. Both sides need the matching complete bundle and a fresh Connection Test pairing link; production configurations are unchanged.

In the 0.2.23 candidate, xDiRvs test profile and optional local per-token ICMP guard are explicit and shown on both peers. Guarded tests temporarily install only the original scoped rules after local confirmation. Report delivery avoids xDiRvs during its own speed measurement; the final result is still delivered through a verified route. See [xDiRvs review](REVIEW-0223-XDIRVS.md).
