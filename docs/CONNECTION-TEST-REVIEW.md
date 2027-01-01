# Connection Test (0.2.21)

Menu 13 starts temporary tests on the Iran/listening host. Select Full Test
or Gaming and all or selected carriers, then paste one private link on the
foreign/connecting host. The menu displays a single compact changing row for
each transport, with actual echo counts, verdicts, ping and peak speed (or
jitter and loss). The same authenticated result is sent to the foreign host.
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
self-interference. Gaming runs 300 echoes at 100ms intervals, without a speed
test. UDP rows show no speed in Full Test. Full Test may consume substantial
traffic; select only needed carriers or Gaming to reduce impact. A full run
can take many minutes and is bounded to 25 minutes on Iran, 28 on Kharej.

Supported cases: Mekrov TCP, TCP/TLS, WSS, HTTP/2, HTTP/3, QUIC Streams, QUIC
Datagrams, KCP+FEC, KCP-lite, DTLS; the installed FRP TCP, QUIC and KCP adapters;
optional Ethernet and xDiRvs. Existing extended TUN tests are separate.
No production tunnel configuration, host firewall rule, or network tuning is
changed. The test-specific xDiRvs unit has a 30-minute hard bound and no restart.
Each native test still uses the selected actual carrier, never a fallback to
another transport. Raw modes must work on the hosts to pass.

## Build and custody

Apply `scripts/backpack-mekrov-measure.patch` to exactly upstream commit
`01256adbb7d218b1de40f5e3cca0905a45aaeacb`; build one independent executable
with the patched source and provide the complete corresponding source. Run
`MEKROV_MEASURE_TEST_BINARY=/path/to/patched/binary go test -race ./...` in
`src/` to verify the actual external measurement component on local carriers.
The candidate is not a WAN certification, and the previous 0.2.20 executable
lacks the measurement subcommand. Both sides need the matching complete bundle.
