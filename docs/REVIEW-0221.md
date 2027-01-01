# Mekrov 0.2.21 review

- 0.2.20 production configuration, transport and wire implementations are retained. The independent ICMP engine adds an authenticated measurement subcommand only; the raw ICMP implementation is unchanged.
- Real pinned upstream BackPack measurement routines ran via all 13 regular local carriers. Gaming measured 300/300 echoes over native TCP and QUIC datagram; Full Test recorded 60/60 echoes and verified staged transfer both directions through native TCP. The live results were displayed on both actual 48-column PTY menu sessions without raw logs. Tests use actual loops and payload verification, not simulated display values.
- Full native race suite and Resume prototype passed (290.243s, 2.521s), final focused UI race and Go vet passed; both architecture binaries built, ARM64 executable version and measurement info tested with QEMU. Offline bundle verification for AMD64 and ARM64 archive checksums/architecture verified locally.
- User reported real Ethernet startup and connection successful in 0.2.20. No claim of production load/WAN speed or ICMP field success. No production service or config changed by testing.
- Full Test can generate substantial traffic; select fewer transports or Gaming if preferred. Existing tunnel settings, encryption, Resume, AUTO and prior native fixes are unchanged.
