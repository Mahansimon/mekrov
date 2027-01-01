# Connection Test (actual two-host test)

The quick Connection Test is distinct from live analytics and synthetic local
benchmarking. On the listening host it creates independent temporary carrier
instances, one private test plan/link and unique per-case credentials. On the
connecting host the same Mekrov build imports that link, starts the matching
carriers and authenticated localhost test backends. Select all regular
transports or a single case. Ethernet and Mekrov xDiRvs are explicit optional
tests and require the corresponding available raw-socket implementation.

Supported rows: Mekrov TCP, TCP/TLS, WSS, HTTP/2, HTTP/3, QUIC Streams, QUIC
Datagrams, KCP+FEC, KCP-lite, DTLS; the installed FRP TCP, QUIC and KCP
adapters. Smart Auto and KCP Auto select among underlying transport rows.
The existing extended real-host TUN and forwarding test remains separate.

Each row tests authenticated real application traffic over its own carrier:
there is no Smart route fallback to another transport. A random challenge nonce,
per-case HMAC and SHA-256 integrity proof reject stale, unrelated or corrupt
responses. Probe RTT includes local stream setup and application round trip.
Stream UP/DOWN separately ramp 64 KiB, 512 KiB, 2 MiB and 4 MiB (stop if a
sample takes at least 1.5 s); the reported Mbps is the last fully verified
sample's application payload divided by elapsed time, including setup and
verification. At most 6.5625 MiB is sent each direction per stream test. Native
UDP rows use 16 parallel 1024-byte datagrams per direction; datagram goodput
is not line capacity or comparable to stream throughput. Only complete probe
and both directional transfer checks yield PASS. Partial failures include actual
verified byte counts, never synthetic zero speed. Unavailable raw capabilities
or adapters are failures/not tested, not a native surrogate or mock success.

Native tests run in-process with independent paired port allocations; FRP
uses the installed binary in a private temporary directory and child process.
The optional xDiRvs adapter uses a separately managed temporary instance.
Published test ports and remote test backends bind to localhost. No existing
service, saved configuration, firewall rule or host network tuning is changed.
Port conflicts are failures; no existing listener is stopped. Tests have
bounded per-operation, per-route and total deadlines. After measurement the
server sends an authenticated finish marker through a reachable carrier so the
client can clean up automatically; if none works, Ctrl+C and the deadline
remain available. Do not share the private test link publicly.

Local tests exercise actual loopback native engines and installed FRP binaries;
they are not real WAN validation, throughput commitments, ICMP/Ethernet reachability
claims, or a successful test of any unprivileged raw-socket transport.
