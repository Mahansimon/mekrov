# Native TCP stream resumption research prototype (not enabled)

This documents the separate experimental checkout. The adapter/source is not enabled or imported into the production engine.

Independent implementation in `src/internal/resumeprototype`; no third-party
source copied, no new option/menu, no modifications to existing Mekrov
transport/Noise/Yamux or CLI. This experiment is intentionally excluded from
the engine. Existing peers therefore have unchanged behavior.

## Failure we target

Mekrov currently keeps healthy lanes available and can recover an OPEN on
another carrier, but established TCP flows on a broken carrier terminate when
their bridge closes the backend socket. Replaying a new connection to an
application is not equivalent to recovering the same TCP byte stream. A
request may already have reached the backend before its result was lost.
Never automatically redial/replay an unknown application request.

The prototype keeps the **same local socket** alive across carrier changes.
The paired flows have a scoped, authenticated engine-supplied identity. A
carrier change is a transport change only; neither endpoint creates another
backend during attachment. Byte-level exactly-once means successful writes
into the same destination socket, not exactly-once execution of application
transactions, persistence across process restarts, or guaranteed delivery.

## Experiment protocol and invariants

- Each direction has an independently monotonic uint64 offset. Frame header
  is 11 bytes: kind, offset (uint64 big endian), length (uint16 big endian).
  DATA has 1..4096 bytes; ACK, FIN and ACKFIN have zero payload.
- One active attachment per flow. No new attachment until both old lane
  workers exit. Old in-flight socket writes can never overlap a new writer.
- The receiver reads the entire frame before touching the destination. An
  incomplete read on a failed carrier is discarded. Data already successfully
  written is cumulatively acknowledged; on replay, fully duplicate ranges
  are discarded and overlapping prefixes are trimmed. Gap/overflow/invalid
  lengths and ACK beyond offered data terminate the flow.
- ACK state is emitted first on every attachment. Each sender retains copies
  until acknowledged, then releases the entire acknowledged allocation.
  A partial destination write followed by an error is terminal: no attempt
  to replay ambiguity into a different socket.
- FIN is associated with its final byte offset; the receiver applies TCP
  CloseWrite once. ACKFIN is separate so FIN can be repeated after failure.
  Both TCP directions can remain live independently.
- Per-flow replay blocks are 4096 bytes each (a short read consumes a full
  block). The shared Budget bounds retained payload allocations plus three
  scratch buffers per flow. Source blocks when its window is full or the
  global budget cannot reserve another block. Creation leaves room for at
  least one replay block. Budget is charged before allocation and released
  after ACK/cleanup. Go metadata, kernel socket buffers and allocator overhead
  are not included. Flow count is indirectly bounded by scratch admission.
- Detached grace is wall-clock and starts when created or attachment fails.
  Grace expiry closes the local socket and carrier and releases credit after
  workers retire. Cancellation has equivalent cleanup. Grace is not a
  guarantee that external application-layer deadlines will not expire.
- Peer identity is an opaque 32-byte scope plus unique 16-byte stream ID.
  The prototype validates exact binding on each attach, but does not itself
  authenticate any network destination. It assumes the engine already has
  an authenticated connection and validates generation/process identity.

## Safe integration requirements (not implemented)

1. Preserve existing wire authentication (lane hello v1/v2 and existing
   opTCP unchanged). Introduce an authenticated extension capability probe
   on a *disposable* Yamux stream, with explicit version/nonce/feature ACK.
   Unknown opcode from legacy peer must close only the probe stream, never
   reset the session or affect ordinary OPENs. Verify this against actual old
   binaries before selecting the feature. Both peers must negotiate support;
   absence, rejection or timeout means old native TCP unchanged.
2. Scope flow IDs to the authenticated peer, connection direction, server
   instance and both process incarnations. Include a random flow ID and
   monotonic immutable OPEN identity. A process restart invalidates old
   attachments. Pairing token alone or IP alone is insufficient scope.
3. Negotiate a separate logical OPEN and ATTACH path. Backend socket ownership
   and admission slots must belong to logical flows, not old physical
   streams. ATTACH does registry lookup only; unknown/expired ID must fail
   without entering any backend dial path. To avoid ambiguous duplicate OPEN,
   simplest first version may declare a new flow resumable only after its
   single backend OPEN fully succeeds and both peers confirm registration.
   If confirming OPEN is uncertain, fail that application socket, not redial.
   A future idempotent OPEN requires an authenticated unique request registry
   with bounded replay/tombstone policy, admission and expiration; do not rely
   on an unbounded table or reuse IDs.
4. Implement authenticated attach generation fencing and pairing of both
   endpoints' attach state, not just local serialization. Server rejects
   stale generation. Attach only to a currently confirmed healthy native
   carrier, and do not consume ordinary lane probe/stream admission budget
   indefinitely. Old workers must exit before handing ownership over. A
   carrier-wide loss cancels all attached flows immediately, with one bounded
   shared recovery scheduler, grace and jitter; cancel/disable on shutdown.
5. Establish explicit completion/terminal tombstones so loss of final ACKFIN
   does not leak a live flow or destroy a peer awaiting confirmation. Current
   prototype requires owner to Close after completion; it does not define
   production completion handshakes or tombstone registry.
6. Budget all logical slots and metadata, not only payload bytes; use finite
   pending queues and explicit global cap accounting for host resources and
   concurrent tunnel instances. Size windows with measured BDP and bound
   replay pacing/priority so recovery does not induce queues or starve new
   users. The prototype's per-flow fixed small window is a correctness
   experiment, not a practical throughput recommendation.
7. Only opt in after negotiated integration is independently verified:
   compare v0.2.9/0.2.13 and candidate, 4 real native Noise+Yamux lanes,
   random payload and stream churn, lane failure under load and all-lane
   outage, authenticated wrong-peer/unknown ID, old binaries both directions,
   delayed/malicious ACKs, partial backend writes, FIN/terminal ACK loss,
   engine shutdown, CPU/RAM limits, mixed old/new pairs. Include multiple
   simultaneous peer scopes, fairness and P95/P99 latency. Evaluate actual
   authorized Iran/outside path separately.

## Test coverage and limitations

The tests use real localhost TCP sockets for app/backend and carrier,
not net.Pipe: randomized duplex 512KiB+53 and 256KiB+13 payloads, with three
carrier cuts inside writes before completion, short full carrier blackouts,
re-attachment of the same socket, exact byte equality and half-close at both
applications. Additional tests cover grace timeout and blocked writer,
credit cleanup/peak, rejection of foreign scope/stream and overlapping
attachments, detection of invalid offset gaps. These experiments simulate
loss/migration of each logical flow's carrier, not the existing native
four-lane engine or an actual Internet path.

## Extended isolated adapter (native transport, still disabled)

The additional `registry.go` and `registry_test.go` implement an in-memory
registry tied to one opaque authenticated scope and engine incarnation. A
64-bit OPEN sequence is embedded in the flow ID, followed by random bytes.
The registry records every accepted backend-dial attempt before dialing.
Duplicate OPENs, including retries after failed dial or expiry, return
ErrReplay without calling dial. An OPEN rejected for capacity never starts
a backend dial. ATTACH has no dial callback, checks exact scoped ID/sequence
and rejects unknown IDs, old generations and overlapping active workers.
Registry shutdown fences new work, cancels pending dial contexts and closes
all retained sockets; it waits for bounded workers to retire.

To avoid serializing OPEN round trips for tens of hundreds of sessions,
the registry uses a fixed 4096-entry sequence ring (32 KiB of sequence
metadata), with a high-water cutoff. Out-of-order OPENs within that window
can dial concurrently. An exact accepted sequence is rejected as a duplicate
even with a different random nonce. A sequence outside the rear of the
window is permanently rejected; a forward jump larger than 4096 is
rejected to bound skew. Live entries remain attachable even if their OPEN
sequence falls outside the replay window. Production must bound outstanding
sequence skew and concurrent OPEN slots and propagate explicit terminal
rejection when a delayed OPEN becomes too old. Never wrap sequence numbers
within one incarnation, and never retry a rejected logical request with a
new sequence unless the application itself creates a genuinely new connection.
This is one-scope state, not persistent state across process restarts.

`src/resume_native_experiment_test.go` is a test-only adapter using real
Mekrov `listenTransport`, `dialTransport`, and `authenticateLane` with
Noise AES-256-GCM and native Yamux. It establishes four authenticated
group lanes, exchanges an experimental capability/version on a disposable
stream, binds scope to the authenticated group and random server incarnation,
and sends wire OPEN and ATTACH headers on separate Yamux streams. It
closes an established selected carrier, migrates to another, closes all
four carriers, reconnects the same group and resumes. The two retained TCP
application sockets exchange random duplex bytes and preserve half-close;
a duplicate OPEN is rejected without a second backend dial. A separate
test sends the disposable experimental capability probe to the existing
unchanged engine, verifies no capability is negotiated, and verifies normal
TCP forwarding remains operational. This is **not** a production engine
integration or real older release process; the unchanged current engine
dispatch demonstrates legacy/unsupported-op behavior.

The native test adapter is intentionally not called from any production
entry point. In particular, real engine-side registry insertion, carrier
recovery scheduling, authentication-group lookup and server incarnation
distribution, attach generation synchronization across both endpoints,
completion/tombstone handshake, process-wide shared admission and cleanup,
and existing-peer interoperability across installed versions remain to
be implemented and tested. The Budget currently accounts for payload
allocations within one test registry budget (the fixture shares both
endpoints' budget); a production engine would need a per-process
budget and conservative host resource headroom. It cannot enforce
host-global caps across independent systemd tunnel processes. Registry
metadata, kernel buffers, allocator overhead and concurrent services are
excluded from the payload accounting. Keep production resumption disabled
until those issues are addressed.

Additional tests explicitly cover full duplicate/overlap and FIN replay,
16 simultaneously blocked flows sharing one budget, duplicate OPEN after
failed dial/expiry, concurrent out-of-order OPEN requests and duplicate
nonces, generation and attach exclusion, wrong scope/unknown sequence,
bounded replay window and registry shutdown including pending dial.
