# Resume latency regression investigation (local test evidence)

Baseline: native R4 resume reattached real local sockets and preserved exact bytes, but a repeated shaped-link drop caused intermittent 8-second short-request timeouts. Instrumented synthetic request IDs only in a local test copy. One failed request reached logical OPEN at 4984ms; actual backend dial took <1ms; logical backend confirmation at 6978ms; reply arrived at 8064ms after 8000ms test deadline. Another trace showed 2312ms waiting for mux ACK, ~2138ms waiting for backend confirmation, ~1864ms response delivery. Local send completion was not proof of delivery. The dominant problem was queued carrier bytes under an abrupt capacity drop; raising timeout or reducing ACK intervals alone was not a fix.

Discarded separate experiments:
- Bounded hedged physical mux OPEN, no application operation until winner. Two exact stress runs both had one short timeout; not selected.
- Bounded early-prefix preflight sent once to backend and accounted initial offsets. Exact-once/replay tests passed; shaped WAN one pass, one short timeout. Combined with hedged OPEN one pass, one short timeout; not selected. No wire v4 introduced into final.
- Application-level credit cap without FIFO: short P95 1.217/1.238s and zero short errors but 13/19 bulk deadlines. Not selected.

Selected candidate: native Resume v3 with per-physical-carrier logical DATA acknowledgement credit, rate/BDP-informed bulk target 128KiB–1MiB per lane (512KiB until rate is known), separate bounded 16KiB short reserve per lane, independent FIFO credit admission for each class. Shrinking never revokes existing bytes. Release credit only for committed cumulative ACK offset spans in current attachment, or after detached workers retire; replay must acquire credit on new lane. ACK/FIN can interrupt credit wait and do not consume DATA quota. Existing fair pacing remains; credit waiters count as actual native demand. No artificial timeout increase, kernel sysctl changes, replacement transport or third-party binary.

Local 1700 sessions, 90 bulk flows, shaped 35→11 Mbps abrupt drop, ordered stall on one carrier, 150ms round-trip modeled propagation:
| Candidate | Verified payload bytes | Bulk errors | Short successes/errors | P95 short ms |
| --- | ---: | ---: | ---: | ---: |
| Matched Resume disabled control | 66912256 | 0 | 12 / 0 | 7369.3 |
| R4 Resume no credit, run 1 | 61014016 | 0 | 20 / 0 | 5847.1 |
| R4 Resume no credit, repeat | 65142784 | 0 | 5 / 1 | 7641.6 |
| Credit no FIFO, run 1 | 61800448 | 13 | 33 / 0 | 1217.4 |
| Credit no FIFO, run 2 | 61210624 | 19 | 30 / 0 | 1238.0 |
| Credit + bounded FIFO, run 1 | 63176704 | 0 | 29 / 0 | 1965.7 |
| Credit + bounded FIFO, run 2 | 62717952 | 0 | 28 / 0 | 2274.5 |

FIFO gave about 5.6–6.3% lower verified bulk payload and 69–73% shorter P95 than one matched control in these runs; no guarantee of production throughput, loss or latency. All tested candidate samples had zero credit accounting faults. Dynamic target tracked actual rate drop (aggregate bulk flight ~2.08MB before drop, ~0.52MB after). These are local shaped-link tests, not actual Iran/foreign server field measurements.
