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

## Completion, capacity and compatibility hardening

The broad default-AUTO Race suite initially exposed a real slot reclamation regression after fast connection churn. Instrumentation found 256 detached, fully acknowledged terminal flows occupying slots although the backend retained only the 256 genuinely active flows. The final implementation observes physical carrier closure even if a destination socket write blocks, and releases a terminal logical flow after both workers retire if both FIN directions are committed and the final ACKFIN was reported (a missing final DONE is not a reason to hold the admission slot through grace). Ordinary unfinished flows still use bounded reattachment/grace. No deadline was extended.

The final broad local engine suite plus resume subpackage: 190 top-level Race tests passed, 9 optional fixtures skipped in that run, module verification and Go vet passed. The original 3,200-connection churn fixture retained the 256 established flows and reclaimed every slot. The original 3,600 full-frame churn test verified 117,878,400 payload bytes, all slots reclaimed, no complete carrier reconnect. On this Race run total cumulative allocation was 677.53 MiB (not resident memory); negotiated Resume requires its own bounded replay buffers and is not the same allocation profile as the classic pooled bridge. The exact local 128-flow raw relay blackout test verified 4,207,872 echo bytes, no repeat backend dial and zero faults/leaked credit on 18 old/current physical lane objects. Backend-rejection status Race tests also passed.

Policy: native multi-lane TCP Resume is AUTO when the optional new config field is absent and resource checks permit. Explicit local opt-out is available to new versions only; default config and pairing omit the field to coexist with older strict parsers. Unsupported peers use classic forwarding. AUTO registry can grow through up to 4096 logical entries under ordinary adaptive admission and shared replay budget; fixed quota remains fixed. No host-global sysctl changes or guarantee of production WAN stability.

## Exact final source verification

With AUTO enabled by default, after completion and admission fixes:
- 1700 sessions / 90 heavy flows, shaped capacity-drop repeat #1: 62,980,096 verified bytes; 27 short successes, 0 short/0 bulk errors; median 800.2ms, P95 2367.2ms.
- Repeat #2: 62,586,880 verified bytes; 30 short successes, 0 short/0 bulk errors; median 929.6ms, P95 1325.2ms.
- 3400-session AUTO churn, 90 heavy flows, 1700 additional arrivals: 332,136,448 verified bytes, 1146 short successes, zero short/bulk/burst errors; P95 989.3ms; no whole-carrier-group reconnect. Baseline two-change fixture had 353,894,400 verified bytes, 743 short successes, P95 2243.7ms. These are local workload comparisons, not guaranteed WAN improvements. All 1700 new connections were admitted; credit faults and safe fallback counts were zero in this run.
- Final real loopback raw-relay all-four-carrier blackout (400ms with all sockets verified offline): 1700 established connections retained, 55,885,800 exact echo bytes, exactly 1700 backend opens, all admission slots and 18 old/current credit objects reclaimed with zero accounting faults. Separate 128-connection Race case passed. The test simulates a carrier interruption, not a process restart or production Internet outage.
- Actual old release 0.2.13 mixed with final native binary in both sides passed; AMD64/ARM64 QEMU mixed TCP/UDP forwarding tests also passed for old/new role combinations.
