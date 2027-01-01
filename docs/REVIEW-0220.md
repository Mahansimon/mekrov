# Mekrov 0.2.20 — staged validation

## Ethernet startup correction
A real 0.2.19 report showed the listening service repeatedly exiting with
"Ethernet next-hop MAC not resolved in kernel neighbor table" when the
configured gateway/next-hop entry was absent. The path route was found
but no unicast MAC was available in the cache. 0.2.20 keeps the cache-first
route check and, only on an unresolved entry, sends up to three bounded
RFC 826 ARP requests for the exact kernel-selected next-hop address on the
selected local Ethernet interface. A reply is accepted only with the
expected source/target IPv4, matching Ethernet/ARP sender MAC and local
target MAC. Conflicting entries still fail closed. No static neighbor,
routing, firewall, sysctl or global network changes are made. Existing
classic TCP is unaffected. Actual raw socket and WAN operation on the
reported server remain to be verified.

Cold-cache, wrong/truncated reply rejection, cache-hit/no-probe, conflict
and cancellation tests passed in five repeated local Race runs.

## Connection Test
Menu action 13 starts a bounded, isolated, authenticated two-host test.
It tests the actual selected transport, independently measures verified
upstream/downstream payload and RTT, and reports unavailable paths rather
than switching to another transport. Focused loopback Race tests used
10 native transports and official FRP TCP/QUIC/KCP processes (13 paths).
The legacy extended test commands remain. Optional Ethernet and xDiRvs
require real host/raw-socket capability and appropriate network conditions.

## Independent xDiRvs adapter
Menu action 14 is Mekrov xDiRvs. This is the unmodified upstream BackPack
v2.2.0 engine, commit 01256adbb7d218b1de40f5e3cca0905a45aaeacb,
as a separate AGPL-3.0 executable and dedicated service, not code linked
into MIT Mekrov. Source and required attribution are offered alongside
the binary release. Auto kernel tuning and broad firewall modifications
are not enabled. The adapter runs with a restricted capability set;
optional upstream firewall guard rules cannot be applied, so real-world
performance is not guaranteed identical to an unrestricted upstream
installation. ICMP is a last-resort transport, not a default and not a
guarantee of connecting through an outage.

Based on BackPack by Amin Mohammadi (AminMGMT)
https://github.com/AminMGMT/BackPack

All 0.2.19 options remain. The new user-selectable features do not modify
the existing native TCP/Ethernet mode selection or service capabilities.
