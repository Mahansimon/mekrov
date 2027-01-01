# Optional native Ethernet carrier (0.2.19)
This release preserves the existing Mekrov TCP engine, four-lane management,
Noise, adaptive capacity, AUTO and Resume. Option 9 has two carrier choices
for a single Noise-enabled TCP forwarding profile:

- **TCP**: unchanged conventional TCP, the default (including all existing configurations).
- **Ethernet** (experimental): explicit Linux AF_PACKET Ethernet backend, KCP
  reliable stream, authenticated KCP datagrams, original Noise and mux.
  This is not Paqet wire compatibility. WAN behavior is not established.

Creating Ethernet: in Create Server select TCP service → option 9 Mekrov TCP →
Carrier Ethernet. Confirm isolated testing and enter the exact connecting
server IPv4; complete the remainder normally. On the other server import the
private pairing link. Both ends must use 0.2.19. The client derives the remote
IP from the pairing link; the kernel's existing routing and neighbor tables
supply the interface and next-hop MAC. No manual MAC configuration, broad
firewall changes, host-wide raw-socket privilege changes, or forced ARP probe.
Each explicitly enabled service alone gets CAP_NET_RAW/AF_PACKET. The service
fails cleanly if no matching route/neighbor is available. The classic mode
requires neither of those permissions.

Only direct Linux IPv4 Ethernet hosts with a known resolved route are supported.
NAT, VLAN, raw-socket behavior on real hypervisors, carrier RST behavior and
actual Internet disruption remain unverified. TCP-specific path metrics are
not available through the Ethernet carrier. Results from virtual link tests
are not WAN speed, ping or uptime promises.

Return to conventional TCP: edit the server's connection settings, replace
transport selection with option 9 + TCP, export/import its updated pairing
link on the client and restart those instances. Alternatively delete only the
dedicated Ethernet test instances before reinstalling 0.2.18. Old binaries
cannot parse an Ethernet-specific profile; ordinary existing profiles remain
compatible because optional new fields are absent. Do not downgrade an active
Ethernet profile without disabling it first.

Validation: Ethernet frame validation, kernel socket filter semantics,
wrong-key rejection, three repeated 160-flow virtual link tests, one lane
reconnect, 900 ms simulated outage, scope of service capabilities and menu
selection/reversion. Earlier LAB tests included two 400-flow virtual-link
runs with deterministic 20% frame loss. The actual AF_PACKET socket could not
be opened in the cloud environment (permission denied); no real host or WAN
test is claimed.
