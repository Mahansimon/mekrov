# xDiRvs parity and Connection Test review (0.2.23)

Field report: operator says reverse xDiRvs in Mekrov is always unstable while BackPack works on the same hosts; real forwarded traffic intermittently stalls. No direct field trace or same-time comparison was provided. We do not assert root cause or promise WAN stability.

Confirmed differences in v0.2.22, against the pinned upstream v2.2.0 source:
- The restricted engine environment cannot use the original per-token ICMP guard. Kernel-generated duplicate replies can consume bandwidth. Upstream also installs an exact per-token ICMP input rule. No global firewall flush or ICMP sysctl is needed.
- The old Connection Test fixed the xDiRvs preset to Turbo; upstream allows the same three presets available in normal xDiRvs setup.
- Two-sided reporting was sent over the measurement path, including during xDiRvs speed stages. The upstream measurement protocol itself was the same, but transport of progress could compete with a narrow path.

Version 0.2.23 restores the original scoped guard through fixed local pre-start and post-stop helper commands; the main engine remains restricted and receives no NET_ADMIN capability. The local operator explicitly chooses this behavior; a production pairing link never grants guard permission on the remote host. The helper uses upstream rule builders and only the selected instance's authenticated configuration, with cleanup after stop, failure and before removal. On old installations, the xDiRvs Manage menu can toggle the feature without replacing the name, key, ports, preset or other services; an unsuccessful start restores the previous unit and profile if cleanup succeeds. Guard permission is local and rules change the local firewall while the tunnel is enabled. No global sysctl is modified. For a test, both operators see the requested temporary guard before starting. The previous behavior remains available by declining it.

Connection Test now pairs and displays the actual selected xDiRvs preset. Progress prefers verified non-xDiRvs routes, and only uses xDiRvs at a reduced cadence when it is the sole route. It does not send its board traffic through xDiRvs during its own bandwidth sample, but it does deliver the final report afterwards. The Iran-side progress is always local and real. A complete stability soak followed by a failed speed measurement is reported as exactly that, rather than suggesting the stability soak failed. Failure verdicts are not changed to artificial passes.

Existing native TCP, Ethernet, other transports, configurations, and single-column CLI are unchanged. The pinned independent component is BackPack v2.2.0 with the adapter and scoped guard lifecycle helper; corresponding AGPL source must accompany any distributed binary.

Raw sockets and firewall administration are unavailable in the build environment. Unit tests check exact upstream rule selection, cleanup separation, local consent, rollback, and test report isolation; they do not prove a real path is healthy. A privileged isolated environment is required for end-to-end guard testing before claiming production validation.

For an already-configured xDiRvs, enable/disable its local ICMP echo guard under its Manage menu (item 9). This restarts only that selected running instance. Disable that option on both guard-enabled hosts before downgrading to a build without the guard helper. Prior versions and non-guarded profiles continue to use their existing restricted configuration.
