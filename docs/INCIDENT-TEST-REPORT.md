# Mekrov 0.2.13 — native TCP loss/pressure mitigation

Field evidence (0.2.12): four carrier sockets on one path had CUBIC congestion windows of 2–4 packets, queues of 17–56 KiB, retransmitted-byte ratios of 3.5–4.9%, and low instantaneous delivery estimates. A different connection also stalled with an approximately 3-second retransmission timer. The shared host CPU gate temporarily stopped even an unrelated quiet instance.

Changes:
- Fractional adaptive pacing for positive independently measured ACK delivery below 2 Mbps, only after two queued samples. Whole-Mbps normal-path behavior, rate rollback, configured rates and zero-ACK protections remain. Display precise fractional rate.
- Avoid new streams on demonstrably stalled native TCP carrier sockets; existing streams are not moved or closed, and all-suspect paths retain bounded best effort.
- During shared-host CPU pressure a quiet engine freezes expansion and permits bounded replacement admissions within its previous ceiling; own CPU saturation and resource guards still pause admission. Logs distinguish engine and host CPU.
- No change to wire format, authentication, certificates, encryption, global congestion algorithm, or existing configurations.

Evidence: isolated controller and lane tests passed with Race. In one paired local relay run at 12 → 1.5 → 12 Mbps (120 established sessions, six heavy flows), 0.2.12 delivered 21,299,200 verified bytes, 35 successful short requests, maximum short latency 6.19s; candidate delivered 33,226,752 bytes, 49 successful short requests, maximum 2.85s; no transfer errors or complete reconnect for either. This synthetic relay models capacity, not packet loss. A separate 1,700-session 90-heavy-flow capacity-drop/stall fixture passed with 65,404,928 verified bytes, 17 successful short requests, no errors or lane replacement. Its P95 remained 6.92 seconds, not a low-latency guarantee. The production servers were not accessed or changed; real path performance must be observed.
