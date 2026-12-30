## Mekrov v0.2.16 — bounded native TCP interactive response scheduling

- **Responsive stream-open retry:** retain the existing total setup deadline when all alternative authenticated TCP carriers show congestion, rather than cancelling a viable pending OPEN merely to retry another stalled carrier. Healthy alternate retry remains unchanged.
- **Bounded initial-response priority:** a native Resume flow's small initial response (up to 4 KiB, and only when its pending payload fits that bound) can use the existing bounded short-flight reserve and send-clock class. If the short reserve cannot admit it, fall back to ordinary bulk credit. A local Yamux scheduling hint marks precisely that eligible DATA write; ordinary DATA, bulk batching, other transports, queue sizes and wire bytes are unchanged. Existing smaller-frame/control priority remains unchanged.
- Configuration, authentication, update signing, encryption, Resume v3, selective recovery and AUTO remain enabled as before. No system-wide tuning or new user setting is required.

### Controlled comparison, not a production WAN guarantee

- 1,300 established sessions and 90 active verified download flows, 90 ms simulated propagation RTT, 35→11→35 Mbps: 4 KiB short-response median 1,120.5→286.3 ms and P95 2,216.3→1,085.6 ms, 41→103 successful short requests, no short or bulk transfer errors, no carrier reconnect; verified bulk bytes 136.31→138.87 MB.
- A separate 1,300-session single-lane ordered-stall trial: zero transfer errors in both versions, P95 1,063.4→1,027.9 ms, 104→107 short successes; total bulk volume varied (144.83→134.28 MB), so no claim of faster bulk transfer in every case.
- Independent setup-deadline regression: under a controlled 6.5s successful ACK, the old divided 8s budget expired while the candidate finished without enlarging the total deadline.
- Race suites for the engine, Resume library, and Yamux, repeated focused tests and Go vet passed.

A true collapse of the underlying network cannot be solved by a tunnel update. This release targets software-induced queueing and avoidable stream-open retry failures; same-path severe congestion can still produce application timeouts.

### فارسی

بهبود صف پاسخ‌های ابتدایی کوچک در Mekrov TCP و اصلاح تقسیم نادرست مهلت بازکردن Stream در زمان کندی هم‌زمان کانال‌ها؛ بدون تغییر تنظیمات فعلی، رمزنگاری، AUTO یا قابلیت Resume. اعداد فوق حاصل تست کنترل‌شده هستند، نه تضمین پینگ واقعی یا عدم قطعی در شبکه اینترنت. هر دو سرور را به‌روزرسانی و سپس تانل موردنظر را ری‌استارت کنید.

Additional release-gate results:
- Two paired 1,700-session runs with a 90 ms simulated route, 90 active verified downloads, 4 KiB short replies, abrupt 35→11→35 Mbps change and one intermittently stalled carrier: compared with v0.2.15, P95 2,441→1,097 ms and 2,387→1,126 ms; 43→105 and 41→103 successful short requests, no short errors. Existing bulk timeouts occurred in both versions (6→5 and 6→6); verified bulk volume was within ~2.2% of baseline. This test is intentionally harder than the clean WAN-like run; these remaining timeouts are not claimed fixed.
- 3,400-session steady burst: all 1,700 new admissions successful, 1,265 short requests, 331,612,160 verified bulk bytes, zero bulk/short/burst errors, no carrier reconnect or unnecessary selective move. P95 1,142→1,025 ms; bulk volume effectively unchanged (331.42→331.61 MB).
- Mixed real v0.2.14/v0.2.15 and v0.2.16 binaries in both upgrade orders passed local forwarding; actual amd64/ARM64 cross-architecture TCP and UDP via QEMU passed; six official FRP TCP/QUIC/KCP × TCP/UDP cases passed.
- Severe all-lane 0.6 Mbps capacity collapse with 90 simultaneous 64 KiB download requests: both versions had 90 bulk timeouts (the available capacity cannot satisfy the deadlines), but short timeouts fell 5→3 and short successes increased 24→40; P95 of successful short requests 4,130→1,475 ms. No full-carrier reconnect; same verified bulk volume. This is a documented limitation, not a passed zero-outage test.
- Controlled carrier loss/reconnect stress on actual v0.2.16: 1,700 retained application flows, 55,885,800 byte-exact bytes, exactly 1,700 backend opens, all slots reclaimed, all old/current lane credits zero and fault-free. Increasing selective migration aggressiveness was separately tried and not retained because it did not remove the remaining timeouts.
