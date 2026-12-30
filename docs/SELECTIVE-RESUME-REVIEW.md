## Mekrov v0.2.15

- **Selective Resume:** when a native TCP carrier has a delayed authenticated probe and no recent authenticated inbound traffic, and at least two alternatives look healthy, a small bounded batch of recently active affected logical streams may reattach. The application and backend sockets remain intact; unacknowledged bytes are replayed under the existing bounded Resume protocol. No whole-carrier restart.
- The replacement capability is negotiated separately; mixed-version peers retain ordinary Resume v3. Recovery selects healthy carriers before comparing stream load, and a higher authenticated generation cannot start new workers until the old attachment retires.
- Native mux OPEN: skip retired accepts, interrupt cancelled ACKs, omit expired unsent SYN/ACK headers, and prevent interactive OPEN starvation under continuous control traffic. Separate OPEN submission and mux acknowledgement diagnostics.
- Reserve per-carrier flight credit before consuming the shared pacing turn, refunding unsent credit on cancellation. Existing AUTO, encryption, configuration, timeouts and host-wide settings stay unchanged.

### Verified controlled local tests

- Six repeated 1,700-session / 90-heavy-flow tests with an abrupt 35→11 Mbps drop and intermittent ordered stall on one carrier; all passed without transfer errors or a full carrier reconnect. The final negotiated candidate recovered all 64 selective moves across its three runs.
- Final 90-second drop/recovery fixture: 230,883,328 verified bytes, 114 successful short requests, 24/24 moves recovered, no transfer error; acknowledged delivery rose above 30 Mbps after restoration.
- 3,400-session steady churn: 1,700 additional admissions, zero bulk/short/burst errors and no selective moves; capacity-drop-only test also had zero moves/errors.
- Four-carrier controlled blackout: 1,700 retained flows, 55,885,800 byte-exact payload bytes, one backend dial per flow, all capacity and credit reclaimed.
- 246 top-level Race tests; Go vet, mixed v0.2.14/candidate binaries in both directions, Linux AMD64/ARM64 loopback forwarding.

These are controlled local tests, not a guarantee of internet latency or zero outages. See docs/SELECTIVE-RESUME-REVIEW.md.

### فارسی

بازیابی انتخابی جریان‌های گرفتار روی یک کانال، بدون ری‌استارت کل تانل یا ایجاد اتصال مجدد Backend؛ اصلاح سه مشکل OPEN و ترتیب رزرو اعتبار ارسال. فعال‌سازی خودکار فقط در صورت پشتیبانی هر دو سمت. تنظیمات قبلی و AUTO محفوظ می‌مانند. هر دو سرور را به‌روزرسانی و سپس تانل موردنظر را ری‌استارت کنید. نتایج آزمایشگاهی‌اند و تضمین عدم قطعی در شبکه واقعی نیستند.
