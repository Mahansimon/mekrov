# Mekrov 0.2.18 — mux shutdown CPU regression

During carrier shutdown, a reader waiting for data could select an already closed shutdown channel and repeatedly loop while the session was still retiring streams. A writer waiting for a send window had the same possibility. Readers now wait for the receive loop to finish, drain buffered bytes and return EOF; write waiters return the session shutdown error immediately. Read deadlines remain effective. No change to wire protocol, security, AUTO, Resume, pacing or configuration.

## Controlled comparison
A 1,400-flow silent application-layer delivery failure was simulated on two local engines. This does not model real TCP loss or establish the cause of an Internet outage.

| Version | CPU seconds | Wall-clock seconds |
| --- | ---: | ---: |
| 0.2.16 | 14.35 | 22.53 |
| 0.2.17 | 14.80 | 22.57 |
| 0.2.18 candidate | 2.69 | 22.10 |

In 0.2.17, 12.05 CPU seconds (81.4%) were attributed cumulatively to mux stream reads, mainly the wait select. In the candidate, stream reads consumed 0.06 CPU seconds. The 19-second outage comparisons all reached the deliberately fixed quota when new flows were immediately requested while expired/resumable slots remained; they are CPU comparisons, not successful admission tests.

A separate 35-second silent delivery failure (longer than Resume grace) passed: all four carriers recovered, all expired slot accounting reclaimed, 128 fresh verified application flows passed. The existing short four-carrier interruption fixture passed at 1,700 retained flows, 55,885,800 byte-exact bytes, exactly 1,700 backend opens, all 18 credit ledgers reclaimed. Engine, Resume and mux Race suites, Go vet and repeated focused shutdown deadline/buffer tests passed.

Opt-in long outage fixture: `MEKROV_INCIDENT_BLACKHOLE_TEST=1 MEKROV_RESUME_STRESS_SLOTS=1400 GOMAXPROCS=2 go test -run '^TestIncidentSilentBlackhole$' -v -count=1 -timeout=90s` from src.

The repair prevents an internal CPU storm during shutdown, not a physical network outage. If the underlying raw TCP connection cannot be established, the software still depends on route recovery.
