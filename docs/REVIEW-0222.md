# Mekrov 0.2.22 release review

Operator feedback on 0.2.21: main menu must stay single-column; xDiRvs skipped with logical ID 28042 already configured; 12 regular transport rows had 0/60 replies, DTLS 2/60, Ethernet 60/60 with peak 1.5/0.5 Mb/s, 114ms (speed varied). Those are operator-provided measurements, not controlled test results.

Corrections are limited to the main-menu renderer and temporary Connection Test: single-column all widths; independent unused logical xDiRvs ID and literal peer IP; temporary readiness separate from production service; accurate bounded diagnostic evidence; real connecting elapsed time and running RTT; directional verified throughput and preservation of a completed direction after a subsequent failure; latest sequenced report delivery independent of per-case errors; grouped final verdict with peak/average, explicit no-measurement reasons and measured recommendation. Raw ICMP/Ethernet production carrier implementations and existing configurations are untouched. A path that receives no authenticated response cannot be declared working; control port availability and actual WAN conditions still matter.

Tests include real upstream engine over loopback and responsive PTY; UI previews replay operator-reported values, not new measurements. Raw-systemd/ICMP privileges unavailable locally. Do not equate local loopback with field speed.

Full native race regression passed (310.056s, plus Resume prototype 2.455s). Go vet passed; independent measurement tests, paired PTY run, and both architecture builds passed. Raw ICMP/Ethernet reachability on real networks remains unverified.
