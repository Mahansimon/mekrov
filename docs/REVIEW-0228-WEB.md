# Web experience regression review — 0.2.28

Review target: official public visual demo of Kariz, used as an interaction-quality reference (original code, assets, fonts, text, protocol and design files are **not** incorporated). Mekrov retains its own mountain/fortress metaphor, colors, fonts, implementation and local-only management architecture.

| View or interaction | Observed gap in 0.2.27 | Mekrov 0.2.28 change |
|---|---|---|
| Login | Previously approved motion and keyboard handling | Retained unchanged |
| Map and navigation | Route and child transforms compounded; mobile text sizing could shift | Stable viewport and header/content geometry; persistent layered scenery, animated individual cards, keyboard-accessible tool sheet |
| Server / peers | Local readings and list felt visually disconnected | Original stone station scene, truthful local metrics and peer information |
| Tunnel inventory | Wide table is awkward on phones | Compact native rows with controls, status and measured rate; desktop retains table and card option |
| Tunnel create / four-step flow | Disconnected illustration and form geometry; advanced settings could reset | Continuous, stage-driven original scene, independently scrolling form, fixed dimensions, port/role updates, focus containment, retained advanced inputs and validated pairing |
| Tunnel detail / metrics | Detail tabs, raw outputs and history felt inconsistent | Persistent passage, observed data charts and missing-sample gaps, scoped controls, semantic log and configuration evidence |
| TUN network | Static icons and sample wording in live view | Shared animated local/peer passage; accurate measured/unknown information |
| Connection Test | Previously approved 28 fortress paths and probe counters | Retained engine and visualization unchanged |
| Port / logs | Plain result text and delayed live follow | Local evidence cards, immediate follow, stale-read guard; underlying evidence preserved verbatim |
| Backup / updates / settings / diagnostics | Legacy mounted forms used incomplete styles, brief blank transition | Consistent surfaces, responsive forms, focus targets and evidence; operations and confirmations unchanged |

Kariz manages multiple remote servers and includes features not present in Mekrov; those controls and remote readings are deliberately not invented. All network and performance claims remain limited to the engine evidence. Demo fixtures do not establish WAN connectivity.
