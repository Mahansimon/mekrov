# Yamux local patch
Exact upstream baseline: github.com/hashicorp/yamux v0.1.2, MPL-2.0 (LICENSE).
The original yamux wire protocol is unchanged. The only patch to upstream implementation
is in stream.go: an opt-in, caller-managed CloseWrite for a true TCP half-close, an
idempotent explicit Reset for aborting one stream, and handling late FIN frames for a
concurrently reset stream. Generic Close retains the original idle-independent timeout.
Mekrov is responsible for closing a half-closed flow on inactivity and for resetting
failed flows. See the engine bridge regression tests and Mekrov-specific upstream tests.
