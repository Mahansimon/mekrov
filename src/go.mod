module mekrov.local/engine

go 1.27.5

require (
	github.com/coder/websocket v1.8.17
	github.com/flynn/noise v1.1.0
	github.com/hashicorp/yamux v0.1.2
	github.com/pion/dtls/v3 v3.1.16
	github.com/quic-go/quic-go v0.67.0
	github.com/xtaci/kcp-go/v5 v5.7.12
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
)

require (
	github.com/emmansun/gmsm v0.45.5 // indirect
	github.com/juju/ratelimit v1.0.2 // indirect
	github.com/klauspost/cpuid/v2 v2.4.2 // indirect
	github.com/klauspost/reedsolomon v1.14.2 // indirect
	github.com/kr/pretty v0.3.1 // indirect
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/transport/v5 v5.1.6 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/puzpuzpuz/xsync/v4 v4.5.1 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/xtaci/xlib-go v1.0.6 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

// MPL-2.0 yamux v0.1.2 with explicit caller-managed half-close and reset.
replace github.com/hashicorp/yamux => ./third_party/yamux
