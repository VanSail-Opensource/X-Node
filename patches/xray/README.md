# Xray-core Minimal Patch Queue (v3.3)

`X-Node` imports `github.com/xtls/xray-core` as an immutable Go module dependency
and integrates primarily through public extension points (`internet.RegisterDialerController`,
`internet.RegisterListenerController`, `routeDispatcher`, `managedOutbound`).

Optional upstream patches for full kernel-plane hooks are documented below and
must be replayed via CI when bumping the Xray-core pin:

1. `0001-freedom-udp-writeto-ssrf.patch`: invokes X-Node's per-packet destination IP
   SSRF check and per-user EIM-NAT fwmark Bit `28` socket tagging inside
   `proxy/freedom` UDP `WriteTo`.
2. `0002-tls-get-certificate-callback.patch`: exposes dynamic `GetCertificate`
   callback injection on inbound TLS listeners (used by `internal/kernel/xray/tls_hot_reload.go`).
3. `0003-udp-batch-packetconn.patch`: wraps `freedom` UDP and plain UDP listeners
   in `transport.BatchUDPConn` (`recvmmsg` / `sendmmsg` + pooled GRO scratch buffer).
