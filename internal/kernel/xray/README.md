# Embedded Xray runtime

`hourly_permit.go` waits for account-wide native admission using cancellation,
controller change notifications and rate deadlines. `hourly_buffers.go`,
`hourly_reader.go` and `hourly_writer.go` hand off exactly the permit's real
payload bytes. Stream tails retain their ordering and final read error; UDP
buffers retain packet boundaries and metadata, including empty packets. A packet
larger than 16 KiB is rejected before admission. Writer ownership transfers even
on failure: only the unhanded tail is released. Successful `Begin` consumes quota
and records separate raw hourly samples; delivery failure never refunds it.
Legacy metering remains unchanged. Chained outbounds reuse one logical flow, and
the wrappers remain exclusively outbound-facing, preserving mux pipe readers.

An unstarted permit cancelled by grant refresh is reacquired with its original
buffer and datagram metadata intact; only successful `Begin` admits bytes.
Native revocation cancels the lease and interrupts both original link endpoints.
Controller fencing also closes the authenticated inbound connection when Xray
provides it, because socket-backed VLESS buffer wrappers may not forward close.
Paid/auth revocation closes even idle connections. Grant/session loss and rate
shrink retain authorized idle/waiting flows, pausing payload until fresh control;
only already-started native handoffs need interruption and a rate drain.
Financial credit sealing freezes admission without interrupting delivery.
Mux children inherit one authenticated principal and connection. Ordinary flow
completion keeps that connection open for its healthy siblings; legacy/transit
flows never use the additional hourly transport fence.
This controls admission and draining inside the runtime; it does not promise
that already-admitted operating-system/network bytes disappear at a deadline.
Hosted `hourly_reader_test.go`, `hourly_writer_test.go` and their
`hourly_test_helpers_test.go` cover slicing, EOF, cancellation, packet metadata
and write-error ownership. `hourly_native_helpers_test.go`,
`hourly_native_test.go` and `hourly_expiry_test.go` exercise real TCP/mux and
UDP/XUDP, exact raw admissions, idle control pause/resume, credit rollover during
blocked delivery and strict idle paid-boundary closure.

`xhttp_validation_test.go` sends real XHTTP traffic while rejecting malformed
direct, `extra` and nested-download HTTP/2 settings. Forced invalid reloads must
preserve the serving listener, existing streams, new admission and accounted
traffic. Early checks are shared with public validation through the protocol.
Outbound-only probe/download clients run the same early native policy checks,
including on prepared-cache hits, before opening TLS files or constructing Xray.
`outbound_dependencies_test.go` covers malformed client HTTP/2 and download
settings without creating a runtime.

`connection_limits_test.go` exercises real TCP and mux streams: an idle first
flow still denies a second, existing traffic survives, and closing allows a new
flow. Each logical dispatch uses the existing atomic session reservation.

`environment_test.go` verifies that rejected native environment input cannot
partially mutate the privileged process. Environment rules are shared through
the protocol validator; see `docs/process-environment.md`.

`config.go` validates native documents with the pinned core and expands managed
account lists. `runtime.go` owns listener activation, account-only updates and
safe fallback with current authorization. `bridge.go` wraps native outbound
dispatch to enforce member admission, expiry, revocation and exact traffic
accounting. Client probes use `client.go` and the public core interfaces.

`auxiliary.go` publishes an immutable, atomically replaced allowlist for native
`dokodemo-door` / `tunnel` utility listeners. Only unauthenticated flows from
these explicitly configured listener tags bypass member accounting. They cannot
receive managed accounts; user-bound proxy listeners always retain admission
and accounting enforcement. Utility listener changes are part of normal native
configuration reconciliation, while member changes leave unchanged utilities
running. The master must negotiate `native_auxiliary_inbounds_v1`.

`auxiliary_test.go` exercises real forwarding through both core aliases and
checks that managed revocation neither restarts utility listeners nor charges
their bytes to a member. `runtime_test.go`, `streams_test.go` and
`shadowsocks_accounts_test.go` cover actual managed streams, accounting barriers,
credential rotation, expiry and SS-2022 authentication in hosted Linux CI.
Stream assertions wait for successful server writes to publish their counters;
receiving a response on the client can precede that publication.

Hysteria inbounds (`protocol: "hysteria"`) deliberately skip the managed-inbound
observation wrapper. The Xray TCP worker reads the QUIC validator from the
concrete `*hysteria.Server`; wrapping it in `observedInbound` hides that type and
the listener fails with `transport/internet/hysteria: validator is nil`. The
unwrapped server still implements native user management, so admission and
accounting continue to apply, but inbound observation events (firewall rule
evidence) are not produced for Hysteria flows. `hysteria_unwrapped_test.go`
holds the unwrapped proxy settings, and `Runtime` failures now retain the
underlying Xray listener error instead of a bare summary.

`dns.go` adds authenticated-inbound-only port-53 routing and a reserved core DNS
identity. Internal queries use their own freedom outbound with explicit local
resolver access. No DNS listener is opened and no host packet is redirected.
`dns_test.go` exercises real VLESS TCP/UDP queries against a controlled resolver,
including one-query loop prevention. These regressions run in hosted Quality.

Resolver mode and the inert upstream list are removed from the live protocol.
`dns.go` requires explicit native servers when interception is enabled and has
no mode-dependent fallback. Historical accepted state is normalized only by the
bounded private snapshot reader before offline bootstrap. `dns_migration_test.go`
checks that native preparation preserves explicit resolvers and requires a
configured resolver, without starting host services.

`inbound_config.go` and `inbound_observer.go` wrap public native proxy interfaces,
retaining public user-management methods and existing listener update behavior.
They classify unauthenticated probes, malformed input and rejected credentials,
including REALITY, while excluding authenticated shutdowns. `reality_observation.go`
also recognizes explicit failures logged before the TCP proxy handler runs.
REALITY XHTTP and gRPC discard pre-handshake errors inside the upstream listener,
so those failures cannot be observed by the public Xray log handler. No mux-facing
reader or private registry is inspected. Hosted regressions send an empty TCP
connection, a plain HTTP GET and a malformed TLS record to a real REALITY TCP
listener. The upstream error does not distinguish these payloads; each is reported
as `xray_tcp_probe` after fallback forwarding ends. A valid TLS ClientHello with
an unconfigured server name exercises camouflage forwarding and `xray_invalid`.

`transit.go` expands owner-scoped peer accounts with separate credential generations and managed authentication labels. `domain_blocks.go` inserts the master domain block rule before all native/system rules with a reserved block outbound. Agent validation refuses unresolved IP geodata and mixed REALITY/source-filter sockets before listener activation.

The reload contract is described in repository path `docs/hot-reload.md`.
Preparation does not stop a serving runtime. Receiver and TLS changes can
rebuild embedded Xray only after preflight. The fallback restores the last
working compiled configuration if candidate startup fails, without rolling
back authorization. Other unsupported transitions are rejected while serving.

`sections.go` retains immutable static, inbound, outbound and routing protobufs.
Listener preparation includes certificate bytes but never includes global
routing. Compatible in-place proxy replacements keep existing sessions on their
native proxy generation. Live outbound publication keeps eligible existing
flows on their previous handler. Routing replaces the prepared native rules in
process.
`statistics.go` exposes memory-only build/rebuild counters for hosted regressions.
`client_prepared.go` caches one immutable client configuration, never a live core.
Dependency validation and reload classification include effective XHTTP download
dialers, native case aliases, `extra` replacement and socket penetration. Missing
peers and cycles fail preparation. Native case aliases must pass the same
live application checks as the canonical names.

`live_stream_test.go`, `outbound_stream_test.go` and `sections_test.go` cover real
TCP/mux/UDP continuity, scoped outbound replacement and section/matcher work.
The hosted benchmark reports cold/cached preparation and live application.
`balancer_reload_test.go` verifies public selector forwarding and live balancer
changes. The managed manager serializes upstream selector-cache access with
handler additions/removals.

`reload_benchmark_test.go` measures reload work and listener gaps.
`live_stream_test.go` checks unchanged TCP/mux sessions across
repeated normal reload, using the same runtime application path as the agent.

Firewall detection evidence is not produced for Hysteria inbounds; their transport rejects unauthenticated handshakes before the observation wrapper could classify them.

`auxiliary.go` and `bridge.go` also admit unauthenticated streams carrying a
declared reverse-bridge tag (`ReverseBridgeTags`, empty email) from VLESS reverse
outbounds or native reverse bridges, keeping panel-managed reverse terminals free
of dummy local utility listeners. `outbound_manager.go` preserves the
`managedOutbound` accounting wrapper for dispatched reverse traffic while
returning the unwrapped `*vless/inbound.Reverse` from `GetHandler` so additional
workers and terminal reconnects succeed across live entry reloads (`reverse_reconnect_test.go`).
`outbound_validation.go` bounds configuration outbound validation at 4096 handlers.

