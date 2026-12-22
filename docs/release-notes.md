# X-Node v2.0.47

Fixes adaptive TCP/IP fingerprint relay from entry nodes to reverse-proxy
terminals:

- Updates `parseUserMatcherID` in `internal/agent/reverse_fp_sync.go` to accept
  the panel's `regexp:^user@<id>:...` routing rule matchers (in addition to
  plain `user@<id>:...` matchers) while rejecting ambiguous regex patterns
  containing alternation, grouping, or optional quantifiers, so entry nodes
  actually track and relay `fingerprint.adaptive` snapshots for adaptive
  members routed through reverse portals.
- Adds unit tests covering plain, `regexp:^user@...`, 64-bit, and invalid
  matchers as well as `reverseFPSync.configure`.

# X-Node v2.0.46

Fixes severe TCP SYN-ACK corruption on hosts using `ifb*` ingress shaping
(e.g. `cake-qdisc` `mirred` redirects) and chunks oversized `logs.report` frames:

- Excludes virtual redirect, bridge, container, and tunnel interfaces (`ifb*`,
  `docker*`, `veth*`, `br-*`, `virbr*`, `dummy*`, `zt*`, `tailscale*`, `wg*`,
  `warp*`, `tun*`, `tap*`, and `DEVTYPE=bridge`) from `tcx` attachment even when
  they report `ARPHRD_ETHER` (`type=1`).
- Guards `xnode_tcx_eim_egress` and `xnode_tcx_fingerprint` (`tcx/egress`) with
  `if (skb->ingress_ifindex != 0) return TCX_NEXT;` so redirected or forwarded
  ingress packets are never rewritten as locally originated egress traffic, and
  rebuilds both embedded `.o` objects.
- Splits `logs.report` frames into batches of at most `500` entries and `220 KiB`
  so burst drains never fail the panel's `500`-entry / `256 KiB` limit.

# X-Node v2.0.45

Unifies TCP/IP fingerprint profiles around `apple` and `linux`, adds adaptive
client SYN mirroring (`adaptive`, `adaptive_wifi`, `adaptive_cellular`), and
enforces fingerprint and EIM-NAT egress policies on reverse-proxy terminals:

- Canonicalizes fingerprint profiles to `off`, `win11`, `win11_cellular`,
  `apple`, `apple_cellular`, `linux`, `linux_cellular`, `adaptive`,
  `adaptive_wifi`, and `adaptive_cellular`, while transparently normalizing
  legacy `macos`, `ios`, and `android` names during rolling upgrades.
- Extends `internal/netfp/tcx_fingerprint.o` with a 64-byte `struct adaptive_fp`
  snapshot captured on Xray inbound listening ports (`tcx/ingress`), sanitizing
  non-passthrough TCP options (`TFO`/`MPTCP`/`MD5`/`AO`/`UTO`) to NOP, and
  reconstructing TTL/hop-limit, DF, IPID=0, DSCP (preserving ECN), IPv6 flow
  label, window, ordered TCP options, MSS (cross-family ±20, Wi-Fi `1460/1440`,
  cellular `1360/1220`, clamped to kernel MSS), WScale (capped `<= 8`), and
  symmetric `TSval`/`TSecr` offsets.
- Sets `IP_LOCAL_PORT_RANGE` (`49152–65535` for Windows/Apple and high-port
  adaptive clients; `32768–60999` for Linux) and `TCP_WINDOW_CLAMP` before
  `connect()`, with fail-open fallback on missing or expired adaptive snapshots.
- Adds `reverse_bridge_policies` (`reverse_bridge_policy_v1`) so reverse-proxy
  terminal nodes apply per-member fingerprint and EIM-NAT egress marks without
  charging member traffic or connection quotas, and adds memory-only
  `fingerprint.adaptive` / `fingerprint.adaptive.sync` relays
  (`adaptive_fingerprint_v1`) from entry nodes to bound terminals.

# X-Node v2.0.43

Completes dual-stack `tcx` EIM-NAT, adds post-SYN TCP/IP fingerprint rewriting,
fixes `wscale=8` window-scale clamping on 6–7 MiB hosts, and fixes IPv6 family
detection in L1 socket options:

- Compiles, embeds, and attaches `internal/netfp/tcx_eim_nat.o` (dual-stack
  IPv4/IPv6 RFC 4787 / 5382 / 5508 `tcx/egress` + `tcx/ingress`) with atomic
  1:1 port preservation, bounded collision probing within `[port_start, port_end]`,
  ICMPv4/ICMPv6 inner-header and outer checksum rewrites, symmetric 30s Go GC
  (UDP 120s, TCP_CLOSING 120s, TCP_EST 7440s), and fail-closed nftables
  `meta mark` UDP/ICMP/ICMPv6 rules.
- Extends `internal/netfp/tcx_fingerprint.o` with post-SYN IPv4 IPID zeroing
  for `macos`/`ios` (and non-zero per-CPU fallback for `win11`), post-SYN
  TTL/hop-limit consistency, lossless downward TCP window alignment (never
  inflates, never zeroes), and symmetric per-flow `TSval`/`TSecr` epoch
  randomization across `egress`/`ingress` (preserving the 1000 Hz clock rate
  while removing host-uptime leakage).
- Adds `netfp.EnsureWindowScale()` to raise `net.ipv4.tcp_rmem[2]` (max ceiling
  only) to 12 MiB on hosts with `MemTotal >= 512 MiB` so `win11`/`android`
  consistently negotiate `wscale=8` without `SO_RCVBUF` locking.
- Fixes `netfp.ApplySocketOptions` IPv6 detection via `SO_DOMAIN` when
  `net.Dialer.Control` receives `"tcp"`.

# X-Node v2.0.42

Adds `ios` and orthogonal `normal` / `cellular` MSS modes across all TCP/IP
fingerprint profiles:

- Supports `"off"`, `"win11"`, `"win11_cellular"`, `"macos"`,
  `"macos_cellular"`, `"ios"`, `"ios_cellular"`, `"android"`, and
  `"android_cellular"` (preserving full backward compatibility with
  `"android_cellular"`).
- Normal mode (Wi-Fi/Ethernet) sets `MSS=1460` (IPv4) / `1440` (IPv6);
  cellular mode (4G/5G) sets `MSS=1360` (IPv4) / `1220` (IPv6).
- Encodes OS ID in fwmark bits `24..26` (`1=win11`, `2=macos`, `3=android`,
  `4=ios`) and the cellular MSS flag in bit `27` (`0x08000000`), and updates
  the embedded `tcx_fingerprint.o` eBPF program accordingly.

# X-Node v2.0.41

Enables kernel-plane L2 eBPF `tcx/egress` TCP/IP fingerprint rewriting and
switches the built-in `_xnode_warp` WireGuard outbound to Xray's userspace
stack:

- Compiles and embeds `internal/netfp/tcx_fingerprint.o` via pure-Go
  `github.com/cilium/ebpf`, attaching `tcx/egress` links automatically to all
  active Ethernet interfaces (`ARPHRD_ETHER`) on Linux 6.6+ kernels and
  reporting `feature_states.tcx_fingerprint.mode = "on"` only when attached
  (with graceful fallback to `user_space_only` on unsupported hosts).
- Fixes `tcx_fingerprint.c` IPv4 `ttl+protocol` checksum word handling,
  option-resize L4 checksum updates using compile-time-sized `bpf_csum_diff`
  (preserving valid checksums for both `CHECKSUM_PARTIAL` and `CHECKSUM_NONE`),
  and real `TSval`/`TSecr` preservation for `macos` and `android_cellular`.
- Calibrates `TCP_WINDOW_CLAMP` targets (`2 MiB` for `macos` `wscale=6`,
  `8 MiB` for `win11` and `android_cellular` `wscale=8`).
- Sets `"noKernelTun": true` on the built-in `_xnode_warp` WireGuard outbound
  so Xray uses its embedded gVisor TCP/IP stack instead of creating a kernel
  `wg0` TUN interface that can conflict with host firewall/routing rules.

# X-Node v2.0.40

Fixes `eim-nat-socket-mark` nftables byte order on little-endian Linux hosts:

- Encodes `protocol.FwmarkEIMNAT` (`0x10000000`) with
  `binaryutil.NativeEndian.PutUint32` instead of big-endian bytes in the
  `nftables` `socket mark` bitwise/compare expression, matching the host-order
  `SO_MARK` set on EIM-NAT UDP sockets instead of `0x00000010`.

# X-Node v2.0.39

Fixes cross-restart traffic batch deduplication, EIM-NAT firewall/status wiring,
and default dialer overhead:

- Includes `stream_id` in `TrafficReport.BatchID` (`<agent>:<stream>:<sequence>`)
  so sequence resets after agent restart never collide with prior boot records
  in external batch deduplication stores.
- Wires the fail-closed `eim-nat-socket-mark` (`0x10000000`) nftables input
  rule into the policy input chain so UDP replies reach per-user EIM-NAT sockets
  while keeping unmarked sockets strictly filtered.
- Reports `feature_states.eim_nat` as `"on"` when per-user `eim_nat_enabled` is
  configured and the kernel firewall guard is ready.
- Bypasses the custom Linux outbound socket dialer when `fingerprint_profile` is
  `"off"` (the normalized panel default) and `eim_nat_enabled` is false.

# X-Node v2.0.37

Fixes behavioral abuse metering and outbound enforcement accuracy:

- Records actual outbound dial failures (excluding `context.Canceled` client
  disconnects) via a context-aware Xray system dialer instead of passing
  `child.Err()` to the abuse observer.
- Derives flow protocol (`tls`, `http`, `quic`, `bittorrent`), `hasSNI`, and
  unsniffed QUIC (`udp/443`) from Xray's sniffed session content and target
  metadata rather than treating all IP-resolved flows as missing SNI.
- Redirects abuse-isolated traffic to the configured `_xnode_warp` outbound
  when active, fails open on routing (retaining admission rate limits) when
  the isolation outbound is unconfigured, and raises the `upload_ratio`
  minimum byte window from 1 MiB to 4 MiB.
- Counts uploaded and downloaded bytes in hourly-mode readers and writers for
  consistent abuse observation.

Wires per-user L1 outbound TCP/IP fingerprint profiles (`IP_TTL` /
`IPV6_UNICAST_HOPS`, `TCP_MAXSEG`, `TCP_WINDOW_CLAMP`, `TCP_FASTOPEN_CONNECT`,
and masked `SO_MARK` fwmark updates) and per-user `EIM-NAT` fwmark bits into
Xray's outbound system dialer on Linux while preserving user-defined `sockopt`
settings.

# X-Node v2.0.36

Adds X-Node v3.3 telemetry compaction (`compact-v2` keyframes and deltas),
adaptive kernel pressure management (conntrack, file descriptor, and PSI memory),
the behavioral abuse scoring engine with Tier 0-4 enforcement and drift circuit
breaking, durable append-only WAL state buffering, built-in WARP and exit
primitives, dynamic `GOMEMLIMIT` sizing, and Go 1.27.5 security updates.

Calibrates `DefaultAbusePolicy` from production fleet telemetry: raises
`upload_ratio`, `unique_ip`, `unique_port`, `dial_fail_ratio`, `conn_rate`,
`active_conns`, and `min_sample_attempts` thresholds to avoid false positives on
legitimate heavy-upload and multi-port workloads, extends Tier 2-4 escalation
hold durations, and lowers `drift_min_users` from 50 to 12 with `drift_ratio`
set to 0.15 so smaller active nodes retain effective drift protection. Low-memory
hosts (`<= 1280 MiB`) apply a 45% soft Go memory limit to preserve headroom for
kernel networking and `nftables`.

Disables raw splice on metered flows so accounting remains exact across TLS,
Vision, XHTTP, and REALITY paths, keeps `x-node.service` root-compatible, and
preserves backward fallback to `telemetry.report` when connected to older
masters.

# X-Node v2.0.35

Fixes VLESS reverse-proxy portal reconnections and multi-worker scaling on entry
nodes. `managedManager.GetHandler` now unwraps dynamically registered
`*vless/inbound.Reverse` handlers so Xray's VLESS inbound accepts replacement
reverse connections and additional mux workers after an initial worker closes or
a terminal restarts, while internal routing and dispatcher lookups retain the
`managedOutbound` wrapper to enforce member admission and traffic accounting.

# X-Node v2.0.34

Supports panel-managed VLESS reverse-proxy terminal bridges without dummy local
utility listeners. Native reverse outbounds and bridge declarations admit
unauthenticated bridge traffic directly through their configured reverse routes,
keep reverse tunnel streams outside member billing on terminal hosts, and
raise the configuration outbound validation cap to 4096 handlers for larger
reverse-proxy member fleets.

# X-Node v2.0.33

Reduces CPU and allocation overhead found during fleet profiling. Idle utility
ticks no longer copy the full configuration. Configuration classification
compares unchanged native settings and accounts without a JSON round trip, and
activity reports sort large IP snapshots more efficiently. Utility schedules,
account validation, access enforcement, and report ordering are unchanged.

Fixes a case where adding or editing a route in an existing Carpool plan
could leave a node degraded. X-Node now hot-reloads supported direct member
routes even when Carpool temporarily removes the old outbounds during the
transition. In-flight routing decisions keep their original outbound handler.
New connections use the published routes without a listener restart, and
explicit access revocation still takes effect.

Routes that explicitly disable mux now qualify for hot reload. Enabled mux
and invalid mux settings still retain their existing safety checks.

The node journal identifies the activation stage and a safe reason code when
a configuration fails. Repeated retries do not flood the log, and native
error text is kept out of the journal.

When a valid enforced change cannot hot-reload, X-Node reloads embedded Xray
in the same agent process instead of leaving the revision stuck. This can
briefly interrupt current connections. A failed startup restores the previous
runtime when possible without restoring revoked access or acknowledging the
failed revision. Installing the signed binary itself still restarts X-Node.

Inbound gRPC binds are verified before activation succeeds. Removing an
embedded Xray environment override restores the process's original value,
including an originally unset value.

# X-Node v2.0.32

Improves command handling from the master. Command receipt lookup is indexed,
argument-free commands bypass general JSON normalization, and state messages
read revision metadata without copying unrelated journals. Request identity,
argument binding, executor limits and mutation recovery rules are unchanged.

Custom routing changes reuse unchanged native rule definitions. Rule-only
updates publish atomically without restarting listeners, replacing handlers,
or reconnecting existing users.

Native DNS, session policy levels, and routing strategy and script changes
apply live. A change to an active listener or its TLS material rebuilds
embedded Xray after validation, without restarting X-Node. That cutover
can interrupt connections. If native startup fails, X-Node attempts to
restore the previous listeners and certificate bytes. The same failed cutover
does not repeat automatically. An explicit `runtime.reload` can retry it, and
the legacy `force` flag does not restart an unchanged core. Configurations
with gRPC listeners remain ineligible for this receiver cutover.

At startup, if the pending configuration fails, X-Node attempts to restore
the last accepted listeners and retries the pending configuration. Neither
recovery path rolls back authorization. Signed X-Node binary updates and
rollbacks still restart the service.

Private state stores identical authorization records once and preserves older
accepted credentials when they differ. Unchanged configuration retries and
already-canonical job journals avoid redundant disk writes. New revisions and
mutation receipts still cross their existing durability barriers.

Earlier performance changes since v2.0.31 coalesce tiny reduced-rate TCP
handoffs, reuse UTC permit boundaries, and avoid unnecessary reserved-credit
sorting and allocation. Traffic report retries reuse their encoded payload
and credit proofs are framed in one pass. Byte accounting, grant deadlines,
traffic acknowledgments and frame limits are unchanged.

# X-Node v2.0.31

Reduces work in the proxy and telemetry paths without changing admission limits
or accounting rules. Payload buffers now read the current speed policy without
taking the registry lock, and a maintenance tick visits open flows at most once
for expired ordinary authorizations. Activity history updates avoid per-sample
copies, and telemetry builds detached snapshots without JSON round trips under
the admission lock.

Linux machine telemetry counts IPv4 and IPv6 socket-table rows directly rather
than profiling per-process socket ownership and Unix-domain sockets. The Go
runtime sampler no longer requests a stop-the-world memory snapshot. Existing
telemetry fields, reporting cadence, and signed update requirements are retained.

Hourly admission now creates an owner wake channel only when a flow has to
wait. Stalled flows still share the same signal, and grant changes and flow
closure still wake them without changing reservation, expiry, or byte accounting.

Updates embedded Xray to v26.11.9 (`676eaf66f8f0`). Validate existing native
configurations with the matching Carpool validator before rolling out. In
Freedom outbound `finalRules`, delay and log level are valid only for `block`.
Remove legacy `blockDelay` from `allow` rules before upgrading.

Updates Gorilla WebSocket to the upstream revision that fixes GO-2026-6278,
as required by the existing release security scan.

An explicit identity revocation now also interrupts the native authenticated
transport, including native Vision flows where interrupting the logical stream
alone may not close the peer. Same-credential renewals, source-only whitelist
changes, and ordinary completion retain shared transports. Cancelled unlimited
flows no longer admit another metered buffer, and hourly and registry
revocation share a one-shot native fence per lease.

# X-Node v2.0.30

Fixes a Linux firewall inspection panic when a busy proxy process assigns its
netlink socket a file descriptor beyond the fixed `select` descriptor-set range.
The nftables readiness check now uses zero-timeout `poll`, retries interrupted
calls, and preserves socket error and hangup handling without indexing a fixed
descriptor bitmap. Firewall policy and synchronization contracts are unchanged.

Preserves exact hourly byte-credit proofs during successful graceful shutdown.
Shutdown permanently fences new hourly admission, joins accepted durable credit
commands and retirement work, then freezes the remaining credits and persists
their admitted/unused partitions in one atomic journal write before closing the
credit store. Original reservation, owner, day, agent, boot and session scope
remain intact. Already admitted bytes stay charged regardless of later native
delivery, and sealing needs neither a master connection nor delivery completion.
See the [hourly controller notes](../internal/hourly/README.md).

Cleanup has a fresh bounded deadline after process cancellation. A timeout,
failed durability barrier, forced termination or hard crash does not establish
unused credit: any surviving exact durable proof is retained, while unsealed
obligations keep the existing conservative unknown-recovery behavior. Historical
proofs, acknowledgments and settlements are not rewritten or cleared. Ordinary
unacknowledged traffic remains subject to its existing volatile recovery limits.
The new cleanup applies once this version is running; the stop used to upgrade
an older agent still follows that older binary's shutdown behavior.

Hosted regressions cover high-descriptor netlink readiness, concurrent admission
fencing, in-flight credit work, bounded cleanup, atomic batch durability and a
real hourly Xray stream through shutdown and journal reopen. Publication remains
subject to the protected-main Quality gate, Debian host checks, both architecture
builds and the existing signed-manifest workflow.

# X-Node v2.0.29

Keeps unrelated work available under failed jobs, queue pressure and master
outages. Accounting and inspection commands have independent bounded workers;
repeatable desired-state operations no longer fill a second durable command
journal. Native credit, firewall and other operation identities retain their
own replay fences. Existing generic receipts are preserved before redundant
history is retired, and uncertain non-repeatable mutations still require outcome
reconciliation. Failed live receipts replay without rerunning the same command;
an explicit new attempt uses a new request ID. Exact argument fingerprints reject
same-ID changes without rounding large integers, and ambiguous duplicate JSON
members are rejected before execution.

Completed jobs finalize their receipt and release executor capacity before
publishing the terminal result, so an immediate follow-up can use that capacity.
Result publication remains a bounded, nonblocking transport queue offer.

Retains the accepted proxy runtime while the master disconnects or restarts.
Already accepted hourly rate grants retain their original deadlines, and installed
centrally reserved full-speed byte credit remains usable within its paid expiry,
UTC day, byte ceiling and healthy original process/session. Failed reconnects do
not mint tokens or credit. A successful new session fences old authority and
settles the original credit partition; exhausted credit with an expired rate
grant pauses until the master supplies new authority. Agent process restart does
not make unsealed old credit spendable. See the [hourly contract](hourly-account-limits.md).

Scheduled geodata downloads stage outside native activation locks. Cancelled
utilities can leave native/DDNS lock waits promptly. Duplicate immutable traffic
replays already waiting in the bounded transport lane are coalesced without
acknowledging, replacing or rewriting financial reports, and obsolete overflow
signals cannot repeatedly tear down a new connection. New ordinary traffic remains
bounded and volatile until acknowledged; this release does not make crash or
overflow accounting lossless.

Validates DDNS address families, usable sources, HTTPS discovery, TTL bounds,
IDNA names, apex/wildcard records and exact zone containment before provider work.
Removes retired `dns.mode` and `dns.upstreams` from the live protocol: use
`dns.redirect` with native `xray.dns.servers`. Bounded accepted/staged snapshot
recovery preserves established effective resolvers during offline boot and strips
retired fields on the next ordinary durable write, retaining revisions and
accounting identity. The ignored `telemetry.include_active_ips` field is removed;
active-IP sampling remains mandatory. Upgrade the matching Carpool master before rolling out this
agent so newly synchronized configurations use the current DNS shape.

See the [availability audit](audits/2026-11-13-availability.md) for all reviewed
areas, regression evidence and retained recovery boundaries. The release remains
subject to the protected-main Quality gate, Debian host checks, both architecture
builds and the existing signed-manifest publication workflow.

# X-Node v2.0.28

Fixes Hysteria inbound activation. The managed-inbound observation wrapper
replaced the concrete `*hysteria.Server` that xray-core's TCP worker inspects
before injecting the QUIC transport validator, so every `protocol: "hysteria"`
listener failed with `transport/internet/hysteria: validator is nil`. Hysteria
inbounds now stay unwrapped and retain native user management and accounting
enforcement; inbound observation events (firewall rule evidence) are not
produced for Hysteria flows. Listener failures also retain the underlying Xray
error in the runtime result instead of a bare summary, so the master receives
the actionable cause. See [kernel notes](../internal/kernel/xray/README.md).

# X-Node v2.0.25

Adds `certificate_lifecycle_v1`: typed, queued ACME issue/renew commands with
durable replay, bounded progress and revision/profile/fingerprint activation
fences. Desired failed profiles remain visible. Certificate status reads stay
responsive during network work and distinguish acquired material from the exact
serving certificate, including partial activation failures. Optional-email ACME
runs without terminal prompts; automatic renewals retain agent lifetime. No PEM,
private paths, provider credentials or raw provider errors enter results.
See [certificate lifecycle](certificates.md) for command and recovery contracts.

# X-Node v2.0.24

Retires resolver selection: DNS interception always uses native Xray DNS.
Deprecated `dns.mode` values remain accepted for compatibility. Legacy SmartDNS
interception without explicit native DNS servers is migrated to an explicit
`127.0.0.1` Xray upstream before parsing, bootstrap and native preparation.
Existing native DNS servers retain precedence. The formerly ignored
`dns.upstreams` field remains ignored; no host resolver configuration or service
is changed. Cached accepted and desired configurations migrate in memory,
preserving authorization, accounting and original state-file contents.

# X-Node v2.0.23

Adds negotiated `native_firewall_port_ranges_v1` support for compact TCP, UDP
and SSH allow ranges, range-to-single forwarding and deterministic equal-length
range-to-range forwarding. Native interval sets keep allow ranges compact;
typed service maps preserve exact forwarding offsets without allocating one
rule per port or choosing arbitrary target ports. Map updates and cleanup share
the existing atomic apply/confirm/rollback transaction. Persisted desired,
confirmed and rollback policies prevent replacement with a range-blind binary.

Masters must gate range delivery on the capability and use the matching public
protocol package. Existing singleton fields and legacy singleton policies remain
readable. Hosted regressions include boundary normalization, map updates,
downgrade protection and real TCP/UDP IPv4/IPv6 packet checks in disposable VMs.

# X-Node v2.0.22

Separates historical hourly traffic receipts from live hourly admission.
Supporting masters advertise `X-XNode-Hourly-Accounting: v1` on each connection,
allowing whole immutable mixed native/hourly reports to replay after a credit
storage failure disables hourly access. Ordinary accounting can continue;
grants, authorization and financial mutations retain their healthy admission
requirements. The receipt flag clears on disconnect and failed connection, and
unknown masters still receive no stripped or relabeled historical reports.

# X-Node v2.0.21

Adds the independently negotiated `hourly_account_limits_v1` capability for
shared member-ingress accounting, centrally reserved full-speed byte credits,
and one account speed bucket across its hourly identities. Transit traffic
does not consume this additional allowance or speed ceiling. The master must
support the complete contract before enabling hourly sales.

Session-bound grants use original demand deadlines, monotonic sequences and
empty initial token buckets. Missing authority pauses idle and waiting streams;
fresh grants resume them without restoring stale capacity. Paid expiry and
authorization revocation close native transports, including idle connections.
Rate redistribution drains started handoffs before releasing allocations.

Private, bounded credit journals retain exact obligations, immutable proofs,
replay tombstones and compaction evidence with checked durability barriers and
whole-document integrity. Successful admission consumes bytes once; financial
sealing preserves that consumption without interrupting an active transfer.
Restart retains unknown obligations rather than inventing unused credit.
Unhealthy journals or changed agent identities disable hourly support while
legacy service continues. Existing purchases require no conversion.

See the [hourly contract](hourly-account-limits.md) for units, negotiation,
accounting boundaries and coordinated rollout requirements.

# X-Node v2.0.20

Hardens the privileged process boundary: native Xray environment keys are
validated before preparation or side effects, and privileged utilities receive
a minimal fixed environment. Connection limits reserve live non-transit client
flows atomically, including idle TCP/UDP and mux streams; sampled activity
remains telemetry, while native-handler capacity and accounting keep their
separate completion lifetimes.

Bounds command receipts by serialized bytes and isolates volatile observations
from durable mutation history. Workers persist execution intent before mutation;
unfinished or uncertain outcomes remain protected across replay and restart.
Oversized legacy journals preserve their original evidence before bounded
metadata recovery rather than replaying uncertain commands. Large observations
can still return within the existing wire limit without entering retained
history.

Validates privileged HTTPS requests and every redirect hop, retaining exact
origin and credential boundaries with a narrow GitHub release-asset CDN
exception. User-scoped IP blocks move only with verified credential/accounting
identity replacements; authorization and restrictions publish together, stale
IP controls cannot follow numeric aliases, and late accounting remains attached
to its original period.

Signed publication now uses protected-main provenance and the exact successful
canonical Quality run. Build, sign and publish stages are isolated, version tags
are immutable, and both architecture bundles, manifests and signatures are
verified before publication. Repository policy changes and signing-key rotation
remain separate operations; redirects and diagnostics do not expose credentials.

Updates Xray to upstream v26.10.31 at
`a4a3dff5b20c2faae567b742c172c7b95e75c083`, including its default MPTCP security
mitigation, `golang.org/x/net` to v0.62.0, and `go4.org/netipx` to
`3075585bcbeb7a9f042662e543b03efe900018be`. Go 1.27.3 and the reviewed nftables,
DigitalOcean provider and YAML pseudo-version pins are retained. The reachable
Brotli dependency is fixed at v1.2.8. See [dependency evidence](dependency-security.md)
for source links and validation boundaries.

Validates the new XHTTP HTTP/2 settings before opening listeners, including
effective extra/download settings, so a malformed reload retains the serving
listener and existing accounted streams.

# X-Node v2.0.19

Adds negotiated Zstandard level-6 report framing with one reused worker and
bounded encoding/decompression. Sampling of active IPs, connection counts and
throughput follows the master's sample interval; reporting follows its separate
report interval. Expensive host maintenance remains on an independent cadence.
Actual sampled IP activity carries timestamps and bounded observation history.

New traffic accumulation and pending reports stay in bounded memory, without
telemetry or traffic spooling on disconnection. Boot-scoped streams identify
replay, gaps and conflicts; surviving usage is committed before acknowledgement.
Existing durable traffic journals drain with their original identities. Upgrade
the panel before agents: new boot-scoped traffic needs a compatible master.
Credentials, configuration, ordinary command receipts and committed financial
accounting retain their durable behavior.

Adds `volatile_firewall_leases_v1` and private, batched
`firewall.leases.update` commands. A separate indexed, memory-only bank enforces
exact IPv4/IPv6 blacklist exemptions with absolute kernel expiry, epoch/generation
replay handling and recovery of unexpired kernel deadlines after agent restart.
Broader bans, manual/paid grants and member admission remain independent. Lease
IP payloads are excluded from durable command history and firewall snapshots.

Replaces periodic status-file writes with a permission-restricted Unix socket
queried by `xnodectl`. Hosted regressions cover disconnected memory bounds,
framing/cadence, replay/conflict handling, lease expiry and both Debian firewall
VM configurations. This release requires coordinated panel support for the new
traffic and automatic lease capabilities.

# X-Node v2.0.18

Updates the pinned Xray core to upstream v26.10.29 (commit `0afec66085a8`),
including its `go-proxyproto` v0.16.0 dependency. This brings upstream fixes for
WebSocket normal-close handling, DNS hijacked-reply buffering, Linux IPv6
process routing, file-loader symlink handling and bounded Geodata downloads.
Native configuration, mux/XUDP lifecycle, accounting, revocation and wire
capabilities remain unchanged.

Managed REALITY inbounds now report rejected proxy credentials and malformed
traffic. REALITY TCP listeners also report clear pre-handshake probes after
fallback forwarding finishes; upstream XHTTP/gRPC pre-handshake errors remain
unavailable. Authenticated closures are excluded.

Admission caches credential and listener-epoch identities between policy
updates, and duplicate firewall acknowledgments no longer rewrite the journal.
Firewall kernel updates retain their existing revision fencing and unlocked
execution; hosted checks exercise stale completion and compare both hot paths.

# X-Node v2.0.17

Moves report encoding and status-file persistence off the control actor into one
bounded coalescing worker. Value-only state metadata avoids copying credentials
and the traffic journal for routine reports and authenticated reconnects.
Reporting defaults to two seconds when omitted; saved intervals remain effective.
Socket/process/GPU scans use an independent ten-second sampling cadence.

Matching traffic acknowledgements immediately advance sealed replay batches;
duplicate acknowledgements perform no disk writes. Ordered inbound saturation
forces authenticated reconnect instead of silently dropping commands or ACKs.
Exact accounting, command receipts, state ordering and existing wire negotiation
remain compatible. Hosted regressions include replay, overflow and metadata
allocation comparisons.

# X-Node v2.0.16

Adds `open_connections_v1` telemetry: total open client TCP/UDP flows are reported
separately from traffic-active connections, including idle flows and excluding
internal transit hops. Logical close clears the total immediately. Legacy and
compact telemetry carry the same observations. Connection limits, sampled
activity, accounting and admission controls retain their existing behavior.
The extension requires an echoed WebSocket handshake header, preserving strict
older masters even when snapshots were queued before reconnect.

# X-Node v2.0.15

Fixes accounting counter reuse after authorization removal and restoration.
Process-local counter generations prevent false regressions and undercounting;
snapshot-aware pruning preserves final bytes arriving during durable writes.
Admission-stop diagnostics now include the redacted underlying storage error.

Adds negotiated numerical compute, one calculation per agent, bounded zstd result
transport and cancellation on disconnect, deadline or resource pressure. Legacy
masters retain the existing transport behavior. No financial or authorization
mutation is delegated to agents.

# X-Node v2.0.14

Isolates bounded command, traffic, telemetry and log delivery lanes while keeping
one WebSocket writer. Disposable telemetry coalesces to the newest snapshot;
durable traffic replay and acknowledgments retain their existing order.

Negotiates compact authoritative telemetry and fast per-message deflate for
reports of at least 1 KiB. Older panels receive the legacy uncompressed format
when negotiation is absent. Expanded frames are bounded before decoding; source
IP collection remains opt-in and exact accounting is unchanged. Hosted socket
fixtures measured a 98.13% wire-byte reduction for representative telemetry.

Adds the reserved Built-in DDNS provider for IPv4/IPv6 discovery without public
DNS publication or provider credentials. VanSail owns host bindings separately.
Successful generated jobs retain acknowledged address-change events in a bounded
private journal, replay after reconnect and preserve the last valid discovery on
failure. Both capability and upgrade-header negotiation gate this extension;
older panels and agents retain their existing behavior. Publish compatible panel
support before enabling these formats or configuring Built-in jobs.

# X-Node v2.0.13

Adds credential-bound Telegram identity rekeys and exact-IP member whitelist
admission, including revocation of existing sessions after address removal.
Managed-node and member source protection are reconciled before acknowledgment.
Probe-disabled rules silently drop matching traffic. Probe-enabled agents send
bounded count deltas for master aggregation and enforce only master bans.

Normal reload rechecks external material and applies incremental changes while
retaining unchanged listeners and sessions. Explicit forced recovery remains
available. Whitelist and firewall updates avoid native rebuilding. Hosted reload
benchmarks compare normal operation against the previous forced baseline.
New extensions are capability-gated; authorization and accounting barriers remain
in force throughout preparation, supersession and activation.

# X-Node v2.0.12

Includes the merged Xray v26.10.17 upgrade and derives reported core versions from
that dependency. Supported routing/account/outbound updates retain the serving
core and unrelated streams. Effective listener epochs exclude global routing.

Native section and validation caches avoid repeated compilation. Controls,
utility and firewall-only changes bypass Xray preparation; identical firewall
policies retain their durable confirmation/rollback identity. Explicit reloads
and unsupported core changes retain validated reconstruction and current
revocation/accounting semantics. Hosted comparison artifacts document work and
listener interruption; see `docs/hot-reload.md` for exact boundaries.

# X-Node v2.0.11

Applies the dynamic/source ban storage budgets when upgrading old durable state,
retaining master restrictions and later-expiring entries. Startup commits the
trimmed snapshot before enforcement, so old source-refresh overflow cannot remain
resident indefinitely. Includes all v2.0.10 capacity, backoff and indexed lookup fixes.

# X-Node v2.0.10

Raises versioned dynamic ban sets to 1,048,576 entries and atomically retires
legacy sets after rule migration. Master restrictions take priority over bounded
source refreshes. Persistent kernel failures back off from one second to one
minute; explicit commands still retry immediately.

Blacklist attribution uses bounded resident or sparse indexes and cached file
handles and blocks. Other observations skip source files. Source processing
supports ten million compact IP/CIDR records with a bounded working set and a
2 GiB disk ceiling covering staging and rollback generations.

# X-Node v2.0.9

Firewall event frames now share a 256-event limit with the master protocol.
Remaining durable reports stay queued until the master commits and acknowledges
their IDs, preventing accumulated observations from being rejected indefinitely.

# X-Node v2.0.8

Upgrade recovery now records a durable transaction exposed by `update.status`
under `update_transaction_v1`. Lock contention is bounded to five seconds and
honors cancellation, disposable downloads are cleaned under transaction
ownership, and corrupt or unreadable state fails closed instead of appearing
idle. A failed result-journal write makes a completed mutation uncertain and
replays the recorded outcome without executing it twice. Commands have explicit
acceptance and execution deadlines; on `activation_commands_v1` agents,
`runtime.reload` and `geodata.refresh` complete only after validated activation
and otherwise retain the previous runtime.

Country ranges now stream into bounded private storage: at most 256 prefixes per
chunk, fixed-width range files merged while streaming, a 512 MiB bulk ceiling
plus a 16 MiB filesystem reserve, and 512-element nftables set transactions.
Dynamic bans, traffic barriers and firewall confirmation reserve an urgent
utility slot during bulk synchronization. Overlapping CIDR exemptions compile to
timed disjoint intervals without extending a shorter grant, while exact
member-IP grants keep their scope. Masters must require `source_geoip_stream_v1`,
`disk_firewall_sources_v1` and `firewall_cidr_exemptions_v1` before enabling
those paths.

Certificate profiles may omit a domain for administrator-owned local PEM files
under `node_file_certificates_v1`, with each read bounded to one MiB. Certificate
and geodata preparation stage candidates and publish them only after activation;
cleanup retains active and previous generations, removes at most 64 abandoned
cache or download directories per pass, and never deletes administrator-owned
inputs. A geosite miss may trigger one verified refresh instead of downloading on
every retry.

Pins google/nftables so commit flushes consume coalesced rule echo replies,
fixing `unknown(2566)` failures on hosts that emit multiple netlink notifications
per batch. Abandoned certificate, firewall, geodata and update artifacts are
removed while active and rollback dependencies are preserved. Upgrades validate
required persisted or staged capabilities against both replacement and rollback
binaries. Hosted Debian coverage adds low-disk recovery, boot firewall
restoration and urgent controls during bulk synchronization.

# X-Node v2.0.7

Fixes self-upgrade deadlock by keeping status reads independent of the installer
and submitting self-restarts without waiting for the service stop job. Both
signed agent and CLI binaries are replaced together. Validated pending listener
configuration survives an occupied port and restart, with bounded retries and
joined activation shutdown. Successful activation includes firewall setup.

Takes control of existing nftables/UFW ownership with durable service/config
backups. Confirmation enables nftables, disables and masks competing UFW, and
restores the confirmed native policy after reboot. Watchdog rollback and uninstall
restore original enforcement and service state. Hosted disposable Debian and
Ubuntu cases cover already-on/disabled nftables, enabled UFW, packet handling,
reboot, rollback and uninstall. Production checks remain Linux/capability based.

Snapshots now separate tables owned by iptables-nft, which nft cannot replay,
and capture each one with its own iptables front end. Rollback and uninstall
restore those tables after the native ruleset, so UFW rules survive recovery
instead of leaving the transaction pending. Hosts whose original snapshot
contains such tables require `xtables_compat_snapshot_v1` to block unsafe
downgrades.

Includes v2.0.6 sampled byte-activity counts, authenticated uncounted transit legs,
master-resolved silent source GeoIP drops, managed domain blocks, and completion
based geosite refresh intervals. Signed-upgrade compatibility now retains those
capabilities for both accepted and pending desired configuration.

# X-Node v2.0.5

Separates firewall detection from durable, master-authorized nftables bans.
Adds configurable report thresholds, public Xray inbound observations excluding
REALITY, NFLOG reporting, compact proxy-source snapshots, exact-IP exemptions,
local repeat-hit refresh and acknowledged expiry events. Only inbound/original
traffic is restricted; outbound traffic and reply packets are preserved.
Compressed ban state and replay cursors survive reboot. Large source sets stage
without blocking immediate ban/unban updates. New masters negotiate the
`firewall_control_v1` capability before enabling report frames.

# X-Node v2.0.4

DNS interception now applies inside Xray only to managed authenticated traffic.
Core resolver queries bypass interception; loopback and public port-53 upstreams
are supported. Host-wide DNS NAT and SmartDNS lifecycle management are removed.
Existing resolver services remain externally managed. Startup and installation
verify operational dependencies without requiring a distribution or OS version.
The master must require `xray_scoped_dns_v1` before enabling interception; signed
upgrades retain the capability when cached configuration depends on it.

# X-Node v2.0.3

Removes the remaining Debian-only runtime checks from the agent, CLI and updater.
Ubuntu 24.04 can now complete token-based bootstrap and start the agent. The
installer still requires apt-get, systemd and Linux amd64/arm64, and verifies
version-bound signed manifests and binary hashes before running downloads.

A hosted Ubuntu 24.04 regression runs the compiled CLI configuration command and
verifies the private bootstrap file. The privileged destructive fixture retains
its Debian 13 and disposable-VM checks. Use this release's installer and binaries;
v2.0.2's CLI and agent still reject Ubuntu even with a newer shell installer.

# X-Node v2.0.2

Publishes version-bound signed amd64 and arm64 artifacts for the native VanSail
Carpool control plane. The authenticated WebSocket protocol, accounting-period
barriers, private monitoring identities, typed node commands and embedded Xray
configuration interface remain compatible with the panel's pinned public packages.

Includes the systemd watchdog timer accuracy correction. Subscription templates,
commerce settlement and member routing editors remain master-side features; they
do not add local operational configuration or a second control transport.

# X-Node v2.0.1

The managed firewall now reconciles policy with native nftables transactions.
Incremental updates retain unchanged rule handles, counters, timed bans and
meters. An independent systemd watchdog still restores the previous policy
unless the master confirms the change.

# X-Node v1.0.1

Maintenance release with no runtime behavior changes. Refreshes signed amd64 and arm64 artifacts from the latest main commit.

# X-Node v1.0.0

Debian 13 redesign with one embedded Xray runtime, multiple tagged inbounds and an authenticated WebSocket control contract.

- Removes Xboard REST, sing-box, Docker and legacy deployment modes.
- Adds atomic user admission, TCP/UDP logical limits, credential/configuration generations and session revocation.
- Adds private cached operation, acknowledged traffic replay and native Xray configuration support.
- Adds remote certificates/DDNS, optional SmartDNS, verified Geodata generations, guarded nftables/forwarding, metrics/logs, peer probes and torrent user bans.
- Publishes amd64/arm64 binaries with a Minisign-authenticated SHA-256 manifest and rollback-aware updates.

The production master is separate. Follow the migration and protocol documentation before installation. Xray v26.10.10 is an upstream prerelease tag pinned by commit.

