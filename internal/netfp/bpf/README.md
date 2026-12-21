# X-Node CO-RE eBPF Programs

- `tcx_fingerprint.c` (compiled & embedded as `../tcx_fingerprint.o`): Linux 6.6+
  `tcx/egress` + `tcx/ingress` TCP/IP fingerprint rewriter (`win11`, `macos`,
  `ios`, `android` in normal `1460/1440` and cellular `1360/1220` modes).
  Handles pure-SYN rewriting (TTL/hop_limit, IPv4 ID=0 on Apple, TCP win, exact
  option layout/order, TS stripping on Win11), post-SYN IPv4 IPID (zeroed on
  macOS/iOS, non-zero per-CPU fallback on Win11), post-SYN TTL consistency,
  lossless downward TCP window alignment (never inflates, never zeroes), and
  symmetric per-flow `TSval`/`TSecr` epoch randomization (1000 Hz preserved,
  zero host-uptime leakage). Loaded automatically via pure-Go
  `github.com/cilium/ebpf` (`../tcx_linux.go`) alongside `EnsureWindowScale()`
  (`../wscale_linux.go`, raising `tcp_rmem[2]` to 12 MiB on hosts with
  `MemTotal >= 512 MiB` so `win11`/`android` negotiate `wscale=8`).
- `tcx_eim_nat.c` (compiled & embedded as `../tcx_eim_nat.o`): dual-stack
  IPv4/IPv6 RFC 4787 / 5382 / 5508 `tcx/egress` + `tcx/ingress` EIM-NAT using
  ordinary `BPF_MAP_TYPE_HASH` maps (`32768` max) with atomic 1:1 port
  preservation, bounded collision probing within `[port_start, port_end]`,
  ICMPv4/ICMPv6 inner-header + outer checksum rewrites, `skb->mark |= 0x10000000`
  for fail-closed nftables EIF, and symmetric Go GC (`../tcx_eim_linux.go`:
  UDP 120s, TCP_CLOSING 120s, TCP_EST 7440s).

Composition order per Ethernet interface (`ARPHRD_ETHER`):
- Egress: `xnode_tcx_fingerprint` -> `xnode_tcx_eim_egress`
- Ingress: `xnode_tcx_eim_ingress` -> `xnode_tcx_fp_ingress`

Rebuild both `.o` files on Linux with `clang`, `llvm-strip`, and UAPI
`linux/` + `bpf/` headers:

```sh
clang -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
  -c tcx_fingerprint.c -o ../tcx_fingerprint.o
llvm-strip -g ../tcx_fingerprint.o
clang -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
  -c tcx_eim_nat.c -o ../tcx_eim_nat.o
llvm-strip -g ../tcx_eim_nat.o
```
