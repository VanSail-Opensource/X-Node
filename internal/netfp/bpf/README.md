# X-Node CO-RE eBPF Programs

- `tcx_fingerprint.c` (compiled & embedded as `../tcx_fingerprint.o`): Linux 6.6+
  `tcx/egress` pure-SYN TCP/IP fingerprint rewriter (`win11`, `macos`,
  `android_cellular`). Loaded automatically via pure-Go `github.com/cilium/ebpf`
  (`../tcx_linux.go`) on all active Ethernet interfaces (`ARPHRD_ETHER`).
  Reports `feature_states.tcx_fingerprint.mode = "on"` only when attached to at
  least one interface; otherwise degrades cleanly to `user_space_only`.
- `tcx_eim_nat.c`: draft RFC 4787 / 5382 / 5508 `BPF_MAP_TYPE_HASH` EIM-NAT
  program (not yet compiled or embedded; per-user EIF currently uses nftables
  `socket mark & 0x10000000`).

Rebuild `../tcx_fingerprint.o` on Linux with `clang`, `llvm-strip`, and UAPI
`linux/` + `bpf/` headers:

```sh
clang -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
  -c tcx_fingerprint.c -o ../tcx_fingerprint.o
llvm-strip -g ../tcx_fingerprint.o
```
