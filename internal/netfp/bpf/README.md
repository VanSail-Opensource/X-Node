# X-Node CO-RE eBPF Programs

These C sources implement the optional Linux 6.12+ kernel-plane accelerators:

- `tcx_fingerprint.c`: egress pure-SYN TCP/IP fingerprint rewriter (Windows 11, macOS, Android cellular).
- `tcx_eim_nat.c`: RFC 4787 / 5382 / 5508 `BPF_MAP_TYPE_HASH` EIM-NAT with ICMP inner-header translation.

Standard `CGO_ENABLED=0` cross-builds succeed without clang and gracefully report
`user_space_only` in `agent.hello.feature_states`. Compile CO-RE objects in a
Debian 13 (6.12+ LTS / `xanmod-edge`) environment with `clang`, `llvm-strip`,
and kernel BTF headers (`vmlinux.h`):

```sh
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c tcx_fingerprint.c -o tcx_fingerprint.o
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c tcx_eim_nat.c -o tcx_eim_nat.o
```

Pin loaded objects under `/sys/fs/bpf/xnode/v1/`.
