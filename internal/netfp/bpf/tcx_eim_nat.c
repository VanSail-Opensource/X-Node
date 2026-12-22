// SPDX-License-Identifier: GPL-2.0 OR MIT
// CO-RE tcx EIM-NAT (RFC 4787 / RFC 5382 / RFC 5508) for dual-stack IPv4/IPv6.
// Compile with:
//   clang -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
//     -c tcx_eim_nat.c -o ../tcx_eim_nat.o
//   llvm-strip -g ../tcx_eim_nat.o
//
// Features:
//   - Automatic atomic mapping allocation on first egress packet carrying
//     fwmark Bit 28 (0x10000000), preferring 1:1 port preservation when free
//     and within configured [port_start, port_end], with bounded collision probe.
//   - Ordinary BPF_MAP_TYPE_HASH (32768 max) paired with Go symmetric GC
//     (UDP 120s, TCP_CLOSING 120s, TCP_EST 7440s) so live mappings never desync.
//   - Dual-stack IPv4/IPv6 UDP & TCP EIM + RFC 5508 ICMPv4/ICMPv6 inner-header
//     and outer ICMP checksum rewrites.
//   - Marks matching ingress packets with 0x10000000 for fail-closed nftables EIF.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ICMP_DEST_UNREACH   3
#define ICMP_TIME_EXCEEDED  11
#define ICMPV6_DEST_UNREACH 1
#define ICMPV6_TIME_EXCEED  3
#define IPPROTO_ICMPV6_VAL  58

struct icmphdr_min {
	__u8    type;
	__u8    code;
	__sum16 checksum;
	__u32   unused;
};

#define FWMARK_EIM_NAT  0x10000000U
#define MAX_NAT_ENTRIES 32768
#define STATE_UDP       1
#define STATE_TCP_EST   2
#define STATE_TCP_CLOSE 3
#define FLAG_IDENTITY   1

struct nat_key {
	__u32 ip[4];   /* IPv4 in ip[0], IPv6 in ip[0..3] */
	__u16 port;    /* network byte order */
	__u8  proto;   /* IPPROTO_UDP or IPPROTO_TCP */
	__u8  family;  /* 4 or 6 */
};

struct nat_val {
	__u32 ip[4];
	__u16 port;    /* network byte order */
	__u8  state;   /* 1=UDP, 2=TCP_EST, 3=TCP_CLOSE */
	__u8  flags;   /* bit0 = identity (no header rewrite required) */
	__u64 last_seen_ns;
};

struct eim_cfg {
	__u32 port_start; /* host byte order, 0 = default 1024..65535 */
	__u32 port_end;   /* host byte order */
	__u32 enabled;    /* 1 = active */
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_NAT_ENTRIES);
	__type(key, struct nat_key);
	__type(value, struct nat_val);
} eim_in_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_NAT_ENTRIES);
	__type(key, struct nat_key);
	__type(value, struct nat_val);
} eim_out_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct eim_cfg);
} eim_config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u64);
} eim_stats SEC(".maps");

static __always_inline void inc_stat(__u32 key) {
	__u64 *v = bpf_map_lookup_elem(&eim_stats, &key);
	if (v)
		__sync_fetch_and_add(v, 1);
}

static __always_inline int ip_eq(const __u32 a[4], const __u32 b[4], __u8 fam) {
	if (fam == 4)
		return a[0] == b[0];
	return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

static __always_inline void rewrite_v4_addr_port(struct __sk_buff *skb,
                                                 __u32 l3_off, __u32 l4_off,
                                                 __u8 proto, __u8 is_src,
                                                 __u32 old_ip, __u32 new_ip,
                                                 __u16 old_port, __u16 new_port) {
	__u32 l3_ip_off = l3_off + (is_src ? offsetof(struct iphdr, saddr) : offsetof(struct iphdr, daddr));
	__u32 l4_port_off = l4_off + (is_src ? 0 : 2);
	__u32 l4_csum_off = l4_off + (proto == IPPROTO_UDP ? offsetof(struct udphdr, check) : offsetof(struct tcphdr, check));
	if (old_ip != new_ip) {
		bpf_l3_csum_replace(skb, l3_off + offsetof(struct iphdr, check), old_ip, new_ip, sizeof(__u32));
		bpf_l4_csum_replace(skb, l4_csum_off, old_ip, new_ip, BPF_F_PSEUDO_HDR | sizeof(__u32));
		bpf_skb_store_bytes(skb, l3_ip_off, &new_ip, sizeof(new_ip), 0);
	}
	if (old_port != new_port) {
		bpf_l4_csum_replace(skb, l4_csum_off, old_port, new_port, sizeof(__u16));
		bpf_skb_store_bytes(skb, l4_port_off, &new_port, sizeof(new_port), 0);
	}
}

static __always_inline void rewrite_v6_addr_port(struct __sk_buff *skb,
                                                 __u32 l3_off, __u32 l4_off,
                                                 __u8 proto, __u8 is_src,
                                                 const __u32 old_ip[4], const __u32 new_ip[4],
                                                 __u16 old_port, __u16 new_port) {
	__u32 l3_ip_off = l3_off + (is_src ? offsetof(struct ipv6hdr, saddr) : offsetof(struct ipv6hdr, daddr));
	__u32 l4_port_off = l4_off + (is_src ? 0 : 2);
	__u32 l4_csum_off = l4_off + (proto == IPPROTO_UDP ? offsetof(struct udphdr, check) : offsetof(struct tcphdr, check));
	#pragma unroll
	for (int i = 0; i < 4; i++) {
		if (old_ip[i] != new_ip[i]) {
			bpf_l4_csum_replace(skb, l4_csum_off, old_ip[i], new_ip[i], BPF_F_PSEUDO_HDR | sizeof(__u32));
			bpf_skb_store_bytes(skb, l3_ip_off + i * 4, &new_ip[i], sizeof(__u32), 0);
		}
	}
	if (old_port != new_port) {
		bpf_l4_csum_replace(skb, l4_csum_off, old_port, new_port, sizeof(__u16));
		bpf_skb_store_bytes(skb, l4_port_off, &new_port, sizeof(new_port), 0);
	}
}

static __always_inline struct nat_val *alloc_mapping(const struct nat_key *in_key,
                                                     __u8 init_state, __u64 now_ns) {
	__u32 ck = 0;
	struct eim_cfg *cfg = bpf_map_lookup_elem(&eim_config_map, &ck);
	if (cfg && cfg->enabled == 0)
		return NULL;
	__u32 lo = (cfg && cfg->port_start >= 1024 && cfg->port_start <= 65535) ? cfg->port_start : 1024;
	__u32 hi = (cfg && cfg->port_end >= lo && cfg->port_end <= 65535) ? cfg->port_end : 65535;
	__u16 sport_host = bpf_ntohs(in_key->port);

	struct nat_val rev = {};
	#pragma unroll
	for (int i = 0; i < 4; i++)
		rev.ip[i] = in_key->ip[i];
	rev.port = in_key->port;
	rev.state = init_state;
	rev.last_seen_ns = now_ns;

	/* Fast path: preserve 1:1 port if inside configured range and unclaimed. */
	if (sport_host >= lo && sport_host <= hi) {
		struct nat_key out_key = *in_key;
		rev.flags = FLAG_IDENTITY;
		if (bpf_map_update_elem(&eim_out_map, &out_key, &rev, BPF_NOEXIST) == 0) {
			if (bpf_map_update_elem(&eim_in_map, in_key, &rev, BPF_NOEXIST) == 0) {
				inc_stat(0);
				return bpf_map_lookup_elem(&eim_in_map, in_key);
			}
			struct nat_val *existing = bpf_map_lookup_elem(&eim_in_map, in_key);
			if (existing) {
				bpf_map_delete_elem(&eim_out_map, &out_key);
				return existing;
			}
			bpf_map_delete_elem(&eim_out_map, &out_key);
		}
	}

	/* Bounded collision/range allocation loop. */
	__u32 span = hi - lo + 1;
	__u32 seed = bpf_get_prandom_u32();
	for (int i = 0; i < 8; i++) {
		__u16 cand_host = (__u16)(lo + ((seed + (__u32)i) % span));
		__u16 cand_be = bpf_htons(cand_host);
		struct nat_key out_key = *in_key;
		out_key.port = cand_be;
		rev.flags = (cand_be == in_key->port) ? FLAG_IDENTITY : 0;
		if (bpf_map_update_elem(&eim_out_map, &out_key, &rev, BPF_NOEXIST) == 0) {
			struct nat_val fwd = rev;
			fwd.port = cand_be;
			if (bpf_map_update_elem(&eim_in_map, in_key, &fwd, BPF_NOEXIST) == 0) {
				inc_stat(0);
				inc_stat(4);
				return bpf_map_lookup_elem(&eim_in_map, in_key);
			}
			bpf_map_delete_elem(&eim_out_map, &out_key);
			return bpf_map_lookup_elem(&eim_in_map, in_key);
		}
	}
	inc_stat(5);
	return NULL;
}

static __always_inline __u8 tcp_next_state(struct __sk_buff *skb, __u32 l4_off, __u8 cur) {
	__u8 flags = 0;
	if (bpf_skb_load_bytes(skb, l4_off + 13, &flags, 1) == 0 && (flags & 0x05) != 0)
		return STATE_TCP_CLOSE; /* FIN or RST */
	return cur == STATE_TCP_CLOSE ? STATE_TCP_CLOSE : STATE_TCP_EST;
}

SEC("tcx/egress")
int xnode_tcx_eim_egress(struct __sk_buff *skb) {
	/* Never treat redirected/forwarded ingress packets (e.g. ifb mirred) as egress. */
	if (skb->ingress_ifindex != 0)
		return TCX_NEXT;
	if ((skb->mark & FWMARK_EIM_NAT) == 0)
		return TCX_NEXT;

	struct ethhdr eth;
	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
		return TCX_NEXT;
	__u16 eth_proto = bpf_ntohs(eth.h_proto);
	__u32 l3_off = sizeof(eth);
	__u32 l4_off = 0;
	struct nat_key key = {};

	if (eth_proto == ETH_P_IP) {
		struct iphdr ip;
		if (bpf_skb_load_bytes(skb, l3_off, &ip, sizeof(ip)) < 0 || ip.ihl < 5)
			return TCX_NEXT;
		if ((bpf_ntohs(ip.frag_off) & 0x1FFF) != 0)
			return TCX_NEXT;
		if (ip.protocol != IPPROTO_UDP && ip.protocol != IPPROTO_TCP)
			return TCX_NEXT;
		l4_off = l3_off + (__u32)ip.ihl * 4;
		key.ip[0] = ip.saddr;
		key.proto = ip.protocol;
		key.family = 4;
	} else if (eth_proto == ETH_P_IPV6) {
		struct ipv6hdr ip6;
		if (bpf_skb_load_bytes(skb, l3_off, &ip6, sizeof(ip6)) < 0)
			return TCX_NEXT;
		if (ip6.nexthdr != IPPROTO_UDP && ip6.nexthdr != IPPROTO_TCP)
			return TCX_NEXT;
		l4_off = l3_off + sizeof(ip6);
		__builtin_memcpy(key.ip, &ip6.saddr, 16);
		key.proto = ip6.nexthdr;
		key.family = 6;
	} else {
		return TCX_NEXT;
	}

	__u16 sport = 0;
	if (bpf_skb_load_bytes(skb, l4_off, &sport, sizeof(sport)) < 0)
		return TCX_NEXT;
	key.port = sport;

	__u64 now_ns = bpf_ktime_get_ns();
	struct nat_val *mapped = bpf_map_lookup_elem(&eim_in_map, &key);
	if (!mapped) {
		__u8 init_st = (key.proto == IPPROTO_UDP) ? STATE_UDP : STATE_TCP_EST;
		if (key.proto == IPPROTO_TCP)
			init_st = tcp_next_state(skb, l4_off, init_st);
		mapped = alloc_mapping(&key, init_st, now_ns);
		if (!mapped)
			return TCX_NEXT;
	} else {
		mapped->last_seen_ns = now_ns;
		if (key.proto == IPPROTO_TCP)
			mapped->state = tcp_next_state(skb, l4_off, mapped->state);
		struct nat_key out_key = {};
		#pragma unroll
		for (int i = 0; i < 4; i++)
			out_key.ip[i] = mapped->ip[i];
		out_key.port = mapped->port;
		out_key.proto = key.proto;
		out_key.family = key.family;
		struct nat_val *rev = bpf_map_lookup_elem(&eim_out_map, &out_key);
		if (rev) {
			rev->last_seen_ns = now_ns;
			rev->state = mapped->state;
		}
	}

	if ((mapped->flags & FLAG_IDENTITY) == 0 || mapped->port != sport || !ip_eq(key.ip, mapped->ip, key.family)) {
		if (key.family == 4)
			rewrite_v4_addr_port(skb, l3_off, l4_off, key.proto, 1, key.ip[0], mapped->ip[0], sport, mapped->port);
		else
			rewrite_v6_addr_port(skb, l3_off, l4_off, key.proto, 1, key.ip, mapped->ip, sport, mapped->port);
	}
	inc_stat(1);
	return TCX_NEXT;
}

static __always_inline int handle_icmpv4_ingress(struct __sk_buff *skb, __u32 l3_off, __u32 l4_off) {
	struct icmphdr_min ic;
	if (bpf_skb_load_bytes(skb, l4_off, &ic, sizeof(ic)) < 0)
		return TCX_NEXT;
	if (ic.type != ICMP_DEST_UNREACH && ic.type != ICMP_TIME_EXCEEDED)
		return TCX_NEXT;
	__u32 inner_off = l4_off + sizeof(ic);
	struct iphdr inner;
	if (bpf_skb_load_bytes(skb, inner_off, &inner, sizeof(inner)) < 0 || inner.ihl < 5)
		return TCX_NEXT;
	if (inner.protocol != IPPROTO_UDP && inner.protocol != IPPROTO_TCP)
		return TCX_NEXT;
	__u32 inner_l4 = inner_off + (__u32)inner.ihl * 4;
	__u16 inner_sport = 0;
	if (bpf_skb_load_bytes(skb, inner_l4, &inner_sport, sizeof(inner_sport)) < 0)
		return TCX_NEXT;

	struct nat_key okey = { .ip = { inner.saddr }, .port = inner_sport, .proto = inner.protocol, .family = 4 };
	struct nat_val *orig = bpf_map_lookup_elem(&eim_out_map, &okey);
	if (!orig)
		return TCX_NEXT;

	if (orig->ip[0] != inner.saddr || orig->port != inner_sport) {
		__u32 ic_csum_off = l4_off + offsetof(struct icmphdr_min, checksum);
		__u32 in_csum_off = inner_off + offsetof(struct iphdr, check);
		__u16 old_in_csum = inner.check;
		__u32 old_s = inner.saddr;
		__u32 new_s = orig->ip[0];
		if (old_s != new_s) {
			bpf_skb_store_bytes(skb, inner_off + offsetof(struct iphdr, saddr), &new_s, sizeof(new_s), 0);
			bpf_l3_csum_replace(skb, in_csum_off, old_s, new_s, sizeof(__u32));
			bpf_l4_csum_replace(skb, ic_csum_off, old_s, new_s, sizeof(__u32));
			__u16 new_in_csum = 0;
			if (bpf_skb_load_bytes(skb, in_csum_off, &new_in_csum, sizeof(new_in_csum)) == 0)
				bpf_l4_csum_replace(skb, ic_csum_off, old_in_csum, new_in_csum, sizeof(__u16));
		}
		if (inner_sport != orig->port) {
			bpf_skb_store_bytes(skb, inner_l4, &orig->port, sizeof(orig->port), 0);
			bpf_l4_csum_replace(skb, ic_csum_off, inner_sport, orig->port, sizeof(__u16));
		}
	}
	skb->mark |= FWMARK_EIM_NAT;
	inc_stat(3);
	return TCX_NEXT;
}

static __always_inline int handle_icmpv6_ingress(struct __sk_buff *skb, __u32 l4_off) {
	struct icmphdr_min ic6;
	if (bpf_skb_load_bytes(skb, l4_off, &ic6, sizeof(ic6)) < 0)
		return TCX_NEXT;
	if (ic6.type != ICMPV6_DEST_UNREACH && ic6.type != ICMPV6_TIME_EXCEED)
		return TCX_NEXT;
	__u32 inner_off = l4_off + sizeof(ic6);
	struct ipv6hdr inner6;
	if (bpf_skb_load_bytes(skb, inner_off, &inner6, sizeof(inner6)) < 0)
		return TCX_NEXT;
	if (inner6.nexthdr != IPPROTO_UDP && inner6.nexthdr != IPPROTO_TCP)
		return TCX_NEXT;
	__u32 inner_l4 = inner_off + sizeof(inner6);
	__u16 inner_sport = 0;
	if (bpf_skb_load_bytes(skb, inner_l4, &inner_sport, sizeof(inner_sport)) < 0)
		return TCX_NEXT;

	struct nat_key okey = {};
	__builtin_memcpy(okey.ip, &inner6.saddr, 16);
	okey.port = inner_sport;
	okey.proto = inner6.nexthdr;
	okey.family = 6;
	struct nat_val *orig = bpf_map_lookup_elem(&eim_out_map, &okey);
	if (!orig)
		return TCX_NEXT;

	if (!ip_eq(okey.ip, orig->ip, 6) || orig->port != inner_sport) {
		__u32 ic_csum_off = l4_off + offsetof(struct icmphdr_min, checksum);
		#pragma unroll
		for (int i = 0; i < 4; i++) {
			if (okey.ip[i] != orig->ip[i]) {
				bpf_skb_store_bytes(skb, inner_off + offsetof(struct ipv6hdr, saddr) + i * 4, &orig->ip[i], sizeof(__u32), 0);
				bpf_l4_csum_replace(skb, ic_csum_off, okey.ip[i], orig->ip[i], sizeof(__u32));
			}
		}
		if (inner_sport != orig->port) {
			bpf_skb_store_bytes(skb, inner_l4, &orig->port, sizeof(orig->port), 0);
			bpf_l4_csum_replace(skb, ic_csum_off, inner_sport, orig->port, sizeof(__u16));
		}
	}
	skb->mark |= FWMARK_EIM_NAT;
	inc_stat(3);
	return TCX_NEXT;
}

SEC("tcx/ingress")
int xnode_tcx_eim_ingress(struct __sk_buff *skb) {
	struct ethhdr eth;
	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
		return TCX_NEXT;
	__u16 eth_proto = bpf_ntohs(eth.h_proto);
	__u32 l3_off = sizeof(eth);
	__u32 l4_off = 0;
	struct nat_key key = {};

	if (eth_proto == ETH_P_IP) {
		struct iphdr ip;
		if (bpf_skb_load_bytes(skb, l3_off, &ip, sizeof(ip)) < 0 || ip.ihl < 5)
			return TCX_NEXT;
		if ((bpf_ntohs(ip.frag_off) & 0x1FFF) != 0)
			return TCX_NEXT;
		l4_off = l3_off + (__u32)ip.ihl * 4;
		if (ip.protocol == IPPROTO_ICMP)
			return handle_icmpv4_ingress(skb, l3_off, l4_off);
		if (ip.protocol != IPPROTO_UDP && ip.protocol != IPPROTO_TCP)
			return TCX_NEXT;
		key.ip[0] = ip.daddr;
		key.proto = ip.protocol;
		key.family = 4;
	} else if (eth_proto == ETH_P_IPV6) {
		struct ipv6hdr ip6;
		if (bpf_skb_load_bytes(skb, l3_off, &ip6, sizeof(ip6)) < 0)
			return TCX_NEXT;
		l4_off = l3_off + sizeof(ip6);
		if (ip6.nexthdr == IPPROTO_ICMPV6_VAL)
			return handle_icmpv6_ingress(skb, l4_off);
		if (ip6.nexthdr != IPPROTO_UDP && ip6.nexthdr != IPPROTO_TCP)
			return TCX_NEXT;
		__builtin_memcpy(key.ip, &ip6.daddr, 16);
		key.proto = ip6.nexthdr;
		key.family = 6;
	} else {
		return TCX_NEXT;
	}

	__u16 dport = 0;
	if (bpf_skb_load_bytes(skb, l4_off + 2, &dport, sizeof(dport)) < 0)
		return TCX_NEXT;
	key.port = dport;

	struct nat_val *orig = bpf_map_lookup_elem(&eim_out_map, &key);
	if (!orig)
		return TCX_NEXT;

	__u64 now_ns = bpf_ktime_get_ns();
	orig->last_seen_ns = now_ns;
	if (key.proto == IPPROTO_TCP)
		orig->state = tcp_next_state(skb, l4_off, orig->state);

	if ((orig->flags & FLAG_IDENTITY) == 0 || orig->port != dport || !ip_eq(key.ip, orig->ip, key.family)) {
		if (key.family == 4)
			rewrite_v4_addr_port(skb, l3_off, l4_off, key.proto, 0, key.ip[0], orig->ip[0], dport, orig->port);
		else
			rewrite_v6_addr_port(skb, l3_off, l4_off, key.proto, 0, key.ip, orig->ip, dport, orig->port);
	}
	skb->mark |= FWMARK_EIM_NAT;
	inc_stat(2);
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
