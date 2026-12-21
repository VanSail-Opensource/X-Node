// SPDX-License-Identifier: GPL-2.0 OR MIT
// tcx egress+ingress TCP/IP fingerprint rewriter for Linux 6.6+ (x86_64/arm64).
// Compile with:
//   clang -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
//     -c tcx_fingerprint.c -o ../tcx_fingerprint.o
//   llvm-strip -g ../tcx_fingerprint.o
//
// Reads fwmark bits 24..27 (mask 0x0F000000):
//   bits 24..26 (OS ID): 0 = off, 1 = win11, 2 = macos, 3 = android, 4 = ios
//   bit 27 (0x08000000): 0 = normal MSS (1460/1440), 1 = cellular MSS (1360/1220)
//
// Features:
//   - Pure-SYN rewriting: TTL/hop_limit, IPv4 ID=0 (Apple), TCP win, exact OS
//     TCP option layout/order, TS stripping on Win11, TS preservation + per-flow
//     randomized epoch offset on macOS/iOS/Android.
//   - Post-SYN rewriting: IPv4 TTL/IPv6 hop_limit consistency, IPv4 ID=0 on
//     macOS/iOS (and non-zero per-CPU ID fallback on Win11), lossless downward
//     TCP window alignment on macOS/iOS/Win11 (never inflates, never zeroes),
//     and symmetric TSval/TSecr epoch shift across egress/ingress (exact 1000 Hz
//     rate preserved for modern XNU/Android, zero host-uptime leakage).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define FWMARK_FP_MASK    0x0F000000U
#define FWMARK_FP_OS_MASK 0x07U
#define FWMARK_FP_CELL    0x08U
#define FWMARK_FP_SHIFT   24
#define FP_WIN11          1U
#define FP_MACOS          2U
#define FP_ANDROID        3U
#define FP_IOS            4U

struct fp_cfg {
	__u32 ts_salt;
	__u32 pad;
};

struct ts_key {
	__u32 local_ip[4];
	__u32 remote_ip[4];
	__u16 local_port;
	__u16 remote_port;
	__u8  is_v6;
	__u8  pad[3];
};

struct ts_val {
	__u32 offset;
	__u8  profile;
	__u8  pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u64);
} fp_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct fp_cfg);
} fp_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct ts_key);
	__type(value, struct ts_val);
} fp_ts_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} fp_win_ipid SEC(".maps");

static __always_inline void inc_stat(__u32 key) {
	__u64 *val = bpf_map_lookup_elem(&fp_stats, &key);
	if (val)
		__sync_fetch_and_add(val, 1);
}

static __always_inline __u32 hash_ts_offset(const struct ts_key *k, __u32 profile, __u32 salt) {
	__u32 h = 2166136261U ^ salt ^ (profile * 2654435761U);
	#pragma unroll
	for (int i = 0; i < 4; i++) {
		h ^= k->local_ip[i];  h *= 16777619U;
		h ^= k->remote_ip[i]; h *= 16777619U;
	}
	h ^= ((__u32)k->local_port << 16) | k->remote_port;
	h *= 16777619U;
	h ^= h >> 16;
	h *= 0x7feb352dU;
	h ^= h >> 15;
	return h ? h : 0x51a7b3c9U;
}

static __always_inline __u16 next_win_ipid(void) {
	__u32 k = 0;
	__u32 *ctr = bpf_map_lookup_elem(&fp_win_ipid, &k);
	if (!ctr)
		return 1;
	__u32 v = (*ctr + 1) & 0xFFFFU;
	if (v == 0)
		v = 1;
	*ctr = v;
	return bpf_htons((__u16)v);
}

static __always_inline void parse_syn_opts(const __u8 *opts, int opt_len,
                                           __u16 *mss, __u8 *wscale,
                                           __u8 *has_ts, __u8 ts_val[8]) {
	int i = 0;
	for (int iter = 0; iter < 16; iter++) {
		if (i < 0 || i >= opt_len || i >= 40)
			break;
		__u8 kind = opts[i];
		if (kind == 0)
			break;
		if (kind == 1) {
			i += 1;
			continue;
		}
		if (i + 1 >= opt_len || i + 1 >= 40)
			break;
		__u8 len = opts[i + 1];
		if (len < 2 || i + len > opt_len || i + len > 40)
			break;
		if (kind == 2 && len == 4 && i <= 36) {
			*mss = ((__u16)opts[i + 2] << 8) | opts[i + 3];
		} else if (kind == 3 && len == 3 && i <= 37) {
			*wscale = opts[i + 2];
		} else if (kind == 8 && len == 10 && i <= 30) {
			*has_ts = 1;
			#pragma unroll
			for (int k = 0; k < 8; k++)
				ts_val[k] = opts[i + 2 + k];
		}
		i += len;
	}
}

/* Returns byte offset of TCP Timestamp option (kind=8, len=10) inside opts, or -1. */
static __always_inline int find_ts_opt(const __u8 *opts, int opt_len) {
	int i = 0;
	for (int iter = 0; iter < 16; iter++) {
		if (i < 0 || i >= opt_len || i >= 40)
			break;
		__u8 kind = opts[i];
		if (kind == 0)
			break;
		if (kind == 1) {
			i += 1;
			continue;
		}
		if (i + 1 >= opt_len || i + 1 >= 40)
			break;
		__u8 len = opts[i + 1];
		if (len < 2 || i + len > opt_len || i + len > 40)
			break;
		if (kind == 8 && len == 10 && i <= 30)
			return i;
		i += len;
	}
	return -1;
}

static __always_inline void fill_ts_key(struct ts_key *key, __u8 is_v6,
                                        __u32 l_v4, __u32 r_v4,
                                        const __u32 *l_v6, const __u32 *r_v6,
                                        __u16 l_port, __u16 r_port) {
	if (!is_v6) {
		key->local_ip[0] = l_v4;
		key->remote_ip[0] = r_v4;
	} else {
		#pragma unroll
		for (int i = 0; i < 4; i++) {
			key->local_ip[i] = l_v6[i];
			key->remote_ip[i] = r_v6[i];
		}
	}
	key->local_port = l_port;
	key->remote_port = r_port;
	key->is_v6 = is_v6;
}

static __always_inline int handle_post_syn_egress(struct __sk_buff *skb,
                                                  __u32 profile, __u8 is_v6,
                                                  __u32 l3_off, __u32 l4_off,
                                                  const struct ts_key *tkey) {
	__u8 is_apple = (profile == FP_MACOS || profile == FP_IOS);
	__u8 new_ttl = (profile == FP_WIN11) ? 128 : 64;

	/* 1. L3 TTL / hop_limit + IPv4 post-SYN IPID (no linearization needed). */
	if (!is_v6) {
		struct iphdr iph;
		if (bpf_skb_load_bytes(skb, l3_off, &iph, sizeof(iph)) < 0)
			return TCX_NEXT;
		__u32 ip_csum_off = l3_off + offsetof(struct iphdr, check);
		if (iph.ttl != new_ttl) {
			__u16 old_tp = bpf_htons(((__u16)iph.ttl << 8) | iph.protocol);
			__u16 new_tp = bpf_htons(((__u16)new_ttl << 8) | iph.protocol);
			bpf_l3_csum_replace(skb, ip_csum_off, old_tp, new_tp, sizeof(__u16));
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, ttl), &new_ttl, sizeof(new_ttl), 0);
			inc_stat(6);
		}
		if (is_apple && iph.id != 0) {
			__u16 old_id = iph.id;
			__u16 zero_id = 0;
			bpf_l3_csum_replace(skb, ip_csum_off, old_id, zero_id, sizeof(__u16));
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, id), &zero_id, sizeof(zero_id), 0);
			inc_stat(2);
		} else if (profile == FP_WIN11 && iph.id == 0) {
			__u16 new_id = next_win_ipid();
			bpf_l3_csum_replace(skb, ip_csum_off, 0, new_id, sizeof(__u16));
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, id), &new_id, sizeof(new_id), 0);
			inc_stat(2);
		}
	} else {
		__u8 hl = 0;
		if (bpf_skb_load_bytes(skb, l3_off + offsetof(struct ipv6hdr, hop_limit), &hl, 1) == 0 && hl != new_ttl) {
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, hop_limit), &new_ttl, 1, 0);
			inc_stat(6);
		}
	}

	/* 2. Lossless downward TCP window alignment (never inflates, never zeroes). */
	struct tcphdr th;
	if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) < 0)
		return TCX_NEXT;
	__u32 csum_off = l4_off + offsetof(struct tcphdr, check);
	__u16 old_win_host = bpf_ntohs(th.window);
	__u16 new_win_host = old_win_host;
	if (is_apple && old_win_host >= 32) {
		new_win_host = old_win_host & ~((__u16)0x0F); /* 16-unit = 1 KiB steps at WS=6 */
	} else if (profile == FP_WIN11 && old_win_host >= 16) {
		new_win_host = old_win_host & ~((__u16)0x03); /* 4-unit = 1 KiB steps at WS=8 */
	}
	if (new_win_host != old_win_host && new_win_host > 0) {
		__u16 old_win_be = th.window;
		__u16 new_win_be = bpf_htons(new_win_host);
		bpf_l4_csum_replace(skb, csum_off, old_win_be, new_win_be, sizeof(__u16));
		bpf_skb_store_bytes(skb, l4_off + offsetof(struct tcphdr, window), &new_win_be, sizeof(new_win_be), 0);
		inc_stat(3);
	}

	/* 3. Post-SYN TSval epoch offset (1000 Hz preserved, reversed in tcx/ingress). */
	if (profile == FP_WIN11)
		return TCX_NEXT;
	struct ts_val *entry = bpf_map_lookup_elem(&fp_ts_map, tkey);
	if (!entry || entry->offset == 0)
		return TCX_NEXT;
	__u32 hdr_len = (__u32)th.doff * 4;
	if (hdr_len < 30 || hdr_len > 60)
		return TCX_NEXT;
	__u32 opt_len = hdr_len - 20;
	if (opt_len < 10 || opt_len > 40)
		return TCX_NEXT;
	__u8 opts[40] = {};
	if (bpf_skb_load_bytes(skb, l4_off + 20, opts, opt_len) < 0)
		return TCX_NEXT;
	int ts_off = find_ts_opt(opts, (int)opt_len);
	if (ts_off < 0 || ts_off > 30 || (ts_off & 1) != 0)
		return TCX_NEXT;
	__u32 old_ts_be = 0;
	__u32 tsval_pos = l4_off + 20 + (__u32)ts_off + 2;
	if (bpf_skb_load_bytes(skb, tsval_pos, &old_ts_be, sizeof(old_ts_be)) < 0)
		return TCX_NEXT;
	__u32 new_ts_be = bpf_htonl(bpf_ntohl(old_ts_be) + entry->offset);
	if (bpf_skb_store_bytes(skb, tsval_pos, &new_ts_be, sizeof(new_ts_be), 0) == 0) {
		bpf_l4_csum_replace(skb, csum_off, old_ts_be, new_ts_be, sizeof(__u32));
		inc_stat(4);
	}
	return TCX_NEXT;
}

SEC("tcx/egress")
int xnode_tcx_fingerprint(struct __sk_buff *skb) {
	__u32 raw_fp = (skb->mark & FWMARK_FP_MASK) >> FWMARK_FP_SHIFT;
	__u32 profile = raw_fp & FWMARK_FP_OS_MASK;
	__u8 is_cell = (raw_fp & FWMARK_FP_CELL) != 0;
	if (profile == 0 || profile > FP_IOS)
		return TCX_NEXT;

	struct ethhdr eth;
	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
		return TCX_NEXT;

	__u32 l3_off = sizeof(eth);
	__u32 l4_off = 0;
	__u16 proto = bpf_ntohs(eth.h_proto);
	__u8 is_v6 = 0;
	__u16 old_l4_len = 0;
	__u8 ip_proto = IPPROTO_TCP;
	struct ts_key tkey = {};
	__u32 s_v4 = 0, d_v4 = 0;
	__u32 s_v6[4] = {}, d_v6[4] = {};

	if (proto == ETH_P_IP) {
		struct iphdr ip;
		if (bpf_skb_load_bytes(skb, l3_off, &ip, sizeof(ip)) < 0)
			return TCX_NEXT;
		if (ip.protocol != IPPROTO_TCP || ip.ihl < 5)
			return TCX_NEXT;
		if ((bpf_ntohs(ip.frag_off) & 0x1FFF) != 0)
			return TCX_NEXT;
		l4_off = l3_off + ((__u32)ip.ihl * 4);
		__u16 tot = bpf_ntohs(ip.tot_len);
		if (tot < (__u16)ip.ihl * 4)
			return TCX_NEXT;
		old_l4_len = tot - ((__u16)ip.ihl * 4);
		ip_proto = ip.protocol;
		s_v4 = ip.saddr;
		d_v4 = ip.daddr;
	} else if (proto == ETH_P_IPV6) {
		struct ipv6hdr ip6;
		if (bpf_skb_load_bytes(skb, l3_off, &ip6, sizeof(ip6)) < 0)
			return TCX_NEXT;
		if (ip6.nexthdr != IPPROTO_TCP)
			return TCX_NEXT;
		l4_off = l3_off + sizeof(ip6);
		old_l4_len = bpf_ntohs(ip6.payload_len);
		is_v6 = 1;
		__builtin_memcpy(s_v6, &ip6.saddr, sizeof(s_v6));
		__builtin_memcpy(d_v6, &ip6.daddr, sizeof(d_v6));
	} else {
		return TCX_NEXT;
	}

	struct tcphdr th;
	if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) < 0)
		return TCX_NEXT;
	fill_ts_key(&tkey, is_v6, s_v4, d_v4, s_v6, d_v6, th.source, th.dest);

	/* Post-SYN packets: IPID, TTL consistency, lossless window alignment, TSval shift. */
	if (!th.syn || th.ack)
		return handle_post_syn_egress(skb, profile, is_v6, l3_off, l4_off, &tkey);

	/* Pure-SYN path (small header-only frame): pull linear before option resize. */
	if (bpf_skb_pull_data(skb, skb->len) < 0)
		return TCX_NEXT;

	__u32 old_hdr_len = (__u32)th.doff * 4;
	if (old_hdr_len < 20 || old_hdr_len > 60 || old_l4_len != old_hdr_len)
		return TCX_NEXT; /* skip non-empty SYN (TFO) */

	__u32 orig_opt_len = old_hdr_len - 20;
	__u8 orig_opts[40] __attribute__((aligned(4))) = {};
	if (orig_opt_len > 0) {
		if (orig_opt_len > 40)
			return TCX_NEXT;
		if (bpf_skb_load_bytes(skb, l4_off + 20, orig_opts, orig_opt_len) < 0)
			return TCX_NEXT;
	}

	__u16 mss = is_cell ? (is_v6 ? 1220 : 1360) : (is_v6 ? 1440 : 1460);
	__u8 wscale = 7;
	__u8 has_ts = 0;
	__u8 ts_val[8] = {};
	parse_syn_opts(orig_opts, (int)orig_opt_len, &mss, &wscale, &has_ts, ts_val);

	__u8 is_apple = (profile == FP_MACOS || profile == FP_IOS);
	__u8 target_ws = is_apple ? 6 : 8;
	if (wscale != target_ws)
		inc_stat(1); /* ws_mismatch_total */

	/* Shift SYN TSval epoch for Apple/Android and record offset for symmetric ingress TSecr. */
	if (has_ts && profile != FP_WIN11) {
		__u32 ck = 0;
		struct fp_cfg *cfg = bpf_map_lookup_elem(&fp_config, &ck);
		__u32 salt = cfg ? cfg->ts_salt : 0x9e3779b9U;
		__u32 off = hash_ts_offset(&tkey, profile, salt);
		struct ts_val tv = { .offset = off, .profile = (__u8)profile };
		bpf_map_update_elem(&fp_ts_map, &tkey, &tv, BPF_ANY);
		__u32 orig_ts_be = 0;
		__builtin_memcpy(&orig_ts_be, ts_val, 4);
		__u32 shifted_be = bpf_htonl(bpf_ntohl(orig_ts_be) + off);
		__builtin_memcpy(ts_val, &shifted_be, 4);
		inc_stat(4);
	}

	__u8 new_opts[24] __attribute__((aligned(4))) = {};
	__u32 new_opt_len = 20;
	__u16 new_win = bpf_htons(65535);
	__u8 new_ttl = 64;

	if (profile == FP_WIN11) {
		/* Win11: MSS, NOP, WScale, NOP, NOP, SACK_PERM (12 B, doff=8, no TS) */
		new_opt_len = 12;
		new_opts[0] = 2; new_opts[1] = 4; new_opts[2] = mss >> 8; new_opts[3] = mss & 0xFF;
		new_opts[4] = 1;
		new_opts[5] = 3; new_opts[6] = 3; new_opts[7] = wscale;
		new_opts[8] = 1; new_opts[9] = 1;
		new_opts[10] = 4; new_opts[11] = 2;
		new_win = is_v6 ? bpf_htons(65535) : bpf_htons(64240);
		new_ttl = 128;
	} else if (is_apple) {
		/* macOS / iOS (XNU): MSS, NOP, WScale, NOP, NOP, TS, SACK_PERM, EOL, EOL (24 B, doff=11) */
		new_opt_len = 24;
		new_opts[0] = 2; new_opts[1] = 4; new_opts[2] = mss >> 8; new_opts[3] = mss & 0xFF;
		new_opts[4] = 1;
		new_opts[5] = 3; new_opts[6] = 3; new_opts[7] = wscale;
		new_opts[8] = 1; new_opts[9] = 1;
		if (has_ts) {
			new_opts[10] = 8; new_opts[11] = 10;
			#pragma unroll
			for (int k = 0; k < 8; k++)
				new_opts[12 + k] = ts_val[k];
		} else {
			#pragma unroll
			for (int k = 10; k < 20; k++)
				new_opts[k] = 1;
		}
		new_opts[20] = 4; new_opts[21] = 2;
		new_opts[22] = 0; new_opts[23] = 0;
		new_win = bpf_htons(65535);
		new_ttl = 64;
	} else {
		/* Android: MSS, SACK_PERM, TS, NOP, WScale (20 B, doff=10) */
		new_opt_len = 20;
		new_opts[0] = 2; new_opts[1] = 4; new_opts[2] = mss >> 8; new_opts[3] = mss & 0xFF;
		new_opts[4] = 4; new_opts[5] = 2;
		if (has_ts) {
			new_opts[6] = 8; new_opts[7] = 10;
			#pragma unroll
			for (int k = 0; k < 8; k++)
				new_opts[8 + k] = ts_val[k];
		} else {
			#pragma unroll
			for (int k = 6; k < 16; k++)
				new_opts[k] = 1;
		}
		new_opts[16] = 1;
		new_opts[17] = 3; new_opts[18] = 3; new_opts[19] = wscale;
		new_win = bpf_htons(65535);
		new_ttl = 64;
	}

	__u16 old_win = th.window;
	__u16 old_flags = 0;
	if (bpf_skb_load_bytes(skb, l4_off + 12, &old_flags, sizeof(old_flags)) < 0)
		return TCX_NEXT;

	__u32 new_hdr_len = 20 + new_opt_len;
	__s32 delta = (__s32)new_hdr_len - (__s32)old_hdr_len;
	__u16 new_l4_len = (__u16)((__s32)old_l4_len + delta);
	__u8 new_doff = (__u8)(new_hdr_len / 4);
	__u16 new_flags = (old_flags & bpf_htons(0x0FFF)) | bpf_htons((__u16)new_doff << 12);

	__s64 opt_diff = bpf_csum_diff((__be32 *)orig_opts, sizeof(orig_opts),
	                               (__be32 *)new_opts, sizeof(new_opts), 0);
	if (opt_diff < 0)
		return TCX_NEXT;

	if (delta != 0) {
		__s32 target_len = (__s32)skb->len + delta;
		if (target_len < (__s32)(l4_off + new_hdr_len))
			return TCX_NEXT;
		if (bpf_skb_change_tail(skb, (__u32)target_len, 0) < 0)
			return TCX_NEXT;
	}

	__u32 csum_off = l4_off + offsetof(struct tcphdr, check);
	if (bpf_skb_store_bytes(skb, l4_off + 12, &new_flags, sizeof(new_flags), 0) < 0)
		return TCX_NEXT;
	if (bpf_skb_store_bytes(skb, l4_off + offsetof(struct tcphdr, window), &new_win, sizeof(new_win), 0) < 0)
		return TCX_NEXT;
	if (bpf_skb_store_bytes(skb, l4_off + 20, new_opts, new_opt_len, 0) < 0)
		return TCX_NEXT;

	if (delta != 0) {
		__u16 old_len_be = bpf_htons(old_l4_len);
		__u16 new_len_be = bpf_htons(new_l4_len);
		bpf_l4_csum_replace(skb, csum_off, old_len_be, new_len_be, BPF_F_PSEUDO_HDR | sizeof(__u16));
	}
	bpf_l4_csum_replace(skb, csum_off, old_flags, new_flags, sizeof(__u16));
	bpf_l4_csum_replace(skb, csum_off, old_win, new_win, sizeof(__u16));
	bpf_l4_csum_replace(skb, csum_off, 0, (__u64)opt_diff, 0);

	if (!is_v6) {
		struct iphdr ip2;
		if (bpf_skb_load_bytes(skb, l3_off, &ip2, sizeof(ip2)) == 0) {
			__u16 old_tot = ip2.tot_len;
			__u16 new_tot = bpf_htons(bpf_ntohs(old_tot) + delta);
			__u32 ip_csum_off = l3_off + offsetof(struct iphdr, check);
			if (delta != 0) {
				bpf_l3_csum_replace(skb, ip_csum_off, old_tot, new_tot, sizeof(__u16));
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, tot_len), &new_tot, sizeof(new_tot), 0);
			}
			if (ip2.ttl != new_ttl) {
				__u16 old_tp = bpf_htons(((__u16)ip2.ttl << 8) | ip_proto);
				__u16 new_tp = bpf_htons(((__u16)new_ttl << 8) | ip_proto);
				bpf_l3_csum_replace(skb, ip_csum_off, old_tp, new_tp, sizeof(__u16));
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, ttl), &new_ttl, sizeof(new_ttl), 0);
			}
			if (is_apple && ip2.id != 0) {
				__u16 zero_id = 0;
				bpf_l3_csum_replace(skb, ip_csum_off, ip2.id, zero_id, sizeof(__u16));
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, id), &zero_id, sizeof(zero_id), 0);
			}
		}
	} else {
		__u16 new_plen = bpf_htons(new_l4_len);
		if (delta != 0)
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, payload_len), &new_plen, sizeof(new_plen), 0);
		bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, hop_limit), &new_ttl, sizeof(new_ttl), 0);
	}

	inc_stat(0); /* syn_rewritten_total */
	return TCX_NEXT;
}

SEC("tcx/ingress")
int xnode_tcx_fp_ingress(struct __sk_buff *skb) {
	struct ethhdr eth;
	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
		return TCX_NEXT;

	__u32 l3_off = sizeof(eth);
	__u32 l4_off = 0;
	__u16 proto = bpf_ntohs(eth.h_proto);
	__u8 is_v6 = 0;
	__u32 s_v4 = 0, d_v4 = 0;
	__u32 s_v6[4] = {}, d_v6[4] = {};

	if (proto == ETH_P_IP) {
		struct iphdr ip;
		if (bpf_skb_load_bytes(skb, l3_off, &ip, sizeof(ip)) < 0)
			return TCX_NEXT;
		if (ip.protocol != IPPROTO_TCP || ip.ihl < 5)
			return TCX_NEXT;
		if ((bpf_ntohs(ip.frag_off) & 0x1FFF) != 0)
			return TCX_NEXT;
		l4_off = l3_off + ((__u32)ip.ihl * 4);
		s_v4 = ip.saddr;
		d_v4 = ip.daddr;
	} else if (proto == ETH_P_IPV6) {
		struct ipv6hdr ip6;
		if (bpf_skb_load_bytes(skb, l3_off, &ip6, sizeof(ip6)) < 0)
			return TCX_NEXT;
		if (ip6.nexthdr != IPPROTO_TCP)
			return TCX_NEXT;
		l4_off = l3_off + sizeof(ip6);
		is_v6 = 1;
		__builtin_memcpy(s_v6, &ip6.saddr, sizeof(s_v6));
		__builtin_memcpy(d_v6, &ip6.daddr, sizeof(d_v6));
	} else {
		return TCX_NEXT;
	}

	struct tcphdr th;
	if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) < 0)
		return TCX_NEXT;

	struct ts_key tkey = {};
	/* Reversed lookup: ingress dst is local, ingress src is remote. */
	fill_ts_key(&tkey, is_v6, d_v4, s_v4, d_v6, s_v6, th.dest, th.source);
	struct ts_val *entry = bpf_map_lookup_elem(&fp_ts_map, &tkey);
	if (!entry || entry->offset == 0)
		return TCX_NEXT;

	__u32 hdr_len = (__u32)th.doff * 4;
	if (hdr_len < 30 || hdr_len > 60)
		return TCX_NEXT;
	__u32 opt_len = hdr_len - 20;
	if (opt_len < 10 || opt_len > 40)
		return TCX_NEXT;
	__u8 opts[40] = {};
	if (bpf_skb_load_bytes(skb, l4_off + 20, opts, opt_len) < 0)
		return TCX_NEXT;
	int ts_off = find_ts_opt(opts, (int)opt_len);
	if (ts_off < 0 || ts_off > 30 || (ts_off & 1) != 0)
		return TCX_NEXT;

	__u32 tsecr_pos = l4_off + 20 + (__u32)ts_off + 6;
	__u32 old_ecr_be = 0;
	if (bpf_skb_load_bytes(skb, tsecr_pos, &old_ecr_be, sizeof(old_ecr_be)) < 0 || old_ecr_be == 0)
		return TCX_NEXT;
	__u32 new_ecr_be = bpf_htonl(bpf_ntohl(old_ecr_be) - entry->offset);
	__u32 csum_off = l4_off + offsetof(struct tcphdr, check);
	if (bpf_skb_store_bytes(skb, tsecr_pos, &new_ecr_be, sizeof(new_ecr_be), 0) == 0) {
		bpf_l4_csum_replace(skb, csum_off, old_ecr_be, new_ecr_be, sizeof(__u32));
		inc_stat(5);
	}
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
