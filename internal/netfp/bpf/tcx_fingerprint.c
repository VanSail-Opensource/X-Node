// SPDX-License-Identifier: GPL-2.0 OR MIT
// tcx egress+ingress TCP/IP fingerprint rewriter for Linux 6.6+ (x86_64/arm64).
// Compile with:
//   clang -O2 -g -Wall -Werror -target bpf -I/usr/include/x86_64-linux-gnu \
//     -c tcx_fingerprint.c -o ../tcx_fingerprint.o
//   llvm-strip -g ../tcx_fingerprint.o
//
// Reads fwmark bits 24..27 (mask 0x0F000000):
//   bits 24..26 (OS/mode ID): 0=off, 1=win11, 2=apple, 3=linux, 4=adaptive, 5=adaptive_wifi
//   bit 27 (0x08000000): 0 = normal/passthrough MSS, 1 = cellular MSS (1360/1220)
//   (adaptive=0x4, adaptive_wifi=0x5, adaptive_cellular=0xC)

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
#define FP_APPLE          2U
#define FP_LINUX          3U
#define FP_ADAPTIVE       4U
#define FP_ADAPTIVE_WIFI  5U

#define FP_FLAG_DF             (1U << 0)
#define FP_FLAG_IPID_ZERO      (1U << 1)
#define FP_FLAG_IPV6_FLOW_ZERO (1U << 2)
#define FP_FLAG_HAS_TS         (1U << 3)
#define FP_FLAG_SRC_V6         (1U << 4)
#define FP_FLAG_EPHEMERAL_HIGH (1U << 5)
#define FP_FLAG_VALID          (1U << 6)
#define FP_FLAG_HAS_WS         (1U << 7)

#define IP_DF_HOST 0x4000U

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

struct client_ip_key {
	__u32 ip[4];
	__u8  is_v6;
	__u8  pad[3];
};

struct adaptive_fp {
	__u8  ttl;
	__u8  flags;
	__u8  dscp;
	__u8  wscale;
	__u16 win;
	__u16 mss;
	__u8  ts_off;
	__u8  raw_opts_len;
	__u8  mss_off;
	__u8  ws_off;
	__u32 client_tsval;
	__u64 seen_sec;
	__u8  raw_opts[40];
};
_Static_assert(sizeof(struct adaptive_fp) == 64, "adaptive_fp must be 64 bytes");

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

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u16);
	__type(value, __u8);
} fp_inbound_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct client_ip_key);
	__type(value, struct adaptive_fp);
} client_fp_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct adaptive_fp);
} sock_adaptive_fp_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct adaptive_fp);
} user_adaptive_fp_map SEC(".maps");

static __always_inline void inc_stat(__u32 key) {
	__u64 *val = bpf_map_lookup_elem(&fp_stats, &key);
	if (val)
		__sync_fetch_and_add(val, 1);
}

static __always_inline __u8 round_initial_ttl(__u8 ttl) {
	if (ttl <= 32)
		return 32;
	if (ttl <= 64)
		return 64;
	if (ttl <= 128)
		return 128;
	return 255;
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

static __always_inline void apply_ipv6_tc_flow(struct __sk_buff *skb, __u32 l3_off,
                                               __u8 dscp, __u8 zero_flow) {
	__u8 hdr4[4] = {};
	if (bpf_skb_load_bytes(skb, l3_off, hdr4, 4) < 0)
		return;
	__u8 orig0 = hdr4[0], orig1 = hdr4[1], orig2 = hdr4[2], orig3 = hdr4[3];
	__u8 old_tc = ((hdr4[0] & 0x0F) << 4) | ((hdr4[1] & 0xF0) >> 4);
	__u8 new_tc = (old_tc & 0x03) | (dscp & 0xFC);
	hdr4[0] = (hdr4[0] & 0xF0) | ((new_tc >> 4) & 0x0F);
	hdr4[1] = (hdr4[1] & 0x0F) | ((new_tc & 0x0F) << 4);
	if (zero_flow) {
		hdr4[1] &= 0xF0;
		hdr4[2] = 0;
		hdr4[3] = 0;
	}
	if (hdr4[0] != orig0 || hdr4[1] != orig1 || hdr4[2] != orig2 || hdr4[3] != orig3)
		bpf_skb_store_bytes(skb, l3_off, hdr4, 4, 0);
}

static __always_inline int is_non_passthrough_opt(__u8 kind) {
	return kind == 34 || kind == 30 || kind == 19 || kind == 29 || kind == 28;
}

static __always_inline void capture_ingress_syn(struct __sk_buff *skb, __u8 is_v6,
                                                __u32 l3_off, __u32 l4_off,
                                                const struct tcphdr *th,
                                                __u32 s_v4, const __u32 *s_v6,
                                                __u8 ttl, __u8 dscp, __u8 df,
                                                __u8 ipid_zero, __u8 flow_zero) {
	__u16 dport = bpf_ntohs(th->dest);
	if (!bpf_map_lookup_elem(&fp_inbound_ports, &dport))
		return;

	__u32 hdr_len = (__u32)th->doff * 4;
	if (hdr_len < 20 || hdr_len > 60)
		return;
	__u32 opt_len = hdr_len - 20;
	if (opt_len > 40)
		return;

	struct adaptive_fp fp = {};
	fp.ttl = round_initial_ttl(ttl);
	fp.dscp = dscp & 0xFC;
	fp.win = bpf_ntohs(th->window);
	fp.ts_off = 0xFF;
	fp.mss_off = 0xFF;
	fp.ws_off = 0xFF;
	fp.raw_opts_len = (__u8)opt_len;
	fp.seen_sec = bpf_ktime_get_boot_ns() / 1000000000ULL;
	fp.flags = FP_FLAG_VALID;
	if (df)
		fp.flags |= FP_FLAG_DF;
	if (ipid_zero)
		fp.flags |= FP_FLAG_IPID_ZERO;
	if (flow_zero)
		fp.flags |= FP_FLAG_IPV6_FLOW_ZERO;
	if (is_v6)
		fp.flags |= FP_FLAG_SRC_V6;
	if (bpf_ntohs(th->source) >= 49152)
		fp.flags |= FP_FLAG_EPHEMERAL_HIGH;

	if (opt_len > 0) {
		if (bpf_skb_load_bytes(skb, l4_off + 20, fp.raw_opts, opt_len) < 0)
			return;
		__u64 nop_mask = 0;
		int i = 0;
		for (int iter = 0; iter < 16; iter++) {
			if (i < 0 || i >= (int)opt_len || i >= 40)
				break;
			__u8 kind = fp.raw_opts[i];
			if (kind == 0)
				break;
			if (kind == 1) {
				i += 1;
				continue;
			}
			if (i + 1 >= (int)opt_len || i + 1 >= 40)
				break;
			__u8 len = fp.raw_opts[i + 1];
			if (len < 2 || i + (int)len > (int)opt_len || i + (int)len > 40)
				break;
			if (is_non_passthrough_opt(kind)) {
				__u32 ui = (__u32)i & 0x3F;
				__u32 ul = (__u32)len & 0x3F;
				if (ui < 40 && ul <= 40) {
					__u64 span = (ul == 40) ? 0xFFFFFFFFFFULL : ((1ULL << ul) - 1ULL);
					nop_mask |= (span << ui);
				}
			} else if (kind == 2 && len == 4 && i <= 36) {
				fp.mss_off = (__u8)i;
				fp.mss = ((__u16)fp.raw_opts[i + 2] << 8) | fp.raw_opts[i + 3];
			} else if (kind == 3 && len == 3 && i <= 37) {
				fp.ws_off = (__u8)i;
				fp.wscale = fp.raw_opts[i + 2];
				fp.flags |= FP_FLAG_HAS_WS;
			} else if (kind == 8 && len == 10 && i <= 30) {
				fp.ts_off = (__u8)i;
				fp.flags |= FP_FLAG_HAS_TS;
				fp.client_tsval = ((__u32)fp.raw_opts[i + 2] << 24) |
				                  ((__u32)fp.raw_opts[i + 3] << 16) |
				                  ((__u32)fp.raw_opts[i + 4] << 8) |
				                  (__u32)fp.raw_opts[i + 5];
				#pragma unroll
				for (int k = 0; k < 8; k++)
					fp.raw_opts[i + 2 + k] = 0;
			}
			i += len;
		}
		if (nop_mask != 0) {
			#pragma unroll
			for (int idx = 0; idx < 40; idx++) {
				if (nop_mask & (1ULL << idx))
					fp.raw_opts[idx] = 1; /* NOP */
			}
		}
	}

	struct client_ip_key ckey = {};
	if (!is_v6) {
		ckey.ip[0] = s_v4;
	} else {
		#pragma unroll
		for (int i = 0; i < 4; i++)
			ckey.ip[i] = s_v6[i];
		ckey.is_v6 = 1;
	}
	bpf_map_update_elem(&client_fp_map, &ckey, &fp, BPF_ANY);
	inc_stat(7); /* adaptive_syn_captured */
}

static __always_inline int handle_post_syn_egress(struct __sk_buff *skb,
                                                  __u32 profile, __u8 is_v6,
                                                  __u32 l3_off, __u32 l4_off,
                                                  const struct ts_key *tkey,
                                                  const struct adaptive_fp *afp) {
	__u8 is_adaptive = (profile == FP_ADAPTIVE || profile == FP_ADAPTIVE_WIFI);
	__u8 is_apple = (profile == FP_APPLE);
	__u8 new_ttl = 64;
	__u8 ipid_zero = is_apple;
	__u8 apply_dscp = 0;
	__u8 dscp_val = 0;
	__u8 apply_df = 0;
	__u8 df_val = 0;
	__u8 flow_zero = 0;
	__u8 win_align_mode = is_apple ? 1 : (profile == FP_WIN11 ? 2 : 0);

	if (is_adaptive) {
		if (!afp || !(afp->flags & FP_FLAG_VALID))
			return TCX_NEXT;
		new_ttl = afp->ttl ? afp->ttl : 64;
		ipid_zero = (afp->flags & FP_FLAG_IPID_ZERO) != 0;
		apply_dscp = 1;
		dscp_val = afp->dscp & 0xFC;
		apply_df = 1;
		df_val = (afp->flags & FP_FLAG_DF) != 0;
		flow_zero = (afp->flags & FP_FLAG_IPV6_FLOW_ZERO) != 0;
		win_align_mode = ipid_zero ? 1 : (new_ttl == 128 ? 2 : 0);
	} else if (profile == FP_WIN11) {
		new_ttl = 128;
	}

	if (!is_v6) {
		struct iphdr iph;
		if (bpf_skb_load_bytes(skb, l3_off, &iph, sizeof(iph)) < 0)
			return TCX_NEXT;
		__u32 ip_csum_off = l3_off + offsetof(struct iphdr, check);
		if (iph.ttl != new_ttl) {
			__u16 old_tp = bpf_htons(((__u16)iph.ttl << 8) | iph.protocol);
			__u16 new_tp = bpf_htons(((__u16)new_ttl << 8) | iph.protocol);
			bpf_l3_csum_replace(skb, ip_csum_off, old_tp, new_tp, sizeof(__u16));
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, ttl), &new_ttl, 1, 0);
			inc_stat(6);
		}
		if (apply_dscp) {
			__u8 new_tos = (iph.tos & 0x03) | dscp_val;
			if (iph.tos != new_tos) {
				__u16 old_vt = bpf_htons(((__u16)((iph.version << 4) | iph.ihl) << 8) | iph.tos);
				__u16 new_vt = bpf_htons(((__u16)((iph.version << 4) | iph.ihl) << 8) | new_tos);
				bpf_l3_csum_replace(skb, ip_csum_off, old_vt, new_vt, sizeof(__u16));
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, tos), &new_tos, 1, 0);
			}
		}
		if (apply_df) {
			__u16 old_frag = iph.frag_off;
			__u16 host_frag = bpf_ntohs(old_frag);
			__u16 next_host = df_val ? (host_frag | IP_DF_HOST) : (host_frag & ~IP_DF_HOST);
			if (next_host != host_frag) {
				__u16 new_frag = bpf_htons(next_host);
				bpf_l3_csum_replace(skb, ip_csum_off, old_frag, new_frag, sizeof(__u16));
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, frag_off), &new_frag, 2, 0);
			}
		}
		if (ipid_zero && iph.id != 0) {
			__u16 zero_id = 0;
			bpf_l3_csum_replace(skb, ip_csum_off, iph.id, zero_id, sizeof(__u16));
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, id), &zero_id, 2, 0);
			inc_stat(2);
		} else if (!ipid_zero && (profile == FP_WIN11 || new_ttl == 128) && iph.id == 0) {
			__u16 new_id = next_win_ipid();
			bpf_l3_csum_replace(skb, ip_csum_off, 0, new_id, sizeof(__u16));
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, id), &new_id, 2, 0);
			inc_stat(2);
		}
	} else {
		__u8 hl = 0;
		if (bpf_skb_load_bytes(skb, l3_off + offsetof(struct ipv6hdr, hop_limit), &hl, 1) == 0 && hl != new_ttl) {
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, hop_limit), &new_ttl, 1, 0);
			inc_stat(6);
		}
		if (apply_dscp || flow_zero)
			apply_ipv6_tc_flow(skb, l3_off, dscp_val, flow_zero);
	}

	struct tcphdr th;
	if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) < 0)
		return TCX_NEXT;
	__u32 csum_off = l4_off + offsetof(struct tcphdr, check);
	__u16 old_win_host = bpf_ntohs(th.window);
	__u16 new_win_host = old_win_host;
	if (win_align_mode == 1 && old_win_host >= 32) {
		new_win_host = old_win_host & ~((__u16)0x0F);
	} else if (win_align_mode == 2 && old_win_host >= 16) {
		new_win_host = old_win_host & ~((__u16)0x03);
	}
	if (new_win_host != old_win_host && new_win_host > 0) {
		__u16 new_win_be = bpf_htons(new_win_host);
		bpf_l4_csum_replace(skb, csum_off, th.window, new_win_be, sizeof(__u16));
		bpf_skb_store_bytes(skb, l4_off + offsetof(struct tcphdr, window), &new_win_be, 2, 0);
		inc_stat(3);
	}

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
	if (bpf_skb_load_bytes(skb, tsval_pos, &old_ts_be, 4) < 0)
		return TCX_NEXT;
	__u32 new_ts_be = bpf_htonl(bpf_ntohl(old_ts_be) + entry->offset);
	if (bpf_skb_store_bytes(skb, tsval_pos, &new_ts_be, 4, 0) == 0) {
		bpf_l4_csum_replace(skb, csum_off, old_ts_be, new_ts_be, 4);
		inc_stat(4);
	}
	return TCX_NEXT;
}

SEC("tcx/egress")
int xnode_tcx_fingerprint(struct __sk_buff *skb) {
	/* Never rewrite redirected/forwarded ingress packets (e.g. ifb mirred) as egress. */
	if (skb->ingress_ifindex != 0)
		return TCX_NEXT;
	__u32 raw_fp = (skb->mark & FWMARK_FP_MASK) >> FWMARK_FP_SHIFT;
	__u32 profile = raw_fp & FWMARK_FP_OS_MASK;
	__u8 is_cell = (raw_fp & FWMARK_FP_CELL) != 0;
	if (profile == 0 || profile > FP_ADAPTIVE_WIFI)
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

	struct adaptive_fp *afp = 0;
	__u8 is_adaptive = (profile == FP_ADAPTIVE || profile == FP_ADAPTIVE_WIFI);
	if (is_adaptive) {
		__u64 cookie = bpf_get_socket_cookie(skb);
		if (cookie == 0)
			return TCX_NEXT;
		afp = bpf_map_lookup_elem(&sock_adaptive_fp_map, &cookie);
		if (!afp || !(afp->flags & FP_FLAG_VALID))
			return TCX_NEXT;
	}

	if (!th.syn || th.ack)
		return handle_post_syn_egress(skb, profile, is_v6, l3_off, l4_off, &tkey, afp);

	if (bpf_skb_pull_data(skb, skb->len) < 0)
		return TCX_NEXT;

	__u32 old_hdr_len = (__u32)th.doff * 4;
	if (old_hdr_len < 20 || old_hdr_len > 60 || old_l4_len != old_hdr_len)
		return TCX_NEXT;

	__u32 orig_opt_len = old_hdr_len - 20;
	__u8 orig_opts[40] __attribute__((aligned(4))) = {};
	if (orig_opt_len > 0) {
		if (orig_opt_len > 40)
			return TCX_NEXT;
		if (bpf_skb_load_bytes(skb, l4_off + 20, orig_opts, orig_opt_len) < 0)
			return TCX_NEXT;
	}

	__u16 kernel_mss = 0;
	__u8 kernel_ws = 7;
	__u8 has_ts = 0;
	__u8 ts_val[8] = {};
	parse_syn_opts(orig_opts, (int)orig_opt_len, &kernel_mss, &kernel_ws, &has_ts, ts_val);

	__u16 target_mss = is_cell ? (is_v6 ? 1220 : 1360) : (is_v6 ? 1440 : 1460);
	__u8 new_opts[40] __attribute__((aligned(4))) = {};
	__u32 new_opt_len = 20;
	__u16 new_win = bpf_htons(65535);
	__u8 new_ttl = 64;
	__u8 ipid_zero = (profile == FP_APPLE);
	__u8 apply_dscp = 0, dscp_val = 0, apply_df = 0, df_val = 0, flow_zero = 0;

	if (is_adaptive) {
		new_ttl = afp->ttl ? afp->ttl : 64;
		new_win = bpf_htons(afp->win ? afp->win : 65535);
		ipid_zero = (afp->flags & FP_FLAG_IPID_ZERO) != 0;
		apply_dscp = 1;
		dscp_val = afp->dscp & 0xFC;
		apply_df = 1;
		df_val = (afp->flags & FP_FLAG_DF) != 0;
		flow_zero = (afp->flags & FP_FLAG_IPV6_FLOW_ZERO) != 0;

		if (profile == FP_ADAPTIVE_WIFI) {
			target_mss = is_v6 ? 1440 : 1460;
		} else if (is_cell) {
			target_mss = is_v6 ? 1220 : 1360;
		} else {
			target_mss = afp->mss ? afp->mss : (is_v6 ? 1440 : 1460);
			__u8 src_v6 = (afp->flags & FP_FLAG_SRC_V6) != 0;
			if (!src_v6 && is_v6)
				target_mss = (target_mss > 20) ? target_mss - 20 : 1220;
			else if (src_v6 && !is_v6)
				target_mss = target_mss + 20;
			if (is_v6) {
				if (target_mss < 1220) target_mss = 1220;
				if (target_mss > 1440) target_mss = 1440;
			} else {
				if (target_mss < 536) target_mss = 536;
				if (target_mss > 1460) target_mss = 1460;
			}
		}
		if (kernel_mss > 0 && target_mss > kernel_mss)
			target_mss = kernel_mss;

		new_opt_len = afp->raw_opts_len;
		if (new_opt_len > 40 || (new_opt_len & 3) != 0)
			return TCX_NEXT;
		#pragma unroll
		for (int i = 0; i < 40; i++)
			new_opts[i] = afp->raw_opts[i];

		if (afp->mss_off <= 36 && (__u32)afp->mss_off + 4 <= new_opt_len) {
			__u32 mo = afp->mss_off;
			mo &= 0x3F;
			if (mo <= 36) {
				new_opts[mo + 2] = target_mss >> 8;
				new_opts[mo + 3] = target_mss & 0xFF;
			}
		}
		if ((afp->flags & FP_FLAG_HAS_WS) && afp->ws_off <= 37 && (__u32)afp->ws_off + 3 <= new_opt_len) {
			__u8 target_ws = (afp->wscale <= 8) ? afp->wscale : kernel_ws;
			__u32 wo = afp->ws_off;
			wo &= 0x3F;
			if (wo <= 37)
				new_opts[wo + 2] = target_ws;
			if (kernel_ws != target_ws)
				inc_stat(1);
		}
		if ((afp->flags & FP_FLAG_HAS_TS) && afp->ts_off <= 30 && (__u32)afp->ts_off + 10 <= new_opt_len) {
			__u32 to = afp->ts_off;
			if (has_ts) {
				__u32 ck = 0;
				struct fp_cfg *cfg = bpf_map_lookup_elem(&fp_config, &ck);
				__u32 salt = cfg ? cfg->ts_salt : 0x9e3779b9U;
				__u32 off = hash_ts_offset(&tkey, profile, salt);
				struct ts_val tv = { .offset = off, .profile = (__u8)profile };
				bpf_map_update_elem(&fp_ts_map, &tkey, &tv, BPF_ANY);
				__u32 orig_ts_be = 0;
				__builtin_memcpy(&orig_ts_be, ts_val, 4);
				__u32 shifted_be = bpf_htonl(bpf_ntohl(orig_ts_be) + off);
				to = afp->ts_off & 0x1F;
				if (to <= 30) {
					__builtin_memcpy(&new_opts[to + 2], &shifted_be, 4);
					#pragma unroll
					for (int k = 0; k < 4; k++)
						new_opts[to + 6 + k] = 0;
				}
				inc_stat(4);
			} else {
				to &= 0x1F;
				if (to <= 30) {
					#pragma unroll
					for (int k = 0; k < 10; k++)
						new_opts[to + k] = 1;
				}
			}
		}
	} else {
		if (kernel_mss > 0 && target_mss > kernel_mss)
			target_mss = kernel_mss;
		__u8 target_ws = (profile == FP_APPLE) ? 6 : 8;
		if (kernel_ws != target_ws)
			inc_stat(1);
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
		if (profile == FP_WIN11) {
			new_opt_len = 12;
			new_opts[0] = 2; new_opts[1] = 4; new_opts[2] = target_mss >> 8; new_opts[3] = target_mss & 0xFF;
			new_opts[4] = 1;
			new_opts[5] = 3; new_opts[6] = 3; new_opts[7] = kernel_ws;
			new_opts[8] = 1; new_opts[9] = 1;
			new_opts[10] = 4; new_opts[11] = 2;
			new_win = is_v6 ? bpf_htons(65535) : bpf_htons(64240);
			new_ttl = 128;
		} else if (profile == FP_APPLE) {
			new_opt_len = 24;
			new_opts[0] = 2; new_opts[1] = 4; new_opts[2] = target_mss >> 8; new_opts[3] = target_mss & 0xFF;
			new_opts[4] = 1;
			new_opts[5] = 3; new_opts[6] = 3; new_opts[7] = kernel_ws;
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
			/* FP_LINUX (Linux / Android) */
			new_opt_len = 20;
			new_opts[0] = 2; new_opts[1] = 4; new_opts[2] = target_mss >> 8; new_opts[3] = target_mss & 0xFF;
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
			new_opts[17] = 3; new_opts[18] = 3; new_opts[19] = kernel_ws;
			new_win = bpf_htons(65535);
			new_ttl = 64;
		}
	}

	__u16 old_win = th.window;
	__u16 old_flags = 0;
	if (bpf_skb_load_bytes(skb, l4_off + 12, &old_flags, 2) < 0)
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
	if (bpf_skb_store_bytes(skb, l4_off + 12, &new_flags, 2, 0) < 0)
		return TCX_NEXT;
	if (bpf_skb_store_bytes(skb, l4_off + offsetof(struct tcphdr, window), &new_win, 2, 0) < 0)
		return TCX_NEXT;
	if (new_opt_len > 0 && bpf_skb_store_bytes(skb, l4_off + 20, new_opts, new_opt_len, 0) < 0)
		return TCX_NEXT;

	if (delta != 0) {
		__u16 old_len_be = bpf_htons(old_l4_len);
		__u16 new_len_be = bpf_htons(new_l4_len);
		bpf_l4_csum_replace(skb, csum_off, old_len_be, new_len_be, BPF_F_PSEUDO_HDR | sizeof(__u16));
	}
	bpf_l4_csum_replace(skb, csum_off, old_flags, new_flags, 2);
	bpf_l4_csum_replace(skb, csum_off, old_win, new_win, 2);
	bpf_l4_csum_replace(skb, csum_off, 0, (__u64)opt_diff, 0);

	if (!is_v6) {
		struct iphdr ip2;
		if (bpf_skb_load_bytes(skb, l3_off, &ip2, sizeof(ip2)) == 0) {
			__u32 ip_csum_off = l3_off + offsetof(struct iphdr, check);
			if (delta != 0) {
				__u16 old_tot = ip2.tot_len;
				__u16 new_tot = bpf_htons(bpf_ntohs(old_tot) + delta);
				bpf_l3_csum_replace(skb, ip_csum_off, old_tot, new_tot, 2);
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, tot_len), &new_tot, 2, 0);
			}
			if (ip2.ttl != new_ttl) {
				__u16 old_tp = bpf_htons(((__u16)ip2.ttl << 8) | ip_proto);
				__u16 new_tp = bpf_htons(((__u16)new_ttl << 8) | ip_proto);
				bpf_l3_csum_replace(skb, ip_csum_off, old_tp, new_tp, 2);
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, ttl), &new_ttl, 1, 0);
			}
			if (apply_dscp) {
				__u8 new_tos = (ip2.tos & 0x03) | dscp_val;
				if (ip2.tos != new_tos) {
					__u16 old_vt = bpf_htons(((__u16)((ip2.version << 4) | ip2.ihl) << 8) | ip2.tos);
					__u16 new_vt = bpf_htons(((__u16)((ip2.version << 4) | ip2.ihl) << 8) | new_tos);
					bpf_l3_csum_replace(skb, ip_csum_off, old_vt, new_vt, 2);
					bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, tos), &new_tos, 1, 0);
				}
			}
			if (apply_df) {
				__u16 old_frag = ip2.frag_off;
				__u16 host_frag = bpf_ntohs(old_frag);
				__u16 next_host = df_val ? (host_frag | IP_DF_HOST) : (host_frag & ~IP_DF_HOST);
				if (next_host != host_frag) {
					__u16 new_frag = bpf_htons(next_host);
					bpf_l3_csum_replace(skb, ip_csum_off, old_frag, new_frag, 2);
					bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, frag_off), &new_frag, 2, 0);
				}
			}
			if (ipid_zero && ip2.id != 0) {
				__u16 zero_id = 0;
				bpf_l3_csum_replace(skb, ip_csum_off, ip2.id, zero_id, 2);
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, id), &zero_id, 2, 0);
			}
		}
	} else {
		if (delta != 0) {
			__u16 new_plen = bpf_htons(new_l4_len);
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, payload_len), &new_plen, 2, 0);
		}
		bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, hop_limit), &new_ttl, 1, 0);
		if (apply_dscp || flow_zero)
			apply_ipv6_tc_flow(skb, l3_off, dscp_val, flow_zero);
	}

	inc_stat(0);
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
	__u8 ttl = 64, dscp = 0, df = 0, ipid_zero = 0, flow_zero = 0;
	__u16 ip_id = 0;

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
		ttl = ip.ttl;
		dscp = ip.tos & 0xFC;
		df = (bpf_ntohs(ip.frag_off) & IP_DF_HOST) != 0;
		ip_id = ip.id;
		ipid_zero = (ip.id == 0);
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
		ttl = ip6.hop_limit;
		__u8 hdr4[4] = {};
		if (bpf_skb_load_bytes(skb, l3_off, hdr4, 4) == 0) {
			dscp = (((hdr4[0] & 0x0F) << 4) | ((hdr4[1] & 0xF0) >> 4)) & 0xFC;
			flow_zero = ((hdr4[1] & 0x0F) == 0 && hdr4[2] == 0 && hdr4[3] == 0);
		}
	} else {
		return TCX_NEXT;
	}

	struct tcphdr th;
	if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) < 0)
		return TCX_NEXT;

	/* Adaptive SYN observation and IPID=0 auto-correction on Xray inbound ports. */
	if (th.syn && !th.ack) {
		capture_ingress_syn(skb, is_v6, l3_off, l4_off, &th, s_v4, s_v6,
		                    ttl, dscp, df, ipid_zero, flow_zero);
	} else if (!is_v6 && ip_id != 0) {
		struct client_ip_key ckey = {};
		ckey.ip[0] = s_v4;
		struct adaptive_fp *existing = bpf_map_lookup_elem(&client_fp_map, &ckey);
		if (existing && (existing->flags & FP_FLAG_IPID_ZERO)) {
			existing->flags &= ~FP_FLAG_IPID_ZERO;
		}
	}

	/* Symmetric TSecr restoration for outbound rewritten flows. */
	struct ts_key tkey = {};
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
	if (bpf_skb_load_bytes(skb, tsecr_pos, &old_ecr_be, 4) < 0 || old_ecr_be == 0)
		return TCX_NEXT;
	__u32 new_ecr_be = bpf_htonl(bpf_ntohl(old_ecr_be) - entry->offset);
	__u32 csum_off = l4_off + offsetof(struct tcphdr, check);
	if (bpf_skb_store_bytes(skb, tsecr_pos, &new_ecr_be, 4, 0) == 0) {
		bpf_l4_csum_replace(skb, csum_off, old_ecr_be, new_ecr_be, 4);
		inc_stat(5);
	}
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
