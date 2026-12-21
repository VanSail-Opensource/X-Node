// SPDX-License-Identifier: GPL-2.0 OR MIT
// tcx egress pure-SYN TCP/IP fingerprint rewriter for Linux 6.6+ (x86_64/arm64).
// Compile with:
//   clang -O2 -g -Wall -Werror -target bpf -c tcx_fingerprint.c -o tcx_fingerprint.o
//   llvm-strip -g tcx_fingerprint.o
//
// Reads fwmark bits 24..27 (mask 0x0F000000):
//   bits 24..26 (OS ID): 0 = off, 1 = win11, 2 = macos, 3 = android, 4 = ios
//   bit 27 (0x08000000): 0 = normal MSS (1460/1440), 1 = cellular MSS (1360/1220)
// Applies uniformly to all outbound pure-SYN TCP frames carrying a non-zero OS ID.
// Preserves kernel-negotiated WScale (increments fp_stats[1] on mismatch), MSS set
// via L1 TCP_MAXSEG, and real TSval/TSecr bytes for macOS/iOS/Android.
// Updates IPv4/TCP checksums explicitly for both CHECKSUM_PARTIAL and CHECKSUM_NONE skbs.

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

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} fp_stats SEC(".maps");

static __always_inline void inc_stat(__u32 key) {
	__u64 *val = bpf_map_lookup_elem(&fp_stats, &key);
	if (val)
		__sync_fetch_and_add(val, 1);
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

SEC("tcx/egress")
int xnode_tcx_fingerprint(struct __sk_buff *skb) {
	__u32 raw_fp = (skb->mark & FWMARK_FP_MASK) >> FWMARK_FP_SHIFT;
	__u32 profile = raw_fp & FWMARK_FP_OS_MASK;
	__u8 is_cell = (raw_fp & FWMARK_FP_CELL) != 0;
	if (profile == 0 || profile > FP_IOS)
		return TCX_NEXT;

	if (bpf_skb_pull_data(skb, skb->len) < 0)
		return TCX_NEXT;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TCX_NEXT;

	__u32 l3_off = sizeof(*eth);
	__u32 l4_off = 0;
	__u16 proto = bpf_ntohs(eth->h_proto);
	__u8 is_v6 = 0;
	__u16 old_l4_len = 0;
	__u8 ip_proto = IPPROTO_TCP;

	if (proto == ETH_P_IP) {
		struct iphdr *ip = data + l3_off;
		if ((void *)(ip + 1) > data_end || ip->protocol != IPPROTO_TCP || ip->ihl < 5)
			return TCX_NEXT;
		l4_off = l3_off + ((__u32)ip->ihl * 4);
		__u16 tot = bpf_ntohs(ip->tot_len);
		if (tot < (__u16)ip->ihl * 4)
			return TCX_NEXT;
		old_l4_len = tot - ((__u16)ip->ihl * 4);
		ip_proto = ip->protocol;
	} else if (proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6 = data + l3_off;
		if ((void *)(ip6 + 1) > data_end || ip6->nexthdr != IPPROTO_TCP)
			return TCX_NEXT;
		l4_off = l3_off + sizeof(*ip6);
		old_l4_len = bpf_ntohs(ip6->payload_len);
		is_v6 = 1;
	} else {
		return TCX_NEXT;
	}

	struct tcphdr *th = data + l4_off;
	if ((void *)(th + 1) > data_end)
		return TCX_NEXT;
	if (!th->syn || th->ack)
		return TCX_NEXT;

	__u32 old_hdr_len = (__u32)th->doff * 4;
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
			/* Keep exact 24B layout padded with NOPs if host disabled tcp_timestamps */
			#pragma unroll
			for (int k = 10; k < 20; k++)
				new_opts[k] = 1;
		}
		new_opts[20] = 4; new_opts[21] = 2;
		new_opts[22] = 0; new_opts[23] = 0;
		new_win = bpf_htons(65535);
		new_ttl = 64;
	} else {
		/* Android cellular: MSS, SACK_PERM, TS, NOP, WScale (20 B, doff=10) */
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

	/* Snapshot old header words before any resize. */
	__u16 old_win = th->window;
	__u16 old_flags = 0;
	if (bpf_skb_load_bytes(skb, l4_off + 12, &old_flags, sizeof(old_flags)) < 0)
		return TCX_NEXT;

	__u32 new_hdr_len = 20 + new_opt_len;
	__s32 delta = (__s32)new_hdr_len - (__s32)old_hdr_len;
	__u16 new_l4_len = (__u16)((__s32)old_l4_len + delta);
	__u8 new_doff = (__u8)(new_hdr_len / 4);
	__u16 new_flags = (old_flags & bpf_htons(0x0FFF)) | bpf_htons((__u16)new_doff << 12);

	/* Compute option-block checksum delta using compile-time sizes (zero padding contributes 0)
	 * before tail resize truncates orig_opts. */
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
	/* Write new TCP header fields & options without BPF_F_RECOMPUTE_CSUM,
	 * then update L4 checksum explicitly so both CHECKSUM_PARTIAL and CHECKSUM_NONE stay valid. */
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

	/* Re-validate packet pointers after bpf_skb_change_tail / store_bytes. */
	if (!is_v6) {
		struct iphdr *ip = (void *)(long)skb->data + l3_off;
		if ((void *)(ip + 1) <= (void *)(long)skb->data_end) {
			__u16 old_tot = ip->tot_len;
			__u16 new_tot = bpf_htons(bpf_ntohs(old_tot) + delta);
			__u8 old_ttl = ip->ttl;
			__u16 old_id = ip->id;
			__u32 ip_csum_off = l3_off + offsetof(struct iphdr, check);
			if (delta != 0) {
				bpf_l3_csum_replace(skb, ip_csum_off, old_tot, new_tot, sizeof(__u16));
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, tot_len), &new_tot, sizeof(new_tot), 0);
			}
			if (old_ttl != new_ttl) {
				__u16 old_tp = bpf_htons(((__u16)old_ttl << 8) | ip_proto);
				__u16 new_tp = bpf_htons(((__u16)new_ttl << 8) | ip_proto);
				bpf_l3_csum_replace(skb, ip_csum_off, old_tp, new_tp, sizeof(__u16));
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, ttl), &new_ttl, sizeof(new_ttl), 0);
			}
			if (is_apple && old_id != 0) {
				__u16 zero_id = 0;
				bpf_l3_csum_replace(skb, ip_csum_off, old_id, zero_id, sizeof(__u16));
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, id), &zero_id, sizeof(zero_id), 0);
			}
		}
	} else {
		struct ipv6hdr *ip6 = (void *)(long)skb->data + l3_off;
		if ((void *)(ip6 + 1) <= (void *)(long)skb->data_end) {
			__u16 new_plen = bpf_htons(new_l4_len);
			if (delta != 0)
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, payload_len), &new_plen, sizeof(new_plen), 0);
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, hop_limit), &new_ttl, sizeof(new_ttl), 0);
		}
	}

	inc_stat(0); /* rewritten_total */
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
