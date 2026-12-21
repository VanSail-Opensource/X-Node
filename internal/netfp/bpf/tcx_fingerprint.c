// SPDX-License-Identifier: GPL-2.0 OR MIT
// CO-RE tcx egress TCP SYN fingerprint rewriter for Linux 6.12+ (BTF enabled).
// Compile on Debian 13 with: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c tcx_fingerprint.c -o tcx_fingerprint.o
//
// Reads fwmark bits 24..27 (mask 0x0F000000):
//   0 = off, 1 = win11, 2 = macos, 3 = android_cellular
// Strictly applies uniformly to all outbound pure SYN frames matching a non-zero profile ID.
// Preserves the kernel-negotiated WScale value (increments ws_mismatch_total on divergence).
// Updates TCP checksum with BPF_F_PSEUDO_HDR only for total TCP length changes.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define FWMARK_FP_MASK  0x0F000000U
#define FWMARK_FP_SHIFT 24
#define FP_WIN11        1U
#define FP_MACOS        2U
#define FP_ANDROID      3U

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
                                           __u16 *mss, __u8 *wscale, __u8 *has_sack) {
	int i = 0;
	#pragma unroll
	for (int iter = 0; iter < 12; iter++) {
		if (i >= opt_len)
			break;
		__u8 kind = opts[i];
		if (kind == 0)
			break;
		if (kind == 1) {
			i += 1;
			continue;
		}
		if (i + 1 >= opt_len)
			break;
		__u8 len = opts[i + 1];
		if (len < 2 || i + len > opt_len)
			break;
		if (kind == 2 && len == 4)
			*mss = ((__u16)opts[i + 2] << 8) | opts[i + 3];
		else if (kind == 3 && len == 3)
			*wscale = opts[i + 2];
		else if (kind == 4 && len == 2)
			*has_sack = 1;
		i += len;
	}
}

SEC("tcx/egress")
int xnode_tcx_fingerprint(struct __sk_buff *skb) {
	__u32 profile = (skb->mark & FWMARK_FP_MASK) >> FWMARK_FP_SHIFT;
	if (profile == 0 || profile > FP_ANDROID)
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

	if (proto == ETH_P_IP) {
		struct iphdr *ip = data + l3_off;
		if ((void *)(ip + 1) > data_end || ip->protocol != IPPROTO_TCP || ip->ihl < 5)
			return TCX_NEXT;
		l4_off = l3_off + ip->ihl * 4;
		old_l4_len = bpf_ntohs(ip->tot_len) - ip->ihl * 4;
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

	__u16 old_hdr_len = th->doff * 4;
	if (old_hdr_len < 20 || old_l4_len != old_hdr_len)
		return TCX_NEXT; /* skip non-empty SYN (TFO) */

	__u8 orig_opts[40] = {};
	int orig_opt_len = old_hdr_len - 20;
	if (orig_opt_len > 40)
		return TCX_NEXT;
	if (orig_opt_len > 0 && bpf_skb_load_bytes(skb, l4_off + 20, orig_opts, orig_opt_len) < 0)
		return TCX_NEXT;

	__u16 mss = is_v6 ? 1440 : 1460;
	__u8 wscale = 7;
	__u8 has_sack = 1;
	parse_syn_opts(orig_opts, orig_opt_len, &mss, &wscale, &has_sack);

	__u8 target_ws = (profile == FP_MACOS) ? 6 : 8;
	if (wscale != target_ws)
		inc_stat(1); /* ws_mismatch_total */

	__u8 new_opts[24] = {};
	int new_opt_len = 20;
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
	} else if (profile == FP_MACOS) {
		/* macOS: MSS, NOP, WScale, NOP, NOP, TS, SACK_PERM, EOL, EOL (24 B, doff=11) */
		new_opt_len = 24;
		new_opts[0] = 2; new_opts[1] = 4; new_opts[2] = mss >> 8; new_opts[3] = mss & 0xFF;
		new_opts[4] = 1;
		new_opts[5] = 3; new_opts[6] = 3; new_opts[7] = wscale;
		new_opts[8] = 1; new_opts[9] = 1;
		new_opts[10] = 8; new_opts[11] = 10; /* TS placeholder preserved/zeroed below */
		new_opts[20] = 4; new_opts[21] = 2;
		new_opts[22] = 0; new_opts[23] = 0;
		new_win = bpf_htons(65535);
		new_ttl = 64;
	} else {
		/* Android cellular: MSS, SACK_PERM, TS, NOP, WScale (20 B, doff=10) */
		new_opt_len = 20;
		new_opts[0] = 2; new_opts[1] = 4; new_opts[2] = mss >> 8; new_opts[3] = mss & 0xFF;
		new_opts[4] = 4; new_opts[5] = 2;
		new_opts[6] = 8; new_opts[7] = 10;
		new_opts[16] = 1;
		new_opts[17] = 3; new_opts[18] = 3; new_opts[19] = wscale;
		new_win = bpf_htons(65535);
		new_ttl = 64;
	}

	int new_hdr_len = 20 + new_opt_len;
	int delta = new_hdr_len - (int)old_hdr_len;
	if (delta != 0) {
		if (bpf_skb_change_tail(skb, skb->len + delta, 0) < 0)
			return TCX_NEXT;
		data = (void *)(long)skb->data;
		data_end = (void *)(long)skb->data_end;
		th = data + l4_off;
		if ((void *)(th + 1) > data_end)
			return TCX_NEXT;
		/* Update TCP checksum once with BPF_F_PSEUDO_HDR for total TCP length change. */
		__u16 old_len_be = bpf_htons(old_l4_len);
		__u16 new_len_be = bpf_htons(old_l4_len + delta);
		bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check), old_len_be, new_len_be, BPF_F_PSEUDO_HDR | sizeof(__u16));
	}

	__u16 old_win = th->window;
	__u16 old_flags = *(__u16 *)((__u8 *)th + 12);
	__u8 new_doff = (__u8)(new_hdr_len / 4);
	__u16 new_flags = (old_flags & bpf_htons(0x0FFF)) | bpf_htons((__u16)new_doff << 12);
	bpf_skb_store_bytes(skb, l4_off + 12, &new_flags, sizeof(new_flags), BPF_F_RECOMPUTE_CSUM);
	bpf_skb_store_bytes(skb, l4_off + offsetof(struct tcphdr, window), &new_win, sizeof(new_win), BPF_F_RECOMPUTE_CSUM);
	bpf_skb_store_bytes(skb, l4_off + 20, new_opts, new_opt_len, BPF_F_RECOMPUTE_CSUM);

	if (!is_v6) {
		struct iphdr *ip = (void *)(long)skb->data + l3_off;
		if ((void *)(ip + 1) <= (void *)(long)skb->data_end) {
			__u16 old_tot = ip->tot_len;
			__u16 new_tot = bpf_htons(bpf_ntohs(old_tot) + delta);
			__u8 old_ttl = ip->ttl;
			bpf_l3_csum_replace(skb, l3_off + offsetof(struct iphdr, check), old_tot, new_tot, sizeof(__u16));
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, tot_len), &new_tot, sizeof(new_tot), 0);
			bpf_l3_csum_replace(skb, l3_off + offsetof(struct iphdr, check), old_ttl, new_ttl, sizeof(__u16));
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, ttl), &new_ttl, sizeof(new_ttl), 0);
			if (profile == FP_MACOS) {
				__u16 old_id = ip->id;
				__u16 zero_id = 0;
				bpf_l3_csum_replace(skb, l3_off + offsetof(struct iphdr, check), old_id, zero_id, sizeof(__u16));
				bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, id), &zero_id, sizeof(zero_id), 0);
			}
		}
	} else {
		struct ipv6hdr *ip6 = (void *)(long)skb->data + l3_off;
		if ((void *)(ip6 + 1) <= (void *)(long)skb->data_end) {
			__u16 new_plen = bpf_htons(old_l4_len + delta);
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, payload_len), &new_plen, sizeof(new_plen), 0);
			bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, hop_limit), &new_ttl, sizeof(new_ttl), 0);
		}
	}

	inc_stat(0); /* rewritten_total */
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
