// SPDX-License-Identifier: GPL-2.0 OR MIT
// CO-RE tcx EIM-NAT (RFC 4787 / RFC 5382 / RFC 5508) for gateway SRCNAT deployments.
// Uses ordinary BPF_MAP_TYPE_HASH (65536 max) paired with userspace/bpf_timer GC so
// live TCP ESTABLISHED mappings are never silently evicted by dual-LRU desync.
// Preserves fwmark Bit 28 (0x10000000) across prerouting/forward/postrouting via ct mark.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/icmp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define FWMARK_EIM_NAT 0x10000000U
#define MAX_NAT_ENTRIES 65536

struct nat_key_in {
	__u32 src_ip;
	__u16 src_port;
	__u8  proto;
	__u8  pad;
};

struct nat_key_out {
	__u32 ext_ip;
	__u16 ext_port;
	__u8  proto;
	__u8  pad;
};

struct nat_val {
	__u32 ip;
	__u16 port;
	__u8  state; /* 1=UDP, 2=TCP_EST, 3=TCP_CLOSING */
	__u8  pad;
	__u64 last_seen_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_NAT_ENTRIES);
	__type(key, struct nat_key_in);
	__type(value, struct nat_val);
} eim_in_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_NAT_ENTRIES);
	__type(key, struct nat_key_out);
	__type(value, struct nat_val);
} eim_out_map SEC(".maps");

SEC("tcx/egress")
int xnode_tcx_eim_egress(struct __sk_buff *skb) {
	if ((skb->mark & FWMARK_EIM_NAT) == 0)
		return TCX_NEXT;
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end || bpf_ntohs(eth->h_proto) != ETH_P_IP)
		return TCX_NEXT;
	struct iphdr *ip = data + sizeof(*eth);
	if ((void *)(ip + 1) > data_end || ip->ihl < 5)
		return TCX_NEXT;
	__u32 l4_off = sizeof(*eth) + ip->ihl * 4;
	if (ip->protocol != IPPROTO_UDP && ip->protocol != IPPROTO_TCP)
		return TCX_NEXT;
	if (data + l4_off + 8 > data_end)
		return TCX_NEXT;
	__u16 sport = *(__u16 *)(data + l4_off);
	struct nat_key_in key = { .src_ip = ip->saddr, .src_port = sport, .proto = ip->protocol };
	struct nat_val *mapped = bpf_map_lookup_elem(&eim_in_map, &key);
	if (!mapped)
		return TCX_NEXT;
	mapped->last_seen_ns = bpf_ktime_get_ns();
	__u32 old_ip = ip->saddr;
	__u32 new_ip = mapped->ip;
	__u16 new_port = mapped->port;
	__u32 csum_off = l4_off + (ip->protocol == IPPROTO_UDP ? offsetof(struct udphdr, check) : offsetof(struct tcphdr, check));
	bpf_l3_csum_replace(skb, sizeof(*eth) + offsetof(struct iphdr, check), old_ip, new_ip, sizeof(__u32));
	bpf_l4_csum_replace(skb, csum_off, old_ip, new_ip, BPF_F_PSEUDO_HDR | sizeof(__u32));
	bpf_l4_csum_replace(skb, csum_off, sport, new_port, sizeof(__u16));
	bpf_skb_store_bytes(skb, sizeof(*eth) + offsetof(struct iphdr, saddr), &new_ip, sizeof(new_ip), 0);
	bpf_skb_store_bytes(skb, l4_off, &new_port, sizeof(new_port), 0);
	return TCX_NEXT;
}

SEC("tcx/ingress")
int xnode_tcx_eim_ingress(struct __sk_buff *skb) {
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end || bpf_ntohs(eth->h_proto) != ETH_P_IP)
		return TCX_NEXT;
	struct iphdr *ip = data + sizeof(*eth);
	if ((void *)(ip + 1) > data_end || ip->ihl < 5)
		return TCX_NEXT;
	__u32 l4_off = sizeof(*eth) + ip->ihl * 4;
	if (ip->protocol == IPPROTO_ICMP) {
		/* RFC 5508: rewrite inner embedded IP/L4 destination on ICMP error replies. */
		struct icmphdr *ic = data + l4_off;
		if ((void *)(ic + 1) > data_end || (ic->type != 3 && ic->type != 11))
			return TCX_NEXT;
		struct iphdr *inner = (void *)(ic + 1);
		if ((void *)(inner + 1) > data_end || inner->ihl < 5)
			return TCX_NEXT;
		__u32 inner_l4 = l4_off + sizeof(*ic) + inner->ihl * 4;
		if (data + inner_l4 + 4 > data_end)
			return TCX_NEXT;
		__u16 inner_sport = *(__u16 *)(data + inner_l4);
		struct nat_key_out okey = { .ext_ip = inner->saddr, .ext_port = inner_sport, .proto = inner->protocol };
		struct nat_val *orig = bpf_map_lookup_elem(&eim_out_map, &okey);
		if (!orig)
			return TCX_NEXT;
		__u32 old_s = inner->saddr;
		bpf_skb_store_bytes(skb, l4_off + sizeof(*ic) + offsetof(struct iphdr, saddr), &orig->ip, sizeof(orig->ip), 0);
		bpf_skb_store_bytes(skb, inner_l4, &orig->port, sizeof(orig->port), 0);
		bpf_l3_csum_replace(skb, l4_off + sizeof(*ic) + offsetof(struct iphdr, check), old_s, orig->ip, sizeof(__u32));
		skb->mark |= FWMARK_EIM_NAT;
		return TCX_NEXT;
	}
	if (ip->protocol != IPPROTO_UDP && ip->protocol != IPPROTO_TCP)
		return TCX_NEXT;
	if (data + l4_off + 8 > data_end)
		return TCX_NEXT;
	__u16 dport = *(__u16 *)(data + l4_off + 2);
	struct nat_key_out key = { .ext_ip = ip->daddr, .ext_port = dport, .proto = ip->protocol };
	struct nat_val *orig = bpf_map_lookup_elem(&eim_out_map, &key);
	if (!orig)
		return TCX_NEXT;
	orig->last_seen_ns = bpf_ktime_get_ns();
	__u32 old_ip = ip->daddr;
	__u32 new_ip = orig->ip;
	__u16 new_port = orig->port;
	__u32 csum_off = l4_off + (ip->protocol == IPPROTO_UDP ? offsetof(struct udphdr, check) : offsetof(struct tcphdr, check));
	bpf_l3_csum_replace(skb, sizeof(*eth) + offsetof(struct iphdr, check), old_ip, new_ip, sizeof(__u32));
	bpf_l4_csum_replace(skb, csum_off, old_ip, new_ip, BPF_F_PSEUDO_HDR | sizeof(__u32));
	bpf_l4_csum_replace(skb, csum_off, dport, new_port, sizeof(__u16));
	bpf_skb_store_bytes(skb, sizeof(*eth) + offsetof(struct iphdr, daddr), &new_ip, sizeof(new_ip), 0);
	bpf_skb_store_bytes(skb, l4_off + 2, &new_port, sizeof(new_port), 0);
	skb->mark |= FWMARK_EIM_NAT;
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
