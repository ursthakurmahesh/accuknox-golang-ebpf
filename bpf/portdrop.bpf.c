// SPDX-License-Identifier: GPL-2.0
//
// Problem 1: drop TCP packets aimed at one port.
//
// Attached as a tc classifier on the egress (or ingress) hook of an interface.
// The port lives in a map, not in the program, so the userspace loader can change
// it without recompiling and without reloading the program.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// One entry, key 0. Written by the loader before the program is attached.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u16);
} target_port SEC(".maps");

// Per-CPU so the counter never contends between CPUs; the loader sums the values.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} drop_count SEC(".maps");

SEC("classifier")
int portdrop(struct __sk_buff *skb)
{
	__u32 zero = 0;
	__u16 *port = bpf_map_lookup_elem(&target_port, &zero);
	if (!port)
		return TC_ACT_OK;

	// Bound every read: the verifier refuses a packet access it cannot prove
	// is inside the frame, and so would a kernel without the check.
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;

	// The demo only handles plain IPv4; anything else (IPv6, ARP, VLAN-tagged)
	// passes untouched rather than being guessed at.
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return TC_ACT_OK;

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return TC_ACT_OK;
	if (ip->protocol != IPPROTO_TCP)
		return TC_ACT_OK;

	// The IP header can carry options, so the TCP header does not always start
	// 20 bytes after the IP header.
	__u32 ihl = ip->ihl * 4;
	if (ihl < sizeof(*ip))
		return TC_ACT_OK;

	struct tcphdr *tcp = (void *)ip + ihl;
	if ((void *)(tcp + 1) > data_end)
		return TC_ACT_OK;

	if (bpf_ntohs(tcp->dest) != *port)
		return TC_ACT_OK;

	__u64 *counter = bpf_map_lookup_elem(&drop_count, &zero);
	if (counter)
		__sync_fetch_and_add(counter, 1);

	return TC_ACT_SHOT; // drop the packet, nothing further sees it
}

char _license[] SEC("license") = "GPL";
