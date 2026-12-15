// SPDX-License-Identifier: GPL-2.0
//
// Problem 2: for one process name, allow TCP only to a given port and drop the
// process's traffic to every other port.
//
// A tc classifier cannot answer "which process sent this?" — it runs against the
// packet, not against a task. A cgroup/skb program runs on the sendmsg path, in
// the context of the task that is sending, so bpf_get_current_comm() identifies
// the process. That is why this one attaches to a cgroup instead of an interface.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// The process to police, as it appears in /proc/<pid>/comm (15 chars, NUL padded).
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, char[16]);
} target_comm SEC(".maps");

// The single TCP port that process is still allowed to reach.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u16);
} allowed_port SEC(".maps");

// Diagnostic only: per destination port, how many packets this process sent and
// how many of them were dropped, so the demo can show which flow is policed.
struct port_stat {
	__u64 seen;
	__u64 dropped;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, __u16);
	__type(value, struct port_stat);
} port_stats SEC(".maps");

static __always_inline void note_port(__u16 dport, int dropped)
{
	struct port_stat *st = bpf_map_lookup_elem(&port_stats, &dport);
	if (!st) {
		struct port_stat fresh = {};
		bpf_map_update_elem(&port_stats, &dport, &fresh, BPF_NOEXIST);
		st = bpf_map_lookup_elem(&port_stats, &dport);
	}
	if (!st)
		return;
	__sync_fetch_and_add(&st->seen, 1);
	if (dropped)
		__sync_fetch_and_add(&st->dropped, 1);
}

// 1 = let the process still resolve names on UDP/53, 0 = block that too.
// Defaulting this on keeps the demo from breaking DNS for the test process.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} allow_dns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} drop_count SEC(".maps");

static __always_inline void count_drop(void)
{
	__u32 zero = 0;
	__u64 *counter = bpf_map_lookup_elem(&drop_count, &zero);
	if (counter)
		__sync_fetch_and_add(counter, 1);
}

SEC("cgroup_skb/egress")
int processfilter(struct __sk_buff *skb)
{
	__u32 zero = 0;

	char *wanted = bpf_map_lookup_elem(&target_comm, &zero);
	if (!wanted || wanted[0] == 0)
		return 1; // nothing configured: police nobody

	char comm[16] = {};
	if (bpf_get_current_comm(&comm, sizeof(comm)) != 0)
		return 1;

	// Compare the configured name with this task's name, byte by byte, bounded
	// so the verifier can unroll it.
#pragma unroll
	for (int i = 0; i < 15; i++) {
		if (wanted[i] != comm[i])
			return 1; // a different process: leave its traffic alone
		if (wanted[i] == 0)
			break;    // both strings ended together: it is our process
	}

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	// A cgroup/skb program is handed the packet from the IP header onwards:
	// there is no Ethernet header on this hook. Parsing one here read the IP
	// header's own first bytes as an ethertype, so nothing ever matched and
	// every packet was allowed through.
	struct iphdr *ip = data;
	if ((void *)(ip + 1) > data_end)
		return 1;
	if (ip->version != 4)
		return 1;

	__u32 ihl = ip->ihl * 4;
	if (ihl < sizeof(*ip))
		return 1;

	if (ip->protocol == IPPROTO_TCP) {
		struct tcphdr *tcp = (void *)ip + ihl;
		if ((void *)(tcp + 1) > data_end)
			return 1;

		__u16 dport = bpf_ntohs(tcp->dest);
		__u16 *port = bpf_map_lookup_elem(&allowed_port, &zero);
		if (port && dport == *port) {
			note_port(dport, 0);
			return 1; // the one allowed port
		}

		note_port(dport, 1);
		count_drop();
		return 0; // everything else this process sends is dropped
	}

	if (ip->protocol == IPPROTO_UDP) {
		struct udphdr *udp = (void *)ip + ihl;
		if ((void *)(udp + 1) > data_end)
			return 1;

		__u32 *dns = bpf_map_lookup_elem(&allow_dns, &zero);
		if (dns && *dns && bpf_ntohs(udp->dest) == 53)
			return 1;

		count_drop();
		return 0;
	}

	// ICMP and anything else from that process: drop too. Comment this out if
	// you want the demo process to keep pinging.
	count_drop();
	return 0;
}

char _license[] SEC("license") = "GPL";
