// go:build ignore

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed int __s32;
typedef signed long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
typedef __u32 __wsum;

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>

struct packet_event {
  __u32 src_ip;
  __u16 src_port;
  __u8 protocol;
  __u32 length;
};

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 1);
} pkt_count SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, __u64); // timestamp in ns
  __uint(max_entries, 1024);
} rate_limit_map SEC(".maps");

// Simple rate limit: 10 packets per second per IP
#define RATE_LIMIT_NS 100000000 // 100ms per packet (approx 10 pps)

SEC("xdp")
int count_packets(struct xdp_md *ctx) {
  void *data_end = (void *)(long)ctx->data_end;
  void *data = (void *)(long)ctx->data;

  // 1. Parse Ethernet Header
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end) {
    return XDP_PASS;
  }

  // Only handle IPv4
  if (eth->h_proto != bpf_htons(ETH_P_IP)) {
    return XDP_PASS;
  }

  // 2. Parse IP Header
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) {
    return XDP_PASS;
  }

  // 3. Parse Transport Header
  __u32 src_ip = ip->saddr;
  __u16 src_port = 0;
  __u8 protocol = ip->protocol;

  if (protocol == IPPROTO_TCP) {
    struct tcphdr *tcp = (void *)(ip + 1);
    if ((void *)(tcp + 1) > data_end) {
      return XDP_PASS;
    }
    src_port = bpf_ntohs(tcp->source);
  } else if (protocol == IPPROTO_UDP) {
    struct udphdr *udp = (void *)(ip + 1);
    if ((void *)(udp + 1) > data_end) {
      return XDP_PASS;
    }
    src_port = bpf_ntohs(udp->source);
  }

  // Rate Limiting Logic
  __u64 now = bpf_ktime_get_ns();
  __u64 *last_time = bpf_map_lookup_elem(&rate_limit_map, &src_ip);

  if (last_time) {
    __u64 delta = now - *last_time;
    if (delta < RATE_LIMIT_NS) {
      // Exceeded rate limit (too fast)
      return XDP_DROP;
    }
    // Update timestamp
    *last_time = now;
  } else {
    // First packet from this IP, add to map
    bpf_map_update_elem(&rate_limit_map, &src_ip, &now, BPF_ANY);
  }

  // Count packet
  __u32 key = 0;
  __u64 *count = bpf_map_lookup_elem(&pkt_count, &key);
  if (count) {
    __sync_fetch_and_add(count, 1);
  }

  // Submit to RingBuffer
  struct packet_event *e;
  e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
  if (e) {
    e->src_ip = src_ip;
    e->src_port = src_port;
    e->protocol = protocol;
    e->length = (__u32)(data_end - data);
    bpf_ringbuf_submit(e, 0);
  }

  return XDP_PASS;
}

char __license[] SEC("license") = "Dual MIT/GPL";
