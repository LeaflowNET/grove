// Grove VPC-CNI eBPF NetworkPolicy dataplane (IPv4 + IPv6, TC clsact on host-side pod veth).
//
// Inspiration: AWS VPC CNI aws-network-policy-agent (per-pod eBPF maps, stateful conntrack map,
// LPM trie allow lists) and TKE eNP. Self-contained: no vmlinux.h/CO-RE; parses fixed Ethernet,
// IPv4/IPv6 and TCP/UDP/SCTP headers via bpf_skb_load_bytes.
//
// Attached hooks:
//   - grove_handle_pod_ingress: host veth egress  (packets leaving host toward the pod)
//   - grove_handle_pod_egress:  host veth ingress (packets entering host from the pod)
//
// Per-pod collection maps are loaded per Pod (v4/v6 policy LPM tries + state maps) and share the
// node-wide grove_conntrack_map and grove_stats_map via MapReplacements.

#include <linux/bpf.h>
#include <linux/types.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define GROVE_ALWAYS_INLINE inline __attribute__((always_inline))

#define MAX_RULES 32
#define RULE_PROTOCOL_ANY 254
#define RULE_ANY_PORT 0

#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define ETH_P_ARP 0x0806
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_SCTP 132
#define ADDR_FAMILY_V4 4
#define ADDR_FAMILY_V6 6
/* nftables output hook marks locally generated host->pod packets (kubelet probes, port-forward). */
#define NODE_LOCAL_MARK 0x400000

/* Minimal BPF helper declarations. */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static long (*bpf_skb_load_bytes)(const void *skb, __u32 offset, void *to, __u32 len) = (void *)26;
static long (*bpf_skb_pull_data)(void *skb, __u32 len) = (void *)39;

struct ethhdr_min {
	__u8 dst[6];
	__u8 src[6];
	__be16 h_proto;
};

struct iphdr_min {
	__u8 ihl_version;
	__u8 tos;
	__be16 tot_len;
	__be16 id;
	__be16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__be16 check;
	__u32 saddr;
	__u32 daddr;
};

struct ipv6hdr_min {
	__u8 ver_tc_fl[4];
	__be16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u8 saddr[16];
	__u8 daddr[16];
};

struct lpm_key_v4 {
	__u32 prefixlen;
	__u8 addr[4];
};

struct lpm_key_v6 {
	__u32 prefixlen;
	__u8 addr[16];
};

struct port_rule {
	__u32 protocol; /* 6 TCP, 17 UDP, 132 SCTP, 254 any; 0 terminates the list */
	__u32 start_port; /* 0 = any port */
	__u32 end_port; /* 0 = single port at start_port; else inclusive range end */
};

struct rule_set {
	struct port_rule rules[MAX_RULES];
};

struct pod_state {
	__u32 state; /* 0 = default allow (no policy selects pod), 1 = isolated (enforce allow list) */
	__u32 generation; /* bumped by userspace on policy change; invalidates conntrack entries */
};

struct conntrack_key {
	__u8 src_addr[16];
	__u8 dst_addr[16];
	__u16 src_port;
	__u16 dst_port;
	__u8 protocol;
	__u8 family; /* 4 or 6 */
	__u8 pad[2];
	__u32 ifindex;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key_v4);
	__type(value, struct rule_set);
} grove_ingress_policy_map_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key_v6);
	__type(value, struct rule_set);
} grove_ingress_policy_map_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key_v4);
	__type(value, struct rule_set);
} grove_egress_policy_map_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_key_v6);
	__type(value, struct rule_set);
} grove_egress_policy_map_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pod_state);
} grove_ingress_state_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pod_state);
} grove_egress_state_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, struct conntrack_key);
	__type(value, __u32);
} grove_conntrack_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} grove_stats_map SEC(".maps");

static GROVE_ALWAYS_INLINE __u16 swap16(__u16 v)
{
	return (__u16)((v >> 8) | (v << 8));
}

static GROVE_ALWAYS_INLINE void bump_stat(__u32 index)
{
	__u64 *counter = bpf_map_lookup_elem(&grove_stats_map, &index);
	if (counter)
		*counter += 1;
}

#define DEFINE_POLICY_PROGRAM(FN_NAME, IS_EGRESS, ALLOW_NODE_MARK, POLICY_MAP_V4, POLICY_MAP_V6, STATE_MAP, STAT_ALLOW, STAT_DENY) \
	SEC("tc")                                                                                                     \
	int FN_NAME(struct __sk_buff *skb)                                                                            \
	{                                                                                                             \
		__u32 state_key = 0;                                                                                  \
		struct pod_state *st = bpf_map_lookup_elem(&STATE_MAP, &state_key);                                   \
		if (!st)                                                                                              \
			return TC_ACT_SHOT;                                                                           \
		if (ALLOW_NODE_MARK && (skb->mark & NODE_LOCAL_MARK) == NODE_LOCAL_MARK) {                            \
			bump_stat(STAT_ALLOW);                                                                        \
			return TC_ACT_OK;                                                                             \
		}                                                                                                     \
		if (st->state == 0) {                                                                                 \
			bump_stat(STAT_ALLOW);                                                                        \
			return TC_ACT_OK;                                                                             \
		}                                                                                                     \
		__u32 generation = st->generation;                                                                    \
		void *data = (void *)(long)skb->data;                                                                 \
		void *data_end = (void *)(long)skb->data_end;                                                         \
		__u32 need = sizeof(struct ethhdr_min) + sizeof(struct iphdr_min);                                    \
		if (data + need > data_end) {                                                                         \
			if (bpf_skb_pull_data(skb, need) < 0)                                                         \
				return TC_ACT_SHOT;                                                                   \
			data = (void *)(long)skb->data;                                                               \
			data_end = (void *)(long)skb->data_end;                                                       \
		}                                                                                                     \
		struct ethhdr_min *eth = data;                                                                        \
		if ((void *)(eth + 1) > data_end)                                                                     \
			return TC_ACT_SHOT;                                                                           \
		__u8 family = 0;                                                                                      \
		__u32 protocol = 0;                                                                                   \
		__u32 sport = 0;                                                                                      \
		__u32 dport = 0;                                                                                      \
		int is_tcp_syn = 0;                                                                                   \
		__u8 saddr[16] = {};                                                                                  \
		__u8 daddr[16] = {};                                                                                  \
		__u8 icmpv6_type = 0;                                                                                 \
		if (__builtin_bswap16(eth->h_proto) == ETH_P_IP) {                                                    \
			family = ADDR_FAMILY_V4;                                                                      \
			struct iphdr_min *ip = (void *)(eth + 1);                                                     \
			if ((void *)(ip + 1) > data_end)                                                              \
				return TC_ACT_SHOT;                                                                   \
			if ((ip->ihl_version >> 4) != 4)                                                              \
				return TC_ACT_OK;                                                                     \
			__u32 ihl = ip->ihl_version & 0x0f;                                                           \
			if (ihl < 5)                                                                                  \
				return TC_ACT_SHOT;                                                                   \
			protocol = ip->protocol;                                                                      \
			__u32 s4 = ip->saddr;                                                                         \
			__u32 d4 = ip->daddr;                                                                         \
			__builtin_memcpy(saddr, &s4, 4);                                                              \
			__builtin_memcpy(daddr, &d4, 4);                                                              \
			__u16 frag = swap16(ip->frag_off);                                                            \
			if ((frag & 0x1fff) == 0 &&                                                                   \
			    (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP || protocol == IPPROTO_SCTP)) {       \
				__u32 l4_off = sizeof(struct ethhdr_min) + ihl * 4;                                   \
				__be16 ports[2] = { 0, 0 };                                                           \
				if (bpf_skb_load_bytes(skb, l4_off, ports, sizeof(ports)) == 0) {                     \
					sport = swap16(ports[0]);                                                     \
					dport = swap16(ports[1]);                                                     \
				}                                                                                     \
				if (protocol == IPPROTO_TCP) {                                                        \
					__u8 flags = 0;                                                               \
					if (bpf_skb_load_bytes(skb, l4_off + 13, &flags, sizeof(flags)) == 0)         \
						is_tcp_syn = (flags & 0x02) && !(flags & 0x10);                       \
				}                                                                                     \
			}                                                                                             \
		} else if (__builtin_bswap16(eth->h_proto) == ETH_P_IPV6) {                                           \
			family = ADDR_FAMILY_V6;                                                                      \
			__u32 v6_need = sizeof(struct ethhdr_min) + sizeof(struct ipv6hdr_min);                       \
			if (data + v6_need > data_end) {                                                              \
				if (bpf_skb_pull_data(skb, v6_need) < 0)                                              \
					return TC_ACT_SHOT;                                                           \
				data = (void *)(long)skb->data;                                                       \
				data_end = (void *)(long)skb->data_end;                                               \
				eth = data;                                                                           \
				if ((void *)(eth + 1) > data_end)                                                     \
					return TC_ACT_SHOT;                                                           \
			}                                                                                             \
			struct ipv6hdr_min *ip6 = (void *)(eth + 1);                                                  \
			if ((void *)(ip6 + 1) > data_end)                                                             \
				return TC_ACT_SHOT;                                                                   \
			if ((ip6->ver_tc_fl[0] >> 4) != 6)                                                            \
				return TC_ACT_OK;                                                                     \
			protocol = ip6->nexthdr;                                                                      \
			__builtin_memcpy(saddr, ip6->saddr, 16);                                                      \
			__builtin_memcpy(daddr, ip6->daddr, 16);                                                      \
			__u32 v6_l4_off = sizeof(struct ethhdr_min) + sizeof(struct ipv6hdr_min);                     \
			if (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP || protocol == IPPROTO_SCTP) {         \
				__be16 ports[2] = { 0, 0 };                                                           \
				if (bpf_skb_load_bytes(skb, v6_l4_off, ports, sizeof(ports)) == 0) {                  \
					sport = swap16(ports[0]);                                                     \
					dport = swap16(ports[1]);                                                     \
				}                                                                                     \
				if (protocol == IPPROTO_TCP) {                                                        \
					__u8 flags = 0;                                                               \
					if (bpf_skb_load_bytes(skb, v6_l4_off + 13, &flags, sizeof(flags)) == 0)      \
						is_tcp_syn = (flags & 0x02) && !(flags & 0x10);                       \
				}                                                                                     \
			} else if (protocol == 58) { /* ICMPv6 */                                                     \
				(void)bpf_skb_load_bytes(skb, v6_l4_off, &icmpv6_type, sizeof(icmpv6_type));          \
			}                                                                                             \
		} else if (__builtin_bswap16(eth->h_proto) == ETH_P_ARP) {                                            \
			/* ARP is required for neighbor resolution and carries no L3/L4 policy tuple. */             \
			return TC_ACT_OK;                                                                             \
		} else {                                                                                              \
			/* Isolated Pod: drop non-IP/VLAN-tagged frames instead of bypassing policy. */             \
			return TC_ACT_SHOT;                                                                           \
		}                                                                                                     \
		/* Essential IPv6 neighbor discovery / MLD; never allow egress RA/Redirect from a Pod. */            \
		if (family == ADDR_FAMILY_V6 && protocol == 58) {                                                     \
			int essential = icmpv6_type == 130 || icmpv6_type == 131 || icmpv6_type == 132 ||              \
					icmpv6_type == 133 || icmpv6_type == 135 || icmpv6_type == 136 ||              \
					(!IS_EGRESS && icmpv6_type == 134);                                            \
			if (essential) {                                                                              \
				bump_stat(STAT_ALLOW);                                                                \
				return TC_ACT_OK;                                                                     \
			}                                                                                             \
		}                                                                                                     \
		__u8 *peer_addr = IS_EGRESS ? daddr : saddr;                                                          \
		struct conntrack_key fk = {};                                                                         \
		__builtin_memcpy(fk.src_addr, saddr, 16);                                                             \
		__builtin_memcpy(fk.dst_addr, daddr, 16);                                                             \
		fk.src_port = (__u16)sport;                                                                           \
		fk.dst_port = (__u16)dport;                                                                           \
		fk.protocol = (__u8)protocol;                                                                         \
		fk.family = family;                                                                                   \
		fk.ifindex = skb->ifindex;                                                                            \
		__u32 *hit = bpf_map_lookup_elem(&grove_conntrack_map, &fk);                                          \
		if (hit && *hit == generation) {                                                                      \
			bump_stat(STAT_ALLOW);                                                                        \
			return TC_ACT_OK;                                                                             \
		}                                                                                                     \
		if (!is_tcp_syn) {                                                                                    \
			struct conntrack_key rk = {};                                                                 \
			__builtin_memcpy(rk.src_addr, daddr, 16);                                                     \
			__builtin_memcpy(rk.dst_addr, saddr, 16);                                                     \
			rk.src_port = (__u16)dport;                                                                   \
			rk.dst_port = (__u16)sport;                                                                   \
			rk.protocol = (__u8)protocol;                                                                 \
			rk.family = family;                                                                           \
			rk.ifindex = skb->ifindex;                                                                    \
			__u32 *rev = bpf_map_lookup_elem(&grove_conntrack_map, &rk);                                  \
			if (rev && *rev == generation) {                                                              \
				bump_stat(STAT_ALLOW);                                                                \
				return TC_ACT_OK;                                                                     \
			}                                                                                             \
		}                                                                                                     \
		struct rule_set *rs = (void *)0;                                                                           \
		if (family == ADDR_FAMILY_V4) {                                                                       \
			struct lpm_key_v4 key = {};                                                                   \
			key.prefixlen = 32;                                                                           \
			__builtin_memcpy(key.addr, peer_addr, 4);                                                     \
			rs = bpf_map_lookup_elem(&POLICY_MAP_V4, &key);                                               \
		} else {                                                                                              \
			struct lpm_key_v6 key = {};                                                                   \
			key.prefixlen = 128;                                                                          \
			__builtin_memcpy(key.addr, peer_addr, 16);                                                    \
			rs = bpf_map_lookup_elem(&POLICY_MAP_V6, &key);                                               \
		}                                                                                                     \
		if (!rs)                                                                                              \
			goto deny;                                                                                    \
		{                                                                                                     \
			int allowed = 0;                                                                              \
			for (int i = 0; i < MAX_RULES; i++) {                                                         \
				struct port_rule *r = &rs->rules[i];                                                  \
				if (r->protocol == 0)                                                                 \
					break;                                                                        \
				if (r->protocol != RULE_PROTOCOL_ANY && r->protocol != protocol)                      \
					continue;                                                                     \
				if (r->start_port == 0) {                                                             \
					allowed = 1;                                                                  \
					break;                                                                        \
				}                                                                                     \
				if (dport >= r->start_port &&                                                         \
				    (r->end_port == 0 ? dport == r->start_port : dport <= r->end_port)) {             \
					allowed = 1;                                                                  \
					break;                                                                        \
				}                                                                                     \
			}                                                                                             \
			if (!allowed)                                                                                 \
				goto deny;                                                                            \
		}                                                                                                     \
		bpf_map_update_elem(&grove_conntrack_map, &fk, &generation, 0);                                       \
		bump_stat(STAT_ALLOW);                                                                                \
		return TC_ACT_OK;                                                                                     \
	deny:                                                                                                         \
		if (hit)                                                                                              \
			bpf_map_delete_elem(&grove_conntrack_map, &fk);                                               \
		bump_stat(STAT_DENY);                                                                                 \
		return TC_ACT_SHOT;                                                                                   \
	}

DEFINE_POLICY_PROGRAM(grove_handle_pod_ingress, 0, 1, grove_ingress_policy_map_v4, grove_ingress_policy_map_v6, grove_ingress_state_map, 0, 1)
DEFINE_POLICY_PROGRAM(grove_handle_pod_egress, 1, 0, grove_egress_policy_map_v4, grove_egress_policy_map_v6, grove_egress_state_map, 2, 3)

char _license[] SEC("license") = "GPL";
