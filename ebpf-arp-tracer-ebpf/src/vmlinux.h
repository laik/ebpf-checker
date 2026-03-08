/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * vmlinux.h - Kernel type definitions for CO-RE eBPF programs
 *
 * In production, generate this using:
 *   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
 */

#ifndef __VMLINUX_H__
#define __VMLINUX_H__

/* Network constants */
#define ETH_ALEN 6
#define ETH_HLEN 14
#define ETH_ZLEN 60
#define ETH_MAX 1500
#define ETH_P_IP 0x0800
#define ETH_P_ARP 0x0806
#define ETH_P_802_3 1
#define ETH_P_802_1Q 0x8100

/* ARP header structure */
struct arphdr {
    __u16 ar_hrd;
    __u16 ar_pro;
    __u8 ar_hln;
    __u8 ar_pln;
    __u16 ar_op;
};

/* ARP operations */
#define ARP_OP_REQUEST 1
#define ARP_OP_REPLY 2

/* Neighbor states */
#define NUD_NONE 0x00
#define NUD_INCOMPLETE 0x01
#define NUD_REACHABLE 0x02
#define NUD_STALE 0x04
#define NUD_DELAY 0x08
#define NUD_PROBE 0x10
#define NUD_FAILED 0x20
#define NUD_NOARP 0x40
#define NUD_PERMANENT 0x80

/* in_addr structure */
struct in_addr {
    __u32 s_addr;
};

/* in6_addr structure (IPv6) */
struct in6_addr {
    union {
        __u8 u6_addr8[16];
        __u16 u6_addr16[8];
        __u32 u6_addr32[4];
    } in6_u;
};

/* sk_buff structure - simplified CO-RE version */
struct sk_buff {
    union {
        struct {
            __u32 next;
            __u32 prev;
        };
        __u32 list_first_element;
    };
    struct net_device *dev;
    unsigned char *head, *data;
    __u32 len, network_header, mac_header;
    __u16 pkt_type;
    __u16 protocol;
    void *cb[5];
};

/* Net device structure - simplified CO-RE version */
struct net_device {
    char name[16];
    __u16 reg_state;
    __u8 if_port;
    __u8 __link_watch_state;
    __u16 gso_max_segs;
    __u32 gso_max_size;
    __u32 ifindex;
};

/* Neighbour structure - simplified CO-RE version */
struct neighbour {
    struct neighbour *next;
    struct neighbour *prev;
    struct net_device *dev;
    struct rb_node *rb_node;
    unsigned long stamp;
    unsigned long updated;
    unsigned int refcnt;
    struct {
        unsigned char state;
        unsigned char flags;
        unsigned char ndisc_deleted;
        unsigned char primary_hop;
    };
    struct in6_addr addr;
    __u32 dst;
    unsigned char ha[8];
    __u32 nud_state;
};

/* rb_node for neighbour RB tree */
struct rb_node {
    struct rb_node *rb_left;
    struct rb_node *rb_right;
    struct rb_node *rb_parent;
};

#endif /* __VMLINUX_H__ */

/* Network constants */
#define ETH_ALEN 6
#define ETH_HLEN 14
#define ETH_ZLEN 60
#define ETH_MAX 1500
#define ETH_P_IP 0x0800
#define ETH_P_ARP 0x0806
#define ETH_P_802_3 1
#define ETH_P_802_1Q 0x8100
#define ETH_P_TSN 0x22F3

/* ARP header structure */
struct arphdr {
    u16 ar_hrd;
    u16 ar_pro;
    u8 ar_hln;
    u8 ar_pln;
    u16 ar_op;
};

/* ARP header values */
#define ARPHRD_NETROM 0
#define ARPHRD_ETHER 1
#define ARPHRD_EETHER 2
#define ARPHRD_ARCNET 3
#define ARPHRD_SLIP 256
#define ARPHRD_CSLIP 257
#define ARPHRD_SLIP6 258
#define ARPHRD_FDDI 264

/* ARP operations */
#define ARP_OP_REQUEST 1
#define ARP_OP_REPLY 2

/* Neighbor states */
#define NUD_NONE 0x00
#define NUD_INCOMPLETE 0x01
#define NUD_REACHABLE 0x02
#define NUD_STALE 0x04
#define NUD_DELAY 0x08
#define NUD_PROBE 0x10
#define NUD_FAILED 0x20
#define NUD_NOARP 0x40
#define NUD_PERMANENT 0x80

/* in_addr structure */
struct in_addr {
    __u32 s_addr;
};

/* in6_addr structure (IPv6) */
struct in6_addr {
    union {
        __u8 u6_addr8[16];
        __u16 u6_addr16[8];
        __u32 u6_addr32[4];
    } in6_u;
};

/* Netlink message types */
#define NLM_F_REQUEST 1
#define NLM_F_MULTI 2
#define NLM_F_ACK 4
#define NLM_F_ECHO 8
#define NLM_F_DUMP_INTR 16
#define NLM_F_DUMP_FILTERED 32

/* Netlink header */
struct nlmsghdr {
    __u32 nlmsg_len;
    __u16 nlmsg_type;
    __u16 nlmsg_flags;
    __u32 nlmsg_seq;
    __u32 nlmsg_pid;
};

/* Netlink attribute */
struct nlattr {
    __u16 nla_len;
    __u16 nla_type;
};

/* Netlink socket structures */
struct sockaddr_nl {
    __kernel_sa_family_t family;
    __u16 pad;
    __u32 pid;
    __u32 groups;
};

/* sk_buff structure - simplified CO-RE version */
struct sk_buff {
    union {
        struct {
            __u32 next;
            __u32 prev;
        };
        __u32 list_first_element;
    };
    struct net_device *dev;
    u8 *head, *data;
    u32 len, network_header, mac_header;
    __u16 pkt_type;
    __u16 protocol;
    void *cb[5];
    /* ... more fields */
};

/* Net device structure - simplified CO-RE version */
struct net_device {
    char name[16];
    __u16 reg_state;
    __u8 if_port;
    __u8 __link_watch_state;
    __u16 gso_max_segs;
    __u32 gso_max_size;
    __u32 ifindex;
    /* ... more fields */
};

/* Neighbour structure - simplified CO-RE version */
struct neighbour {
    struct neighbour *next;
    struct neighbour *prev;
    struct net_device *dev;
    struct rb_node rb_node;
    unsigned long stamp;
    unsigned long updated;
    unsigned int refcnt;
    struct {
        unsigned char state;
        unsigned char flags;
        unsigned char ndisc_deleted;
        unsigned char primary_hop;
    };
    struct nlmsghdr nlh;
    struct in6_addr addr;
    __u32 dst;
    /* ... more fields */
};

/* Neighbour parameters */
struct ndenter {
    struct list_head list;
    struct net_device *dev;
    __u32 ifindex;
    __u32 dest;
    /* ... more fields */
};

/* Routing message types */
#define RTM_NEWLINK 16
#define RTM_DELLINK 17
#define RTM_GETLINK 18
#define RTM_SETLINK 19

/* Link message structure */
struct rtattr {
    unsigned short rta_len;
    unsigned short rta_type;
};

struct ifinfomsg {
    unsigned char family;
    unsigned char type;
    short flags;
    int ifindex;
    unsigned int change;
};

/* BPF map types */
#define BPF_MAP_TYPE_UNSPEC 0
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PROG_ARRAY 3
#define BPF_MAP_TYPE_PERF_EVENT_ARRAY 4
#define BPF_MAP_TYPE_HASH_OF_MAPS 19

/* BPF program types */
#define BPF_PROG_TYPE_UNSPEC 0
#define BPF_PROG_TYPE_SOCKET_FILTER 1
#define BPF_PROG_TYPE_KPROBE 2
#define BPF_PROG_TYPE_SCHED_CLS 3
#define BPF_PROG_TYPE_SCHED_ACT 4
#define BPF_PROG_TYPE_TRACEPOINT 5
#define BPF_PROG_TYPE_XDP 6
#define BPF_PROG_TYPE_PERF_EVENT 7

/* BPF attach types */
#define BPF_CGROUP_INET_INGRESS 0
#define BPF_CGROUP_INET_EGRESS 1

/* BPF flags */
#define BPF_F_CURRENT_CPU 0
#define BPF_F_INDEX_MASK 0xffffffffUL
#define BPF_F_CTXLEN_MASK (0xffffUL << 32)

/* BPF helpers */
#define BPF_FUNC_map_lookup_elem 1
#define BPF_FUNC_map_update_elem 2
#define BPF_FUNC_map_delete_elem 3
#define BPF_FUNC_probe_read 7
#define BPF_FUNC_ktime_get_ns 10
#define BPF_FUNC_trace_printk 11
#define BPF_FUNC_get_prandom_u32 20
#define BPF_FUNC_get_smp_processor_id 21
#define BPF_FUNC_skb_store_bytes 36
#define BPF_FUNC_skb_load_bytes 37
#define BPF_FUNC_perf_event_output 9
#define BPF_FUNC_perf_event_read_value 58

/* BPF context types */
struct bpf_context {
    __u32 size;
    __u64 data;
    __u64 data_end;
};

/* Section macro */
#define SEC(name) __attribute__((section(name), used))

/* BPF helper function declarations */
static __always_inline void *bpf_map_lookup_elem(void *map, const void *key)
{
    void *val;
    asm volatile("call %[bpf_map_lookup_elem]"
        : "=r"(val)
        : "0"(map), "1"(key)
        : "memory");
    return val;
}

static __always_inline int bpf_map_update_elem(void *map, const void *key, const void *value, __u64 flags)
{
    asm volatile("call %[bpf_map_update_elem]"
        :
        : "r"(map), "r"(key), "r"(value), "r"(flags)
        : "memory");
    return 0;
}

static __always_inline int bpf_map_delete_elem(void *map, const void *key)
{
    asm volatile("call %[bpf_map_delete_elem]"
        :
        : "r"(map), "r"(key)
        : "memory");
    return 0;
}

static __always_inline __u64 bpf_ktime_get_ns(void)
{
    asm volatile("call %[bpf_ktime_get_ns]"
        :
        :
        : "r0", "memory");
    return 0;
}

static __always_inline int bpf_trace_printk(const char *fmt, int fmt_size, ...)
{
    asm volatile("call %[bpf_trace_printk]"
        :
        : "r"(fmt), "r"(fmt_size)
        : "r0", "memory");
    return 0;
}

static __always_inline int bpf_perf_event_output(void *ctx, void *map, __u64 flags, void *data, __u64 data_size)
{
    asm volatile("call %[bpf_perf_event_output]"
        :
        : "r"(ctx), "r"(map), "r"(flags), "r"(data), "r"(data_size)
        : "r0", "memory");
    return 0;
}

static __always_inline void *bpf_probe_read(void *dst, int size, const void *src)
{
    asm volatile("call %[bpf_probe_read]"
        : "=r"(dst)
        : "r"(dst), "r"(size), "r"(src)
        : "memory");
    return dst;
}

static __always_inline int bpf_get_prandom_u32(void)
{
    asm volatile("call %[bpf_get_prandom_u32]"
        : "=r"(0)
        :
        : "memory");
    return 0;
}

static __always_inline __u32 bpf_get_smp_processor_id(void)
{
    asm volatile("call %[bpf_get_smp_processor_id]"
        : "=r"(0)
        :
        : "memory");
    return 0;
}

static __always_inline int bpf_skb_store_bytes(void *skb, __u32 offset, const void *from, __u32 len, __u64 flags)
{
    asm volatile("call %[bpf_skb_store_bytes]"
        :
        : "r"(skb), "r"(offset), "r"(from), "r"(len), "r"(flags)
        : "r0", "memory");
    return 0;
}

static __always_inline int bpf_skb_load_bytes(const void *skb, __u32 offset, void *to, __u32 len)
{
    asm volatile("call %[bpf_skb_load_bytes]"
        :
        : "r"(skb), "r"(offset), "r"(to), "r"(len)
        : "r0", "memory");
    return 0;
}

/* Endianness helpers */
static __always_inline __u16 bpf_htons(__u16 val) { return val; }
static __always_inline __u32 bpf_htonl(__u32 val) { return val; }
static __always_inline __u16 bpf_ntohs(__u16 val) { return val; }
static __always_inline __u32 bpf_ntohl(__u32 val) { return val; }

#endif /* __VMLINUX_H__ */
