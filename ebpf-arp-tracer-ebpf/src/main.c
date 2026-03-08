// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// eBPF program for tracing ARP packets and neighbor table updates.
// This program attaches to kprobes to capture ARP activity.

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "vmlinux.h"

// Event types
#define EVENT_TYPE_ARP_RX           1
#define EVENT_TYPE_ARP_TX           2
#define EVENT_TYPE_NEIGH_UPDATE     3
#define EVENT_TYPE_GRATUITOUS_ARP   4

// ARP operation codes
#define ARP_OP_REQUEST              1
#define ARP_OP_REPLY                2

// Neighbor states
#define NUD_NONE                    0x00
#define NUD_INCOMPLETE              0x01
#define NUD_REACHABLE               0x02
#define NUD_STALE                   0x04
#define NUD_DELAY                   0x08
#define NUD_PROBE                   0x10
#define NUD_FAILED                  0x20
#define NUD_NOARP                   0x40
#define NUD_PERMANENT               0x80

// Event structure - must match userspace ArpEvent
struct arp_event {
    __u64 ts;
    __u8 event_type;
    __u8 _pad1;
    __u16 _pad2;
    __u32 ifindex;
    __u32 sender_ip;
    __u32 target_ip;
    __u8 sender_mac[6];
    __u8 target_mac[6];
    __u16 arp_op;
    __u16 flags;
};

// Perf event map for sending events to userspace
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} arp_events SEC(".maps");

// Helper to copy MAC address
static __always_inline void copy_mac(__u8 *dst, const __u8 *src)
{
    #pragma unroll
    for (int i = 0; i < 6; i++)
        dst[i] = src[i];
}

// Helper to submit an event
static __always_inline int submit_event(struct pt_regs *ctx, struct arp_event *e,
    __u8 type, __u32 ifidx, __u32 sip, __u32 tip, const __u8 *smac, const __u8 *tmac,
    __u16 op, __u16 fl)
{
    e->ts = bpf_ktime_get_ns();
    e->event_type = type;
    e->ifindex = ifidx;
    e->sender_ip = sip;
    e->target_ip = tip;
    if (smac) copy_mac(e->sender_mac, smac);
    if (tmac) copy_mac(e->target_mac, tmac);
    e->arp_op = op;
    e->flags = fl;
    return bpf_perf_event_output(ctx, &arp_events, BPF_F_CURRENT_CPU, e, sizeof(*e));
}

// Trace incoming ARP packets
SEC("kprobe/arp_rcv")
int BPF_KPROBE(kprobe_arp_rcv, struct sk_buff *skb)
{
    struct arphdr *arphdr;
    __u16 arp_hrd, arp_pro, arp_op;
    __u32 sender_ip, target_ip;
    const __u8 *sender_mac, *target_mac;
    struct arp_event event = {};
    struct net_device *dev;
    __u32 ifindex;

    dev = bpf_core_read(skb, offsetof(struct sk_buff, dev));
    if (!dev)
        return 0;

    ifindex = bpf_core_read(dev, offsetof(struct net_device, ifindex));
    if (ifindex == 0)
        return 0;

    if (skb->len < sizeof(*arphdr))
        return 0;

    arphdr = (struct arphdr *)(skb->data);
    if (!arphdr || (void *)(arphdr + 1) > (void *)skb->data_end)
        return 0;

    bpf_core_read(&arp_hrd, sizeof(arp_hrd), &arphdr->ar_hrd);
    bpf_core_read(&arp_pro, sizeof(arp_pro), &arphdr->ar_pro);
    bpf_core_read(&arp_op, sizeof(arp_op), &arphdr->ar_op);

    arp_hrd = bpf_ntohs(arp_hrd);
    arp_pro = bpf_ntohs(arp_pro);
    arp_op = bpf_ntohs(arp_op);

    if ((arp_hrd != ETH_P_802_3 && arp_hrd != ETH_P_IP) || arp_pro != ETH_P_IP)
        return 0;

    __u32 off = sizeof(*arphdr);
    bpf_core_read(&sender_ip, sizeof(sender_ip), (void *)((char *)arphdr + off));
    off += sizeof(sender_ip) + 6;
    bpf_core_read(&target_ip, sizeof(target_ip), (void *)((char *)arphdr + off));

    sender_mac = (const __u8 *)((char *)arphdr + sizeof(sender_ip));
    target_mac = (const __u8 *)((char *)arphdr + sizeof(target_ip));

    if ((void *)target_mac + 6 > (void *)skb->data_end)
        return 0;

    __u8 etype = EVENT_TYPE_ARP_RX;
    __u16 flags = 0;

    // Detect gratuitous ARP
    if (sender_ip == target_ip && arp_op == ARP_OP_REPLY) {
        etype = GRATUITOUS_ARP;
        flags = 1;
    }

    submit_event(ctx, &event, etype, ifindex, sender_ip, target_ip, sender_mac, target_mac, arp_op, flags);
    return 0;
}

// Trace outgoing ARP packets
SEC("kprobe/arp_xmit")
int BPF_KPROBE(kprobe_arp_xmit, struct sk_buff *skb)
{
    struct arphdr *arphdr;
    __u16 arp_hrd, arp_pro, arp_op;
    __u32 sender_ip, target_ip;
    const __u8 *sender_mac, *target_mac;
    struct arp_event event = {};
    struct net_device *dev;
    __u32 ifindex;

    dev = bpf_core_read(skb, offsetof(struct sk_buff, dev));
    if (!dev)
        return 0;

    ifindex = bpf_core_read(dev, offsetof(struct net_device, ifindex));
    if (ifindex == 0)
        return 0;

    if (skb->len < sizeof(*arphdr))
        return 0;

    arphdr = (struct arphdr *)(skb->data);
    if (!arphdr || (void *)(arphdr + 1) > (void *)skb->data_end)
        return 0;

    bpf_core_read(&arp_hrd, sizeof(arp_hrd), &arphdr->ar_hrd);
    bpf_core_read(&arp_pro, sizeof(arp_pro), &arphdr->ar_pro);
    bpf_core_read(&arp_op, sizeof(arp_op), &arphdr->ar_op);

    arp_hrd = bpf_ntohs(arp_hrd);
    arp_pro = bpf_ntohs(arp_pro);
    arp_op = bpf_ntohs(arp_op);

    if ((arp_hrd != ETH_P_802_3 && arp_hrd != ETH_P_IP) || arp_pro != ETH_P_IP)
        return 0;

    __u32 off = sizeof(*arphdr);
    bpf_core_read(&sender_ip, sizeof(sender_ip), (void *)((char *)arphdr + off));
    off += sizeof(sender_ip) + 6;
    bpf_core_read(&target_ip, sizeof(target_ip), (void *)((char *)arphdr + off));

    sender_mac = (const __u8 *)((char *)arphdr + sizeof(sender_ip));
    target_mac = (const __u8 *)((char *)arphdr + sizeof(target_ip));

    if ((void *)target_mac + 6 > (void *)skb->data_end)
        return 0;

    __u8 etype = EVENT_TYPE_ARP_TX;
    __u16 flags = 0;

    if (sender_ip == target_ip && arp_op == ARP_OP_REPLY) {
        etype = GRATUITOUS_ARP;
        flags = 1;
    }

    submit_event(ctx, &event, etype, ifindex, sender_ip, target_ip, sender_mac, target_mac, arp_op, flags);
    return 0;
}

// Trace neighbor table updates
SEC("kprobe/neigh_update")
int BPF_KPROBE(kprobe_neigh_update, struct neighbour *neigh)
{
    struct net_device *dev;
    __u32 ifindex = 0, ip = 0, state;
    __u8 mac[6] = {0};
    struct arp_event event = {};

    dev = bpf_core_read(neigh, offsetof(struct neighbour, dev));
    if (!dev)
        return 0;

    ifindex = bpf_core_read(dev, offsetof(struct net_device, ifindex));
    if (ifindex == 0)
        return 0;

    // Get IP from neighbour key
    struct in_addr *ip_ptr = bpf_core_read_ptr(neigh, offsetof(struct neighbour, key.data));
    if (ip_ptr)
        ip = bpf_core_read(ip_ptr, offsetof(struct in_addr, s_addr));

    // Get MAC
    __u8 *ha = bpf_core_read_ptr(neigh, offsetof(struct neighbour, ha));
    if (ha)
        copy_mac(mac, ha);

    state = bpf_core_read(neigh, offsetof(struct neighbour, nud_state));

    event.ts = bpf_ktime_get_ns();
    event.event_type = EVENT_TYPE_NEIGH_UPDATE;
    event.ifindex = ifindex;
    event.sender_ip = ip;
    event.arp_op = (__u16)state;
    copy_mac(event.sender_mac, mac);

    bpf_perf_event_output(ctx, &arp_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT AND Apache-2.0";
