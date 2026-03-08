// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// eBPF program crate for ARP tracer.
// The actual eBPF code is in main.c and is compiled using aya-build.
//
// This file provides a stub for Rust-based eBPF programs.
// For ARP tracing, we use the C implementation in main.c.

#![no_std]

// Re-export common types
pub use ebpf_arp_tracer_common::ArpEvent;
pub use ebpf_arp_tracer_common::{
    EVENT_TYPE_ARP_RX,
    EVENT_TYPE_ARP_TX,
    EVENT_TYPE_NEIGH_UPDATE,
    EVENT_TYPE_GRATUITOUS_ARP,
    ARP_OP_REQUEST,
    ARP_OP_REPLY,
    NUD_REACHABLE,
    NUD_STALE,
    NUD_FAILED,
    NUD_PERMANENT,
};
