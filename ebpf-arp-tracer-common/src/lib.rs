//! Common types and utilities for eBPF ARP tracer.
//!
//! This crate provides shared data structures between the eBPF program
//! and userspace, including the ArpEvent struct used for passing
//! ARP-related events from kernel to userspace.

#![cfg_attr(not(feature = "std"), no_std)]

/// ARP event types for different kinds of ARP-related activities.
pub const EVENT_TYPE_ARP_RX: u8 = 1;   ///< Received ARP packet
pub const EVENT_TYPE_ARP_TX: u8 = 2;   ///< Transmitted ARP packet
pub const EVENT_TYPE_NEIGH_UPDATE: u8 = 3; ///< Neighbor table update
pub const EVENT_TYPE_GRATUITOUS_ARP: u8 = 4; ///< Gratuitous ARP detected

/// Neighbor states for tracking ARP cache states.
pub const NUD_NONE: u32 = 0x00;      ///< No state
pub const NUD_INCOMPLETE: u32 = 0x01; ///< Not yet completed
pub const NUD_REACHABLE: u32 = 0x02;  ///< Reachable
pub const NUD_STALE: u32 = 0x04;      ///< Stale
pub const NUD_DELAY: u32 = 0x08;      ///< Delay mode
pub const NUD_PROBE: u32 = 0x10;      ///< Probe mode
pub const NUD_FAILED: u32 = 0x20;     ///< Failed
pub const NUD_NOARP: u32 = 0x40;      ///< No ARP
pub const NUD_PERMANENT: u32 = 0x80;  ///< Permanent entry

/// ARP operation codes as defined in the ARP protocol.
pub const ARP_OP_REQUEST: u16 = 1; ///< ARP request
pub const ARP_OP_REPLY: u16 = 2;   ///< ARP reply

/// Network byte order is used for IP addresses in ARP packets.
/// Convert using u32::from_be() / u32::to_be().

/// Event structure passed from eBPF to userspace via perf ring buffer.
///
/// This struct must have a fixed layout to ensure compatibility
/// between the eBPF program and userspace reader.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ArpEvent {
    /// Timestamp in nanoseconds (ktime_get_ns()).
    pub ts: u64,

    /// Event type (EVENT_TYPE_*).
    pub event_type: u8,

    /// Padding for alignment.
    pub _pad1: u8,
    pub _pad2: u16,

    /// Network interface index where the event occurred.
    pub ifindex: u32,

    /// Sender IP address (for ARP packets) or target IP (for neighbor updates).
    pub sender_ip: u32,

    /// Target IP address.
    pub target_ip: u32,

    /// Sender MAC address.
    pub sender_mac: [u8; 6],

    /// Target MAC address.
    pub target_mac: [u8; 6],

    /// ARP operation code (ARP_OP_*), or neighbor state for NEIGH_UPDATE.
    pub arp_op: u16,

    /// Additional flags or state information.
    pub flags: u16,
}

impl Default for ArpEvent {
    fn default() -> Self {
        Self {
            ts: 0,
            event_type: 0,
            _pad1: 0,
            _pad2: 0,
            ifindex: 0,
            sender_ip: 0,
            target_ip: 0,
            sender_mac: [0; 6],
            target_mac: [0; 6],
            arp_op: 0,
            flags: 0,
        }
    }
}

/// Convert an IP address to a dotted-decimal string.
pub fn ip_to_string(ip: u32) -> String {
    let octets = ip.to_be_bytes();
    format!(
        "{}.{}.{}.{}",
        octets[0], octets[1], octets[2], octets[3]
    )
}

/// Convert a MAC address to a colon-hex string.
pub fn mac_to_string(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Get a human-readable name for an event type.
pub fn event_type_name(event_type: u8) -> &'static str {
    match event_type {
        EVENT_TYPE_ARP_RX => "ARP_RX",
        EVENT_TYPE_ARP_TX => "ARP_TX",
        EVENT_TYPE_NEIGH_UPDATE => "NEIGH_UPDATE",
        EVENT_TYPE_GRATUITOUS_ARP => "GRATUITOUS_ARP",
        _ => "UNKNOWN",
    }
}

/// Get a human-readable name for a neighbor state.
pub fn neigh_state_name(state: u32) -> &'static str {
    match state {
        NUD_INCOMPLETE => "INCOMPLETE",
        NUD_REACHABLE => "REACHABLE",
        NUD_STALE => "STALE",
        NUD_DELAY => "DELAY",
        NUD_PROBE => "PROBE",
        NUD_FAILED => "FAILED",
        NUD_NOARP => "NOARP",
        NUD_PERMANENT => "PERMANENT",
        _ => "NONE",
    }
}

/// Get a human-readable name for an ARP operation.
pub fn arp_op_name(op: u16) -> &'static str {
    match op {
        ARP_OP_REQUEST => "REQUEST",
        ARP_OP_REPLY => "REPLY",
        _ => "UNKNOWN",
    }
}
