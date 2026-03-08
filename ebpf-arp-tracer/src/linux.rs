// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Linux-specific implementation of the eBPF ARP Tracer.

use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use aya::maps::perf::PerfBufferBuilder;
use aya::programs::KProbe;
use aya::BpfLoader;
use ebpf_arp_tracer_common::*;
use log::{debug, error, info, warn};
use serde::Serialize;
use crate::Args;

/// JSON event output structure
#[derive(Serialize)]
pub struct JsonEvent {
    pub time: u64,
    pub event_type: String,
    pub interface: String,
    pub sender_ip: String,
    pub sender_mac: String,
    pub target_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arp_op: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// Interface cache for ifindex -> name resolution
pub struct InterfaceCache {
    cache: HashMap<u32, String>,
}

impl InterfaceCache {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    pub fn get_name(&mut self, ifindex: u32) -> String {
        if ifindex == 0 {
            return "unknown".to_string();
        }

        if let Some(name) = self.cache.get(&ifindex) {
            return name.clone();
        }

        let name = unsafe {
            let mut buf = [0u8; 16];
            match libc::if_indextoname(ifindex, buf.as_mut_ptr()) {
                std::ptr::null_mut() => "unknown".to_string(),
                ptr => std::ffi::CStr::from_ptr(ptr)
                    .to_string_lossy()
                    .to_string(),
            }
        };

        self.cache.insert(ifindex, name.clone());
        name
    }
}

/// ARP Tracer main struct
pub struct ArpTracer {
    bpf: aya::Bpf,
    perf_buffer: PerfBuffer<'static>,
    args: Args,
    iface_cache: InterfaceCache,
    egress_ip: u32,
}

impl ArpTracer {
    pub fn new(args: Args) -> anyhow::Result<Self> {
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
        if ret != 0 {
            debug!("setrlimit returned: {}", ret);
        }

        let bpf = BpfLoader::new()
            .load(aya::include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/ebpf-arp-tracer"
            )))?;

        info!("Loaded {} programs", bpf.programs().len());

        let egress_ip = IpAddr::from_str(&args.egress_ip)?;
        let egress_ip_u32 = match egress_ip {
            IpAddr::V4(ip) => u32::from_be_bytes(ip.octets()),
            IpAddr::V6(_) => {
                warn!("IPv6 EgressIP not supported, ignoring filter");
                0
            }
        };

        let map = bpf.map::<aya::maps::PerfEventArray>("arp_events")?
            .expect("arp_events map not found");

        let mut perf_buffer = PerfBufferBuilder::new(map)
            .sample_rate(1)
            .build()?;

        Ok(Self {
            bpf,
            perf_buffer,
            args,
            iface_cache: InterfaceCache::new(),
            egress_ip: egress_ip_u32,
        })
    }

    pub fn load_probes(&mut self) -> anyhow::Result<()> {
        let program = self
            .bpf
            .program_mut("kprobe_arp_rcv")
            .ok_or_else(|| anyhow::anyhow!("kprobe_arp_rcv program not found"))?;
        let mut kprobe: KProbe = program.try_into()?;
        kprobe.load()?;
        kprobe.attach("arp_rcv")?;
        info!("Attached kprobe to arp_rcv");

        let program = self
            .bpf
            .program_mut("kprobe_arp_xmit")
            .ok_or_else(|| anyhow::anyhow!("kprobe_arp_xmit program not found"))?;
        let mut kprobe: KProbe = program.try_into()?;
        kprobe.load()?;
        kprobe.attach("arp_xmit")?;
        info!("Attached kprobe to arp_xmit");

        let program = self
            .bpf
            .program_mut("kprobe_neigh_update")
            .ok_or_else(|| anyhow::anyhow!("kprobe_neigh_update program not found"))?;
        let mut kprobe: KProbe = program.try_into()?;
        kprobe.load()?;
        kprobe.attach("neigh_update")?;
        info!("Attached kprobe to neigh_update");

        Ok(())
    }

    pub fn filter_event(&self, event: &ArpEvent) -> bool {
        if self.args.verbose {
            return true;
        }

        if !self.args.interface.is_empty() {
            let iface_name = self.iface_cache.get_name(event.ifindex);
            if iface_name != self.args.interface {
                return false;
            }
        }

        if self.egress_ip != 0 && event.sender_ip != self.egress_ip {
            return false;
        }

        true
    }

    fn format_mac(mac: &[u8; 6]) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        )
    }

    fn format_ip(ip: u32) -> String {
        let ip_addr = IpAddr::V4(std::net::Ipv4Addr::from_be(ip));
        ip_addr.to_string()
    }

    pub fn print_event(&self, event: &ArpEvent) {
        let iface_name = self.iface_cache.get_name(event.ifindex);
        let sender_ip = Self::format_ip(event.sender_ip);
        let sender_mac = Self::format_mac(&event.sender_mac);
        let target_ip = Self::format_ip(event.target_ip);
        let target_mac = Self::format_mac(&event.target_mac);

        if self.args.json {
            self.print_json_event(event, &iface_name, &sender_ip, &sender_mac, &target_ip, &target_mac);
        } else {
            self.print_text_event(event, &iface_name, &sender_ip, &sender_mac, &target_ip, &target_mac);
        }
    }

    fn print_text_event(&self, event: &ArpEvent, iface: &str, sender_ip: &str, sender_mac: &str, target_ip: &str, target_mac: &str) {
        match event.event_type {
            EVENT_TYPE_GRATUITOUS_ARP => {
                println!("[GRATUITOUS_ARP]");
                println!("  time: {}", event.ts);
                println!("  interface: {}", iface);
                println!("  ip: {}", sender_ip);
                println!("  mac: {}", sender_mac);
            }
            EVENT_TYPE_ARP_RX => {
                println!("[ARP_RX]");
                println!("  time: {}", event.ts);
                println!("  interface: {}", iface);
                println!("  sender: {}", sender_ip);
                println!("  sender_mac: {}", sender_mac);
                println!("  target: {}", target_ip);
                println!("  target_mac: {}", target_mac);
                println!("  op: {}", arp_op_name(event.arp_op));
            }
            EVENT_TYPE_ARP_TX => {
                println!("[ARP_TX]");
                println!("  time: {}", event.ts);
                println!("  interface: {}", iface);
                println!("  sender: {}", sender_ip);
                println!("  sender_mac: {}", sender_mac);
                println!("  target: {}", target_ip);
                println!("  target_mac: {}", target_mac);
                println!("  op: {}", arp_op_name(event.arp_op));
            }
            EVENT_TYPE_NEIGH_UPDATE => {
                println!("[NEIGH_UPDATE]");
                println!("  time: {}", event.ts);
                println!("  interface: {}", iface);
                println!("  ip: {}", sender_ip);
                println!("  mac: {}", sender_mac);
                println!("  state: {}", neigh_state_name(event.arp_op as u32));
            }
            _ => {
                println!("[UNKNOWN event_type={}]", event.event_type);
            }
        }
        println!();
    }

    fn print_json_event(&self, event: &ArpEvent, iface: &str, sender_ip: &str, sender_mac: &str, target_ip: &str, target_mac: &str) {
        let event_type_str = match event.event_type {
            EVENT_TYPE_GRATUITOUS_ARP => "gratuitous_arp",
            EVENT_TYPE_ARP_RX => "arp_rx",
            EVENT_TYPE_ARP_TX => "arp_tx",
            EVENT_TYPE_NEIGH_UPDATE => "neighbor_update",
            _ => "unknown",
        };

        let mut json_event = JsonEvent {
            time: event.ts,
            event_type: event_type_str.to_string(),
            interface: iface.to_string(),
            sender_ip: sender_ip.to_string(),
            sender_mac: sender_mac.to_string(),
            target_ip: target_ip.to_string(),
            target_mac: Some(target_mac.to_string()),
            arp_op: None,
            state: None,
        };

        if event.event_type == EVENT_TYPE_ARP_RX || event.event_type == EVENT_TYPE_ARP_TX {
            json_event.arp_op = Some(arp_op_name(event.arp_op).to_string());
        }

        if event.event_type == EVENT_TYPE_NEIGH_UPDATE {
            json_event.state = Some(neigh_state_name(event.arp_op as u32).to_string());
        }

        if let Ok(json) = serde_json::to_string_pretty(&json_event) {
            println!("{}", json);
        }
    }

    pub fn run(&mut self) -> anyhow::Result<()> {
        self.load_probes()?;

        info!("ARP tracer started. Press Ctrl+C to exit.");
        info!("Filter: interface={:?}, egress_ip={:?}", self.args.interface, self.args.egress_ip);

        let mut samples = 0;
        while let Some(result) = self.perf_buffer.poll(Duration::from_secs(1)) {
            match result {
                Ok(mut read) => {
                    while let Ok(bytes) = read.consume(|buf: &[u8]| {
                        if buf.len() != std::mem::size_of::<ArpEvent>() {
                            warn!("Invalid event size: {}", buf.len());
                            return Ok(());
                        }
                        let event = ArpEvent {
                            ts: u64::from_ne_bytes([buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]]),
                            event_type: buf[8],
                            _pad1: buf[9],
                            _pad2: u16::from_ne_bytes([buf[10], buf[11]]),
                            ifindex: u32::from_ne_bytes([buf[12], buf[13], buf[14], buf[15]]),
                            sender_ip: u32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]),
                            target_ip: u32::from_ne_bytes([buf[20], buf[21], buf[22], buf[23]]),
                            sender_mac: [buf[24], buf[25], buf[26], buf[27], buf[28], buf[29]],
                            target_mac: [buf[30], buf[31], buf[32], buf[33], buf[34], buf[35]],
                            arp_op: u16::from_ne_bytes([buf[36], buf[37]]),
                            flags: u16::from_ne_bytes([buf[38], buf[39]]),
                        };

                        if self.filter_event(&event) {
                            self.print_event(&event);
                            samples += 1;
                        }

                        Ok(())
                    }) {
                        Ok(_) => {}
                        Err(e) => {
                            error!("Error consuming event: {}", e);
                        }
                    }
                }
                Err(e) => {
                    error!("Error polling perf buffer: {}", e);
                }
            }
        }

        info!("Total samples processed: {}", samples);
        Ok(())
    }
}
