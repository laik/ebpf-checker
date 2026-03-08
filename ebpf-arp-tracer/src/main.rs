// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// eBPF ARP Tracer - Userspace program for tracing ARP packets and neighbor updates.
//
// This program loads the eBPF program, attaches probes to ARP-related kernel hooks,
// and reads events from the perf ring buffer to display ARP activity.

use clap::Parser;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
use linux::*;

#[cfg(not(target_os = "linux"))]
mod stub;

/// eBPF ARP Tracer - Trace ARP packets and neighbor table changes
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Filter by network interface (e.g., eth0)
    #[arg(long, default_value = "")]
    pub interface: String,

    /// Filter by Egress IP address (e.g., 10.10.10.100)
    #[arg(long, default_value = "0.0.0.0")]
    pub egress_ip: String,

    /// Output in JSON format
    #[arg(long, default_value = "false")]
    pub json: bool,

    /// Show all events (disable filtering)
    #[arg(long, default_value = "false")]
    pub verbose: bool,
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    let args = Args::parse();
    let mut tracer = ArpTracer::new(args)?;
    tracer.run()?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("eBPF ARP Tracer requires a Linux kernel (>= 5.10)");
    eprintln!("This binary is a stub for non-Linux platforms");
    std::process::exit(1);
}
