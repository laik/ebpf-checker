// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Stub implementation for non-Linux platforms.

pub struct Args {
    pub interface: String,
    pub egress_ip: String,
    pub json: bool,
    pub verbose: bool,
}

pub struct ArpTracer;

impl ArpTracer {
    pub fn new(_args: Args) -> anyhow::Result<Self> {
        Err(anyhow::anyhow!("eBPF ARP Tracer requires Linux"))
    }

    pub fn run(&mut self) -> anyhow::Result<()> {
        Err(anyhow::anyhow!("eBPF ARP Tracer requires Linux"))
    }
}
