# ebpf-checker

A Rust + Aya eBPF tool for tracing ARP events and neighbor table changes on Linux, particularly useful for debugging Antrea EgressIP behavior in Kubernetes clusters.

## Quick Start

### Prerequisites

**Install dependencies:**

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install -y build-essential cargo clang llvm bpf-linker libssl-dev

# CentOS/RHEL
sudo yum install -y cargo clang llvm bpf-linker openssl-devel

# Fedora
sudo dnf install -y cargo clang llvm bpf-linker openssl-devel
```

**Required:**
- Linux kernel >= 5.10
- Stable Rust: `rustup toolchain install stable`
- Nightly Rust with rust-src: `rustup toolchain install nightly --component rust-src`
- BPF linker: `cargo install bpf-linker` (use `--no-default-features` on macOS)

**Optional (cross-compilation on macOS):**
```bash
brew install llvm
brew install filosottile/musl-cross/musl-cross
```

### Verify Kernel Support

```bash
# Check kernel version (must be >= 5.10)
uname -r

# Verify eBPF support
ls -l /sys/kernel/btf/vmlinux
```

### Build & Run

```bash
# Build in release mode
cargo build --release -p ebpf-arp-tracer

# Run (requires root privileges)
sudo ./target/release/ebpf-arp-tracer

# Filter by interface
sudo ./target/release/ebpf-arp-tracer --interface eth0

# Filter by EgressIP
sudo ./target/release/ebpf-arp-tracer --egress-ip 10.10.10.100

# JSON output
sudo ./target/release/ebpf-arp-tracer --json

# Show help
sudo ./target/release/ebpf-arp-tracer --help
```

## Usage Examples

### Basic Tracing

```bash
# Show all ARP events
sudo ./target/release/ebpf-arp-tracer
```

**Output:**
```
[INFO] Loaded 3 programs
[INFO] Attached kprobe to arp_rcv
[INFO] Attached kprobe to arp_xmit
[INFO] Attached kprobe to neigh_update
[INFO] ARP tracer started. Press Ctrl+C to exit.
[INFO] Filter: interface="", egress_ip=0.0.0.0
```

### Generate Test Events

```bash
# ARP request
arping -I eth0 10.10.10.1

# ARP reply
arping -I eth0 -R 10.10.10.1

# Gratuitous ARP (most common in EgressIP failover)
arping -U -I eth0 10.10.10.100

# Modify neighbor entry
sudo ip neigh change 10.10.10.100 lladdr aa:bb:cc:dd:ee:ff dev eth0
```

**Tracer Output:**
```
[ARP_RX]
  time: 1710000000000000000
  interface: eth0
  sender: 10.10.10.100
  sender_mac: aa:bb:cc:dd:ee:ff
  target: 10.10.10.1
  target_mac: 00:00:00:00:00:00
  op: REQUEST

[GRATUITOUS_ARP]
  time: 1710000000000000000
  interface: eth0
  ip: 10.10.10.100
  mac: aa:bb:cc:dd:ee:ff

[NEIGH_UPDATE]
  time: 1710000000000000000
  interface: eth0
  ip: 10.10.10.100
  mac: aa:bb:cc:dd:ee:ff
  state: REACHABLE
```

### EgressIP Failover Simulation

```bash
# NodeA: Remove old neighbor
sudo ip neigh del 10.10.10.100 dev eth0

# NodeB: Send gratuitous ARP
arping -U -I eth0 10.10.10.100
```

**Expected Output on NodeB:**
```
[GRATUITOUS_ARP]
  ip: 10.10.10.100
  mac: <NodeB's MAC>

[NEIGH_UPDATE]
  ip: 10.10.10.100
  mac: <NodeB's MAC>
  state: REACHABLE
```

## Event Types

| Event Type | Description |
|------------|-------------|
| `ARP_RX` | Incoming ARP packet (request or reply) |
| `ARP_TX` | Outgoing ARP packet |
| `GRATUITOUS_ARP` | Gratuitous ARP (sender_ip == target_ip) |
| `NEIGH_UPDATE` | Neighbor table state change |

## JSON Output Format

```bash
sudo ./target/release/ebpf-arp-tracer --json
```

```json
{
  "time": 1710000000000000000,
  "event_type": "gratuitous_arp",
  "interface": "eth0",
  "sender_ip": "10.10.10.100",
  "sender_mac": "aa:bb:cc:dd:ee:ff",
  "target_ip": "10.10.10.100",
  "target_mac": "aa:bb:cc:dd:ee:ff"
}
```

## Architecture

```
ebpf-checker/
├── ebpf-arp-tracer/          # Main userspace application
│   └── src/main.rs
├── ebpf-arp-tracer-common/   # Shared data structures
│   └── src/lib.rs
├── ebpf-arp-tracer-ebpf/     # eBPF programs
│   ├── src/lib.rs
│   ├── src/main.c
│   └── src/vmlinux.h
├── Cargo.toml
└── LICENSE*
```

### eBPF Hooks

- **ARP packets**: `tracepoint:net:netif_receive_skb` or `kprobe:arp_rcv`
- **Outgoing ARP**: `kprobe:arp_xmit`
- **Neighbor updates**: `tracepoint:neigh:neigh_update`

## FAQ

### Permission denied

```bash
# Use sudo
sudo ./target/release/ebpf-arp-tracer

# Or add user to wheel group
sudo usermod -aG wheel $USER
```

### "bpf: Operation not permitted"

```bash
# Check SELinux
getenforce

# Temporarily set permissive mode
sudo setenforce 0
```

### "Kernel version too old"

```bash
uname -r  # Need >= 5.10
```

### "Cannot find tracepoint"

```bash
# Check available tracepoints
cat /sys/kernel/debug/tracing/tracepoints/available

# Or check kprobes
cat /sys/kernel/debug/kprobes/list
```

## License

With the exception of eBPF code, ebpf-checker is distributed under the terms of either the [MIT License] or the [Apache License (version 2.0)], at your option.

All eBPF code is distributed under either the [GPL-2.0 License] or the [MIT License], at your option.

[MIT License]: LICENSE-MIT
[Apache License]: LICENSE-APACHE
[GPL-2.0 License]: LICENSE-GPL2
