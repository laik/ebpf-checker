# eBPF ARP Tracer

An eBPF-based ARP tracing tool using Rust Aya framework for observing ARP changes caused by Antrea EgressIP behavior.

## Quick Start

### 1. Prerequisites

```bash
# Install required packages on Ubuntu/Debian
sudo apt update
sudo apt install -y build-essential cargo clang llvm bpf-linker libssl-dev

# Or on CentOS/RHEL
sudo yum install -y cargo clang llvm bpf-linker openssl-devel

# Or on Fedora
sudo dnf install -y cargo clang llvm bpf-linker openssl-devel
```

### 2. Verify Kernel Support

```bash
# Check kernel version (must be >= 5.10)
uname -r

# Verify eBPF support
ls -l /sys/kernel/btf/vmlinux

# Check BPF permission
cat /proc/sys/kernel/bpf_persistent_map_allow_unpriv
```

### 3. Build the Project

```bash
# Navigate to project root
cd /path/to/ebpf-checker

# Build in release mode (optimized)
cargo build --release -p ebpf-arp-tracer

# Verify build succeeded
ls -la target/release/ebpf-arp-tracer
```

### 4. Run the Tracer

```bash
# Basic usage (shows all events)
sudo ./target/release/ebpf-arp-tracer

# Show help
sudo ./target/release/ebpf-arp-tracer --help
```

---

## 测试步骤 (Testing Guide)

### 步骤 1: 启动追踪器

```bash
# 启动追踪器，显示所有事件
sudo ./target/release/ebpf-arp-tracer

# 或只追踪特定接口
sudo ./target/release/ebpf-arp-tracer --interface eth0

# 或只追踪特定 IP
sudo ./target/release/ebpf-arp-tracer --egress-ip 10.10.10.100

# 或 JSON 格式输出
sudo ./target/release/ebpf-arp-tracer --json
```

**预期输出:**
```
[INFO] Loaded 3 programs
[INFO] Attached kprobe to arp_rcv
[INFO] Attached kprobe to arp_xmit
[INFO] Attached kprobe to neigh_update
[INFO] ARP tracer started. Press Ctrl+C to exit.
[INFO] Filter: interface="", egress_ip=0.0.0.0
```

---

### 步骤 2: 测试 ARP Request

```bash
# 在另一个终端，发送 ARP 请求
arping -I eth0 10.10.10.1

# 或在虚拟机/容器中测试
arping -c 3 -I eth0 192.168.1.1
```

**追踪器输出:**
```
[ARP_RX]
  time: 1710000000000000000
  interface: eth0
  sender: 192.168.1.100
  sender_mac: aa:bb:cc:dd:ee:ff
  target: 192.168.1.1
  target_mac: 00:00:00:00:00:00
  op: REQUEST
```

---

### 步骤 3: 测试 ARP Reply

```bash
# 在另一个终端，发送 ARP 回复
# 方法 1: 使用 arping -R (发送 reply)
arping -I eth0 -R 10.10.10.1

# 方法 2: 正常 arping 也会收到 reply
arping -c 1 -I eth0 10.10.10.1
```

**追踪器输出:**
```
[ARP_RX]
  time: 1710000000000000000
  interface: eth0
  sender: 10.10.10.1
  sender_mac: 11:22:33:44:55:66
  target: 192.168.1.100
  target_mac: aa:bb:cc:dd:ee:ff
  op: REPLY
```

---

### 步骤 4: 测试 Gratuitous ARP (免费 ARP)

```bash
# 发送免费 ARP (最常见于 EgressIP 故障转移)
arping -U -I eth0 10.10.10.100

# 或带订阅选项
arping -U -s 10.10.10.100 -I eth0
```

**追踪器输出:**
```
[GRATUITOUS_ARP]
  time: 1710000000000000000
  interface: eth0
  ip: 10.10.10.100
  mac: aa:bb:cc:dd:ee:ff
```

---

### 步骤 5: 测试 Neighbor Table Update

```bash
# 方法 1: 刷新邻居表
sudo ip neigh flush all

# 方法 2: 手动添加/修改邻居条目
sudo ip neigh add 10.10.10.100 lladdr aa:bb:cc:dd:ee:ff dev eth0 nud reachable

# 方法 3: 修改现有邻居
sudo ip neigh change 10.10.10.100 lladdr 11:22:33:44:55:66 dev eth0
```

**追踪器输出:**
```
[NEIGH_UPDATE]
  time: 1710000000000000000
  interface: eth0
  ip: 10.10.10.100
  mac: aa:bb:cc:dd:ee:ff
  state: REACHABLE
```

---

### 步骤 6: 测试过滤器

#### 接口过滤器
```bash
# 启动时指定接口
sudo ./target/release/ebpf-arp-tracer --interface eth0

# 只输出 eth0 的事件
```

#### Egress IP 过滤器
```bash
# 启动时指定 IP
sudo ./target/release/ebpf-arp-tracer --egress-ip 10.10.10.100

# 只输出该 IP 相关的事件
```

#### JSON 输出
```bash
sudo ./target/release/ebpf-arp-tracer --json

# 输出示例:
# {
#   "time": 1710000000000000000,
#   "event_type": "gratuitous_arp",
#   "interface": "eth0",
#   "sender_ip": "10.10.10.100",
#   "sender_mac": "aa:bb:cc:dd:ee:ff",
#   "target_ip": "10.10.10.100",
#   "target_mac": "aa:bb:cc:dd:ee:ff"
# }
```

---

### 步骤 7: 模拟 Antrea EgressIP 故障转移场景

```bash
# 场景: EgressIP 从 NodeA 迁移到 NodeB

# NodeA 上 - 删除旧邻居
sudo ip neigh del 10.10.10.100 dev eth0

# NodeB 上 - 发送免费 ARP
arping -U -I eth0 10.10.10.100

# NodeB 上 - 追踪器输出:
# [GRATUITOUS_ARP]
#   ip: 10.10.10.100
#   mac: <NodeB's MAC>
#
# [NEIGH_UPDATE]
#   ip: 10.10.10.100
#   mac: <NodeB's MAC>
#   state: REACHABLE
```

---

### 步骤 8: 验证事件类型

| 测试命令 | 预期事件类型 |
|---------|-------------|
| `arping -I eth0 10.10.10.1` | `ARP_RX` (REQUEST) |
| `arping -c 1 -I eth0 10.10.10.1` | `ARP_RX` (REPLY) |
| `arping -U -I eth0 10.10.10.100` | `GRATUITOUS_ARP` |
| `ip neigh add ...` | `NEIGH_UPDATE` |
| `ip neigh change ...` | `NEIGH_UPDATE` |

---

### 步骤 9: 查看统计信息

```bash
# 运行一段时间后，Ctrl+C 停止
# 查看最后输出的统计信息

# 或使用 verbose 模式查看所有事件
sudo ./target/release/ebpf-arp-tracer --verbose
```

---

## 常见问题 (FAQ)

### Q1: 权限错误 "Permission denied"
```bash
# 检查当前用户权限
id

# 使用 sudo 运行
sudo ./target/release/ebpf-arp-tracer

# 或添加用户到 group
sudo usermod -aG wheel $USER
```

### Q2: "bpf: Operation not permitted"
```bash
# 检查 SELinux
getenforce

# 临时设置 permissive 模式
sudo setenforce 0

# 或配置 proper policies
```

### Q3: "Kernel version too old"
```bash
# 检查内核版本
uname -r

# 需要 >= 5.10
```

### Q4: "Cannot find tracepoint"
```bash
# 检查可用的 tracepoints
cat /sys/kernel/debug/tracing/tracepoints/available

# 或检查 kprobes
cat /sys/kernel/debug/kprobes/list
```

---

## 输出格式说明

### 人类可读格式
```
[EVENT_TYPE]
  time: <Unix timestamp in nanoseconds>
  interface: <interface name>
  sender: <sender IP>
  sender_mac: <sender MAC>
  target: <target IP>
  target_mac: <target MAC>
  op: <ARP operation>
  state: <neighbor state>
```

### JSON 格式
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

---

## 性能提示

1. **使用 release 构建**: 优化后的版本性能更好
2. **减少输出**: 使用过滤器减少事件数量
3. **JSON 模式**: 更容易解析和存储
4. **监控资源**: 使用 `htop` 或 `ps` 监控 CPU/内存使用

---

## 卸载

```bash
# 停止追踪器 (Ctrl+C)
# 或
pkill -f ebpf-arp-tracer

# eBPF 程序会自动卸载
```
