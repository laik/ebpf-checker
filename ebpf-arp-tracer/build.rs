/// Build script for ebpf-arp-tracer
/// This compiles the eBPF program using the aya build infrastructure.
fn main() {
    // Let cargo know to rebuild if the eBPF source changes
    println!("cargo:rerun-if-changed=../ebpf-arp-tracer-ebpf/src/main.c");
    println!("cargo:rerun-if-changed=../ebpf-arp-tracer-ebpf/src/vmlinux.h");
}
