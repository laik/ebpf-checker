use which::which;

/// Build script for the eBPF crate.
/// This ensures bpf-linker is available and tracks its path for rebuilds.
fn main() {
    let bpf_linker = which("bpf-linker").expect("bpf-linker not found in PATH");
    println!("cargo:rerun-if-changed={}", bpf_linker.to_str().unwrap());
}
