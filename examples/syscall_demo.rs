//! Trait-based syscall resolution. Ship one impl (`DirectResolver`);
//! write your own `HellsGate` / `HalosGate` and swap in.
//!
//! Build: cargo build --release --example syscall_demo --features syscalls

use rs_ldr::syscalls::{DirectResolver, HalosGateResolver, SyscallResolver};
use rs_ldr::{hash_ci, ssn, DynApi};

fn main() {
    unsafe {
        let api = DynApi::new();
        let ntdll = api.get(hash_ci!("ntdll.dll")).expect("ntdll");

        // ---- swappable resolver: pick DirectResolver here; a HellsGate
        //      impl would just replace this line.
        let mut resolver = DirectResolver::new();
        let n = resolver.extract(ntdll);
        println!("DirectResolver populated {n} entries (of {} total)", resolver.len());

        for name in [
            "NtOpenProcess",
            "NtReadVirtualMemory",
            "NtWriteVirtualMemory",
            "NtAllocateVirtualMemory",
            "NtProtectVirtualMemory",
            "NtCreateThreadEx",
            "NtQuerySystemInformation",
            "NtClose",
            "ZwOpenProcess",
        ] {
            let h = rs_ldr::hash_ascii(name.as_bytes());
            match resolver.get(h) {
                Some(ssn) => println!("  {name:<28} SSN=0x{ssn:04X}  ({ssn})"),
                None => println!("  {name:<28} <not found>"),
            }
        }

        // Compile-time-hashed lookup via ssn!() macro.
        if let Some(ssn) = ssn!(resolver, "NtQueryInformationProcess") {
            println!("\nvia ssn!() macro:  NtQueryInformationProcess = 0x{ssn:04X}");
        }

        // Indirect-syscall pattern: grab the stub pointer so you can
        // `jmp qword ptr [addr_of_syscall_insn]` into ntdll's own
        // syscall instruction from within your gadget.
        if let Some(stub) = rs_ldr::syscall_stub!(resolver, "NtOpenProcess") {
            println!("NtOpenProcess stub @ 0x{:016X}  (bytes: {:02X} {:02X} {:02X} {:02X} {:02X})",
                     stub as usize,
                     *stub, *stub.add(1), *stub.add(2), *stub.add(3), *stub.add(4));
        }
        if let Some(site) = rs_ldr::syscall_site!(resolver, "NtOpenProcess") {
            println!("NtOpenProcess syscall @ 0x{:016X}  ({:02X} {:02X})",
                     site as usize, *site, *site.add(1));
        }
        if let Some(g) = resolver.gadget() {
            println!("ntdll syscall;ret gadget @ 0x{:016X}", g as usize);
        }

        let mut halo = HalosGateResolver::new();
        halo.extract(ntdll);
        println!("HalosGateResolver NtOpenProcess SSN={:?}", ssn!(halo, "NtOpenProcess"));
    }
}
