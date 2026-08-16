//! Process-wide `DynApi` behind a spinlock.
//!
//! Build: cargo build --release --example global_demo --features global

#![allow(non_camel_case_types)]

use rs_ldr::{resolve_global, winapi_type};

winapi_type!(GetTickCount_t = fn() -> u32);
winapi_type!(GetCurrentThreadId_t = fn() -> u32);

fn main() {
    unsafe {
        // Prime the global. resolve_global! will PEB-walk, follow API-set
        // forwarders, then LdrLoadDll the host if it is not already mapped.
        rs_ldr::global::with(|api| {
            api.load(b"kernel32.dll").expect("k32");
        });

        // Resolve from 3 threads in parallel.
        let handles: Vec<_> = (0..3)
            .map(|i| {
                std::thread::spawn(move || {
                    let get_tick: GetTickCount_t =
                        resolve_global!("kernel32.dll" :: "GetTickCount" as GetTickCount_t)
                            .expect("GetTickCount");
                    let get_tid: GetCurrentThreadId_t =
                        resolve_global!("kernel32.dll" :: "GetCurrentThreadId" as GetCurrentThreadId_t)
                            .expect("GetCurrentThreadId");
                    println!("thread {i}:  tid={}  tick={}", get_tid(), get_tick());
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        rs_ldr::global::with(|api| {
            println!("\nshared cache ({} modules):", api.len());
            for (h, base) in api.iter() {
                println!("    hash=0x{h:08X}  base=0x{:016X}", base as usize);
            }
        });
    }
}
