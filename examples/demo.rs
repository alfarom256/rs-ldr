//! Full-feature std demo:
//!   * ntdll pre-cached in `new()`
//!   * `load()` via LdrLoadDll (no kernel32 dependency)
//!   * Forwarded-export follow (kernel32!HeapAlloc → KernelBase.HeapAlloc)
//!   * Compile-time salted hashes (SALT printed for inspection)
//!   * Ordinal lookup shown too

#![allow(non_camel_case_types)]

use rs_ldr::{resolve_api, winapi_type, DynApi, SALT};

winapi_type!(GetTickCount_t = fn() -> u32);
winapi_type!(GetCurrentProcessId_t = fn() -> u32);
winapi_type!(HeapAlloc_t = fn(heap: *mut core::ffi::c_void, flags: u32, sz: usize) -> *mut u8);
winapi_type!(GetProcessHeap_t = fn() -> *mut core::ffi::c_void);
winapi_type!(HeapFree_t = fn(heap: *mut core::ffi::c_void, flags: u32, mem: *mut u8) -> i32);

fn main() {
    println!("SALT = 0x{SALT:08X}");

    unsafe {
        let mut api = DynApi::new();
        println!("after new():           {} module(s)", api.len());

        // load() bootstraps LdrLoadDll from ntdll on first call. Zero
        // touch of kernel32.dll — the module is brought into the cache
        // through ntdll's own loader.
        let k32 = api
            .load(b"kernel32.dll")
            .expect("LdrLoadDll of kernel32 failed");
        println!("kernel32.dll (via LdrLoadDll) = 0x{:016X}", k32 as usize);
        println!("after load(k32):       {} module(s)", api.len());

        // Direct exports.
        let get_tick: GetTickCount_t =
            resolve_api!(api, "kernel32.dll" :: "GetTickCount" as GetTickCount_t)
                .expect("GetTickCount");
        let get_pid: GetCurrentProcessId_t =
            resolve_api!(api, "kernel32.dll" :: "GetCurrentProcessId" as GetCurrentProcessId_t)
                .expect("GetCurrentProcessId");
        println!("GetTickCount()               = {}", get_tick());
        println!("GetCurrentProcessId()        = {}", get_pid());

        // ==== FORWARDED EXPORTS ====
        // Modern kernel32!HeapAlloc / HeapFree are ASCII forwarders into
        // KERNELBASE.dll. resolve_in() detects the RVA-inside-export-dir
        // marker, parses "KERNELBASE.HeapAlloc", auto-loads KERNELBASE
        // via PEB (already mapped as a k32 dependency), then resolves.
        let heap_alloc: HeapAlloc_t =
            resolve_api!(api, "kernel32.dll" :: "HeapAlloc" as HeapAlloc_t)
                .expect("HeapAlloc (forwarded)");
        let heap_free: HeapFree_t =
            resolve_api!(api, "kernel32.dll" :: "HeapFree" as HeapFree_t)
                .expect("HeapFree (forwarded)");
        let get_heap: GetProcessHeap_t =
            resolve_api!(api, "kernel32.dll" :: "GetProcessHeap" as GetProcessHeap_t)
                .expect("GetProcessHeap");
        println!("HeapAlloc      (forwarded)   = 0x{:016X}", heap_alloc as usize);
        println!("HeapFree       (forwarded)   = 0x{:016X}", heap_free as usize);

        // Execute the forwarded chain.
        let heap = get_heap();
        let mem = heap_alloc(heap, 0, 128);
        let freed = heap_free(heap, 0, mem);
        println!("  heap=0x{:X}  alloc(128)=0x{:X}  free={}",
                 heap as usize, mem as usize, freed);

        println!("\nfinal cache ({} modules):", api.len());
        for (h, base) in api.iter() {
            println!("    hash=0x{h:08X}  base=0x{:016X}", base as usize);
        }
    }
}
