//! Silent consumer. No printed API names — proves the library itself
//! doesn't leak strings.

#![allow(non_camel_case_types)]

use rs_ldr::{resolve_api, winapi_type, DynApi};

winapi_type!(GetTickCount_t = fn() -> u32);
winapi_type!(GetCurrentProcessId_t = fn() -> u32);

fn main() {
    unsafe {
        let mut api = DynApi::new();
        let name = rs_ldr::obf!("kernel32.dll").decoded();
        let _ = api.load(&name);

        let get_tick: GetTickCount_t =
            match resolve_api!(api, "kernel32.dll" :: "GetTickCount" as GetTickCount_t) {
                Some(f) => f,
                None => std::process::exit(101),
            };
        let get_pid: GetCurrentProcessId_t =
            match resolve_api!(api, "kernel32.dll" :: "GetCurrentProcessId" as GetCurrentProcessId_t) {
                Some(f) => f,
                None => std::process::exit(102),
            };
        std::process::exit(((get_tick() ^ get_pid()) & 0x7FFF_FFFF) as i32);
    }
}
