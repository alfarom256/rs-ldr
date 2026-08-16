extern crate std;

use super::*;
use std::vec::Vec;

#[test]
fn hash_const_matches_runtime() {
    const H: u32 = hash_ascii(b"NtOpenProcess");
    assert_eq!(H, hash_ascii(b"NtOpenProcess"));
}

#[test]
fn hash_ci_folds_case() {
    assert_eq!(hash_ascii_ci(b"NTDLL.DLL"), hash_ascii_ci(b"ntdll.dll"));
    assert_eq!(
        hash_ascii_ci(b"Kernel32.Dll"),
        hash_ascii_ci(b"KERNEL32.DLL")
    );
}

#[test]
fn djb2_reference_when_unsalted() {
    if SALT == 0 {
        assert_eq!(hash_ascii(b"hi"), 5863446);
    }
}

#[test]
fn obf_round_trip() {
    let o = obf!("kernel32.dll");
    let dec = o.decoded();
    assert_eq!(&*dec, b"kernel32.dll");
}

#[test]
fn obf_encoded_is_not_plaintext() {
    let o = obf!("NtOpenProcess");
    assert_ne!(o.encoded(), b"NtOpenProcess");
}

#[test]
fn obf_str_macro_binds_str() {
    obf_str!(name = "ntdll.dll", {
        assert_eq!(name, "ntdll.dll");
        assert_eq!(name.len(), 9);
    });
}

#[test]
fn obf_empty_string() {
    let o = obf!("");
    let dec = o.decoded();
    assert_eq!(&*dec, b"");
}

#[test]
fn obf_multiple_calls_produce_independent_bufs() {
    let o = obf!("hello");
    let a = o.decoded();
    let b = o.decoded();
    assert_eq!(&*a, b"hello");
    assert_eq!(&*b, b"hello");
    assert_ne!(a.as_bytes().as_ptr(), b.as_bytes().as_ptr());
}

#[test]
fn obf_per_literal_seed_differs() {
    let a = obf!("aaaa");
    let b = obf!("bbbb");
    assert_ne!(a.seed(), b.seed());
    assert_ne!(a.encoded()[0], b.encoded()[0]);
}

#[test]
fn insert_accepts_hash_zero() {
    let mut api = DynApi::<4>::new_sized();
    let fake = 0x1000 as HMODULE;
    assert!(api.insert(0, fake));
    assert_eq!(api.get(0), Some(fake));
}

#[test]
fn hash_export_name_caps_at_512() {
    let mut buf = [b'A'; 600];
    buf[599] = 1;
    let h = unsafe { hash_export_name(buf.as_ptr()) };
    assert_eq!(h, hash_ascii(&[b'A'; 512]));
}

#[test]
fn parse_forwarder_name_appends_dll() {
    let s = b"KERNELBASE.HeapAlloc\0";
    let p = unsafe { crate::forward::parse_forwarder(s.as_ptr()) }.expect("parse");
    assert_eq!(p.dll_hash, hash_ascii_ci(b"kernelbase.dll"));
    match p.target {
        crate::forward::Forwarded::Name(h) => assert_eq!(h, hash_ascii(b"HeapAlloc")),
        crate::forward::Forwarded::Ordinal(_) => panic!("expected name"),
    }
    assert_eq!(&p.dll[..p.dll_len], b"kernelbase.dll");
}

#[test]
fn parse_forwarder_ordinal() {
    let s = b"ntdll.#12\0";
    let p = unsafe { crate::forward::parse_forwarder(s.as_ptr()) }.expect("parse");
    assert_eq!(p.dll_hash, hash_ascii_ci(b"ntdll.dll"));
    match p.target {
        crate::forward::Forwarded::Ordinal(o) => assert_eq!(o, 12),
        crate::forward::Forwarded::Name(_) => panic!("expected ordinal"),
    }
}

#[test]
fn parse_forwarder_apiset_name() {
    let s = b"api-ms-win-core-heap-l1-1-0.HeapAlloc\0";
    let p = unsafe { crate::forward::parse_forwarder(s.as_ptr()) }.expect("parse");
    assert_eq!(
        p.dll_hash,
        hash_ascii_ci(b"api-ms-win-core-heap-l1-1-0.dll")
    );
}

#[test]
fn pe_view_rejects_null_and_garbage() {
    assert!(unsafe { pe::pe_view(core::ptr::null_mut()) }.is_none());
    let mut junk = [0u8; 64];
    junk[0] = b'X';
    assert!(unsafe { pe::pe_view(junk.as_mut_ptr() as HMODULE) }.is_none());
}

#[test]
fn pe_view_accepts_minimal_pe32_plus() {
    let mut b = mini_pe(0x200);
    let pe = unsafe { pe::pe_view(b.as_mut_ptr() as HMODULE) }.expect("pe");
    assert_eq!(pe.size, 0x200);
    assert!(unsafe { pe::export_dir(b.as_mut_ptr() as HMODULE) }.is_none());
}

fn mini_pe(size: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.resize(size as usize, 0u8);
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3C] = 0x80;
    b[0x80] = b'P';
    b[0x81] = b'E';
    b[0x98] = 0x0B;
    b[0x99] = 0x02;
    let off = 0x80 + 0x50;
    b[off] = size as u8;
    b[off + 1] = (size >> 8) as u8;
    b[off + 2] = (size >> 16) as u8;
    b[off + 3] = (size >> 24) as u8;
    b
}

#[test]
fn module_slice_none_on_garbage() {
    let mut junk = [0u8; 8];
    assert!(unsafe { module_slice(junk.as_mut_ptr() as HMODULE) }.is_none());
}

#[cfg(feature = "syscalls")]
mod syscall_unit {
    use super::Vec;
    use crate::syscalls::{follow_hook, ssn_from_stub, ssn_halos, ssn_tartarus};

    fn valid_stub(ssn: u32) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = 0x4C;
        s[1] = 0x8B;
        s[2] = 0xD1;
        s[3] = 0xB8;
        s[4..8].copy_from_slice(&ssn.to_le_bytes());
        s[8] = 0x0F;
        s[9] = 0x05;
        s[10] = 0xC3;
        s
    }

    #[test]
    fn ssn_from_unhooked_stub() {
        let s = valid_stub(0x3A);
        let (ssn, site) = unsafe { ssn_from_stub(s.as_ptr()) }.expect("ssn");
        assert_eq!(ssn, 0x3A);
        unsafe {
            assert_eq!(*site, 0x0F);
            assert_eq!(*site.add(1), 0x05);
        }
    }

    #[test]
    fn ssn_from_stub_rejects_jmp() {
        let mut s = valid_stub(1);
        s[0] = 0xE9;
        assert!(unsafe { ssn_from_stub(s.as_ptr()) }.is_none());
    }

    #[test]
    fn ssn_from_stub_rejects_stray_b8() {
        let mut s = [0u8; 32];
        s[0] = 0x90;
        s[5] = 0xB8;
        s[6..10].copy_from_slice(&3u32.to_le_bytes());
        assert!(unsafe { ssn_from_stub(s.as_ptr()) }.is_none());
    }

    #[test]
    fn halo_recovers_from_neighbor() {
        let mut buf = Vec::new();
        buf.resize(96, 0u8);
        buf[0] = 0xE9;
        let neigh = valid_stub(5);
        buf[32..64].copy_from_slice(&neigh);
        let (ssn, site) = unsafe { ssn_halos(buf.as_ptr(), buf.as_ptr(), buf.len()) }.expect("halo");
        assert_eq!(ssn, 4);
        unsafe {
            assert_eq!(*site, 0x0F);
        }
    }

    #[test]
    fn tartarus_follows_relative_jmp() {
        let mut buf = Vec::new();
        buf.resize(64, 0u8);
        let dest = valid_stub(7);
        buf[32..64].copy_from_slice(&dest);
        buf[0] = 0xE9;
        let rel = (32 - 5) as i32;
        buf[1..5].copy_from_slice(&rel.to_le_bytes());
        let dest_ptr = unsafe { follow_hook(buf.as_ptr()) };
        assert_eq!(dest_ptr, unsafe { buf.as_ptr().add(32) });
        let (ssn, _) =
            unsafe { ssn_tartarus(buf.as_ptr(), buf.as_ptr(), buf.len()) }.expect("tartarus");
        assert_eq!(ssn, 7);
    }
}

#[cfg(windows)]
mod windows_live {
    use super::*;

    winapi_type!(GetTickCount_t = fn() -> u32);
    winapi_type!(HeapAlloc_t = fn(heap: *mut core::ffi::c_void, flags: u32, sz: usize) -> *mut u8);
    winapi_type!(GetProcessHeap_t = fn() -> *mut core::ffi::c_void);
    winapi_type!(HeapFree_t = fn(heap: *mut core::ffi::c_void, flags: u32, mem: *mut u8) -> i32);

    #[test]
    fn ntdll_is_pre_cached() {
        let api = DynApi::new();
        assert!(api.get(hash_ci!("ntdll.dll")).is_some());
        assert!(!api.is_empty());
    }

    #[test]
    fn ntdll_by_order_matches_hash() {
        let by_hash = unsafe { find_loaded_module(hash_ci!("ntdll.dll")) }.unwrap();
        let by_idx = unsafe { ntdll_by_order() }.unwrap();
        assert_eq!(by_hash, by_idx);
    }

    #[test]
    fn load_and_resolve_gettickcount() {
        let mut api = DynApi::new();
        let name = obf!("kernel32.dll").decoded();
        api.load(&name).expect("load k32");
        unsafe {
            let f: GetTickCount_t =
                resolve_api!(api, "kernel32.dll" :: "GetTickCount" as GetTickCount_t)
                    .expect("GetTickCount");
            let t = f();
            assert!(t > 0 || t == 0);
        }
        assert!(api.fn_cache_len() >= 1);
        let again = unsafe {
            resolve_api!(api, "kernel32.dll" :: "GetTickCount" as GetTickCount_t)
        };
        assert!(again.is_some());
    }

    #[test]
    fn forwarded_heapalloc_runs() {
        let mut api = DynApi::new();
        api.load(b"kernel32.dll").expect("k32");
        unsafe {
            let heap_alloc: HeapAlloc_t =
                resolve_api!(api, "kernel32.dll" :: "HeapAlloc" as HeapAlloc_t)
                    .expect("HeapAlloc forwarder");
            let heap_free: HeapFree_t =
                resolve_api!(api, "kernel32.dll" :: "HeapFree" as HeapFree_t).expect("HeapFree");
            let get_heap: GetProcessHeap_t =
                resolve_api!(api, "kernel32.dll" :: "GetProcessHeap" as GetProcessHeap_t)
                    .expect("GetProcessHeap");
            let heap = get_heap();
            assert!(!heap.is_null());
            let mem = heap_alloc(heap, 0, 64);
            assert!(!mem.is_null());
            assert_ne!(heap_free(heap, 0, mem), 0);
        }
    }

    #[test]
    fn export_dir_of_ntdll() {
        let ntdll = unsafe { find_loaded_module(hash_ci!("ntdll.dll")) }.unwrap();
        let ed = unsafe { export_dir(ntdll) }.expect("export dir");
        assert!(ed.num_names > 100);
        assert!(ed.num_functions >= ed.num_names);
        let slice = unsafe { module_slice(ntdll) }.expect("slice");
        assert!(slice.len() > 0x1000);
        assert_eq!(slice[0], b'M');
        assert_eq!(slice[1], b'Z');
    }

    #[cfg(feature = "syscalls")]
    #[test]
    fn direct_resolver_ntclose() {
        use crate::syscalls::{DirectResolver, HalosGateResolver, SyscallResolver};
        let api = DynApi::new();
        let ntdll = api.get(hash_ci!("ntdll.dll")).unwrap();
        let mut r = DirectResolver::new();
        unsafe {
            assert!(r.extract(ntdll) > 50);
        }
        let ssn = ssn!(r, "NtClose").expect("NtClose SSN");
        assert!(ssn < 0x1000);
        let site = r.syscall_site(hash!("NtClose")).expect("site");
        unsafe {
            assert_eq!(*site, 0x0F);
            assert_eq!(*site.add(1), 0x05);
        }
        assert!(r.gadget().is_some());

        let mut h = HalosGateResolver::new();
        unsafe {
            h.extract(ntdll);
        }
        assert_eq!(ssn!(h, "NtClose"), Some(ssn));
    }

    #[cfg(feature = "global")]
    #[test]
    fn global_resolve_tick() {
        crate::global::with(|api| {
            api.load(b"kernel32.dll").expect("k32");
        });
        unsafe {
            let f: GetTickCount_t =
                resolve_global!("kernel32.dll" :: "GetTickCount" as GetTickCount_t)
                    .expect("global tick");
            let _ = f();
        }
    }
}
