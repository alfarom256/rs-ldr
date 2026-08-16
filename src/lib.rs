//! `rs-ldr` — hash-based dynamic WinAPI resolution.

#![no_std]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use core::ffi::c_void;
use core::ptr;

pub type HMODULE = *mut c_void;
pub type FARPROC = *mut c_void;
pub type NTSTATUS = i32;

mod hash;
mod obf;
mod pe;
mod peb;
mod forward;

#[cfg(feature = "syscalls")]
pub mod syscalls;

#[cfg(feature = "global")]
pub mod global;

#[cfg(feature = "intrinsics")]
pub mod intrinsics;

pub use hash::{hash_ascii, hash_ascii_ci, hash_export_name, hash_wide_ci, MAX_EXPORT_NAME};
pub use obf::{
    obf_key_byte, obf_key_byte_seeded, obf_xform, obf_xform_seeded, ObfBuf, ObfBytes,
};
pub use pe::{export_dir, is_forwarder, module_slice, ExportDir, PeView};
pub use peb::{
    find_loaded_module, find_loaded_module_in, module_at_load_index, ntdll_by_order, peb,
    ModuleList,
};

#[cfg(feature = "salt")]
pub const SALT: u32 = parse_hex_u32(env!("RS_LDR_SALT").as_bytes());

#[cfg(not(feature = "salt"))]
pub const SALT: u32 = 0;

#[cfg(feature = "salt")]
const fn parse_hex_u32(s: &[u8]) -> u32 {
    let mut acc: u32 = 0;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        };
        acc = (acc << 4) | d as u32;
        i += 1;
    }
    acc
}

#[macro_export]
macro_rules! obf {
    ($s:literal) => {{
        const B: &[u8] = $s.as_bytes();
        const N: usize = B.len();
        const SEED: u32 = $crate::hash_ascii(B);
        const ENC: [u8; N] = $crate::obf_xform_seeded::<N>(B, SEED);
        $crate::ObfBytes::<N>::from_encoded_seeded(ENC, SEED)
    }};
}

#[macro_export]
macro_rules! obf_str {
    ($name:ident = $s:literal, $body:block) => {{
        let __obf_buf = $crate::obf!($s).decoded();
        let $name: &str = unsafe { __obf_buf.as_str() };
        $body
    }};
}

#[macro_export]
macro_rules! winapi_type {
    ($alias:ident = extern "C" fn($($arg:ident: $argty:ty),* $(,)?) -> $ret:ty) => {
        pub type $alias = unsafe extern "C" fn($($arg: $argty),*) -> $ret;
    };
    ($alias:ident = extern "C" fn($($arg:ident: $argty:ty),* $(,)?)) => {
        pub type $alias = unsafe extern "C" fn($($arg: $argty),*);
    };
    ($alias:ident = fn($($arg:ident: $argty:ty),* $(,)?) -> $ret:ty) => {
        pub type $alias = unsafe extern "system" fn($($arg: $argty),*) -> $ret;
    };
    ($alias:ident = fn($($arg:ident: $argty:ty),* $(,)?)) => {
        pub type $alias = unsafe extern "system" fn($($arg: $argty),*);
    };
}

#[macro_export]
macro_rules! hash {
    ($s:literal) => {{
        const H: u32 = $crate::hash_ascii($s.as_bytes());
        H
    }};
}

#[macro_export]
macro_rules! hash_ci {
    ($s:literal) => {{
        const H: u32 = $crate::hash_ascii_ci($s.as_bytes());
        H
    }};
}

#[macro_export]
macro_rules! resolve_api {
    ($api:expr, $module:literal :: $sym:literal as $ty:ty) => {{
        const MH: u32 = $crate::hash_ascii_ci($module.as_bytes());
        const FH: u32 = $crate::hash_ascii($sym.as_bytes());
        $api.resolve(MH, FH)
            .map(|p| ::core::mem::transmute::<$crate::FARPROC, $ty>(p))
    }};
}

#[macro_export]
macro_rules! ssn {
    ($resolver:expr, $sym:literal) => {{
        const H: u32 = $crate::hash_ascii($sym.as_bytes());
        $resolver.get(H)
    }};
}

#[macro_export]
macro_rules! syscall_stub {
    ($resolver:expr, $sym:literal) => {{
        const H: u32 = $crate::hash_ascii($sym.as_bytes());
        $resolver.stub(H)
    }};
}

#[macro_export]
macro_rules! syscall_site {
    ($resolver:expr, $sym:literal) => {{
        const H: u32 = $crate::hash_ascii($sym.as_bytes());
        $resolver.syscall_site(H)
    }};
}

#[macro_export]
macro_rules! resolve_global {
    ($module:literal :: $sym:literal as $ty:ty) => {{
        const MH: u32 = $crate::hash_ascii_ci($module.as_bytes());
        const FH: u32 = $crate::hash_ascii($sym.as_bytes());
        $crate::global::with(|api| {
            api.resolve(MH, FH)
                .map(|p| ::core::mem::transmute::<$crate::FARPROC, $ty>(p))
        })
    }};
}

#[cfg(not(target_arch = "x86_64"))]
compile_error!("rs-ldr currently supports only x86_64 (gs:[0x60] PEB access)");

const FN_CAP: usize = 128;
const MAX_FORWARD_DEPTH: u32 = 32;

#[derive(Clone, Copy)]
struct ModEntry {
    name_hash: u32,
    base: HMODULE,
}

#[derive(Clone, Copy)]
struct FnEntry {
    mod_hash: u32,
    fn_hash: u32,
    ptr: FARPROC,
}

#[repr(C)]
pub struct UNICODE_STRING {
    pub length: u16,
    pub max_length: u16,
    pub buffer: *const u16,
}

winapi_type!(LdrLoadDll_t = fn(
    path: *const u16,
    flags: *mut u32,
    dll_name: *const UNICODE_STRING,
    handle_out: *mut HMODULE,
) -> NTSTATUS);

pub struct DynApi<const CAP: usize = 32> {
    modules: [ModEntry; CAP],
    len: usize,
    fns: [FnEntry; FN_CAP],
    fn_len: usize,
    ldr_load_dll: Option<LdrLoadDll_t>,
}

impl DynApi<32> {
    pub fn new() -> Self {
        DynApi::<32>::new_sized()
    }
}

impl<const CAP: usize> DynApi<CAP> {
    pub fn new_sized() -> Self {
        let mut me = Self {
            modules: [ModEntry {
                name_hash: 0,
                base: ptr::null_mut(),
            }; CAP],
            len: 0,
            fns: [FnEntry {
                mod_hash: 0,
                fn_hash: 0,
                ptr: ptr::null_mut(),
            }; FN_CAP],
            fn_len: 0,
            ldr_load_dll: None,
        };
        let ntdll_hash = hash_ascii_ci(b"ntdll.dll");
        let ntdll = unsafe {
            peb::find_loaded_module(ntdll_hash).or_else(|| peb::ntdll_by_order())
        };
        if let Some(b) = ntdll {
            me.insert(ntdll_hash, b);
        }
        me
    }

    pub fn get(&self, name_hash_ci: u32) -> Option<HMODULE> {
        for i in 0..self.len {
            if self.modules[i].name_hash == name_hash_ci {
                return Some(self.modules[i].base);
            }
        }
        None
    }

    pub fn get_or_resolve(&mut self, name_hash_ci: u32) -> Option<HMODULE> {
        if let Some(b) = self.get(name_hash_ci) {
            return Some(b);
        }
        let base = unsafe { peb::find_loaded_module(name_hash_ci)? };
        self.insert(name_hash_ci, base);
        Some(base)
    }

    pub fn insert(&mut self, name_hash_ci: u32, base: HMODULE) -> bool {
        if base.is_null() {
            return false;
        }
        for i in 0..self.len {
            if self.modules[i].name_hash == name_hash_ci {
                self.modules[i].base = base;
                return true;
            }
        }
        if self.len >= CAP {
            return false;
        }
        self.modules[self.len] = ModEntry {
            name_hash: name_hash_ci,
            base,
        };
        self.len += 1;
        true
    }

    fn fn_get(&self, mod_hash: u32, fn_hash: u32) -> Option<FARPROC> {
        for i in 0..self.fn_len {
            if self.fns[i].mod_hash == mod_hash && self.fns[i].fn_hash == fn_hash {
                return Some(self.fns[i].ptr);
            }
        }
        None
    }

    fn fn_put(&mut self, mod_hash: u32, fn_hash: u32, ptr: FARPROC) {
        if ptr.is_null() {
            return;
        }
        for i in 0..self.fn_len {
            if self.fns[i].mod_hash == mod_hash && self.fns[i].fn_hash == fn_hash {
                self.fns[i].ptr = ptr;
                return;
            }
        }
        if self.fn_len >= FN_CAP {
            return;
        }
        self.fns[self.fn_len] = FnEntry {
            mod_hash,
            fn_hash,
            ptr,
        };
        self.fn_len += 1;
    }

    /// # Safety
    /// `module` must be a valid loaded HMODULE.
    pub unsafe fn resolve_in(&mut self, module: HMODULE, fn_hash: u32) -> Option<FARPROC> {
        self.resolve_in_d(module, fn_hash, 0)
    }

    unsafe fn resolve_in_d(
        &mut self,
        module: HMODULE,
        fn_hash: u32,
        depth: u32,
    ) -> Option<FARPROC> {
        if depth >= MAX_FORWARD_DEPTH {
            return None;
        }
        let ed = pe::export_dir(module)?;
        let rva = pe::lookup_export_rva(&ed, fn_hash)?;
        self.resolve_rva_or_forward(module, rva, depth)
    }

    /// # Safety
    /// `module` must be a valid loaded HMODULE.
    pub unsafe fn resolve_in_ordinal(&mut self, module: HMODULE, ordinal: u16) -> Option<FARPROC> {
        self.resolve_in_ordinal_d(module, ordinal, 0)
    }

    unsafe fn resolve_in_ordinal_d(
        &mut self,
        module: HMODULE,
        ordinal: u16,
        depth: u32,
    ) -> Option<FARPROC> {
        if depth >= MAX_FORWARD_DEPTH {
            return None;
        }
        let ed = pe::export_dir(module)?;
        let idx = (ordinal as u32).wrapping_sub(ed.ordinal_base) as usize;
        if idx >= ed.num_functions {
            return None;
        }
        let fn_rva = core::ptr::read_unaligned(ed.funcs.add(idx)) as usize;
        if fn_rva == 0 {
            return None;
        }
        self.resolve_rva_or_forward(module, fn_rva, depth)
    }

    pub fn resolve(&mut self, module_hash_ci: u32, fn_hash: u32) -> Option<FARPROC> {
        if let Some(p) = self.fn_get(module_hash_ci, fn_hash) {
            return Some(p);
        }
        let m = self.get_or_resolve(module_hash_ci)?;
        let p = unsafe { self.resolve_in(m, fn_hash)? };
        self.fn_put(module_hash_ci, fn_hash, p);
        Some(p)
    }

    pub fn load(&mut self, name_ascii: &[u8]) -> Option<HMODULE> {
        let hash = hash::hash_ascii_ci_runtime(name_ascii);

        if let Some(b) = self.get(hash) {
            return Some(b);
        }
        if let Some(b) = unsafe { peb::find_loaded_module(hash) } {
            self.insert(hash, b);
            return Some(b);
        }

        let ldr = match self.ldr_load_dll {
            Some(f) => f,
            None => {
                let ntdll = self.get_or_resolve(hash_ascii_ci(b"ntdll.dll"))?;
                let raw = unsafe { self.resolve_in(ntdll, hash_ascii(b"LdrLoadDll"))? };
                let f: LdrLoadDll_t = unsafe { core::mem::transmute(raw) };
                self.ldr_load_dll = Some(f);
                f
            }
        };

        if name_ascii.is_empty() || name_ascii.len() > 255 {
            return None;
        }
        let mut wbuf = [0u16; 256];
        for (i, &b) in name_ascii.iter().enumerate() {
            wbuf[i] = b as u16;
        }
        let byte_len = name_ascii.len() * 2;
        let ustr = UNICODE_STRING {
            length: byte_len as u16,
            max_length: (byte_len + 2) as u16,
            buffer: wbuf.as_ptr(),
        };
        let mut handle: HMODULE = ptr::null_mut();
        let status = unsafe { ldr(ptr::null(), ptr::null_mut(), &ustr, &mut handle) };
        if status < 0 || handle.is_null() {
            return None;
        }
        self.insert(hash, handle);
        Some(handle)
    }

    unsafe fn resolve_rva_or_forward(
        &mut self,
        module: HMODULE,
        fn_rva: usize,
        depth: u32,
    ) -> Option<FARPROC> {
        if depth >= MAX_FORWARD_DEPTH {
            return None;
        }
        let ed = pe::export_dir(module)?;
        if !pe::is_forwarder(fn_rva, &ed) {
            return pe::rva_as_proc(&ed, fn_rva);
        }
        if fn_rva >= ed.image_size {
            return None;
        }
        let parsed = forward::parse_forwarder(ed.base.add(fn_rva))?;
        let target = self.resolve_forward_module(&parsed)?;
        match parsed.target {
            forward::Forwarded::Name(h) => self.resolve_in_d(target, h, depth + 1),
            forward::Forwarded::Ordinal(o) => self.resolve_in_ordinal_d(target, o, depth + 1),
        }
    }

    fn resolve_forward_module(&mut self, p: &forward::ParsedForwarder) -> Option<HMODULE> {
        if let Some(b) = self.get_or_resolve(p.dll_hash) {
            return Some(b);
        }
        let name = &p.dll[..p.dll_len];
        if let Some(b) = unsafe { forward::resolve_apiset(name) } {
            self.insert(p.dll_hash, b);
            return Some(b);
        }
        self.load(name)
    }

    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn fn_cache_len(&self) -> usize {
        self.fn_len
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, HMODULE)> + '_ {
        self.modules[..self.len]
            .iter()
            .map(|m| (m.name_hash, m.base))
    }
}

impl Default for DynApi<32> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
