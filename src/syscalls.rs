//! Pluggable syscall-number resolution.
//!
//! [`DirectResolver`] requires an unhooked `mov r10, rcx; mov eax, ssn; syscall`
//! stub. [`HalosGateResolver`] recovers SSNs from neighboring 32-byte stubs.
//! [`TartarusGateResolver`] follows relative / RIP-relative jumps first.

use core::ffi::c_void;
use core::ptr;

use crate::hash::hash_export_name;
use crate::pe::{export_dir, find_syscall_gadget, is_forwarder, pe_view};
use crate::HMODULE;

pub trait SyscallResolver {
    /// Walk `module`'s exports and populate this resolver's cache.
    /// Returns the number of entries added.
    ///
    /// # Safety
    /// `module` must be a valid loaded HMODULE.
    unsafe fn extract(&mut self, module: HMODULE) -> usize;

    fn get(&self, name_hash: u32) -> Option<u32>;

    /// Stub start (export VA).
    fn stub(&self, name_hash: u32) -> Option<*const u8>;

    /// Address of `syscall` (`0F 05`) for this export, if known.
    fn syscall_site(&self, _name_hash: u32) -> Option<*const u8> {
        None
    }

    /// A `syscall; ret` gadget inside the extracted module, if scanned.
    fn gadget(&self) -> Option<*const u8> {
        None
    }

    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

const SSN_CAP: usize = 1024;
const STUB_SCAN: usize = 24;

#[derive(Clone, Copy)]
struct SsnEntry {
    name_hash: u32,
    ssn: u32,
    stub: *const u8,
    syscall_site: *const u8,
}

fn empty_entries() -> [SsnEntry; SSN_CAP] {
    [SsnEntry {
        name_hash: 0,
        ssn: 0,
        stub: ptr::null(),
        syscall_site: ptr::null(),
    }; SSN_CAP]
}

/// Scan an unhooked x64 syscall stub:
/// `4C 8B D1  B8 <ssn>  ...  0F 05`.
pub unsafe fn ssn_from_stub(stub: *const u8) -> Option<(u32, *const u8)> {
    if stub.is_null() {
        return None;
    }
    let b0 = *stub;
    if b0 == 0xE9 || b0 == 0xEB || (b0 == 0xFF && *stub.add(1) == 0x25) {
        return None;
    }
    if *stub != 0x4C || *stub.add(1) != 0x8B || *stub.add(2) != 0xD1 {
        return None;
    }
    if *stub.add(3) != 0xB8 {
        return None;
    }
    let ssn = core::ptr::read_unaligned(stub.add(4) as *const u32);
    if ssn >= 0x10000 {
        return None;
    }
    let mut i = 8usize;
    while i + 1 < 8 + STUB_SCAN {
        if *stub.add(i) == 0x0F && *stub.add(i + 1) == 0x05 {
            return Some((ssn, stub.add(i)));
        }
        i += 1;
    }
    None
}

pub unsafe fn follow_hook(stub: *const u8) -> *const u8 {
    if stub.is_null() {
        return stub;
    }
    let b0 = *stub;
    if b0 == 0xE9 {
        let rel = core::ptr::read_unaligned(stub.add(1) as *const i32);
        return stub.add(5).offset(rel as isize);
    }
    if b0 == 0xEB {
        let rel = *stub.add(1) as i8;
        return stub.add(2).offset(rel as isize);
    }
    if b0 == 0xFF && *stub.add(1) == 0x25 {
        let disp = core::ptr::read_unaligned(stub.add(2) as *const i32);
        let slot = stub.add(6).offset(disp as isize) as *const *const u8;
        let dest = *slot;
        if !dest.is_null() {
            return dest;
        }
    }
    stub
}

/// Halo's Gate: 32-byte stride neighbor walk. `ssn ± i` from an unhooked neighbor.
pub unsafe fn ssn_halos(
    stub: *const u8,
    image_base: *const u8,
    image_size: usize,
) -> Option<(u32, *const u8)> {
    if let Some(x) = ssn_from_stub(stub) {
        return Some(x);
    }
    let stub_u = stub as usize;
    let base_u = image_base as usize;
    let end_u = base_u.saturating_add(image_size);
    if stub_u < base_u || stub_u >= end_u {
        return None;
    }
    for i in 1..256u32 {
        let delta = (i as usize) * 32;
        let down = stub_u.saturating_add(delta);
        if down.saturating_add(16) < end_u {
            if let Some((ssn, site)) = ssn_from_stub(down as *const u8) {
                return Some((ssn.wrapping_sub(i), site));
            }
        }
        if stub_u >= base_u.saturating_add(delta) {
            let up = stub_u - delta;
            if up >= base_u {
                if let Some((ssn, site)) = ssn_from_stub(up as *const u8) {
                    return Some((ssn.wrapping_add(i), site));
                }
            }
        }
    }
    None
}

pub unsafe fn ssn_tartarus(
    stub: *const u8,
    image_base: *const u8,
    image_size: usize,
) -> Option<(u32, *const u8)> {
    if let Some(x) = ssn_from_stub(stub) {
        return Some(x);
    }
    let dest = follow_hook(stub);
    if dest != stub {
        if let Some(x) = ssn_from_stub(dest) {
            return Some(x);
        }
        if let Some(x) = ssn_halos(dest, image_base, image_size) {
            return Some(x);
        }
    }
    ssn_halos(stub, image_base, image_size)
}

struct ResolverCore {
    entries: [SsnEntry; SSN_CAP],
    len: usize,
    gadget: *const u8,
}

impl ResolverCore {
    fn new() -> Self {
        Self {
            entries: empty_entries(),
            len: 0,
            gadget: ptr::null(),
        }
    }

    fn contains(&self, name_hash: u32) -> bool {
        (0..self.len).any(|i| self.entries[i].name_hash == name_hash)
    }

    fn push(&mut self, name_hash: u32, ssn: u32, stub: *const u8, site: *const u8) -> bool {
        if self.len >= SSN_CAP || self.contains(name_hash) {
            return false;
        }
        self.entries[self.len] = SsnEntry {
            name_hash,
            ssn,
            stub,
            syscall_site: site,
        };
        self.len += 1;
        true
    }

    fn lookup(&self, name_hash: u32) -> Option<&SsnEntry> {
        (0..self.len).find_map(|i| {
            if self.entries[i].name_hash == name_hash {
                Some(&self.entries[i])
            } else {
                None
            }
        })
    }
}

unsafe fn extract_with(
    core: &mut ResolverCore,
    module: HMODULE,
    recover: impl Fn(*const u8, *const u8, usize) -> Option<(u32, *const u8)>,
) -> usize {
    let ed = match export_dir(module) {
        Some(e) => e,
        None => return 0,
    };
    let pe = match pe_view(module) {
        Some(p) => p,
        None => return 0,
    };
    if core.gadget.is_null() {
        if let Some(g) = find_syscall_gadget(module) {
            core.gadget = g;
        }
    }
    let mut added = 0;
    let mut i = 0;
    while i < ed.num_names {
        let name_rva = *ed.names.add(i) as usize;
        if name_rva == 0 || name_rva >= ed.image_size {
            i += 1;
            continue;
        }
        let name_ptr = ed.base.add(name_rva);
        let first = *name_ptr;
        let second = *name_ptr.add(1);
        if (first == b'N' && second == b't') || (first == b'Z' && second == b'w') {
            let ord = *ed.ords.add(i) as usize;
            if ord < ed.num_functions {
                let fn_rva = *ed.funcs.add(ord) as usize;
                if fn_rva != 0 && !is_forwarder(fn_rva, &ed) && fn_rva < ed.image_size {
                    let stub = ed.base.add(fn_rva);
                    if let Some((ssn, site)) = recover(stub, pe.base, pe.size) {
                        if core.push(hash_export_name(name_ptr), ssn, stub, site) {
                            added += 1;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    added
}

pub struct DirectResolver {
    core: ResolverCore,
}

impl DirectResolver {
    pub fn new() -> Self {
        Self {
            core: ResolverCore::new(),
        }
    }
}

impl Default for DirectResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SyscallResolver for DirectResolver {
    unsafe fn extract(&mut self, module: HMODULE) -> usize {
        extract_with(&mut self.core, module, |stub, _, _| unsafe {
            ssn_from_stub(stub)
        })
    }
    fn get(&self, name_hash: u32) -> Option<u32> {
        self.core.lookup(name_hash).map(|e| e.ssn)
    }
    fn stub(&self, name_hash: u32) -> Option<*const u8> {
        self.core.lookup(name_hash).map(|e| e.stub)
    }
    fn syscall_site(&self, name_hash: u32) -> Option<*const u8> {
        self.core
            .lookup(name_hash)
            .map(|e| e.syscall_site)
            .filter(|p| !p.is_null())
    }
    fn gadget(&self) -> Option<*const u8> {
        if self.core.gadget.is_null() {
            None
        } else {
            Some(self.core.gadget)
        }
    }
    fn len(&self) -> usize {
        self.core.len
    }
}

pub struct HalosGateResolver {
    core: ResolverCore,
}

impl HalosGateResolver {
    pub fn new() -> Self {
        Self {
            core: ResolverCore::new(),
        }
    }
}

impl Default for HalosGateResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SyscallResolver for HalosGateResolver {
    unsafe fn extract(&mut self, module: HMODULE) -> usize {
        extract_with(&mut self.core, module, |stub, base, size| unsafe {
            ssn_halos(stub, base, size)
        })
    }
    fn get(&self, name_hash: u32) -> Option<u32> {
        self.core.lookup(name_hash).map(|e| e.ssn)
    }
    fn stub(&self, name_hash: u32) -> Option<*const u8> {
        self.core.lookup(name_hash).map(|e| e.stub)
    }
    fn syscall_site(&self, name_hash: u32) -> Option<*const u8> {
        self.core
            .lookup(name_hash)
            .map(|e| e.syscall_site)
            .filter(|p| !p.is_null())
    }
    fn gadget(&self) -> Option<*const u8> {
        if self.core.gadget.is_null() {
            None
        } else {
            Some(self.core.gadget)
        }
    }
    fn len(&self) -> usize {
        self.core.len
    }
}

pub struct TartarusGateResolver {
    core: ResolverCore,
}

impl TartarusGateResolver {
    pub fn new() -> Self {
        Self {
            core: ResolverCore::new(),
        }
    }
}

impl Default for TartarusGateResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SyscallResolver for TartarusGateResolver {
    unsafe fn extract(&mut self, module: HMODULE) -> usize {
        extract_with(&mut self.core, module, |stub, base, size| unsafe {
            ssn_tartarus(stub, base, size)
        })
    }
    fn get(&self, name_hash: u32) -> Option<u32> {
        self.core.lookup(name_hash).map(|e| e.ssn)
    }
    fn stub(&self, name_hash: u32) -> Option<*const u8> {
        self.core.lookup(name_hash).map(|e| e.stub)
    }
    fn syscall_site(&self, name_hash: u32) -> Option<*const u8> {
        self.core
            .lookup(name_hash)
            .map(|e| e.syscall_site)
            .filter(|p| !p.is_null())
    }
    fn gadget(&self) -> Option<*const u8> {
        if self.core.gadget.is_null() {
            None
        } else {
            Some(self.core.gadget)
        }
    }
    fn len(&self) -> usize {
        self.core.len
    }
}

/// Map `\KnownDlls\ntdll.dll` read-only and return the view base.
/// Caller must unmap with `NtUnmapViewOfSection`.
///
/// # Safety
/// `open` / `map` must be valid `NtOpenSection` / `NtMapViewOfSection`.
pub unsafe fn map_ntdll_knowndlls(
    nt_open_section: unsafe extern "system" fn(
        *mut *mut c_void,
        u32,
        *const ObjectAttributes,
    ) -> i32,
    nt_map_view: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *mut *mut c_void,
        usize,
        usize,
        *mut i64,
        *mut usize,
        u32,
        u32,
        u32,
    ) -> i32,
) -> Option<(*mut c_void, usize)> {
    let name = [
        b'\\' as u16, b'K' as u16, b'n' as u16, b'o' as u16, b'w' as u16,
        b'n' as u16, b'D' as u16, b'l' as u16, b'l' as u16, b's' as u16,
        b'\\' as u16, b'n' as u16, b't' as u16, b'd' as u16, b'l' as u16,
        b'l' as u16, b'.' as u16, b'd' as u16, b'l' as u16, b'l' as u16,
    ];
    let ustr = crate::UNICODE_STRING {
        length: (name.len() * 2) as u16,
        max_length: (name.len() * 2) as u16,
        buffer: name.as_ptr(),
    };
    let oa = ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        root: ptr::null_mut(),
        object_name: &ustr,
        attributes: 0x40, // OBJ_CASE_INSENSITIVE
        sec_desc: ptr::null_mut(),
        sec_qos: ptr::null_mut(),
    };
    let mut section: *mut c_void = ptr::null_mut();
    let st = nt_open_section(&mut section, 0x0004, &oa); // SECTION_MAP_READ
    if st < 0 || section.is_null() {
        return None;
    }
    let mut base: *mut c_void = ptr::null_mut();
    let mut view_size: usize = 0;
    let proc = usize::MAX as *mut c_void; // NtCurrentProcess
    let st = nt_map_view(
        section,
        proc,
        &mut base,
        0,
        0,
        ptr::null_mut(),
        &mut view_size,
        1, // ViewShare
        0,
        0x02, // PAGE_READONLY
    );
    if st < 0 || base.is_null() {
        return None;
    }
    Some((base, view_size))
}

#[repr(C)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root: *mut c_void,
    pub object_name: *const crate::UNICODE_STRING,
    pub attributes: u32,
    pub sec_desc: *mut c_void,
    pub sec_qos: *mut c_void,
}
