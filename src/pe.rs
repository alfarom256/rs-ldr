use core::ffi::c_void;

use crate::hash::hash_export_name;
use crate::{FARPROC, HMODULE};

const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x20B;
#[cfg(feature = "syscalls")]
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

#[derive(Clone, Copy)]
pub struct PeView {
    pub base: *const u8,
    pub size: usize,
    pub e_lfanew: usize,
}

#[derive(Clone, Copy)]
pub struct ExportDir {
    pub base: *const u8,
    pub image_size: usize,
    pub export_rva: usize,
    pub export_size: usize,
    pub num_functions: usize,
    pub num_names: usize,
    pub ordinal_base: u32,
    pub funcs: *const u32,
    pub names: *const u32,
    pub ords: *const u16,
}

#[inline]
fn rva_in(rva: usize, len: usize, image_size: usize) -> bool {
    if rva == 0 || len == 0 {
        return false;
    }
    match rva.checked_add(len) {
        Some(end) => end <= image_size,
        None => false,
    }
}

/// # Safety
/// `module` must be a mapped PE image (or a test buffer laid out as one).
pub unsafe fn pe_view(module: HMODULE) -> Option<PeView> {
    if module.is_null() {
        return None;
    }
    let base = module as *const u8;
    let mz = core::ptr::read_unaligned(base as *const u16);
    if mz != IMAGE_DOS_SIGNATURE {
        return None;
    }
    let e_lfanew = core::ptr::read_unaligned(base.add(0x3C) as *const u32) as usize;
    if e_lfanew < 0x40 || e_lfanew > 0x1000 {
        return None;
    }
    let nt = base.add(e_lfanew);
    let sig = core::ptr::read_unaligned(nt as *const u32);
    if sig != IMAGE_NT_SIGNATURE {
        return None;
    }
    let magic = core::ptr::read_unaligned(nt.add(24) as *const u16);
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
        return None;
    }
    let size_of_image = core::ptr::read_unaligned(nt.add(0x50) as *const u32) as usize;
    if size_of_image < e_lfanew.saturating_add(0x90) || size_of_image > 0x4000_0000 {
        return None;
    }
    Some(PeView {
        base,
        size: size_of_image,
        e_lfanew,
    })
}

/// # Safety
/// `module` must be a valid loaded HMODULE (or a synthetic PE for tests).
pub unsafe fn export_dir(module: HMODULE) -> Option<ExportDir> {
    let pe = pe_view(module)?;
    let nt = pe.base.add(pe.e_lfanew);
    let export_rva = core::ptr::read_unaligned(nt.add(0x88) as *const u32) as usize;
    let export_size = core::ptr::read_unaligned(nt.add(0x8C) as *const u32) as usize;
    if !rva_in(export_rva, export_size, pe.size) || export_size < 0x28 {
        return None;
    }
    let exp = pe.base.add(export_rva);
    let ordinal_base = core::ptr::read_unaligned(exp.add(0x10) as *const u32);
    let num_functions = core::ptr::read_unaligned(exp.add(0x14) as *const u32) as usize;
    let num_names = core::ptr::read_unaligned(exp.add(0x18) as *const u32) as usize;
    if num_functions == 0 || num_functions > 0x10000 || num_names > 0x10000 || num_names > num_functions
    {
        return None;
    }
    let funcs_rva = core::ptr::read_unaligned(exp.add(0x1C) as *const u32) as usize;
    let names_rva = core::ptr::read_unaligned(exp.add(0x20) as *const u32) as usize;
    let ords_rva = core::ptr::read_unaligned(exp.add(0x24) as *const u32) as usize;
    let funcs_len = num_functions.checked_mul(4)?;
    if !rva_in(funcs_rva, funcs_len, pe.size) {
        return None;
    }
    if num_names > 0 {
        let names_len = num_names.checked_mul(4)?;
        let ords_len = num_names.checked_mul(2)?;
        if !rva_in(names_rva, names_len, pe.size) || !rva_in(ords_rva, ords_len, pe.size) {
            return None;
        }
    }
    Some(ExportDir {
        base: pe.base,
        image_size: pe.size,
        export_rva,
        export_size,
        ordinal_base,
        num_functions,
        num_names,
        funcs: pe.base.add(funcs_rva) as *const u32,
        names: pe.base.add(names_rva) as *const u32,
        ords: pe.base.add(ords_rva) as *const u16,
    })
}

#[inline]
pub fn is_forwarder(rva: usize, ed: &ExportDir) -> bool {
    rva >= ed.export_rva && rva < ed.export_rva.saturating_add(ed.export_size)
}

/// # Safety
/// `module` must be a mapped image.
pub unsafe fn module_slice(module: HMODULE) -> Option<&'static [u8]> {
    let pe = pe_view(module)?;
    Some(core::slice::from_raw_parts(pe.base, pe.size))
}

/// Walk executable sections. `f` returns `false` to stop.
///
/// # Safety
/// `module` must be a mapped PE32+ image.
#[cfg(feature = "syscalls")]
pub unsafe fn for_each_exec_range(module: HMODULE, mut f: impl FnMut(*const u8, usize) -> bool) {
    let Some(pe) = pe_view(module) else {
        return;
    };
    let nt = pe.base.add(pe.e_lfanew);
    let num_sections = core::ptr::read_unaligned(nt.add(6) as *const u16) as usize;
    let opt_size = core::ptr::read_unaligned(nt.add(20) as *const u16) as usize;
    if num_sections == 0 || num_sections > 96 || opt_size > 0x400 {
        return;
    }
    let sec = nt.add(24 + opt_size);
    let mut i = 0;
    while i < num_sections {
        let s = sec.add(i * 40);
        let va = core::ptr::read_unaligned(s.add(12) as *const u32) as usize;
        let vsz = core::ptr::read_unaligned(s.add(8) as *const u32) as usize;
        let chars = core::ptr::read_unaligned(s.add(36) as *const u32);
        if (chars & IMAGE_SCN_MEM_EXECUTE) != 0 && rva_in(va, vsz.max(1), pe.size) {
            if !f(pe.base.add(va), vsz) {
                return;
            }
        }
        i += 1;
    }
}

#[cfg(feature = "syscalls")]
pub unsafe fn find_syscall_gadget(module: HMODULE) -> Option<*const u8> {
    let mut hit = None;
    for_each_exec_range(module, |p, n| {
        let mut i: usize = 0;
        while i.saturating_add(2) < n {
            if *p.add(i) == 0x0F && *p.add(i + 1) == 0x05 && *p.add(i + 2) == 0xC3 {
                hit = Some(p.add(i));
                return false;
            }
            i += 1;
        }
        true
    });
    hit
}

pub unsafe fn lookup_export_rva(ed: &ExportDir, fn_hash: u32) -> Option<usize> {
    let mut i = 0;
    while i < ed.num_names {
        let name_rva = core::ptr::read_unaligned(ed.names.add(i)) as usize;
        if !rva_in(name_rva, 1, ed.image_size) {
            i += 1;
            continue;
        }
        let name_ptr = ed.base.add(name_rva);
        if hash_export_name(name_ptr) == fn_hash {
            let ord = core::ptr::read_unaligned(ed.ords.add(i)) as usize;
            if ord >= ed.num_functions {
                return None;
            }
            let rva = core::ptr::read_unaligned(ed.funcs.add(ord)) as usize;
            if rva == 0 {
                return None;
            }
            return Some(rva);
        }
        i += 1;
    }
    None
}

pub unsafe fn rva_as_proc(ed: &ExportDir, rva: usize) -> Option<FARPROC> {
    if rva == 0 || rva >= ed.image_size {
        return None;
    }
    Some(ed.base.add(rva) as *mut c_void)
}
