use core::arch::asm;
use core::ffi::c_void;

use crate::hash::hash_wide_ci;
use crate::HMODULE;

const LDR_OFF_IN_PEB: usize = 0x18;
const APISET_OFF_IN_PEB: usize = 0x68;
const IN_LOAD_ORDER_LIST_OFF: usize = 0x10;
const IN_MEMORY_ORDER_LIST_OFF: usize = 0x20;
const MAX_MODULES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleList {
    InLoadOrder,
    InMemoryOrder,
}

#[inline(always)]
pub unsafe fn peb() -> *const u8 {
    let p: usize;
    asm!("mov {out}, gs:[0x60]",
         out = out(reg) p,
         options(nostack, preserves_flags, readonly));
    p as *const u8
}

pub unsafe fn apiset_map() -> *const u8 {
    let p = peb();
    if p.is_null() {
        return core::ptr::null();
    }
    *(p.add(APISET_OFF_IN_PEB) as *const *const u8)
}

pub unsafe fn find_loaded_module(name_hash_ci: u32) -> Option<HMODULE> {
    find_loaded_module_in(name_hash_ci, ModuleList::InLoadOrder)
        .or_else(|| find_loaded_module_in(name_hash_ci, ModuleList::InMemoryOrder))
}

pub unsafe fn find_loaded_module_in(
    name_hash_ci: u32,
    list: ModuleList,
) -> Option<HMODULE> {
    let peb_p = peb();
    if peb_p.is_null() {
        return None;
    }
    let ldr = *(peb_p.add(LDR_OFF_IN_PEB) as *const *const u8);
    if ldr.is_null() {
        return None;
    }
    let (list_off, base_off, name_off) = match list {
        ModuleList::InLoadOrder => (IN_LOAD_ORDER_LIST_OFF, 0x30usize, 0x58usize),
        ModuleList::InMemoryOrder => (IN_MEMORY_ORDER_LIST_OFF, 0x20usize, 0x48usize),
    };
    let list_head = ldr.add(list_off);
    let mut cur = *(list_head as *const *const u8);
    let mut n = 0usize;
    while !cur.is_null() && cur != list_head && n < MAX_MODULES {
        n += 1;
        let name_len_bytes = *(cur.add(name_off) as *const u16) as usize;
        let name_buf = *(cur.add(name_off + 8) as *const *const u16);
        if !name_buf.is_null()
            && name_len_bytes >= 2
            && name_len_bytes < 0x1000
            && name_len_bytes % 2 == 0
        {
            if hash_wide_ci(name_buf, name_len_bytes / 2) == name_hash_ci {
                let base = *(cur.add(base_off) as *const *mut c_void);
                if !base.is_null() {
                    return Some(base);
                }
            }
        }
        cur = *(cur as *const *const u8);
    }
    None
}

/// nth entry in InLoadOrder (0 = the process image, 1 = typically ntdll).
pub unsafe fn module_at_load_index(idx: usize) -> Option<HMODULE> {
    let peb_p = peb();
    if peb_p.is_null() {
        return None;
    }
    let ldr = *(peb_p.add(LDR_OFF_IN_PEB) as *const *const u8);
    if ldr.is_null() {
        return None;
    }
    let list_head = ldr.add(IN_LOAD_ORDER_LIST_OFF);
    let mut cur = *(list_head as *const *const u8);
    let mut n = 0usize;
    let mut seen = 0usize;
    while !cur.is_null() && cur != list_head && n < MAX_MODULES {
        n += 1;
        if seen == idx {
            let base = *(cur.add(0x30) as *const *mut c_void);
            if !base.is_null() {
                return Some(base);
            }
            return None;
        }
        seen += 1;
        cur = *(cur as *const *const u8);
    }
    None
}

pub unsafe fn ntdll_by_order() -> Option<HMODULE> {
    module_at_load_index(1)
}
