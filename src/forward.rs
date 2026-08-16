use crate::hash::{hash_ascii_ci, hash_wide_ci};
use crate::peb::{apiset_map, find_loaded_module};
use crate::HMODULE;

const MAX_FORWARD: usize = 512;
const DLL_BUF: usize = 96;

pub enum Forwarded {
    Name(u32),
    Ordinal(u16),
}

pub struct ParsedForwarder {
    pub dll_hash: u32,
    pub target: Forwarded,
    pub dll: [u8; DLL_BUF],
    pub dll_len: usize,
}

/// Parse `TargetDll.TargetSym` or `TargetDll.#Ordinal`.
pub unsafe fn parse_forwarder(s: *const u8) -> Option<ParsedForwarder> {
    let mut len = 0usize;
    let mut last_dot: Option<usize> = None;
    while len < MAX_FORWARD {
        let c = *s.add(len);
        if c == 0 {
            break;
        }
        if c == b'.' {
            last_dot = Some(len);
        }
        len += 1;
    }
    let dot = last_dot?;
    if dot == 0 || dot + 1 >= len {
        return None;
    }

    let mut dll = [0u8; DLL_BUF];
    if dot >= DLL_BUF {
        return None;
    }
    let mut i = 0usize;
    while i < dot {
        let mut c = *s.add(i);
        if c >= b'A' && c <= b'Z' {
            c += 0x20;
        }
        dll[i] = c;
        i += 1;
    }
    let mut dll_len = dot;

    let has_dll = dll_len >= 4
        && dll[dll_len - 4] == b'.'
        && dll[dll_len - 3] == b'd'
        && dll[dll_len - 2] == b'l'
        && dll[dll_len - 1] == b'l';
    if !has_dll {
        if dll_len + 4 >= DLL_BUF {
            return None;
        }
        dll[dll_len] = b'.';
        dll[dll_len + 1] = b'd';
        dll[dll_len + 2] = b'l';
        dll[dll_len + 3] = b'l';
        dll_len += 4;
    }

    let dll_hash = hash_ascii_ci(&dll[..dll_len]);

    let sym_start = dot + 1;
    let target = if *s.add(sym_start) == b'#' {
        let mut ord: u32 = 0;
        let mut j = sym_start + 1;
        while j < len {
            let c = *s.add(j);
            if !(b'0'..=b'9').contains(&c) {
                return None;
            }
            ord = ord.wrapping_mul(10).wrapping_add((c - b'0') as u32);
            j += 1;
        }
        if ord > u16::MAX as u32 {
            return None;
        }
        Forwarded::Ordinal(ord as u16)
    } else {
        let mut h: u32 = 5381 ^ crate::SALT;
        let mut j = sym_start;
        while j < len {
            h = h.wrapping_mul(33).wrapping_add(*s.add(j) as u32);
            j += 1;
        }
        Forwarded::Name(h ^ crate::SALT)
    };

    Some(ParsedForwarder {
        dll_hash,
        target,
        dll,
        dll_len,
    })
}

// ---------------------------------------------------------------------------
// API Set v6 (Win10+)
// ---------------------------------------------------------------------------

#[repr(C)]
struct ApiSetNamespace {
    version: u32,
    size: u32,
    flags: u32,
    count: u32,
    entry_offset: u32,
    hash_offset: u32,
    hash_factor: u32,
}

#[repr(C)]
struct ApiSetHashEntry {
    hash: u32,
    index: u32,
}

#[repr(C)]
struct ApiSetNamespaceEntry {
    flags: u32,
    name_offset: u32,
    name_length: u32,
    hashed_length: u32,
    value_offset: u32,
    value_count: u32,
}

#[repr(C)]
struct ApiSetValueEntry {
    flags: u32,
    name_offset: u32,
    name_length: u32,
    value_offset: u32,
    value_length: u32,
}

fn apiset_hash(name: &[u16], factor: u32) -> u32 {
    let mut h: u32 = 0;
    for &c0 in name {
        let mut c = c0;
        if (b'a' as u16..=b'z' as u16).contains(&c) {
            c -= 0x20;
        }
        h = h.wrapping_mul(factor).wrapping_add(c as u32);
    }
    h
}

fn strip_dll_ascii(name: &[u8]) -> &[u8] {
    let n = name.len();
    if n >= 4 {
        let t = &name[n - 4..];
        if t.eq_ignore_ascii_case(b".dll") {
            return &name[..n - 4];
        }
    }
    name
}

/// Resolve an API-set DLL name (ASCII, with or without `.dll`) to the host
/// module already in the PEB. Returns `None` if the map is absent or the
/// host is not loaded.
pub unsafe fn resolve_apiset(dll_ascii: &[u8]) -> Option<HMODULE> {
    let map = apiset_map();
    if map.is_null() {
        return None;
    }
    let ns = &*(map as *const ApiSetNamespace);
    if ns.version < 6 || ns.count == 0 || ns.count > 0x4000 {
        return None;
    }

    let bare = strip_dll_ascii(dll_ascii);
    if bare.is_empty() || bare.len() > 80 {
        return None;
    }
    let mut wide = [0u16; 80];
    for (i, &b) in bare.iter().enumerate() {
        wide[i] = b as u16;
    }
    let wlen = bare.len();
    let hash = apiset_hash(&wide[..wlen], ns.hash_factor);

    let hash_table = map.add(ns.hash_offset as usize) as *const ApiSetHashEntry;
    let mut lo = 0isize;
    let mut hi = ns.count as isize - 1;
    let mut found: Option<u32> = None;
    while lo <= hi {
        let mid = (lo + hi) / 2;
        let e = &*hash_table.add(mid as usize);
        if e.hash < hash {
            lo = mid + 1;
        } else if e.hash > hash {
            hi = mid - 1;
        } else {
            found = Some(e.index);
            break;
        }
    }
    let index = found?;
    if index >= ns.count {
        return None;
    }

    let entries = map.add(ns.entry_offset as usize) as *const ApiSetNamespaceEntry;
    let ent = &*entries.add(index as usize);

    let name_chars = (ent.name_length / 2) as usize;
    if name_chars != wlen {
        // Hash collision — compare hashed prefix.
        let hashed_chars = (ent.hashed_length / 2) as usize;
        if hashed_chars != wlen {
            return None;
        }
    }
    let name_ptr = map.add(ent.name_offset as usize) as *const u16;
    let mut ok = true;
    let cmp_len = core::cmp::min(wlen, (ent.hashed_length / 2) as usize);
    let mut i = 0;
    while i < cmp_len {
        let mut a = *name_ptr.add(i);
        let mut b = wide[i];
        if (b'A' as u16..=b'Z' as u16).contains(&a) {
            a += 0x20;
        }
        if (b'A' as u16..=b'Z' as u16).contains(&b) {
            b += 0x20;
        }
        if a != b {
            ok = false;
            break;
        }
        i += 1;
    }
    if !ok {
        return None;
    }
    if ent.value_count == 0 {
        return None;
    }
    let values = map.add(ent.value_offset as usize) as *const ApiSetValueEntry;
    // Last value is the default host.
    let val = &*values.add(ent.value_count as usize - 1);
    let host_bytes = val.value_length as usize;
    if host_bytes == 0 || host_bytes % 2 != 0 || host_bytes > 256 {
        return None;
    }
    let host = map.add(val.value_offset as usize) as *const u16;
    let host_chars = host_bytes / 2;
    let h = hash_wide_ci(host, host_chars);
    find_loaded_module(h)
}

