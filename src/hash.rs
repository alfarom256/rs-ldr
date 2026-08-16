use super::SALT;

pub const MAX_EXPORT_NAME: usize = 512;

pub const fn hash_ascii(s: &[u8]) -> u32 {
    let mut h: u32 = 5381 ^ SALT;
    let mut i = 0;
    while i < s.len() {
        h = h.wrapping_mul(33).wrapping_add(s[i] as u32);
        i += 1;
    }
    h ^ SALT
}

pub const fn hash_ascii_ci(s: &[u8]) -> u32 {
    let mut h: u32 = 5381 ^ SALT;
    let mut i = 0;
    while i < s.len() {
        let mut c = s[i];
        if c >= b'A' && c <= b'Z' {
            c += 0x20;
        }
        h = h.wrapping_mul(33).wrapping_add(c as u32);
        i += 1;
    }
    h ^ SALT
}

/// # Safety
/// `ptr..ptr.add(len_chars)` must be readable.
pub unsafe fn hash_wide_ci(ptr: *const u16, len_chars: usize) -> u32 {
    let mut h: u32 = 5381 ^ SALT;
    let mut i = 0;
    while i < len_chars {
        let mut c = *ptr.add(i);
        if (b'A' as u16..=b'Z' as u16).contains(&c) {
            c += 0x20;
        }
        h = h.wrapping_mul(33).wrapping_add(c as u32);
        i += 1;
    }
    h ^ SALT
}

/// djb2 hash a NUL-terminated ASCII string. Caps at [`MAX_EXPORT_NAME`].
///
/// # Safety
/// `ptr` must point to readable memory. A missing NUL is tolerated by the cap.
pub unsafe fn hash_export_name(ptr: *const u8) -> u32 {
    let mut h: u32 = 5381 ^ SALT;
    let mut j = 0;
    while j < MAX_EXPORT_NAME {
        let c = *ptr.add(j);
        if c == 0 {
            break;
        }
        h = h.wrapping_mul(33).wrapping_add(c as u32);
        j += 1;
    }
    h ^ SALT
}

pub fn hash_ascii_ci_runtime(s: &[u8]) -> u32 {
    hash_ascii_ci(s)
}
