use core::sync::atomic::{compiler_fence, Ordering};

use super::SALT;
use crate::hash::hash_ascii;

/// Per-position keystream byte. PCG-like step, salted with the crate SALT
/// and an optional per-literal seed (the compile-time hash of the string).
#[inline]
pub const fn obf_key_byte_seeded(pos: usize, seed: u32) -> u8 {
    let mut s: u32 = SALT ^ 0xB5297A4D_u32 ^ seed;
    s = s.wrapping_add((pos as u32).wrapping_mul(0x68E31DA4_u32));
    s ^= s >> 16;
    s = s.wrapping_mul(0x1B873593_u32);
    s ^= s >> 15;
    ((s >> 8) & 0xFF) as u8
}

#[inline]
pub const fn obf_key_byte(pos: usize) -> u8 {
    obf_key_byte_seeded(pos, 0)
}

pub const fn obf_xform_seeded<const N: usize>(input: &[u8], seed: u32) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = input[i] ^ obf_key_byte_seeded(i, seed);
        i += 1;
    }
    out
}

pub const fn obf_xform<const N: usize>(input: &[u8]) -> [u8; N] {
    obf_xform_seeded::<N>(input, 0)
}

/// Encoded-at-compile-time byte buffer. `.decoded()` returns a zero-on-drop
/// stack buffer holding the plaintext.
#[derive(Copy, Clone)]
#[repr(C)]
pub struct ObfBytes<const N: usize> {
    encoded: [u8; N],
    seed: u32,
}

impl<const N: usize> ObfBytes<N> {
    #[inline]
    pub const fn from_encoded(encoded: [u8; N]) -> Self {
        Self { encoded, seed: 0 }
    }

    #[inline]
    pub const fn from_encoded_seeded(encoded: [u8; N], seed: u32) -> Self {
        Self { encoded, seed }
    }

    #[inline]
    pub const fn seed_for(bytes: &[u8]) -> u32 {
        hash_ascii(bytes)
    }

    /// Decode into a stack buffer that zeroes itself on drop.
    #[inline]
    pub fn decoded(&self) -> ObfBuf<N> {
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            out[i] = self.encoded[i] ^ obf_key_byte_seeded(i, self.seed);
            i += 1;
        }
        ObfBuf { data: out }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        N
    }
    #[inline]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
    #[inline]
    pub const fn encoded(&self) -> &[u8; N] {
        &self.encoded
    }
    #[inline]
    pub const fn seed(&self) -> u32 {
        self.seed
    }
}

pub struct ObfBuf<const N: usize> {
    data: [u8; N],
}

impl<const N: usize> ObfBuf<N> {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
    /// # Safety
    /// Caller must know the source literal was valid UTF-8.
    #[inline]
    pub unsafe fn as_str(&self) -> &str {
        core::str::from_utf8_unchecked(&self.data)
    }
}

impl<const N: usize> core::ops::Deref for ObfBuf<N> {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        &self.data
    }
}

impl<const N: usize> Drop for ObfBuf<N> {
    #[inline]
    fn drop(&mut self) {
        let p = self.data.as_mut_ptr();
        let mut i = 0;
        while i < N {
            unsafe {
                core::ptr::write_volatile(p.add(i), 0);
            }
            i += 1;
        }
        compiler_fence(Ordering::SeqCst);
    }
}
