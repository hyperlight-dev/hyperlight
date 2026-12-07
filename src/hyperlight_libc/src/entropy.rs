// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use crate::{EFAULT, EIO, ENOSYS, c_int, c_void, errno};

const MAX_ENTROPY: usize = 256;
// Intel's DRNG guide recommends ten attempts before treating RDRAND as unavailable.
const RNG_ATTEMPTS: usize = 10;

/// Fills at most 256 bytes from the guest-visible hardware random number generator.
///
/// Returns `ENOSYS` when hardware entropy is unavailable, `EIO` for oversized
/// requests, and `EFAULT` for a null nonempty buffer. Errors leave the buffer unchanged.
///
/// # Safety
/// For nonzero `len` up to 256, a non-null `buf` must be valid for exclusive
/// writes to `len` bytes.
#[unsafe(no_mangle)]
unsafe extern "C" fn getentropy(buf: *mut c_void, len: usize) -> c_int {
    let error = if len > MAX_ENTROPY {
        EIO
    } else if len == 0 {
        return 0;
    } else if buf.is_null() {
        EFAULT
    } else {
        let mut bytes = [0u8; MAX_ENTROPY];
        if fill_random_bytes(&mut bytes[..len]) {
            // SAFETY: The caller provides writable storage for len bytes.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast(), len) };
            return 0;
        }
        ENOSYS
    };

    // SAFETY: Guests are single-threaded and picolibc uses global errno.
    unsafe { errno = error as c_int };
    -1
}

fn fill_from_rng(buf: &mut [u8], mut next: impl FnMut() -> Option<u64>) -> bool {
    for chunk in buf.chunks_mut(size_of::<u64>()) {
        let mut word = None;
        for _ in 0..RNG_ATTEMPTS {
            if let Some(value) = next() {
                word = Some(value);
                break;
            }
        }
        let Some(word) = word else {
            return false;
        };
        chunk.copy_from_slice(&word.to_ne_bytes()[..chunk.len()]);
    }
    true
}

#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe, reason = "__cpuid requires unsafe before Rust 1.94")]
fn fill_random_bytes(buf: &mut [u8]) -> bool {
    use core::arch::x86_64::{__cpuid, _rdrand64_step};

    // SAFETY: CPUID leaf 1 is available on all x86-64 CPUs.
    if unsafe { __cpuid(1) }.ecx & (1 << 30) == 0 {
        return false;
    }
    fill_from_rng(buf, || {
        let mut word = 0;
        // SAFETY: Guest CPUID advertises RDRAND, and word is writable.
        let success = unsafe { _rdrand64_step(&mut word) };
        (success == 1).then_some(word)
    })
}

#[cfg(target_arch = "aarch64")]
fn fill_random_bytes(buf: &mut [u8]) -> bool {
    let features: u64;
    // SAFETY: Hyperlight guests run at EL1, where this ID register is readable.
    unsafe {
        core::arch::asm!(
            "mrs {features}, ID_AA64ISAR0_EL1",
            features = out(reg) features,
            options(nomem, nostack, preserves_flags),
        );
    }
    // ID_AA64ISAR0_EL1.RNDR occupies bits [63:60]. Value 1 indicates FEAT_RNG.
    if features >> 60 != 1 {
        return false;
    }
    fill_from_rng(buf, || {
        let word: u64;
        let success: u64;
        // SAFETY: The guest ID register advertises FEAT_RNG. The encoded
        // RNDR name supports assemblers without the optional RNG extension.
        unsafe {
            core::arch::asm!(
                "mrs {word}, S3_3_C2_C4_0",
                "cset {success}, ne",
                word = out(reg) word,
                success = out(reg) success,
                options(nomem, nostack),
            );
        }
        (success != 0).then_some(word)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_partial_words_and_accepts_zero() {
        let mut bytes = [0xff; 19];
        let mut words = [0, u64::MAX, 0xabababababababab].into_iter();
        assert!(fill_from_rng(&mut bytes[1..18], || words.next()));
        assert_eq!(
            bytes,
            [
                0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xab,
                0xff,
            ]
        );
        assert_eq!(words.next(), None);
    }

    #[test]
    fn retries_each_word_until_the_last_attempt() {
        let mut calls = 0;
        let mut bytes = [0; 9];
        assert!(fill_from_rng(&mut bytes, || {
            calls += 1;
            (calls % RNG_ATTEMPTS == 0).then_some(u64::MAX)
        }));
        assert_eq!(calls, 2 * RNG_ATTEMPTS);
        assert_eq!(bytes, [0xff; 9]);
    }

    #[test]
    fn stops_after_exhausted_retries() {
        let mut calls = 0;
        let mut bytes = [0xab; 9];
        assert!(!fill_from_rng(&mut bytes, || {
            calls += 1;
            None
        }));
        assert_eq!(calls, RNG_ATTEMPTS);
        assert_eq!(bytes, [0xab; 9]);
    }
}
