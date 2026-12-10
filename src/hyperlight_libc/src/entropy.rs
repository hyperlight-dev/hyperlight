// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use crate::{EFAULT, EIO, c_int, c_void, errno};

const MAX_ENTROPY: usize = 256;
// Intel's DRNG guide recommends ten attempts before treating RDRAND as unavailable.
const RNG_ATTEMPTS: usize = 10;

unsafe extern "C" {
    // The guest runtime returns zero on success or an errno value on failure.
    fn hyperlight_getentropy(buf: *mut u8, len: usize) -> u32;
}

/// Fills at most 256 bytes from hardware entropy, with a host OS fallback.
///
/// Returns `EIO` for oversized requests or host failures, and `EFAULT` for a
/// null nonempty buffer. Errors leave the buffer unchanged. Success preserves errno.
///
/// # Safety
/// For nonzero `len` up to 256, a non-null `buf` must be valid for exclusive
/// writes to `len` bytes.
#[unsafe(no_mangle)]
unsafe extern "C" fn getentropy(buf: *mut c_void, len: usize) -> c_int {
    // SAFETY: Guests are single-threaded and picolibc uses global errno.
    let saved_errno = unsafe { errno };
    // SAFETY: The caller supplies the buffer required by getentropy_with.
    let result = unsafe { getentropy_with(buf, len, fill_random_bytes, fill_host_bytes) };
    let (result, error) = match result {
        Ok(()) => (0, saved_errno),
        Err(error) => (-1, error as c_int),
    };

    // SAFETY: Guests are single-threaded and picolibc uses global errno.
    unsafe { errno = error };
    result
}

/// # Safety
/// For nonzero `len` up to 256, a non-null `buf` must be valid for exclusive
/// writes to `len` bytes.
unsafe fn getentropy_with(
    buf: *mut c_void,
    len: usize,
    hardware: impl FnOnce(&mut [u8]) -> bool,
    host: impl FnOnce(&mut [u8]) -> Result<(), u32>,
) -> Result<(), u32> {
    if len > MAX_ENTROPY {
        return Err(EIO);
    }
    if len == 0 {
        return Ok(());
    }
    if buf.is_null() {
        return Err(EFAULT);
    }

    let mut bytes = [0u8; MAX_ENTROPY];
    if !hardware(&mut bytes[..len]) {
        host(&mut bytes[..len])?;
    }
    // SAFETY: The caller provides writable storage for len bytes.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast(), len) };
    Ok(())
}

fn fill_host_bytes(buf: &mut [u8]) -> Result<(), u32> {
    // SAFETY: buf is writable for its length. The runtime validates the host response.
    match unsafe { hyperlight_getentropy(buf.as_mut_ptr(), buf.len()) } {
        0 => Ok(()),
        error => Err(error),
    }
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
#[unsafe(no_mangle)]
extern "C" fn hyperlight_has_hardware_entropy() -> bool {
    use core::arch::x86_64::__cpuid;

    // SAFETY: CPUID leaf 1 is available on all x86-64 CPUs.
    unsafe { __cpuid(1) }.ecx & (1 << 30) != 0
}

#[cfg(target_arch = "x86_64")]
fn fill_random_bytes(buf: &mut [u8]) -> bool {
    use core::arch::x86_64::_rdrand64_step;

    if !hyperlight_has_hardware_entropy() {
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
#[unsafe(no_mangle)]
extern "C" fn hyperlight_has_hardware_entropy() -> bool {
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
    features >> 60 == 1
}

#[cfg(target_arch = "aarch64")]
fn fill_random_bytes(buf: &mut [u8]) -> bool {
    if !hyperlight_has_hardware_entropy() {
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

    #[unsafe(no_mangle)]
    extern "C" fn hyperlight_getentropy(_buf: *mut u8, _len: usize) -> u32 {
        EIO
    }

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

    #[test]
    fn hardware_success_does_not_call_host() {
        let mut bytes = [0xabu8; 9];
        // SAFETY: bytes is writable for its length.
        let result = unsafe {
            getentropy_with(
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                |buf| {
                    buf.fill(0x42);
                    true
                },
                |_| panic!("hardware success must not call the host"),
            )
        };
        assert_eq!((result, bytes), (Ok(()), [0x42; 9]));
    }

    #[test]
    fn host_fills_buffer_after_partial_hardware_failure() {
        let mut bytes = [0xabu8; 258];
        // SAFETY: bytes[1..257] is writable for 256 bytes.
        let result = unsafe {
            getentropy_with(
                bytes.as_mut_ptr().add(1).cast(),
                MAX_ENTROPY,
                |buf| {
                    buf[..8].fill(0xff);
                    false
                },
                |buf| {
                    buf.fill(0x42);
                    Ok(())
                },
            )
        };
        let mut expected = [0x42; 258];
        expected[0] = 0xab;
        expected[257] = 0xab;
        assert_eq!((result, bytes), (Ok(()), expected));
    }

    #[test]
    fn source_failures_leave_caller_buffer_unchanged() {
        let mut bytes = [0xabu8; 9];
        // SAFETY: bytes is writable for its length.
        let result = unsafe {
            getentropy_with(
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                |buf| {
                    buf[0] = 1;
                    false
                },
                |buf| {
                    buf[0] = 2;
                    Err(EIO)
                },
            )
        };
        assert_eq!((result, bytes), (Err(EIO), [0xab; 9]));
    }

    #[test]
    fn invalid_and_empty_requests_do_not_call_sources() {
        for (len, expected) in [(0, Ok(())), (1, Err(EFAULT)), (257, Err(EIO))] {
            // SAFETY: Null buffers are handled before access for these lengths.
            let result = unsafe {
                getentropy_with(
                    core::ptr::null_mut(),
                    len,
                    |_| panic!("request must not reach hardware"),
                    |_| panic!("request must not reach the host"),
                )
            };
            assert_eq!(result, expected);
        }
    }
}
