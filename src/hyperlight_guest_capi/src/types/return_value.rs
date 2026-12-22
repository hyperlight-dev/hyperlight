// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use alloc::borrow::ToOwned;
use alloc::ffi::CString;
use alloc::vec::Vec;
use core::ffi::CStr;
use core::mem::ManuallyDrop;

use hyperlight_common::flatbuffer_wrappers::function_types::Value;

use super::{FfiByteChunks, FfiString, FfiValue, FfiValueType, FfiVec};

/// An owned FFI return value.
#[repr(C)]
#[allow(non_camel_case_types)]
pub struct FfiReturnValue {
    tag: FfiValueType,
    value: FfiValue,
}

impl FfiReturnValue {
    pub fn int(value: i32) -> Self {
        Self {
            tag: FfiValueType::Int,
            value: FfiValue { Int: value },
        }
    }

    pub fn uint(value: u32) -> Self {
        Self {
            tag: FfiValueType::UInt,
            value: FfiValue { UInt: value },
        }
    }

    pub fn long(value: i64) -> Self {
        Self {
            tag: FfiValueType::Long,
            value: FfiValue { Long: value },
        }
    }

    pub fn ulong(value: u64) -> Self {
        Self {
            tag: FfiValueType::ULong,
            value: FfiValue { ULong: value },
        }
    }

    pub fn float(value: f32) -> Self {
        Self {
            tag: FfiValueType::Float,
            value: FfiValue { Float: value },
        }
    }

    pub fn double(value: f64) -> Self {
        Self {
            tag: FfiValueType::Double,
            value: FfiValue { Double: value },
        }
    }

    pub fn boolean(value: bool) -> Self {
        Self {
            tag: FfiValueType::Bool,
            value: FfiValue { Bool: value },
        }
    }

    pub fn void() -> Self {
        Self {
            tag: FfiValueType::Void,
            value: FfiValue { Int: 0 },
        }
    }

    pub fn string(value: &CStr) -> Self {
        Self {
            tag: FfiValueType::String,
            value: FfiValue {
                String: FfiString {
                    len: value.count_bytes(),
                    data: value.to_owned().into_raw(),
                },
            },
        }
    }

    pub fn vec_bytes(value: Vec<u8>) -> Self {
        Self {
            tag: FfiValueType::VecBytes,
            // SAFETY: `FfiReturnValue` reclaims the allocation when consumed or dropped.
            value: FfiValue {
                VecBytes: unsafe { FfiVec::from_vec(value) },
            },
        }
    }

    /// # Safety
    ///
    /// Every pointer in `value` must reference its declared number of bytes.
    pub unsafe fn byte_chunks(value: FfiByteChunks) -> Self {
        Self {
            tag: FfiValueType::ByteChunks,
            value: FfiValue {
                // SAFETY: required by the caller.
                ByteChunks: unsafe { value.copy_owned() },
            },
        }
    }

    /// Consume this value and transfer its payload into a Rust return value.
    /// `Void` holds no value.
    ///
    /// # Safety
    ///
    /// The tag and union value must be unchanged from a value created by this
    /// type's constructors.
    pub unsafe fn into_return_value(self) -> Option<Value> {
        let value = ManuallyDrop::new(self);
        // SAFETY: the contract requires the tag to identify the initialized union field.
        let value = unsafe {
            match value.tag {
                FfiValueType::Int => Value::Int(value.value.Int),
                FfiValueType::UInt => Value::UInt(value.value.UInt),
                FfiValueType::Long => Value::Long(value.value.Long),
                FfiValueType::ULong => Value::ULong(value.value.ULong),
                FfiValueType::Float => Value::Float(value.value.Float),
                FfiValueType::Double => Value::Double(value.value.Double),
                FfiValueType::Bool => Value::Bool(value.value.Bool),
                FfiValueType::Void => return None,
                FfiValueType::String => {
                    let value = CString::from_raw(value.value.String.data);
                    Value::String(value.to_string_lossy().into_owned())
                }
                FfiValueType::VecBytes => Value::VecBytes(value.value.VecBytes.into_vec()),
                FfiValueType::ByteChunks => {
                    Value::ByteChunks(value.value.ByteChunks.into_owned_bytes())
                }
                FfiValueType::StreamReader => {
                    unreachable!("no constructor creates a stream reader")
                }
            }
        };

        Some(value)
    }
}

impl Drop for FfiReturnValue {
    fn drop(&mut self) {
        // SAFETY: constructors initialize the owned field selected by the tag.
        unsafe {
            match self.tag {
                FfiValueType::String => drop(CString::from_raw(self.value.String.data)),
                FfiValueType::VecBytes => drop(self.value.VecBytes.into_vec()),
                FfiValueType::ByteChunks => self.value.ByteChunks.drop_owned(),
                _ => {}
            }
        }
    }
}
