// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::ffi::CString;
use alloc::vec::Vec;
use core::ffi::CStr;

use hyperlight_common::flatbuffer_wrappers::function_types::Value;
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_guest::error::{HyperlightGuestError, Result};

use crate::types::{FfiByteChunksOwner, FfiValue, FfiValueType, FfiVec};

/// An FFI view of a [`Value`].
#[repr(C)]
#[derive(Clone)]
#[allow(non_camel_case_types)]
pub struct FfiParameter {
    tag: FfiValueType,
    value: FfiValue,
}

enum FfiParameterOwner {
    None,
    String { _value: CString },
    VecBytes { _value: Vec<u8> },
    ByteChunks { _value: FfiByteChunksOwner },
}

pub(crate) struct OwnedFfiParameter {
    ffi: FfiParameter,
    _owner: FfiParameterOwner,
}

impl OwnedFfiParameter {
    pub(crate) fn from_parameter_value(value: Value) -> Result<Self> {
        let (tag, union, owner) = match value {
            Value::Int(v) => (
                FfiValueType::Int,
                FfiValue { Int: v },
                FfiParameterOwner::None,
            ),
            Value::UInt(v) => (
                FfiValueType::UInt,
                FfiValue { UInt: v },
                FfiParameterOwner::None,
            ),
            Value::Long(v) => (
                FfiValueType::Long,
                FfiValue { Long: v },
                FfiParameterOwner::None,
            ),
            Value::ULong(v) => (
                FfiValueType::ULong,
                FfiValue { ULong: v },
                FfiParameterOwner::None,
            ),
            Value::Float(v) => (
                FfiValueType::Float,
                FfiValue { Float: v },
                FfiParameterOwner::None,
            ),
            Value::Double(v) => (
                FfiValueType::Double,
                FfiValue { Double: v },
                FfiParameterOwner::None,
            ),
            Value::Bool(v) => (
                FfiValueType::Bool,
                FfiValue { Bool: v },
                FfiParameterOwner::None,
            ),
            Value::String(v) => {
                let value = CString::new(v.as_str()).expect("Unable to make CString from String");
                let ptr = value.as_ptr().cast_mut();
                (
                    FfiValueType::String,
                    FfiValue { String: ptr },
                    FfiParameterOwner::String { _value: value },
                )
            }
            Value::VecBytes(mut v) => {
                let view = FfiVec::from_mut_slice(&mut v);
                (
                    FfiValueType::VecBytes,
                    FfiValue { VecBytes: view },
                    FfiParameterOwner::VecBytes { _value: v },
                )
            }
            Value::ByteChunks(v) => {
                let owner = FfiByteChunksOwner::new(v);
                (
                    FfiValueType::ByteChunks,
                    FfiValue {
                        ByteChunks: owner.view(),
                    },
                    FfiParameterOwner::ByteChunks { _value: owner },
                )
            }
            Value::StreamReader(_) => {
                return Err(HyperlightGuestError::new(
                    ErrorCode::UnsupportedParameterType,
                    "C guest functions cannot receive stream readers".into(),
                ));
            }
        };
        Ok(Self {
            ffi: FfiParameter { tag, value: union },
            _owner: owner,
        })
    }

    pub(crate) fn ffi(&self) -> FfiParameter {
        self.ffi.clone()
    }
}

impl FfiParameter {
    /// Only `ByteChunks` borrows its payload for the host call.
    ///
    /// # Safety
    ///
    /// `tag` must select a valid field. Strings must be NUL-terminated and
    /// arrays readable for their declared lengths. Chunk payloads must stay
    /// readable and unchanged until the last `Bytes` handle drops.
    pub(crate) unsafe fn to_host_argument(&self) -> Value {
        // SAFETY: The caller guarantees the active field and the lifetime of its storage.
        unsafe {
            match self.tag {
                FfiValueType::Int => Value::Int(self.value.Int),
                FfiValueType::UInt => Value::UInt(self.value.UInt),
                FfiValueType::Long => Value::Long(self.value.Long),
                FfiValueType::ULong => Value::ULong(self.value.ULong),
                FfiValueType::Float => Value::Float(self.value.Float),
                FfiValueType::Double => Value::Double(self.value.Double),
                FfiValueType::Bool => Value::Bool(self.value.Bool),
                FfiValueType::String => Value::String(
                    CStr::from_ptr(self.value.String)
                        .to_string_lossy()
                        .into_owned(),
                ),
                FfiValueType::VecBytes => Value::VecBytes(self.value.VecBytes.copy_to_vec()),
                FfiValueType::ByteChunks => {
                    Value::ByteChunks(self.value.ByteChunks.borrow_for_host_call())
                }
                FfiValueType::Void => panic!("C guests cannot send void parameters"),
                FfiValueType::StreamReader => panic!("C guests cannot send stream readers"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use hyperlight_common::flatbuffer_wrappers::function_types::Bytes;

    use super::*;

    #[test]
    fn byte_chunks_parameter_is_borrowed_without_copying() {
        let chunks = vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")];
        let addresses = [chunks[0].as_ptr(), chunks[1].as_ptr()];
        let parameter = OwnedFfiParameter::from_parameter_value(Value::ByteChunks(chunks)).unwrap();
        let ffi = parameter.ffi();

        // SAFETY: `parameter` keeps its descriptor array and chunks alive.
        let descriptors = unsafe { ffi.value.ByteChunks.as_slice() };
        assert_eq!(descriptors.len(), 2);
        assert_eq!(descriptors[0].data(), addresses[0]);
        assert_eq!(descriptors[1].data(), addresses[1]);

        // SAFETY: `parameter` outlives the host argument.
        let argument = unsafe { ffi.to_host_argument() };
        assert_eq!(
            argument,
            Value::ByteChunks(vec![
                Bytes::from_static(b"first"),
                Bytes::from_static(b"second")
            ])
        );
    }
}
