// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::slice;
use alloc::string::String;
use alloc::vec::Vec;

use hyperlight_common::flatbuffer_wrappers::function_types::Value;
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_guest::error::{HyperlightGuestError, Result};

use crate::types::{FfiByteChunksOwner, FfiString, FfiValue, FfiValueType, FfiVec};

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
                let len = v.len();
                let mut bytes = v.into_bytes();
                bytes.push(0);
                let view = FfiString {
                    data: bytes.as_mut_ptr().cast(),
                    len,
                };
                (
                    FfiValueType::String,
                    FfiValue { String: view },
                    FfiParameterOwner::VecBytes { _value: bytes },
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
    /// Copies self into a new `Value`.
    /// # Safety
    /// Every pointer selected by `tag` must reference a live value of the
    /// declared length.
    pub unsafe fn copy_to_parameter_value(&self) -> Value {
        match self.tag {
            FfiValueType::Int => Value::Int(unsafe { self.value.Int }),
            FfiValueType::UInt => Value::UInt(unsafe { self.value.UInt }),
            FfiValueType::Long => Value::Long(unsafe { self.value.Long }),
            FfiValueType::ULong => Value::ULong(unsafe { self.value.ULong }),
            FfiValueType::Float => Value::Float(unsafe { self.value.Float }),
            FfiValueType::Double => Value::Double(unsafe { self.value.Double }),
            FfiValueType::Bool => Value::Bool(unsafe { self.value.Bool }),
            FfiValueType::String => {
                // SAFETY: the tag is `String`.
                let FfiString { data, len } = unsafe { self.value.String };
                let bytes = if len == 0 {
                    &[]
                } else {
                    // SAFETY: required by the caller.
                    unsafe { slice::from_raw_parts(data.cast::<u8>(), len) }
                };
                Value::String(String::from_utf8_lossy(bytes).into_owned())
            }
            FfiValueType::VecBytes => Value::VecBytes(unsafe { self.value.VecBytes.copy_to_vec() }),
            FfiValueType::ByteChunks => {
                // SAFETY: required by the caller.
                Value::ByteChunks(unsafe { self.value.ByteChunks.copy_to_bytes() })
            }
            FfiValueType::Void => panic!("C guests cannot send void parameters"),
            FfiValueType::StreamReader => panic!("C guests cannot send stream readers"),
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
        let addresses = chunks.iter().map(Bytes::as_ptr).collect::<Vec<_>>();
        let parameter = OwnedFfiParameter::from_parameter_value(Value::ByteChunks(chunks)).unwrap();
        let ffi = parameter.ffi();

        // SAFETY: `parameter` keeps its descriptor array and chunks alive.
        let descriptors = unsafe { ffi.value.ByteChunks.as_slice() };
        assert_eq!(descriptors.len(), 2);
        assert_eq!(descriptors[0].data(), addresses[0]);
        assert_eq!(descriptors[1].data(), addresses[1]);

        // SAFETY: `parameter` keeps every pointer in `ffi` alive.
        let copied = unsafe { ffi.copy_to_parameter_value() };
        assert_eq!(
            copied,
            Value::ByteChunks(vec![
                Bytes::from_static(b"first"),
                Bytes::from_static(b"second")
            ])
        );
    }
}
