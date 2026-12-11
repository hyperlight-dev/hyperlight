// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::borrow::Cow;
use alloc::ffi::CString;
use alloc::vec::Vec;
use core::ffi::CStr;

use hyperlight_common::flatbuffer_wrappers::function_types::{Value, ValueRef};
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
    /// Borrow self as a host call argument.
    /// # Safety
    /// `tag` must select the initialized field. A string pointer must be NUL-terminated and
    /// readable through the terminator within one allocation. Every other pointer it selects
    /// must reference a live value of the declared length. All must stay unchanged while the
    /// result is borrowed.
    pub(crate) unsafe fn to_argument(&self) -> FfiArgument<'_> {
        // SAFETY: required by the caller.
        unsafe {
            match self.tag {
                FfiValueType::Int => FfiArgument::Value(ValueRef::Int(self.value.Int)),
                FfiValueType::UInt => FfiArgument::Value(ValueRef::UInt(self.value.UInt)),
                FfiValueType::Long => FfiArgument::Value(ValueRef::Long(self.value.Long)),
                FfiValueType::ULong => FfiArgument::Value(ValueRef::ULong(self.value.ULong)),
                FfiValueType::Float => FfiArgument::Value(ValueRef::Float(self.value.Float)),
                FfiValueType::Double => FfiArgument::Value(ValueRef::Double(self.value.Double)),
                FfiValueType::Bool => FfiArgument::Value(ValueRef::Bool(self.value.Bool)),
                FfiValueType::String => {
                    FfiArgument::String(CStr::from_ptr(self.value.String).to_string_lossy())
                }
                FfiValueType::VecBytes => {
                    FfiArgument::Value(ValueRef::Bytes(self.value.VecBytes.as_slice()))
                }
                // One span borrows in place without a slice list.
                FfiValueType::ByteChunks => match self.value.ByteChunks.as_slice() {
                    [] => FfiArgument::Value(ValueRef::Bytes(&[])),
                    [chunk] => FfiArgument::Value(ValueRef::Bytes(chunk.as_slice())),
                    _ => FfiArgument::ByteSlices(self.value.ByteChunks.chunk_slices()),
                },
                FfiValueType::Void => panic!("C guests cannot send void parameters"),
                FfiValueType::StreamReader => panic!("C guests cannot send stream readers"),
            }
        }
    }
}

/// A host call argument borrowed from an [`FfiParameter`], with the storage its slot borrows.
pub(crate) enum FfiArgument<'a> {
    Value(ValueRef<'a>),
    /// A copy only when the C string is not valid UTF-8.
    String(Cow<'a, str>),
    ByteSlices(Vec<&'a [u8]>),
}

impl FfiArgument<'_> {
    pub(crate) fn as_value_ref(&self) -> ValueRef<'_> {
        match self {
            Self::Value(value) => *value,
            Self::String(value) => ValueRef::String(value),
            Self::ByteSlices(value) => ValueRef::ByteSlices(value),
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
        let argument = unsafe { ffi.to_argument() };
        let ValueRef::ByteSlices(borrowed) = argument.as_value_ref() else {
            panic!("expected ByteSlices");
        };
        let borrowed = borrowed
            .iter()
            .map(|chunk| chunk.as_ptr())
            .collect::<Vec<_>>();
        assert_eq!(borrowed, addresses);
    }
}
