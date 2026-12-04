// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::borrow::Cow;
use alloc::ffi::CString;
use alloc::vec::Vec;
use core::ffi::CStr;

use hyperlight_common::flatbuffer_wrappers::function_types::Value;
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::ParameterValueRef;
use hyperlight_guest::error::{HyperlightGuestError, Result};

use crate::types::{FfiByteChunksOwner, FfiValue, FfiValueType};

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
    /// Borrows self as a host call argument.
    /// # Safety
    /// Every pointer selected by `tag` must reference a live value of the
    /// declared length for the lifetime of the result.
    pub(crate) unsafe fn to_argument(&self) -> FfiArgument<'_> {
        // SAFETY: `tag` selects the initialized field. The caller keeps its pointers live.
        unsafe {
            match self.tag {
                FfiValueType::Int => FfiArgument::Int(self.value.Int),
                FfiValueType::UInt => FfiArgument::UInt(self.value.UInt),
                FfiValueType::Long => FfiArgument::Long(self.value.Long),
                FfiValueType::ULong => FfiArgument::ULong(self.value.ULong),
                FfiValueType::Float => FfiArgument::Float(self.value.Float),
                FfiValueType::Double => FfiArgument::Double(self.value.Double),
                FfiValueType::Bool => FfiArgument::Bool(self.value.Bool),
                FfiValueType::String => {
                    FfiArgument::String(CStr::from_ptr(self.value.String).to_string_lossy())
                }
                FfiValueType::ByteChunks => {
                    FfiArgument::ByteChunks(self.value.ByteChunks.chunk_slices())
                }
                FfiValueType::Void => panic!("C guests cannot send void parameters"),
                FfiValueType::StreamReader => panic!("C guests cannot send stream readers"),
            }
        }
    }
}

/// A host call argument borrowed from an [`FfiParameter`].
pub(crate) enum FfiArgument<'a> {
    Int(i32),
    UInt(u32),
    Long(i64),
    ULong(u64),
    Float(f32),
    Double(f64),
    Bool(bool),
    String(Cow<'a, str>),
    ByteChunks(Vec<&'a [u8]>),
}

impl FfiArgument<'_> {
    pub(crate) fn as_parameter(&self) -> ParameterValueRef<'_> {
        match self {
            Self::Int(v) => ParameterValueRef::Int(*v),
            Self::UInt(v) => ParameterValueRef::UInt(*v),
            Self::Long(v) => ParameterValueRef::Long(*v),
            Self::ULong(v) => ParameterValueRef::ULong(*v),
            Self::Float(v) => ParameterValueRef::Float(*v),
            Self::Double(v) => ParameterValueRef::Double(*v),
            Self::Bool(v) => ParameterValueRef::Bool(*v),
            Self::String(v) => ParameterValueRef::String(v),
            Self::ByteChunks(v) => ParameterValueRef::ByteSlices(v),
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
        let ParameterValueRef::ByteSlices(borrowed) = argument.as_parameter() else {
            panic!("expected ByteSlices");
        };
        let borrowed = borrowed
            .iter()
            .map(|chunk| chunk.as_ptr())
            .collect::<Vec<_>>();
        assert_eq!(borrowed, addresses);
    }
}
