// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::borrow::Cow;
use alloc::ffi::CString;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char};

use hyperlight_common::flatbuffer_wrappers::function_types::{ParameterType, ParameterValue};
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::ParameterValueRef;
use hyperlight_guest::error::{HyperlightGuestError, Result};

use crate::types::{FfiByteChunks, FfiByteChunksOwner};

/// A union of the value stored in a ParameterValue, used for FFI.
/// On it's own, this union has no way to know which value type is stored
/// which is why it's used in conjunction with `ParameterType` in `FfiParameter`.
#[repr(C)]
#[derive(Copy, Clone)]
#[allow(non_camel_case_types, non_snake_case)]
pub union FfiParameterValue {
    pub Int: i32,
    pub UInt: u32,
    pub Long: i64,
    pub ULong: u64,
    pub Float: f32,
    pub Double: f64,
    pub Bool: bool,
    pub String: *mut c_char,
    pub ByteChunks: FfiByteChunks,
}

/// An FFI view of a [`ParameterValue`].
#[repr(C)]
#[derive(Clone)]
#[allow(non_camel_case_types)]
pub struct FfiParameter {
    tag: ParameterType,
    value: FfiParameterValue,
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
    pub(crate) fn from_parameter_value(value: ParameterValue) -> Result<Self> {
        let (tag, union, owner) = match value {
            ParameterValue::Int(v) => (
                ParameterType::Int,
                FfiParameterValue { Int: v },
                FfiParameterOwner::None,
            ),
            ParameterValue::UInt(v) => (
                ParameterType::UInt,
                FfiParameterValue { UInt: v },
                FfiParameterOwner::None,
            ),
            ParameterValue::Long(v) => (
                ParameterType::Long,
                FfiParameterValue { Long: v },
                FfiParameterOwner::None,
            ),
            ParameterValue::ULong(v) => (
                ParameterType::ULong,
                FfiParameterValue { ULong: v },
                FfiParameterOwner::None,
            ),
            ParameterValue::Float(v) => (
                ParameterType::Float,
                FfiParameterValue { Float: v },
                FfiParameterOwner::None,
            ),
            ParameterValue::Double(v) => (
                ParameterType::Double,
                FfiParameterValue { Double: v },
                FfiParameterOwner::None,
            ),
            ParameterValue::Bool(v) => (
                ParameterType::Bool,
                FfiParameterValue { Bool: v },
                FfiParameterOwner::None,
            ),
            ParameterValue::String(v) => {
                let value = CString::new(v.as_str()).expect("Unable to make CString from String");
                let ptr = value.as_ptr().cast_mut();
                (
                    ParameterType::String,
                    FfiParameterValue { String: ptr },
                    FfiParameterOwner::String { _value: value },
                )
            }
            ParameterValue::ByteChunks(v) => {
                let owner = FfiByteChunksOwner::new(v);
                (
                    ParameterType::ByteChunks,
                    FfiParameterValue {
                        ByteChunks: owner.view(),
                    },
                    FfiParameterOwner::ByteChunks { _value: owner },
                )
            }
            ParameterValue::StreamReader(_) => {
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
                ParameterType::Int => FfiArgument::Int(self.value.Int),
                ParameterType::UInt => FfiArgument::UInt(self.value.UInt),
                ParameterType::Long => FfiArgument::Long(self.value.Long),
                ParameterType::ULong => FfiArgument::ULong(self.value.ULong),
                ParameterType::Float => FfiArgument::Float(self.value.Float),
                ParameterType::Double => FfiArgument::Double(self.value.Double),
                ParameterType::Bool => FfiArgument::Bool(self.value.Bool),
                ParameterType::String => {
                    FfiArgument::String(CStr::from_ptr(self.value.String).to_string_lossy())
                }
                ParameterType::ByteChunks => {
                    FfiArgument::ByteChunks(self.value.ByteChunks.chunk_slices())
                }
                ParameterType::StreamReader => panic!("C guests cannot send stream readers"),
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
        let parameter =
            OwnedFfiParameter::from_parameter_value(ParameterValue::ByteChunks(chunks)).unwrap();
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
