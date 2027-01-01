// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use core::ffi::c_char;

use hyperlight_common::flatbuffer_wrappers::function_types::ValueType;

use super::{FfiByteChunks, FfiVec};

/// The type of a C value. `Void` marks a function that returns no value.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiValueType {
    Int,
    UInt,
    Long,
    ULong,
    Float,
    Double,
    String,
    Bool,
    Void,
    VecBytes,
    ByteChunks,
    StreamReader,
}

impl FfiValueType {
    /// The type of the value, or `None` for `Void`.
    pub(crate) fn value_type(self) -> Option<ValueType> {
        let ty = match self {
            Self::Int => ValueType::Int,
            Self::UInt => ValueType::UInt,
            Self::Long => ValueType::Long,
            Self::ULong => ValueType::ULong,
            Self::Float => ValueType::Float,
            Self::Double => ValueType::Double,
            Self::String => ValueType::String,
            Self::Bool => ValueType::Bool,
            Self::Void => return None,
            Self::VecBytes => ValueType::VecBytes,
            Self::ByteChunks => ValueType::ByteChunks,
            Self::StreamReader => ValueType::StreamReader,
        };

        Some(ty)
    }
}

impl From<ValueType> for FfiValueType {
    fn from(ty: ValueType) -> Self {
        match ty {
            ValueType::Int => Self::Int,
            ValueType::UInt => Self::UInt,
            ValueType::Long => Self::Long,
            ValueType::ULong => Self::ULong,
            ValueType::Float => Self::Float,
            ValueType::Double => Self::Double,
            ValueType::String => Self::String,
            ValueType::Bool => Self::Bool,
            ValueType::VecBytes => Self::VecBytes,
            ValueType::ByteChunks => Self::ByteChunks,
            ValueType::StreamReader => Self::StreamReader,
        }
    }
}

/// May contain NUL. `data[len]` is NUL when Hyperlight made the string.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FfiString {
    pub data: *mut c_char,
    pub len: usize,
}

/// The payload of a C value. An [`FfiValueType`] tag selects the initialized field.
#[repr(C)]
#[derive(Copy, Clone)]
#[allow(non_camel_case_types, non_snake_case)]
pub union FfiValue {
    pub Int: i32,
    pub UInt: u32,
    pub Long: i64,
    pub ULong: u64,
    pub Float: f32,
    pub Double: f64,
    pub Bool: bool,
    pub String: FfiString,
    pub VecBytes: FfiVec,
    pub ByteChunks: FfiByteChunks,
}
