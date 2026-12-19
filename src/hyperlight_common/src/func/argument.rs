// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use alloc::string::String;
use alloc::vec::Vec;

use smallvec::{SmallVec, smallvec};

use super::utils::for_each_tuple;
use crate::flatbuffer_wrappers::function_types::Bytes;
use crate::future::{FutureReader, FutureValue};
use crate::stream::StreamReader;

mod sealed {
    pub trait Argument<'a> {}
    pub trait Arguments<'a> {}
}

/// One function argument. Encoding reads borrowed values in place.
pub trait Argument<'a>: sealed::Argument<'a> {
    /// Borrows strings and bytes, and moves a stream reader.
    fn into_parameter(self) -> ParameterValueRef<'a>;
}

/// The arguments of a function call.
///
/// # Supported types
///
/// Pass one argument, or a tuple of up to 32, such as
/// `sandbox.call::<i32>("Add", (1, "x", &bytes))`. The function declares one
/// parameter per tuple element.
///
/// Callers pass borrowed arguments. Functions receive owned parameters.
///
/// | Kind | Argument | Parameter | Return value |
/// |---|---|---|---|
/// | Integer | `i32`, `u32`, `i64`, `u64` | same | same |
/// | Float | `f32`, `f64` | same | same |
/// | Boolean | `bool` | `bool` | `bool` |
/// | String | `&str`, `&String` | `String` | `String` |
/// | Bytes | `&[u8]`, `&[u8; N]`, `&Vec<u8>`, `&[Bytes]`, `&Vec<Bytes>` | `Vec<Bytes>` | `Vec<Bytes>` |
/// | Stream | `StreamReader<u8>` | `StreamReader<u8>` | `StreamReader<u8>` |
/// | Future | `FutureReader<T>` | `FutureReader<T>` | `FutureReader<T>` |
/// | None | `()` | `()` | `()` |
///
/// Every byte argument arrives as one logical `Vec<Bytes>`. Read the chunks in
/// place, or call `concat()` to copy them into one contiguous buffer. Functions
/// can return `Result<T, E>` with `T` from the return value column.
#[diagnostic::on_unimplemented(note = "pass strings as `&str` and bytes as `&[u8]` or `&[Bytes]`")]
pub trait Arguments<'a>: sealed::Arguments<'a> {
    /// The arguments in call order.
    fn into_parameters(self) -> Parameters<'a>;
}

/// A sender's argument value.
///
/// Every byte form represents a single logical sequence. Stream readers move to the callee.
#[derive(Debug, PartialEq)]
pub enum ParameterValueRef<'a> {
    Int(i32),
    UInt(u32),
    Long(i64),
    ULong(u64),
    Float(f32),
    Double(f64),
    String(&'a str),
    Bool(bool),
    /// Contiguous bytes.
    Bytes(&'a [u8]),
    /// Bytes split across `Bytes` chunks.
    ByteChunks(&'a [Bytes]),
    /// Bytes split across borrowed slices, as C callers provide them.
    ByteSlices(&'a [&'a [u8]]),
    StreamReader(StreamReader<u8>),
}

/// Call arguments in order. Up to two are stored without allocating.
pub type Parameters<'a> = SmallVec<[ParameterValueRef<'a>; 2]>;

macro_rules! impl_argument {
    ($($type:ty => $variant:ident),* $(,)?) => {
        $(
            impl<'a> sealed::Argument<'a> for $type {}

            impl<'a> Argument<'a> for $type {
                fn into_parameter(self) -> ParameterValueRef<'a> {
                    ParameterValueRef::$variant(self)
                }
            }
        )*
    };
}

impl_argument!(
    i32 => Int,
    u32 => UInt,
    i64 => Long,
    u64 => ULong,
    f32 => Float,
    f64 => Double,
    bool => Bool,
    &'a str => String,
    &'a String => String,
    &'a [u8] => Bytes,
    &'a Vec<u8> => Bytes,
    &'a [Bytes] => ByteChunks,
    &'a Vec<Bytes> => ByteChunks,
    StreamReader<u8> => StreamReader,
);

impl<'a, T: FutureValue + 'static> sealed::Argument<'a> for FutureReader<T> {}

impl<'a, T: FutureValue + 'static> Argument<'a> for FutureReader<T> {
    fn into_parameter(self) -> ParameterValueRef<'a> {
        ParameterValueRef::StreamReader(self.into_stream())
    }
}

impl<'a, const N: usize> sealed::Argument<'a> for &'a [u8; N] {}

impl<'a, const N: usize> Argument<'a> for &'a [u8; N] {
    fn into_parameter(self) -> ParameterValueRef<'a> {
        ParameterValueRef::Bytes(self)
    }
}

impl<'a, T: Argument<'a>> sealed::Arguments<'a> for T {}

impl<'a, T: Argument<'a>> Arguments<'a> for T {
    fn into_parameters(self) -> Parameters<'a> {
        smallvec![self.into_parameter()]
    }
}

macro_rules! impl_arguments {
    ([$N:expr] ($($name:ident: $param:ident),*)) => {
        impl<'a, $($param: Argument<'a>),*> sealed::Arguments<'a> for ($($param,)*) {}

        impl<'a, $($param: Argument<'a>),*> Arguments<'a> for ($($param,)*) {
            fn into_parameters(self) -> Parameters<'a> {
                let ($($name,)*) = self;
                smallvec![$($name.into_parameter()),*]
            }
        }
    };
}

for_each_tuple!(impl_arguments);
