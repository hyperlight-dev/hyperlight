// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::error::Error;
use super::utils::for_each_tuple;
use crate::flatbuffer_wrappers::function_types::{Bytes, ParameterType, ParameterValue};
use crate::future::{FutureReader, FutureValue};
use crate::stream::StreamReader;

/// This is a marker trait that is used to indicate that a type is a
/// valid Hyperlight parameter type.
///
/// For each parameter type Hyperlight supports in host functions, we
/// provide an implementation for `SupportedParameterType`
pub trait SupportedParameterType: Sized + Send + Sync + 'static {
    /// The underlying Hyperlight parameter type representing this `SupportedParameterType`
    const TYPE: ParameterType;

    /// Get the underling Hyperlight parameter value representing this
    /// `SupportedParameterType`
    fn into_value(self) -> ParameterValue;
    /// Get the actual inner value of this `SupportedParameterType`
    fn from_value(value: ParameterValue) -> Result<Self, Error>;
}

// We can then implement these traits for each type that Hyperlight supports as a parameter or return type
macro_rules! for_each_param_type {
    ($macro:ident) => {
        $macro!(String, String);
        $macro!(i32, Int);
        $macro!(u32, UInt);
        $macro!(i64, Long);
        $macro!(u64, ULong);
        $macro!(f32, Float);
        $macro!(f64, Double);
        $macro!(bool, Bool);
        $macro!(Vec<u8>, VecBytes);
        $macro!(Vec<Bytes>, ByteChunks);
        $macro!(StreamReader<u8>, StreamReader);
        $macro!(Vec<StreamReader<u8>>, StreamReaders);
    };
}

macro_rules! impl_supported_param_type {
    ($type:ty, $enum:ident) => {
        impl SupportedParameterType for $type {
            const TYPE: ParameterType = ParameterType::$enum;

            fn into_value(self) -> ParameterValue {
                ParameterValue::$enum(self)
            }

            fn from_value(value: ParameterValue) -> Result<Self, Error> {
                match value {
                    ParameterValue::$enum(i) => Ok(i),
                    other => Err(Error::ParameterValueConversionFailure(
                        other,
                        stringify!($type),
                    )),
                }
            }
        }
    };
}

for_each_param_type!(impl_supported_param_type);

/// A future crosses as the reader of the stream that carries its value.
impl<T: FutureValue + Send + 'static> SupportedParameterType for FutureReader<T> {
    const TYPE: ParameterType = ParameterType::StreamReader;

    fn into_value(self) -> ParameterValue {
        ParameterValue::StreamReader(self.into_stream())
    }

    fn from_value(value: ParameterValue) -> Result<Self, Error> {
        match value {
            ParameterValue::StreamReader(reader) => Ok(Self::from_stream(reader)),
            other => Err(Error::ParameterValueConversionFailure(
                other,
                "FutureReader",
            )),
        }
    }
}

/// A trait to describe the tuple of parameters that a host function can take.
///
/// Functions take at most 32 parameters.
///
/// ```
/// fn takes<T: hyperlight_common::func::ParameterTuple>() {}
/// takes::<(
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
/// )>();
/// ```
///
/// ```compile_fail
/// fn takes<T: hyperlight_common::func::ParameterTuple>() {}
/// takes::<(
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32,
/// )>();
/// ```
pub trait ParameterTuple: Sized + Send + Sync + 'static {
    /// The number of parameters in the tuple
    const SIZE: usize;

    /// The underlying Hyperlight parameter types representing this tuple of `SupportedParameterType`
    const TYPE: &[ParameterType];

    /// Get the underling Hyperlight parameter value representing this
    /// `SupportedParameterType`
    fn into_value(self) -> Vec<ParameterValue>;

    /// Get the actual inner value of this `SupportedParameterType`
    fn from_value(value: Vec<ParameterValue>) -> Result<Self, Error>;
}

impl<T: SupportedParameterType> ParameterTuple for T {
    const SIZE: usize = 1;

    const TYPE: &[ParameterType] = &[T::TYPE];

    fn into_value(self) -> Vec<ParameterValue> {
        vec![self.into_value()]
    }

    fn from_value(value: Vec<ParameterValue>) -> Result<Self, Error> {
        match <[ParameterValue; 1]>::try_from(value) {
            Ok([val]) => Ok(T::from_value(val)?),
            Err(value) => Err(Error::UnexpectedNoOfArguments(value.len(), 1)),
        }
    }
}

macro_rules! impl_param_tuple {
    ([$N:expr] ($($name:ident: $param:ident),*)) => {
        impl<$($param: SupportedParameterType),*> ParameterTuple for ($($param,)*) {
            const SIZE: usize = $N;

            const TYPE: &[ParameterType] = &[
                $($param::TYPE),*
            ];

            fn into_value(self) -> Vec<ParameterValue> {
                let ($($name,)*) = self;
                vec![$($name.into_value()),*]
            }

            fn from_value(value: Vec<ParameterValue>) -> Result<Self, Error> {
                match <[ParameterValue; $N]>::try_from(value) {
                    Ok([$($name,)*]) => Ok(($($param::from_value($name)?,)*)),
                    Err(value) => Err(Error::UnexpectedNoOfArguments(value.len(), $N))
                }
            }
        }
    };
}

for_each_tuple!(impl_param_tuple);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_chunks_parameter_round_trips_without_copying() {
        let chunks = vec![Bytes::from_static(b"hello"), Bytes::from_static(b" world")];
        let first_chunk = chunks[0].as_ptr();
        let value = <Vec<Bytes> as SupportedParameterType>::into_value(chunks);
        let chunks = <Vec<Bytes> as SupportedParameterType>::from_value(value).unwrap();

        assert_eq!(chunks[0].as_ptr(), first_chunk);
        assert_eq!(
            chunks,
            [Bytes::from_static(b"hello"), Bytes::from_static(b" world")]
        );
    }
}
