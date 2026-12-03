// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::string::String;
use alloc::vec::Vec;

use super::error::Error;
use super::utils::for_each_tuple;
use crate::flatbuffer_wrappers::function_types::{Value, ValueType, Values, smallvec};
use crate::future::{FutureReader, FutureValue};

/// A type that a function takes or returns as one value. [`ValueTuple`] combines them into
/// arguments or a result.
///
/// `Vec<u8>` and `Vec<Bytes>` both represent one logical byte sequence.
/// `Vec<u8>` stores it contiguously. `Vec<Bytes>` represents it as chunks and
/// may avoid flattening them into one allocation. Chunk boundaries are a
/// storage detail and may change during transport. They do not delimit messages
/// or values.
pub trait SupportedType: Sized + Send + Sync + 'static {
    /// The [`ValueType`] of this type's value.
    const TYPE: ValueType;

    /// Get the value representing this type.
    fn into_value(self) -> Value;

    /// Get this type from its value.
    fn from_value(value: Value) -> Result<Self, Error>;
}

#[macro_export]
#[doc(hidden)]
macro_rules! for_each_value_type {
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
        $macro!(Vec<$crate::func::Bytes>, ByteChunks);
        $macro!($crate::stream::StreamReader<u8>, StreamReader);
        $macro!(Vec<$crate::stream::StreamReader<u8>>, StreamReaders);
    };
}

macro_rules! impl_supported_type {
    ($type:ty, $enum:ident) => {
        impl SupportedType for $type {
            const TYPE: ValueType = ValueType::$enum;

            fn into_value(self) -> Value {
                Value::$enum(self)
            }

            fn from_value(value: Value) -> Result<Self, Error> {
                match value {
                    Value::$enum(i) => Ok(i),
                    other => Err(Error::ValueConversionFailure(other, stringify!($type))),
                }
            }
        }
    };
}

for_each_value_type!(impl_supported_type);

/// A future crosses as the reader of the stream that carries its value.
impl<T: FutureValue + Send + 'static> SupportedType for FutureReader<T> {
    const TYPE: ValueType = ValueType::StreamReader;

    fn into_value(self) -> Value {
        Value::StreamReader(self.into_stream())
    }

    fn from_value(value: Value) -> Result<Self, Error> {
        match value {
            Value::StreamReader(reader) => Ok(Self::from_stream(reader)),
            other => Err(Error::ValueConversionFailure(other, "FutureReader")),
        }
    }
}

/// The values a function takes or returns, in order.
///
/// `()` holds no value, a [`SupportedType`] holds one, and a tuple holds its elements.
/// A tuple holds at most 32 values.
///
/// ```
/// fn takes<T: hyperlight_common::func::ValueTuple>() {}
/// takes::<(
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
/// )>();
/// ```
///
/// ```compile_fail
/// fn takes<T: hyperlight_common::func::ValueTuple>() {}
/// takes::<(
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32, i32, i32, i32, i32, i32, i32, i32,
///     i32,
/// )>();
/// ```
pub trait ValueTuple: Sized + Send + Sync + 'static {
    /// The [`ValueType`] of each value in order.
    const TYPES: &'static [ValueType];

    /// Get the values in order.
    fn into_value(self) -> Values;

    /// Get this type from its values.
    fn from_value(values: Values) -> Result<Self, Error>;
}

impl<T: SupportedType> ValueTuple for T {
    const TYPES: &'static [ValueType] = &[T::TYPE];

    fn into_value(self) -> Values {
        smallvec![self.into_value()]
    }

    fn from_value(mut values: Values) -> Result<Self, Error> {
        if values.len() != 1 {
            return Err(Error::UnexpectedNoOfValues(values.len(), 1));
        }

        match values.pop() {
            Some(value) => T::from_value(value),
            None => Err(Error::UnexpectedNoOfValues(0, 1)),
        }
    }
}

macro_rules! impl_value_tuple {
    ([$N:expr] ($($name:ident: $ty:ident),*)) => {
        impl<$($ty: SupportedType),*> ValueTuple for ($($ty,)*) {
            const TYPES: &'static [ValueType] = &[$($ty::TYPE),*];

            fn into_value(self) -> Values {
                let ($($name,)*) = self;
                smallvec![$($name.into_value()),*]
            }

            fn from_value(mut values: Values) -> Result<Self, Error> {
                if values.len() != $N {
                    return Err(Error::UnexpectedNoOfValues(values.len(), $N));
                }

                // `()` never reads the iterator.
                #[allow(unused_mut, unused_variables)]
                let mut it = values.drain(..);
                Ok(($($ty::from_value(it.next().ok_or(Error::UnexpectedNoOfValues(0, $N))?)?,)*))
            }
        }
    };
}

for_each_tuple!(impl_value_tuple);

#[cfg(all(test, not(loom)))]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec;
    use core::assert_matches;

    use super::*;
    use crate::flatbuffer_wrappers::function_types::Bytes;
    use crate::stream::{self, StreamReader};

    #[test]
    fn byte_chunks_round_trip_without_copying() {
        let chunks = vec![Bytes::from_static(b"hello"), Bytes::from_static(b" world")];
        let first_chunk = chunks[0].as_ptr();
        let value = <Vec<Bytes> as SupportedType>::into_value(chunks);
        let chunks = <Vec<Bytes> as SupportedType>::from_value(value).unwrap();

        assert_eq!(chunks[0].as_ptr(), first_chunk);
        assert_eq!(
            chunks,
            [Bytes::from_static(b"hello"), Bytes::from_static(b" world")]
        );
    }

    type Pair = (StreamReader<u8>, u64);

    #[test]
    fn tuple_moves_its_elements_in_order() {
        let (reader, _writer) = stream::new::<u8>();
        let pipe = Arc::clone(reader.pipe());

        let values = <Pair as ValueTuple>::into_value((reader, 7));

        assert_matches!(
            &values[..],
            [Value::StreamReader(reader), Value::ULong(7)]
                if Arc::ptr_eq(reader.pipe(), &pipe)
        );

        let (reader, number) = <Pair as ValueTuple>::from_value(values).unwrap();

        assert!(Arc::ptr_eq(reader.pipe(), &pipe));
        assert_eq!(number, 7);
    }

    #[test]
    fn tuple_rejects_a_wrong_count() {
        let (reader, _writer) = stream::new::<u8>();
        let values = smallvec![
            Value::StreamReader(reader),
            Value::ULong(7),
            Value::Bool(true),
        ];

        let err = <Pair as ValueTuple>::from_value(values).unwrap_err();

        assert_matches!(err, Error::UnexpectedNoOfValues(3, 2));
    }

    #[test]
    fn tuple_rejects_a_wrong_element() {
        let (reader, _writer) = stream::new::<u8>();
        let values = smallvec![Value::StreamReader(reader), Value::Bool(true)];

        let err = <Pair as ValueTuple>::from_value(values).unwrap_err();

        assert_matches!(err, Error::ValueConversionFailure(Value::Bool(true), "u64"));
    }

    #[test]
    fn unit_rejects_a_value() {
        assert!(<() as ValueTuple>::into_value(()).is_empty());

        let err = <() as ValueTuple>::from_value(smallvec![Value::Int(1)]).unwrap_err();

        assert_matches!(err, Error::UnexpectedNoOfValues(1, 0));
    }

    #[test]
    fn value_rejects_no_values() {
        let err = <i32 as ValueTuple>::from_value(Values::new()).unwrap_err();

        assert_matches!(err, Error::UnexpectedNoOfValues(0, 1));
    }
}
