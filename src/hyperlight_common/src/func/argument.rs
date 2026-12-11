// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use alloc::string::String;
use alloc::vec::Vec;
use core::mem;

use smallvec::SmallVec;

use super::utils::for_each_tuple;
use crate::flatbuffer_wrappers::function_types::{Bytes, Value, ValueRef, Values};
use crate::future::FutureReader;
use crate::stream::StreamReader;

/// Readers a call moves, in slot order.
#[doc(hidden)]
pub type Readers = SmallVec<[StreamReader<u8>; 4]>;

/// Borrow owned `values` as slots, moving their readers out in order.
///
/// Up to 8 values are borrowed without allocating.
#[doc(hidden)]
pub fn with_value_args<R>(
    mut values: Values,
    f: impl for<'x> FnOnce(&'x [ValueRef<'x>], Readers) -> R,
) -> R {
    let mut readers = Readers::new();
    let args: SmallVec<[ValueRef<'_>; 8]> = values
        .iter_mut()
        .map(|value| match value {
            Value::StreamReader(_) => {
                // The placeholder is never read. The slot takes the moved reader.
                if let Value::StreamReader(reader) = mem::replace(value, Value::Bool(false)) {
                    readers.push(reader);
                }
                ValueRef::StreamReader
            }
            value => ValueRef::from(&*value),
        })
        .collect();

    f(&args, readers)
}

mod sealed {
    use super::{Readers, ValueRef};

    pub trait Sealed {}

    /// One call argument.
    #[diagnostic::on_unimplemented(
        message = "`{Self}` is not a call argument",
        note = "pass strings as `&str` and bytes as `&[u8]` or `&[Bytes]`"
    )]
    pub trait Argument {
        /// The slot of this argument. A reader moves onto `readers`.
        fn into_arg<'x>(self, readers: &mut Readers) -> ValueRef<'x>
        where
            Self: 'x;
    }
}

use sealed::{Argument, Sealed};

/// The arguments of a call: `()`, one argument, or a tuple of up to 32. Sealed.
///
/// Strings and bytes are borrowed, and encoding reads them in place. A tuple
/// without readers is `Copy`, so one tuple can be passed to many calls.
/// Readers move to the callee.
///
/// | Argument | Parameter |
/// |---|---|
/// | `i32`, `u32`, `i64`, `u64`, `f32`, `f64`, `bool` | same |
/// | `&str`, `&String` | `String` |
/// | `&[u8]`, `&[u8; N]`, `&Vec<u8>`, `&Bytes` | `Vec<u8>` |
/// | `&[Bytes]`, `&Vec<Bytes>` | `Vec<Bytes>` |
/// | `StreamReader<u8>` | `StreamReader<u8>` |
/// | `FutureReader<T>` | `FutureReader<T>` |
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a list of call arguments",
    note = "pass strings as `&str` and bytes as `&[u8]` or `&[Bytes]`"
)]
pub trait Arguments: Sealed {
    /// Lend the argument slots and the moved readers to `f`.
    #[doc(hidden)]
    fn with_args<R>(self, f: impl for<'x> FnOnce(&'x [ValueRef<'x>], Readers) -> R) -> R;
}

macro_rules! impl_argument {
    ($([$($generics:tt)*] $type:ty => $variant:ident),* $(,)?) => {
        $(
            impl<$($generics)*> Argument for $type {
                fn into_arg<'x>(self, _: &mut Readers) -> ValueRef<'x>
                where
                    Self: 'x,
                {
                    ValueRef::$variant(self)
                }
            }
        )*
    };
}

impl_argument!(
    [] i32 => Int,
    [] u32 => UInt,
    [] i64 => Long,
    [] u64 => ULong,
    [] f32 => Float,
    [] f64 => Double,
    [] bool => Bool,
    ['a] &'a str => String,
    ['a] &'a String => String,
    ['a] &'a [u8] => Bytes,
    ['a, const N: usize] &'a [u8; N] => Bytes,
    ['a] &'a Vec<u8> => Bytes,
    ['a] &'a Bytes => Bytes,
    ['a] &'a [Bytes] => Chunks,
    ['a] &'a Vec<Bytes> => Chunks,
);

impl Argument for StreamReader<u8> {
    fn into_arg<'x>(self, readers: &mut Readers) -> ValueRef<'x>
    where
        Self: 'x,
    {
        readers.push(self);
        ValueRef::StreamReader
    }
}

impl<T> Argument for FutureReader<T> {
    fn into_arg<'x>(self, readers: &mut Readers) -> ValueRef<'x>
    where
        Self: 'x,
    {
        readers.push(self.into_stream());
        ValueRef::StreamReader
    }
}

impl<T: Argument> Sealed for T {}

impl<T: Argument> Arguments for T {
    fn with_args<R>(self, f: impl for<'x> FnOnce(&'x [ValueRef<'x>], Readers) -> R) -> R {
        let mut readers = Readers::new();
        let args = [self.into_arg(&mut readers)];
        f(&args, readers)
    }
}

macro_rules! impl_arguments {
    ([$N:expr] ($($name:ident: $type:ident),*)) => {
        impl<$($type: Argument),*> Sealed for ($($type,)*) {}

        impl<$($type: Argument),*> Arguments for ($($type,)*) {
            fn with_args<R>(
                self,
                f: impl for<'x> FnOnce(&'x [ValueRef<'x>], Readers) -> R,
            ) -> R {
                let ($($name,)*) = self;
                // `()` moves no reader.
                #[allow(unused_mut)]
                let mut readers = Readers::new();
                let args: [ValueRef<'_>; $N] = [$($name.into_arg(&mut readers)),*];
                f(&args, readers)
            }
        }
    };
}

for_each_tuple!(impl_arguments);
