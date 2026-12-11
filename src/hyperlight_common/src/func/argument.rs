// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use core::mem;

use smallvec::SmallVec;

use crate::flatbuffer_wrappers::function_types::{Value, ValueRef, Values};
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
