// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Futures, which carry one value.
//!
//! [`new`](crate::future::new) creates a future and returns its
//! [`FutureReader`](crate::future::FutureReader) and [`FutureWriter`](crate::future::FutureWriter).
//! The writer writes the value, and awaiting the reader reads it.
//! [`producer`](fn@crate::future::producer) creates a future and the task that resolves it.
//!
//! A reader that crosses a call carries the value as the bytes of a stream.
//! [`FutureValue`](crate::future::FutureValue) encodes values to bytes.

mod endpoint;
mod producer;
mod value;

pub use endpoint::{Codec, FutureRead, FutureReader, FutureWriter, PayloadType, new};
pub use producer::producer;
pub use value::FutureValue;

/// The most bytes a value that crosses a call encodes to.
///
/// A reader holds a value's bytes until the stream ends, so this bounds the memory a writer on
/// the peer can make it hold.
pub const MAX_VALUE: usize = 16384;
