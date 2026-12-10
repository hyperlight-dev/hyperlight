// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use thiserror::Error;

use crate::func::Value;

/// The error type for Hyperlight operations
#[derive(Error, Debug)]
pub enum Error {
    /// A function took or returned an incorrect number of values
    #[error("The number of values is wrong: got {0:?} expected {1:?}")]
    UnexpectedNoOfValues(usize, usize),

    /// Failed to get a value of the expected type
    #[error("Failed To Convert Value {0:?} to {1:?}")]
    ValueConversionFailure(Value, &'static str),
}
