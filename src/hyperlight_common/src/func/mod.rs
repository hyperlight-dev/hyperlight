// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

mod argument;

/// Error types related to function support
pub(crate) mod error;
/// Definitions and functionality to enable guest-to-host function calling,
/// also called "host functions"
///
/// This module includes functionality to do the following
///
/// - Define several prototypes for what a host function must look like,
///   including the number of arguments (arity) they can have, supported argument
///   types, and supported return types
/// - Registering host functions to be callable by the guest
/// - Dynamically dispatching a call from the guest to the appropriate
///   host function
pub(crate) mod functions;
/// Definitions and functionality for supported return types
pub(crate) mod ret_type;
/// Definitions and functionality for supported argument and return value types
pub(crate) mod typed;

pub use argument::{Arguments, Readers, with_value_args};
pub use error::Error;
/// Re-export for `HostFunction` trait
pub use functions::Function;
pub use ret_type::ResultType;
pub use typed::{SupportedType, ValueTuple};

/// Re-export for chunk-preserving byte values
pub use crate::flatbuffer_wrappers::function_types::Bytes;
/// Re-export for `Value` enum
pub use crate::flatbuffer_wrappers::function_types::Value;
#[doc(hidden)]
pub use crate::flatbuffer_wrappers::function_types::ValueRef;
/// Re-export for `ValueType` enum
pub use crate::flatbuffer_wrappers::function_types::ValueType;

mod utils;
