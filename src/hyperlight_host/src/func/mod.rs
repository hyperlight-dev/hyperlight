// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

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
pub(crate) mod host_functions;

#[cfg(feature = "async-calls")]
pub use host_functions::AsyncHostFunction;
/// Re-export for `HostFunction` trait
pub use host_functions::{HostFunction, Registerable};
/// Re-export for chunk-preserving byte values
pub use hyperlight_common::flatbuffer_wrappers::function_types::Bytes;
/// Re-export for `Value` enum
pub use hyperlight_common::flatbuffer_wrappers::function_types::Value;
/// Re-export for `ValueType` enum
pub use hyperlight_common::flatbuffer_wrappers::function_types::ValueType;
/// Re-export for `Values`
pub use hyperlight_common::flatbuffer_wrappers::function_types::Values;
/// Re-export for `HostFunctionDefinition`
pub use hyperlight_common::flatbuffer_wrappers::host_function_definition::HostFunctionDefinition;
/// Re-export for `HostFunctionDetails`
pub use hyperlight_common::flatbuffer_wrappers::host_function_details::HostFunctionDetails;
pub use hyperlight_common::func::{
    Argument, Arguments, ParameterValueRef, Parameters, ResultType, SupportedType, ValueTuple,
};
