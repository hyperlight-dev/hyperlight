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
/// Borrowed call arguments.
///
/// ```no_run
/// # fn call(sandbox: &mut hyperlight_host::Sandbox) -> hyperlight_host::Result<()> {
/// let data = vec![1u8, 2, 3];
/// let args = ("tag", &data[..], 7u64);
/// sandbox.call::<()>("Put", args)?;
/// sandbox.call::<()>("Put", args)?;
/// # Ok(())
/// # }
/// ```
///
/// Owned strings and byte vectors are not arguments.
///
/// ```compile_fail
/// # fn call(sandbox: &mut hyperlight_host::Sandbox) {
/// let _ = sandbox.call::<String>("Echo", String::from("hello"));
/// # }
/// ```
///
/// ```compile_fail
/// # fn call(sandbox: &mut hyperlight_host::Sandbox) {
/// let _ = sandbox.call::<()>("Take", vec![1u8, 2, 3]);
/// # }
/// ```
///
/// Bytes arrive as `Vec<Bytes>`, so `Vec<u8>` is not a result type.
///
/// ```compile_fail
/// # fn call(sandbox: &mut hyperlight_host::Sandbox) {
/// let _ = sandbox.call::<Vec<u8>>("Echo", &[1u8, 2, 3][..]);
/// # }
/// ```
pub use hyperlight_common::func::Arguments;
pub use hyperlight_common::func::{ResultType, SupportedType, ValueTuple};
