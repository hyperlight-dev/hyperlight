// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{IsTerminal, Write};

use hyperlight_common::flatbuffer_wrappers::function_types::{Value, ValueType, Values, smallvec};
use hyperlight_common::flatbuffer_wrappers::host_function_definition::HostFunctionDefinition;
use hyperlight_common::flatbuffer_wrappers::host_function_details::HostFunctionDetails;
use rand::TryRng;
use rand::rngs::SysRng;
use termcolor::{Color, ColorChoice, ColorSpec, StandardStream, WriteColor};
use tracing::{Span, instrument};

use crate::HyperlightError::HostFunctionNotFound;
use crate::func::host_functions::TypeErasedHostFunction;
use crate::{Result, new_error};

#[derive(Default)]
/// A Wrapper around details of functions exposed by the Host
pub struct FunctionRegistry {
    functions_map: HashMap<String, FunctionEntry>,
}

/// A collection of host functions that can be supplied to a sandbox
/// constructor (e.g. [`crate::Sandbox::from_snapshot`]) to
/// expose host-side functionality to the guest.
///
/// [`HostFunctions::default`] registers `HostPrint`, matching
/// [`crate::SandboxBuilder`]. [`HostFunctions::empty`] starts with an empty
/// registry. Libc guests can add `HostGetEntropy` with
/// [`Self::with_host_getentropy`].
///
/// Add additional host functions via the
/// [`crate::func::Registerable`] trait.
///
/// ```no_run
/// # use hyperlight_host::{HostFunctions, Result};
/// # use hyperlight_host::func::Registerable;
/// # fn example() -> Result<()> {
/// // Default: HostPrint is registered.
/// let mut funcs = HostFunctions::default();
/// funcs.register_host_function("Add", |a: i32, b: i32| Ok(a + b))?;
/// # Ok(())
/// # }
/// ```
pub struct HostFunctions(FunctionRegistry);

impl HostFunctions {
    /// Create an empty `HostFunctions` with no host functions
    /// registered.
    ///
    /// Most callers want [`HostFunctions::default`] instead, which
    /// pre-registers `HostPrint`. An empty registry will fail snapshot
    /// validation against any snapshot that captured `HostPrint`, and any guest
    /// code that tries to `printf` into an empty registry will get an EIO from
    /// `write(2)`.
    pub fn empty() -> Self {
        Self(FunctionRegistry::default())
    }

    /// Register `HostGetEntropy` for libc guests that need host OS entropy.
    pub fn with_host_getentropy(mut self) -> Self {
        self.0.register_default_host_getentropy();
        self
    }

    pub(crate) fn into_iter(self) -> impl Iterator<Item = (String, FunctionEntry)> {
        self.0.functions_map.into_iter()
    }

    /// Consume this `HostFunctions` and return the inner registry.
    pub(crate) fn into_inner(self) -> FunctionRegistry {
        self.0
    }

    /// Borrow the inner registry mutably.
    pub(crate) fn inner_mut(&mut self) -> &mut FunctionRegistry {
        &mut self.0
    }
}

impl Default for HostFunctions {
    /// Register `HostPrint` for stdout.
    ///
    /// This matches the default registry installed by the `SandboxBuilder`
    /// constructors, so a snapshot taken from a regular sandbox can be loaded
    /// with `SandboxBuilder::from_snapshot(snap).build()` without registering
    /// anything else.
    ///
    /// Use [`Self::with_host_getentropy`] for libc host entropy, or
    /// [`HostFunctions::empty`] for an empty registry.
    fn default() -> Self {
        Self(FunctionRegistry::with_default_host_print())
    }
}

impl From<&FunctionRegistry> for HostFunctionDetails {
    fn from(registry: &FunctionRegistry) -> Self {
        let host_functions = registry
            .functions_map
            .iter()
            .map(|(name, entry)| HostFunctionDefinition {
                function_name: name.clone(),
                parameter_types: Cow::Borrowed(entry.parameter_types),
                return_types: Cow::Borrowed(entry.return_types),
            })
            .collect();

        HostFunctionDetails {
            host_functions: Some(host_functions),
        }
    }
}

pub struct FunctionEntry {
    pub function: TypeErasedHostFunction,
    pub parameter_types: &'static [ValueType],
    pub return_types: &'static [ValueType],
}

impl FunctionRegistry {
    /// Register a host function with the sandbox.
    #[instrument(skip_all, parent = Span::current(), level = "Trace")]
    pub(crate) fn register_host_function(&mut self, name: String, func: FunctionEntry) {
        self.functions_map.insert(name, func);
    }

    /// Return the registered signature for `name`.
    pub(crate) fn function_signature(
        &self,
        name: &str,
    ) -> Option<(&'static [ValueType], &'static [ValueType])> {
        self.functions_map
            .get(name)
            .map(|entry| (entry.parameter_types, entry.return_types))
    }

    /// Create a registry with the default stdout function.
    pub(crate) fn with_default_host_print() -> Self {
        use crate::func::ValueTuple;
        use crate::func::host_functions::HostFunction;

        let mut registry = Self::default();
        let hf: HostFunction<i32, (String,)> = default_writer_func.into();
        let entry = FunctionEntry {
            function: hf.into(),
            parameter_types: <(String,)>::TYPES,
            return_types: <i32 as ValueTuple>::TYPES,
        };
        registry.register_host_function("HostPrint".to_string(), entry);
        registry
    }

    fn register_default_host_getentropy(&mut self) {
        use crate::func::host_functions::HostFunction;
        use crate::func::{ParameterTuple, SupportedReturnType};

        let hf: HostFunction<Vec<u8>, (i32,)> = default_entropy_func.into();
        let entry = FunctionEntry {
            function: hf.into(),
            parameter_types: <(i32,)>::TYPE,
            return_type: <Vec<u8> as SupportedReturnType>::TYPE,
        };
        self.register_host_function("HostGetEntropy".to_string(), entry);
    }

    /// Assuming a host function called `"HostPrint"` exists, and takes a
    /// single string parameter, call it with the given `msg` parameter.
    ///
    /// Return `Ok` if the function was found and was of the right signature,
    /// and `Err` otherwise.
    #[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
    #[allow(dead_code)]
    pub(super) fn host_print(&mut self, msg: String) -> Result<i32> {
        use crate::func::ValueTuple;

        let res = self.call_host_func_impl("HostPrint", smallvec![Value::String(msg)])?;
        i32::from_value(res).map_err(|_| HostFunctionNotFound("HostPrint".to_string()))
    }
    /// From the set of registered host functions, attempt to get the one
    /// named `name`. If it exists, call it with the given arguments list
    /// `args` and return its result.
    ///
    /// Return `Err` if no such function exists,
    /// its parameter list doesn't match `args`, or there was another error
    /// getting, configuring or calling the function.
    #[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
    pub(super) fn call_host_function(&self, name: &str, args: Values) -> Result<Values> {
        self.call_host_func_impl(name, args)
    }

    #[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
    fn call_host_func_impl(&self, name: &str, args: Values) -> Result<Values> {
        let FunctionEntry {
            function,
            parameter_types: _,
            return_types: _,
        } = self
            .functions_map
            .get(name)
            .ok_or_else(|| HostFunctionNotFound(name.to_string()))?;

        // Make the host function call
        crate::metrics::maybe_time_and_emit_host_call(name, || function.call(args))
    }
}

#[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
fn default_entropy_func(len: i32) -> Result<Vec<u8>> {
    let len = usize::try_from(len)
        .ok()
        .filter(|&len| len <= 256)
        .ok_or_else(|| new_error!("HostGetEntropy length must be between 0 and 256"))?;
    let mut bytes = vec![0; len];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|error| new_error!("Host OS entropy failed: {error}"))?;
    Ok(bytes)
}

/// The default writer function is to write to stdout with green text.
#[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
fn default_writer_func(s: String) -> Result<i32> {
    match std::io::stdout().is_terminal() {
        false => {
            print!("{}", s);
            Ok(s.len() as i32)
        }
        true => {
            let mut stdout = StandardStream::stdout(ColorChoice::Auto);
            let mut color_spec = ColorSpec::new();
            color_spec.set_fg(Some(Color::Green));
            stdout.set_color(&color_spec)?;
            stdout.write_all(s.as_bytes())?;
            stdout.reset()?;
            Ok(s.len() as i32)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_entropy_rejects_out_of_range_lengths() {
        let registry = FunctionRegistry::with_default_host_print();
        let registry = HostFunctions(registry).with_host_getentropy().into_inner();
        for len in [i32::MIN, -1, 257, i32::MAX] {
            assert!(
                registry
                    .call_host_function("HostGetEntropy", vec![ParameterValue::Int(len)])
                    .is_err(),
                "accepted invalid entropy length {len}"
            );
        }
    }

    #[test]
    fn host_entropy_fills_requested_lengths() {
        let registry = FunctionRegistry::with_default_host_print();
        let registry = HostFunctions(registry).with_host_getentropy().into_inner();
        for len in [0, 1, 7, 8, 9, 255, 256] {
            let result = registry
                .call_host_function("HostGetEntropy", vec![ParameterValue::Int(len)])
                .unwrap();
            let bytes: Vec<u8> = result.try_into().unwrap();
            assert_eq!(bytes.len(), len as usize);
        }
    }
}
