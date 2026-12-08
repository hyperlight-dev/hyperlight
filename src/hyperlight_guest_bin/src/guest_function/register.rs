// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::collections::BTreeMap;
use alloc::string::String;

use hyperlight_common::func::ValueTuple;

#[cfg(feature = "streams")]
use super::definition::FutureGuestFunc;
#[cfg(feature = "async-calls")]
use super::definition::IntoAsyncGuestFunction;
use super::definition::{
    AsGuestFunctionDefinition, GuestFunc, GuestFunctionDefinition, GuestHandler,
};
use crate::REGISTERED_GUEST_FUNCTIONS;

/// Represents the functions that the guest exposes to the host.
#[derive(Debug, Clone)]
pub struct GuestFunctionRegister<F: Copy> {
    /// Currently registered guest functions
    guest_functions: BTreeMap<String, GuestFunctionDefinition<F>>,
}

impl<F: Copy> Default for GuestFunctionRegister<F> {
    fn default() -> Self {
        Self {
            guest_functions: BTreeMap::new(),
        }
    }
}

impl<F: Copy> GuestFunctionRegister<F> {
    /// Create a new `GuestFunctionRegister`.
    pub const fn new() -> Self {
        Self {
            guest_functions: BTreeMap::new(),
        }
    }

    /// Register a new `GuestFunctionDefinition` into self.
    /// If a function with the same name already exists, it will be replaced.
    /// None is returned if the function name was not previously registered,
    /// otherwise the previous `GuestFunctionDefinition` is returned.
    pub fn register(
        &mut self,
        guest_function: GuestFunctionDefinition<F>,
    ) -> Option<GuestFunctionDefinition<F>> {
        self.guest_functions
            .insert(guest_function.function_name.clone(), guest_function)
    }

    /// Gets a `GuestFunctionDefinition` by its `name` field.
    pub fn get(&self, function_name: &str) -> Option<&GuestFunctionDefinition<F>> {
        self.guest_functions.get(function_name)
    }
}

impl GuestFunctionRegister<GuestFunc> {
    pub fn register_fn<Output, Args>(
        &mut self,
        name: impl Into<String>,
        f: impl AsGuestFunctionDefinition<Output, Args>,
    ) where
        Args: ValueTuple,
        Output: ValueTuple,
    {
        let gfd = f.as_guest_function_definition(name);
        self.register(gfd);
    }
}

/// Install a handler in the guest's global registry.
fn register(definition: GuestFunctionDefinition<GuestHandler>) {
    let functions = &raw mut REGISTERED_GUEST_FUNCTIONS;

    // SAFETY: Guest execution is single threaded. Dispatch copies the handler before calling it.
    unsafe { (*functions).register(definition) };
}

/// Register a guest function that accepts a decoded call.
pub fn register_function(definition: GuestFunctionDefinition<GuestFunc>) {
    register(GuestFunctionDefinition::new(
        definition.function_name,
        definition.parameter_types,
        definition.return_types,
        GuestHandler::Sync(definition.function_pointer),
    ));
}

/// Register a guest function that answers with a future. A call returns at once, and the future
/// runs as a guest task.
#[cfg(feature = "streams")]
pub fn register_function_async(definition: GuestFunctionDefinition<FutureGuestFunc>) {
    register(GuestFunctionDefinition::new(
        definition.function_name,
        definition.parameter_types,
        definition.return_types,
        GuestHandler::Future(definition.function_pointer),
    ));
}

/// Register a typed guest function.
pub fn register_fn<Output, Args>(
    name: impl Into<String>,
    f: impl AsGuestFunctionDefinition<Output, Args>,
) where
    Args: ValueTuple,
    Output: ValueTuple,
{
    register_function(f.as_guest_function_definition(name));
}

/// Register a typed guest function that can await work across guest turns.
#[cfg(feature = "async-calls")]
pub fn register_async_fn<Output, Args>(
    name: impl Into<String>,
    f: impl IntoAsyncGuestFunction<Output, Args>,
) where
    Args: ValueTuple,
    Output: ValueTuple,
{
    register(GuestFunctionDefinition::new(
        name.into(),
        Args::TYPES.to_vec(),
        Output::TYPES.to_vec(),
        GuestHandler::Async(f.into_async_guest_function()),
    ));
}
