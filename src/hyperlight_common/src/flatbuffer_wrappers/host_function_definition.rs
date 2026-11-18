// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::borrow::Cow;
use alloc::string::String;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
#[cfg(feature = "tracing")]
use tracing::{Span, instrument};

use super::function_types::{ParameterType, ReturnType};

/// The definition of a function exposed from the host to the guest
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFunctionDefinition {
    /// The function name
    pub function_name: String,
    /// The type of each parameter value in order.
    pub parameter_types: Cow<'static, [ParameterType]>,
    /// The type of each returned value in order. Empty for `()`. One per element for a tuple.
    pub return_types: Cow<'static, [ReturnType]>,
}

impl HostFunctionDefinition {
    /// Create a new `HostFunctionDefinition`.
    #[cfg_attr(feature = "tracing", instrument(skip_all, parent = Span::current(), level= "Trace"))]
    pub fn new(
        function_name: String,
        parameter_types: impl Into<Cow<'static, [ParameterType]>>,
        return_types: impl Into<Cow<'static, [ReturnType]>>,
    ) -> Self {
        Self {
            function_name,
            parameter_types: parameter_types.into(),
            return_types: return_types.into(),
        }
    }

    /// Verify that the function call has the correct parameter types.
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    pub fn verify_equal_parameter_types(
        &self,
        function_call_parameter_types: &[ParameterType],
    ) -> Result<()> {
        for (i, parameter_type) in self.parameter_types.iter().enumerate() {
            if parameter_type != &function_call_parameter_types[i] {
                return Err(anyhow!("Incorrect parameter type for parameter {}", i + 1));
            }
        }
        Ok(())
    }
}
