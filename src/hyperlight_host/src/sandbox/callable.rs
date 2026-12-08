// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

#[cfg(feature = "streams")]
use hyperlight_common::access::SyncHandle;

use crate::Result;
use crate::func::{ParameterTuple, SupportedReturnType};

/// Trait used by the macros to paper over the differences between hyperlight and hyperlight-wasm
pub trait Callable: Sized {
    /// Call a guest function dynamically
    fn call<Output: SupportedReturnType>(
        &mut self,
        func_name: &str,
        args: impl ParameterTuple,
    ) -> Result<Output>;

    /// Run the passed future to completion, with access to the
    /// sandbox while the future is executing
    #[cfg(feature = "streams")]
    fn block_on<T, E, F>(
        &mut self,
        work: impl FnOnce(SyncHandle<Self>) -> F,
    ) -> std::result::Result<T, E>
    where
        F: Future<Output = std::result::Result<T, E>>,
        E: From<crate::HyperlightError>;
}
