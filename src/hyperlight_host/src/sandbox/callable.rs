// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use hyperlight_common::access::SyncHandle;

use crate::Result;
use crate::func::ValueTuple;

/// Trait used by the macros to paper over the differences between hyperlight and hyperlight-wasm
pub trait Callable {
    /// Call a guest function dynamically
    fn call<Output: ValueTuple>(
        &mut self,
        func_name: &str,
        args: impl ValueTuple,
    ) -> Result<Output>;
}

/// A [`Callable`] that runs async work. The macros use it to call async guest functions.
///
/// [`Sandbox`](crate::Sandbox) implements it with the `streams` or `async-calls` feature.
pub trait BlockOn: Callable + Sized {
    /// Run the future that `work` returns to completion. The [`SyncHandle`] lends `self` to
    /// the future while it is polled.
    fn block_on<T, E, F>(
        &mut self,
        work: impl FnOnce(SyncHandle<Self>) -> F,
    ) -> std::result::Result<T, E>
    where
        F: Future<Output = std::result::Result<T, E>>,
        E: From<crate::HyperlightError>;
}
