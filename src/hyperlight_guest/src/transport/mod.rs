// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Guest transport context and memory access.
//!
//! Global context is installed once via [`set_global_context`].
//! Dispatch starts with [`maybe_refresh`].

mod backing;
mod codec;
pub mod context;
#[cfg(feature = "async-calls")]
mod host_calls;
pub mod mem;

use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::{AtomicU8, Ordering};

pub use context::{DispatchAction, GuestContext, QueueConfig};
#[cfg(feature = "async-calls")]
pub use host_calls::HostCall;
use hyperlight_common::flatbuffer_wrappers::function_types::FunctionCallResult;
pub(crate) use mem::GuestMemOps;

use crate::error::Result;

const UNINITIALIZED: u8 = 0;
const INITIALIZED: u8 = 1;

static INIT_STATE: AtomicU8 = AtomicU8::new(UNINITIALIZED);
static GLOBAL_CONTEXT: SyncWrap<RefCell<Option<GuestContext>>> = SyncWrap(RefCell::new(None));

/// A value shared without synchronization.
pub(crate) struct SyncWrap<T>(pub(crate) T);

// SAFETY: Hyperlight guests have one vCPU and serialize guest entry.
unsafe impl<T> Sync for SyncWrap<T> {}

/// Whether the virtqueue context is installed.
pub fn is_initialized() -> bool {
    INIT_STATE.load(Ordering::Acquire) == INITIALIZED
}

/// Run a closure with the global virtqueue context.
///
/// Tasks whose host calls finish in the closure wake after the borrow, since a waker can use the
/// context.
///
/// # Panics
///
/// Panics if the context is uninitialized or already borrowed.
pub fn with_ctx<R>(f: impl FnOnce(&mut GuestContext) -> R) -> R {
    assert!(is_initialized(), "transport context not initialized");

    let (out, wakes) = {
        let mut ctx = GLOBAL_CONTEXT.0.borrow_mut();
        let ctx = ctx.as_mut().expect("transport context missing");

        (f(ctx), core::mem::take(&mut ctx.wakes))
    };

    for waker in wakes {
        waker.wake();
    }

    out
}

/// Install the global transport context.
///
/// # Panics
///
/// Panics if a context was already installed.
pub fn set_global_context(context: GuestContext) {
    assert!(
        INIT_STATE
            .compare_exchange(
                UNINITIALIZED,
                INITIALIZED,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok(),
        "virtqueue context already initialized"
    );
    *GLOBAL_CONTEXT.0.borrow_mut() = Some(context);
}

/// Reconstruct generation ownership before dispatch, logging, or tracing.
#[inline]
pub fn maybe_refresh() {
    with_ctx(GuestContext::maybe_refresh);
}

/// Publish successful guest initialization at the startup halt.
///
/// Fails while guest tasks or streams are live.
#[inline]
pub fn complete_initialization() -> Result<()> {
    with_ctx(GuestContext::complete_initialization)
}

/// Receive the calls of one H2G batch without holding the transport borrow during guest execution.
#[inline]
pub fn recv_h2g_dispatch() -> Result<Vec<DispatchAction>> {
    with_ctx(GuestContext::recv_h2g_dispatch)
}

/// Publish a task's reply without ending the turn.
#[inline]
pub fn publish_h2g_result(cid: u32, result: FunctionCallResult) -> Result<()> {
    with_ctx(|ctx| ctx.publish_h2g_result(cid, result))
}

/// Publish the immediate replies before any records for the readers they transfer.
/// Flush streams, report activity and refill H2G even on turns without a reply.
#[inline]
pub fn finish_turn(results: Vec<(u32, FunctionCallResult)>) -> Result<()> {
    with_ctx(|ctx| {
        for (cid, result) in results {
            ctx.publish_h2g_result(cid, result)?;
        }

        ctx.finish_turn()
    })
}
