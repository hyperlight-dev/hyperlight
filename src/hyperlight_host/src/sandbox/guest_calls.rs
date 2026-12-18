// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Async guest calls, from submission until the guest replies.

use std::collections::HashMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_channel::{mpsc, oneshot};
use futures_core::Stream;
use hyperlight_common::flatbuffer_wrappers::function_call::{FunctionCall, FunctionCallType};
use hyperlight_common::flatbuffer_wrappers::function_types::FunctionCallResult;

use crate::func::ValueTuple;
use crate::metrics::{METRIC_GUEST_ERROR, METRIC_GUEST_ERROR_LABEL_CODE};
use crate::{HyperlightError, Result};

/// Delivers an admission error or the guest's result to one caller.
type ReplySender = oneshot::Sender<Result<FunctionCallResult>>;

/// The driver can skip an unpublished call if the caller drops its future.
pub(crate) struct QueuedGuestCall {
    /// Guest function, arguments and expected return types.
    pub(crate) call: FunctionCall,
    /// Delivers an admission error or the guest's result.
    pub(crate) reply: ReplySender,
}

/// Async guest calls of one session, keyed by the host's correlation ID once published.
#[derive(Default)]
pub(crate) struct GuestCalls {
    /// Allocated on the first call to [`Sandbox::call_handle`](crate::Sandbox::call_handle).
    queue: Option<CallQueue>,
    /// A published call reserves its ID until the guest replies, even if the caller drops.
    replies: HashMap<u32, ReplySender>,
}

impl GuestCalls {
    /// A sandbox that is not ready only hands out closed handles.
    pub(crate) fn handle(&mut self, ready: bool) -> CallHandle {
        self.queue
            .get_or_insert_with(|| CallQueue::new(ready))
            .handle()
    }

    /// Take the next submitted call. Register the driver's waker when none is queued.
    pub(crate) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<QueuedGuestCall>> {
        match &mut self.queue {
            Some(queue) => Pin::new(&mut queue.receiver).poll_next(cx),
            // Without a handle no call can arrive.
            None => Poll::Ready(None),
        }
    }

    /// Whether a published call holds `cid`.
    pub(crate) fn contains(&self, cid: u32) -> bool {
        self.replies.contains_key(&cid)
    }

    /// Queued calls do not count until they are published.
    pub(crate) fn is_empty(&self) -> bool {
        self.replies.is_empty()
    }

    /// Track a published call. The caller checks that `cid` is free.
    pub(crate) fn insert(&mut self, cid: u32, reply: ReplySender) {
        self.replies.insert(cid, reply);
    }

    /// Release the ID of call `cid` and return its reply sender.
    pub(crate) fn remove(&mut self, cid: u32) -> Option<ReplySender> {
        self.replies.remove(&cid)
    }

    /// Close every handle and fail every queued or published call.
    pub(crate) fn clear(&mut self) {
        self.queue = None;
        self.replies.clear();
    }
}

/// All handles for a sandbox session feed one FIFO.
struct CallQueue {
    /// Keeps the queue open even when callers drop all their handles.
    sender: mpsc::UnboundedSender<QueuedGuestCall>,
    /// Only the sandbox driver takes calls from the queue.
    receiver: mpsc::UnboundedReceiver<QueuedGuestCall>,
}

impl CallQueue {
    fn new(ready: bool) -> Self {
        let (sender, mut receiver) = mpsc::unbounded();

        if !ready {
            receiver.close();
        }

        Self { sender, receiver }
    }

    /// Each handle can submit calls without borrowing the sandbox.
    fn handle(&self) -> CallHandle {
        CallHandle {
            sender: self.sender.clone(),
        }
    }
}

/// Submit calls without borrowing the sandbox that drives them.
///
/// [`Sandbox::block_on`](crate::Sandbox::block_on) drives all clones of this handle.
/// Restoring, recreating, poisoning or dropping the sandbox closes the session
/// and its outstanding calls.
#[derive(Clone)]
pub struct CallHandle {
    /// Bound to the session that created this handle, even across a restore.
    sender: mpsc::UnboundedSender<QueuedGuestCall>,
}

impl CallHandle {
    /// Call a synchronous or async guest function. The first poll queues the call.
    ///
    /// Calls can finish in any order. Dropping the future after dispatch discards
    /// its result but does not cancel the guest task.
    pub async fn call<Output: ValueTuple>(
        &self,
        func_name: &str,
        args: impl ValueTuple,
    ) -> Result<Output> {
        FunctionCall::check_return_types(Output::TYPES)?;

        let call = FunctionCall::new(
            func_name.to_string(),
            args.into_value(),
            FunctionCallType::Guest,
            Output::TYPES,
        );

        let (reply, receiver) = oneshot::channel();
        self.sender
            .unbounded_send(QueuedGuestCall { call, reply })
            .map_err(|_| "Guest call handle is closed")?;

        let result = receiver.await.map_err(|_| "Guest call session ended")??;

        let values = result.into_inner().map_err(|err| {
            let ec = (err.code as u64).to_string();
            metrics::counter!(METRIC_GUEST_ERROR, METRIC_GUEST_ERROR_LABEL_CODE => ec).increment(1);
            HyperlightError::GuestError(err.code, err.message)
        })?;

        Ok(Output::from_value(values)?)
    }
}
