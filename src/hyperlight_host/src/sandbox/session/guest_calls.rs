// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Async guest calls, from submission until the guest replies.

use std::collections::HashMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_channel::{mpsc, oneshot};
use futures_core::Stream;
use hyperlight_common::flatbuffer_wrappers::function_call::{FunctionCall, FunctionCallType};
use hyperlight_common::flatbuffer_wrappers::function_types::Values;

use crate::Result;
use crate::func::ValueTuple;
use crate::metrics::GuestCallTimer;

/// Delivers an admission error or the guest's result of one call.
pub(crate) enum ReplySender {
    /// Sends the result to the caller. The driver can skip an unpublished call if the caller drops
    /// its future.
    Caller(oneshot::Sender<Result<Values>>),
    /// Runs on the driver with the result, whether or not the caller still waits. The driver never
    /// skips the call.
    Driver(Box<dyn FnOnce(Result<Values>) + Send>),
}

impl ReplySender {
    /// Whether nothing needs the result, so the driver can skip the call.
    pub(crate) fn is_canceled(&self) -> bool {
        match self {
            Self::Caller(sender) => sender.is_canceled(),
            Self::Driver(_) => false,
        }
    }

    /// Deliver `result`. It drops if the caller is gone.
    pub(crate) fn send(self, result: Result<Values>) {
        match self {
            Self::Caller(sender) => drop(sender.send(result)),
            Self::Driver(deliver) => deliver(result),
        }
    }
}

impl From<oneshot::Sender<Result<Values>>> for ReplySender {
    fn from(sender: oneshot::Sender<Result<Values>>) -> Self {
        Self::Caller(sender)
    }
}

/// A call that waits for the driver.
pub(crate) struct QueuedGuestCall {
    /// Guest function, arguments and expected return types.
    pub(crate) call: FunctionCall,
    /// Delivers an admission error or the guest's result.
    pub(crate) reply: ReplySender,
}

/// Async guest calls of one session, keyed by the host's correlation ID once they join the outbox.
#[derive(Default)]
pub(crate) struct GuestCalls {
    /// Allocated on the first call to [`Sandbox::call_handle`](crate::Sandbox::call_handle).
    queue: Option<CallQueue>,
    /// A call reserves its ID from joining the outbox until the guest replies, even if the caller
    /// drops. A call that a flush skips or fails to write releases it earlier. The timer records
    /// the call when it drops.
    replies: HashMap<u32, (ReplySender, GuestCallTimer)>,
}

impl GuestCalls {
    /// Get a handle to the queue. The caller checks that the sandbox is ready.
    pub(crate) fn handle(&mut self) -> CallHandle {
        let queue = self.queue.get_or_insert_with(|| {
            let (sender, receiver) = mpsc::unbounded();
            CallQueue { sender, receiver }
        });

        CallHandle {
            sender: queue.sender.clone(),
        }
    }

    /// Take the next submitted call. Register the driver's waker when none is queued.
    pub(crate) fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<QueuedGuestCall>> {
        match &mut self.queue {
            Some(queue) => Pin::new(&mut queue.receiver).poll_next(cx),
            // Without a handle no call can arrive.
            None => Poll::Ready(None),
        }
    }

    /// Whether an outstanding call holds `cid`.
    pub(crate) fn contains(&self, cid: u32) -> bool {
        self.replies.contains_key(&cid)
    }

    /// Queued calls do not count until they join the outbox.
    pub(crate) fn is_empty(&self) -> bool {
        self.replies.is_empty()
    }

    /// Track a call that joins the outbox. The caller checks that `cid` is free.
    pub(crate) fn insert(&mut self, cid: u32, reply: ReplySender, timer: GuestCallTimer) {
        self.replies.insert(cid, (reply, timer));
    }

    /// Release the ID of call `cid` and return its reply sender and timer.
    pub(crate) fn remove(&mut self, cid: u32) -> Option<(ReplySender, GuestCallTimer)> {
        self.replies.remove(&cid)
    }
}

/// All handles for a sandbox session feed one FIFO.
struct CallQueue {
    /// Keeps the queue open even when callers drop all their handles.
    sender: mpsc::UnboundedSender<QueuedGuestCall>,
    /// Only the sandbox driver takes calls from the queue.
    receiver: mpsc::UnboundedReceiver<QueuedGuestCall>,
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
    /// Calls can finish in any order. Dropping the future before dispatch skips the
    /// call. Dropping it after dispatch discards its result but does not cancel the
    /// guest task.
    pub async fn call<Output: ValueTuple>(
        &self,
        func_name: &str,
        args: impl ValueTuple,
    ) -> Result<Output> {
        let (reply, receiver) = oneshot::channel();
        self.submit::<Output>(func_name, args, reply.into())?;

        let values = receiver.await.map_err(|_| "Guest call session ended")??;
        Ok(Output::from_value(values)?)
    }

    /// Like [`call`](Self::call), but the sandbox maps the result with `f` when the guest replies.
    ///
    /// Dropping the future after the first poll skips neither the call nor `f`, so resources that
    /// the arguments and the result own do not leak. A value that nobody waits for drops.
    #[doc(hidden)]
    pub async fn call_with<Output: ValueTuple, T: Send + 'static>(
        &self,
        func_name: &str,
        args: impl ValueTuple,
        f: impl FnOnce(Output) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (reply, receiver) = oneshot::channel();

        let deliver = move |result: Result<Values>| {
            let value = result.and_then(|values| f(Output::from_value(values)?));
            drop(reply.send(value));
        };

        self.submit::<Output>(func_name, args, ReplySender::Driver(Box::new(deliver)))?;
        receiver.await.map_err(|_| "Guest call session ended")?
    }

    /// Queue a call that returns `Output` and delivers its result to `reply`.
    fn submit<Output: ValueTuple>(
        &self,
        func_name: &str,
        args: impl ValueTuple,
        reply: ReplySender,
    ) -> Result<()> {
        FunctionCall::check_return_types(Output::TYPES)?;

        let call = FunctionCall::new(
            func_name.to_string(),
            args.into_value(),
            FunctionCallType::Guest,
            Output::TYPES,
        );

        self.sender
            .unbounded_send(QueuedGuestCall { call, reply })
            .map_err(|_| "Guest call handle is closed")?;

        Ok(())
    }
}
