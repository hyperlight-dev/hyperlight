// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Async host calls that guest tasks await.

use std::collections::HashMap;
use std::task::{Context, Poll};

use hyperlight_common::flatbuffer_wrappers::function_types::{FunctionCallResult, Values};
use hyperlight_common::flatbuffer_wrappers::guest_error::{ErrorCode, GuestError};

use crate::func::host_functions::HostFuture;

/// Running async host calls, keyed by the guest's correlation ID.
#[derive(Default)]
pub(crate) struct HostCalls {
    calls: HashMap<u32, HostFuture>,
}

impl HostCalls {
    pub(crate) fn contains(&self, cid: u32) -> bool {
        self.calls.contains_key(&cid)
    }

    pub(crate) fn len(&self) -> usize {
        self.calls.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    /// Track a started call. The caller checks that `cid` is free.
    pub(crate) fn insert(&mut self, cid: u32, future: HostFuture) {
        self.calls.insert(cid, future);
    }

    /// Poll every call once and pass each finished call's result to `finish`, in no
    /// particular order.
    pub(crate) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut finish: impl FnMut(u32, FunctionCallResult),
    ) {
        self.calls.retain(|&cid, future| {
            let Poll::Ready(result) = future.as_mut().poll(cx) else {
                return true;
            };

            finish(cid, guest_result(result));
            false
        });
    }

    /// Drop every call.
    pub(crate) fn clear(&mut self) {
        self.calls.clear();
    }
}

/// Host function errors reach the guest as guest errors, like synchronous host calls.
fn guest_result(res: crate::Result<Values>) -> FunctionCallResult {
    let res = res.map_err(|err| GuestError::new(ErrorCode::HostFunctionError, err.to_string()));
    FunctionCallResult::new(res)
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};
    use std::task::Waker;

    use futures_channel::oneshot;

    use super::*;
    use crate::HyperlightError;
    use crate::func::ValueTuple;

    fn poll(calls: &mut HostCalls) -> Vec<(u32, FunctionCallResult)> {
        let mut finished = Vec::new();
        let mut cx = Context::from_waker(Waker::noop());

        calls.poll(&mut cx, |cid, result| finished.push((cid, result)));
        finished
    }

    fn value(result: FunctionCallResult) -> i32 {
        i32::from_value(result.into_inner().unwrap()).unwrap()
    }

    fn returns(value: i32) -> HostFuture {
        Box::pin(ready(Ok(value.into_value())))
    }

    #[test]
    fn ready_calls_finish_on_poll() {
        let mut calls = HostCalls::default();
        calls.insert(1, returns(7));
        calls.insert(2, Box::pin(pending()));

        let mut finished = poll(&mut calls);

        let (cid, result) = finished.pop().unwrap();
        assert!(finished.is_empty());
        assert_eq!((cid, value(result)), (1, 7));
        assert!(!calls.contains(1));
        assert!(calls.contains(2));
        assert_eq!(calls.len(), 1);
    }

    #[test]
    fn later_completions_finish_on_later_polls() {
        let (finish, finished) = oneshot::channel::<()>();
        let mut calls = HostCalls::default();

        calls.insert(
            1,
            Box::pin(async move {
                finished.await.unwrap();
                Ok::<_, HyperlightError>(1i32.into_value())
            }),
        );

        assert!(poll(&mut calls).is_empty());
        assert!(calls.contains(1));

        finish.send(()).unwrap();

        let (cid, result) = poll(&mut calls).pop().unwrap();
        assert_eq!((cid, value(result)), (1, 1));
        assert!(calls.is_empty());
    }

    #[test]
    fn host_errors_become_guest_errors() {
        let mut calls = HostCalls::default();
        let failed = Err::<Values, _>(HyperlightError::Error("boom".into()));
        calls.insert(1, Box::pin(ready(failed)));

        let (_, result) = poll(&mut calls).pop().unwrap();

        let error = result.into_inner().unwrap_err();
        assert_eq!(error.code, ErrorCode::HostFunctionError);
        assert!(error.message.contains("boom"), "{}", error.message);
    }

    #[test]
    fn clear_drops_calls() {
        let (held, mut dropped) = oneshot::channel::<()>();
        let mut calls = HostCalls::default();

        calls.insert(
            1,
            Box::pin(async move {
                let _held = held;
                pending::<()>().await;
                Ok::<_, HyperlightError>(Values::new())
            }),
        );

        assert!(poll(&mut calls).is_empty());
        calls.clear();

        assert!(calls.is_empty());
        assert_eq!(dropped.try_recv(), Err(oneshot::Canceled));
    }
}
