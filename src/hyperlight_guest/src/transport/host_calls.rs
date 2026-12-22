// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Async host calls, which guest tasks await across turns.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::cell::Cell;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use hyperlight_common::flatbuffer_wrappers::function_types::{FunctionCallResult, Values};

use super::SyncWrap;
use crate::ensure;
use crate::error::Result;

/// A started async host call. Await it in a guest task for the function's result.
///
/// The host runs the function while the guest continues, and the result arrives in a later turn.
/// Dropping the call before then discards its result, though the function still runs.
#[must_use = "dropping a host call discards its result"]
pub struct HostCall {
    /// The call owns its state, so polling or dropping it never borrows the transport context.
    /// `Arc` and `SyncWrap` keep it `Send`, which some executors require.
    state: Arc<SyncWrap<State>>,
}

/// The state of one async host call.
#[derive(Default)]
struct State {
    /// The result, from its arrival until the future takes it.
    result: Cell<Option<FunctionCallResult>>,
    /// The future's latest waker, until the result arrives.
    waker: Cell<Option<Waker>>,
}

impl Future for HostCall {
    type Output = Result<Values>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let state = &self.state.0;

        let Some(result) = state.result.take() else {
            state.waker.set(Some(cx.waker().clone()));
            return Poll::Pending;
        };

        Poll::Ready(Ok(result.into_inner()?))
    }
}

/// The async host calls whose results have not arrived, by correlation ID.
///
/// A call counts toward the limit until its result arrives, even if its future drops first. The
/// host stops counting it when it sends the result. So the guest never counts fewer calls than
/// the host, which poisons the sandbox over the same limit.
pub(crate) struct HostCalls {
    /// The state of each call, unless its future dropped.
    calls: BTreeMap<u32, Weak<SyncWrap<State>>>,
    /// Most calls outstanding at once.
    limit: usize,
}

impl HostCalls {
    /// Admit at most `limit` outstanding calls.
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            calls: BTreeMap::new(),
            limit,
        }
    }

    /// Whether the limit admits no more calls.
    pub(crate) fn is_full(&self) -> bool {
        self.calls.len() >= self.limit
    }

    /// The first nonzero ID from `cid` on that no call holds. IDs wrap, and the limit leaves
    /// one free.
    pub(crate) fn next_free(&self, mut cid: u32) -> u32 {
        while cid == 0 || self.calls.contains_key(&cid) {
            cid = cid.wrapping_add(1);
        }

        cid
    }

    /// Track call `cid`, which the guest just sent, and return its future.
    pub(crate) fn insert(&mut self, cid: u32) -> HostCall {
        let state = Arc::new(SyncWrap(State::default()));
        self.calls.insert(cid, Arc::downgrade(&state));

        HostCall { state }
    }

    /// Check that call `cid` awaits a result, before decoding can transfer its readers.
    pub(crate) fn check_result(&self, cid: u32) -> Result<()> {
        ensure!(
            self.calls.contains_key(&cid),
            "H2G has a result for unknown host call {cid}"
        );

        Ok(())
    }

    /// Give the future of call `cid` its result, and return the waker to wake outside the
    /// transport borrow. Without a future the result drops, which closes the readers it
    /// transfers.
    pub(crate) fn complete(&mut self, cid: u32, result: FunctionCallResult) -> Option<Waker> {
        let state = self.calls.remove(&cid)?.upgrade()?;

        state.0.result.set(Some(result));
        state.0.waker.take()
    }
}

#[cfg(test)]
mod tests {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use hyperlight_common::flatbuffer_wrappers::function_types::Value;
    use hyperlight_common::func::ValueTuple;

    use super::*;

    /// Counts its wakes.
    struct WakeCount(AtomicUsize);

    impl WakeCount {
        fn new() -> Arc<Self> {
            Arc::new(Self(AtomicUsize::new(0)))
        }

        fn get(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn result(value: u32) -> FunctionCallResult {
        FunctionCallResult::new(Ok(value.into_value()))
    }

    fn poll(call: &mut HostCall, wakes: &Arc<WakeCount>) -> Poll<Result<Values>> {
        let waker = Waker::from(Arc::clone(wakes));
        Pin::new(call).poll(&mut Context::from_waker(&waker))
    }

    /// The value of a call whose result arrived.
    fn take(mut call: HostCall) -> Value {
        let Poll::Ready(values) = poll(&mut call, &WakeCount::new()) else {
            panic!("expected the result");
        };

        values.unwrap().remove(0)
    }

    #[test]
    fn a_result_wakes_the_waiting_call() {
        let mut calls = HostCalls::new(4);
        let wakes = WakeCount::new();

        let mut call = calls.insert(7);
        assert!(poll(&mut call, &wakes).is_pending());

        calls.check_result(7).unwrap();
        calls.complete(7, result(17)).unwrap().wake();

        assert_eq!(wakes.get(), 1);
        assert_eq!(take(call), Value::UInt(17));
    }

    #[test]
    fn a_result_wakes_only_the_latest_waker() {
        let mut calls = HostCalls::new(4);
        let first = WakeCount::new();
        let latest = WakeCount::new();

        let mut call = calls.insert(7);
        assert!(poll(&mut call, &first).is_pending());
        assert!(poll(&mut call, &latest).is_pending());

        calls.complete(7, result(17)).unwrap().wake();

        assert_eq!(first.get(), 0);
        assert_eq!(latest.get(), 1);
    }

    #[test]
    fn a_result_can_arrive_before_the_first_poll() {
        let mut calls = HostCalls::new(4);
        let call = calls.insert(7);

        assert!(calls.complete(7, result(17)).is_none());
        assert_eq!(take(call), Value::UInt(17));
    }

    #[test]
    fn a_call_counts_until_its_result_arrives() {
        let mut calls = HostCalls::new(2);

        let _first = calls.insert(1);
        assert!(!calls.is_full());

        let _second = calls.insert(2);
        assert!(calls.is_full());

        calls.complete(1, result(17));
        assert!(!calls.is_full());
    }

    #[test]
    fn a_dropped_call_counts_until_its_result_arrives() {
        let mut calls = HostCalls::new(1);

        drop(calls.insert(7));
        assert!(calls.is_full());

        calls.check_result(7).unwrap();
        assert!(calls.complete(7, result(17)).is_none());
        assert!(!calls.is_full());
    }

    #[test]
    fn a_later_call_can_reuse_the_id_of_an_unread_result() {
        let mut calls = HostCalls::new(1);

        let first = calls.insert(7);
        calls.complete(7, result(17));

        let second = calls.insert(7);
        calls.complete(7, result(23));

        assert_eq!(take(first), Value::UInt(17));
        assert_eq!(take(second), Value::UInt(23));
    }

    #[test]
    fn a_result_for_an_unknown_call_fails() {
        let calls = HostCalls::new(4);
        assert!(calls.check_result(7).is_err());
    }

    #[test]
    fn a_second_result_fails() {
        let mut calls = HostCalls::new(4);

        let _call = calls.insert(7);
        calls.complete(7, result(17));

        assert!(calls.check_result(7).is_err());
    }

    #[test]
    fn free_ids_skip_zero_and_outstanding_calls() {
        let mut calls = HostCalls::new(4);

        let _last = calls.insert(u32::MAX);
        let _first = calls.insert(1);

        assert_eq!(calls.next_free(u32::MAX - 1), u32::MAX - 1);
        assert_eq!(calls.next_free(u32::MAX), 2);
    }
}
