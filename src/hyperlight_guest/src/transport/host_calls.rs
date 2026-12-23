// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Async host calls, which guest tasks await across turns.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use core::cell::Cell;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use hyperlight_common::flatbuffer_wrappers::function_types::{FunctionCallResult, Values};

use super::SyncWrap;
use crate::ensure;
use crate::error::{HyperlightGuestError, Result};

/// An async host call. Await it in a guest task for the function's result.
///
/// The host runs the function while the guest continues, and the result arrives in a later turn.
/// A call over the limit waits in the guest until an earlier result arrives.
///
/// Dropping a waiting call cancels it. Dropping a sent call discards its result, though the
/// function still runs.
#[must_use = "dropping a host call discards its result"]
pub struct HostCall {
    /// The call owns its state, so polling or dropping it never borrows the transport context.
    /// `Arc` and `SyncWrap` keep it `Send`, which some executors require.
    state: Arc<SyncWrap<State>>,
}

/// The state of one async host call.
#[derive(Default)]
pub(crate) struct State {
    /// The call, until the guest sends it. Dropping the future before then cancels the call.
    call: Cell<Option<FunctionCall>>,
    /// The result or send error, until the future takes it.
    result: Cell<Option<Result<Values>>>,
    /// The future's latest waker, until the result arrives.
    waker: Cell<Option<Waker>>,
}

impl State {
    /// Give the future its result, and return the waker to wake outside the transport borrow.
    pub(crate) fn finish(&self, result: Result<Values>) -> Option<Waker> {
        self.result.set(Some(result));
        self.waker.take()
    }
}

impl Future for HostCall {
    type Output = Result<Values>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let state = &self.state.0;

        let Some(result) = state.result.take() else {
            state.waker.set(Some(cx.waker().clone()));
            return Poll::Pending;
        };

        Poll::Ready(result)
    }
}

/// The async host calls whose results have not arrived.
///
/// A sent call counts toward the limit until its result arrives, even if its future drops first.
/// The host stops counting it when it sends the result. So the guest never counts fewer calls
/// than the host, which poisons the sandbox over the same limit. Further calls wait in a queue.
pub(crate) struct HostCalls {
    /// The state of each sent call by correlation ID, unless its future dropped.
    calls: BTreeMap<u32, Weak<SyncWrap<State>>>,
    /// The state of each unsent call in call order, unless its future dropped.
    queue: VecDeque<Weak<SyncWrap<State>>>,
    /// Most sent calls outstanding at once.
    limit: usize,
}

impl HostCalls {
    /// Admit at most `limit` outstanding calls.
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            calls: BTreeMap::new(),
            queue: VecDeque::new(),
            limit,
        }
    }

    /// Whether the limit admits no more calls.
    fn is_full(&self) -> bool {
        self.calls.len() >= self.limit
    }

    /// Queue `call` and return its future.
    pub(crate) fn queue(&mut self, call: FunctionCall) -> HostCall {
        let state = Arc::new(SyncWrap(State {
            call: Cell::new(Some(call)),
            ..State::default()
        }));

        self.queue.push_back(Arc::downgrade(&state));
        HostCall { state }
    }

    /// Take the next queued call to send, if the limit admits one. Skips calls whose futures
    /// dropped.
    pub(crate) fn next_queued(&mut self) -> Option<(FunctionCall, Arc<SyncWrap<State>>)> {
        while !self.is_full() {
            let state = self.queue.pop_front()?;

            if let Some(state) = state.upgrade()
                && let Some(call) = state.0.call.take()
            {
                return Some((call, state));
            }
        }

        None
    }

    /// The first nonzero ID from `cid` on that no call holds. IDs wrap, and the limit leaves
    /// one free.
    pub(crate) fn next_free(&self, mut cid: u32) -> u32 {
        while cid == 0 || self.calls.contains_key(&cid) {
            cid = cid.wrapping_add(1);
        }

        cid
    }

    /// Track call `cid`, which the guest just sent.
    pub(crate) fn insert(&mut self, cid: u32, state: &Arc<SyncWrap<State>>) {
        self.calls.insert(cid, Arc::downgrade(state));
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
        let result = result.into_inner().map_err(HyperlightGuestError::from);

        state.0.finish(result)
    }
}

#[cfg(test)]
mod tests {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCallType;
    use hyperlight_common::flatbuffer_wrappers::function_types::{Value, ValueType};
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

    fn request(name: &str) -> FunctionCall {
        FunctionCall::new(
            name.into(),
            Values::new(),
            FunctionCallType::Host,
            &[ValueType::UInt],
        )
    }

    /// Queue a call and send it as `cid`.
    fn send(calls: &mut HostCalls, cid: u32) -> HostCall {
        let call = calls.queue(request("Echo"));
        let (_, state) = calls.next_queued().unwrap();

        calls.insert(cid, &state);
        call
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

        let mut call = send(&mut calls, 7);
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

        let mut call = send(&mut calls, 7);
        assert!(poll(&mut call, &first).is_pending());
        assert!(poll(&mut call, &latest).is_pending());

        calls.complete(7, result(17)).unwrap().wake();

        assert_eq!(first.get(), 0);
        assert_eq!(latest.get(), 1);
    }

    #[test]
    fn a_result_can_arrive_before_the_first_poll() {
        let mut calls = HostCalls::new(4);
        let call = send(&mut calls, 7);

        assert!(calls.complete(7, result(17)).is_none());
        assert_eq!(take(call), Value::UInt(17));
    }

    #[test]
    fn a_call_counts_until_its_result_arrives() {
        let mut calls = HostCalls::new(2);

        let _first = send(&mut calls, 1);
        assert!(!calls.is_full());

        let _second = send(&mut calls, 2);
        assert!(calls.is_full());

        calls.complete(1, result(17));
        assert!(!calls.is_full());
    }

    #[test]
    fn a_dropped_call_counts_until_its_result_arrives() {
        let mut calls = HostCalls::new(1);

        drop(send(&mut calls, 7));
        assert!(calls.is_full());

        calls.check_result(7).unwrap();
        assert!(calls.complete(7, result(17)).is_none());
        assert!(!calls.is_full());
    }

    #[test]
    fn queued_calls_go_out_in_call_order_as_results_arrive() {
        let mut calls = HostCalls::new(1);

        let _first = send(&mut calls, 1);
        let _second = calls.queue(request("Second"));
        let _third = calls.queue(request("Third"));
        assert!(calls.next_queued().is_none());

        calls.complete(1, result(17));
        let (call, state) = calls.next_queued().unwrap();
        assert_eq!(call.function_name, "Second");

        calls.insert(2, &state);
        assert!(calls.next_queued().is_none());

        calls.complete(2, result(23));
        let (call, _) = calls.next_queued().unwrap();
        assert_eq!(call.function_name, "Third");
    }

    #[test]
    fn a_call_dropped_in_the_queue_is_skipped() {
        let mut calls = HostCalls::new(1);

        let _first = send(&mut calls, 1);
        drop(calls.queue(request("Dropped")));
        let _kept = calls.queue(request("Kept"));

        calls.complete(1, result(17));
        let (call, _) = calls.next_queued().unwrap();
        assert_eq!(call.function_name, "Kept");
    }

    #[test]
    fn a_later_call_can_reuse_the_id_of_an_unread_result() {
        let mut calls = HostCalls::new(1);

        let first = send(&mut calls, 7);
        calls.complete(7, result(17));

        let second = send(&mut calls, 7);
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

        let _call = send(&mut calls, 7);
        calls.complete(7, result(17));

        assert!(calls.check_result(7).is_err());
    }

    #[test]
    fn free_ids_skip_zero_and_outstanding_calls() {
        let mut calls = HostCalls::new(4);

        let _last = send(&mut calls, u32::MAX);
        let _first = send(&mut calls, 1);

        assert_eq!(calls.next_free(u32::MAX - 1), u32::MAX - 1);
        assert_eq!(calls.next_free(u32::MAX), 2);
    }
}
