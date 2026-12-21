// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Async host calls, which guest tasks await across turns.

use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use core::pin::Pin;
use core::task::{Context, Poll, Waker, ready};

use hyperlight_common::flatbuffer_wrappers::function_types::{FunctionCallResult, Values};

use super::with_ctx;
use crate::bail;
use crate::error::Result;

/// A started async host call. Await it in a guest task for the function's result.
///
/// The host runs the function while the guest continues, and the result arrives in a later turn.
/// Dropping the call before then discards its result, though the function still runs.
#[must_use = "dropping a host call discards its result"]
pub struct HostCall {
    /// The call's correlation ID, until the future returns its result.
    cid: Option<u32>,
}

impl HostCall {
    /// Await the result of call `cid`, which the guest just sent.
    pub(crate) fn new(cid: u32) -> Self {
        Self { cid: Some(cid) }
    }
}

impl Future for HostCall {
    type Output = Result<Values>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let cid = self.cid.expect("host call polled after completion");
        let result = ready!(with_ctx(|ctx| ctx.poll_host_call(cid, cx.waker())));

        self.cid = None;
        Poll::Ready(Ok(result.into_inner()?))
    }
}

impl Drop for HostCall {
    fn drop(&mut self) {
        if let Some(cid) = self.cid {
            with_ctx(|ctx| ctx.discard_host_result(cid));
        }
    }
}

/// The async host calls the guest started, by correlation ID.
///
/// Every call counts toward the limit until its future takes the result, or until the result of
/// a discarded call arrives. So the guest never counts fewer calls than the host, which poisons
/// the sandbox over the same limit.
pub(crate) struct HostCalls {
    /// Each outstanding call's state.
    calls: BTreeMap<u32, State>,
    /// Most calls outstanding at once.
    limit: usize,
}

/// The state of one async host call.
enum State {
    /// The result has not arrived. Its arrival wakes the future's latest waker.
    Waiting(Waker),
    /// The result arrived before the future took it.
    Done(FunctionCallResult),
    /// The future dropped before the result arrived, so the result drops on arrival.
    Discarded,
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

    /// Track call `cid`, which the guest just sent.
    pub(crate) fn insert(&mut self, cid: u32) {
        self.calls
            .insert(cid, State::Waiting(Waker::noop().clone()));
    }

    /// Check that call `cid` awaits a result, before decoding can transfer its readers.
    pub(crate) fn check_result(&self, cid: u32) -> Result<()> {
        match self.calls.get(&cid) {
            Some(State::Waiting(_) | State::Discarded) => Ok(()),
            Some(State::Done(_)) => bail!("H2G has more than one result for host call {cid}"),
            None => bail!("H2G has a result for unknown host call {cid}"),
        }
    }

    /// Store the result of call `cid`, which [`Self::check_result`] accepted, and wake its
    /// future. A discarded call drops the result, which closes the readers it transfers.
    pub(crate) fn complete(&mut self, cid: u32, result: FunctionCallResult) {
        if let Some(State::Waiting(waker)) = self.calls.insert(cid, State::Done(result)) {
            waker.wake();
        } else {
            self.calls.remove(&cid);
        }
    }

    /// Take the result of call `cid`, or wake `waker` when it arrives.
    pub(crate) fn poll(&mut self, cid: u32, waker: &Waker) -> Poll<FunctionCallResult> {
        let Entry::Occupied(mut entry) = self.calls.entry(cid) else {
            unreachable!("host call {cid} is not outstanding");
        };

        if let State::Waiting(latest) = entry.get_mut() {
            latest.clone_from(waker);
            return Poll::Pending;
        }

        let State::Done(result) = entry.remove() else {
            unreachable!("host call {cid} was discarded");
        };

        Poll::Ready(result)
    }

    /// Discard the result of call `cid`, now or when it arrives.
    pub(crate) fn discard(&mut self, cid: u32) {
        match self.calls.get_mut(&cid) {
            Some(State::Done(_)) => {
                self.calls.remove(&cid);
            }
            Some(state) => *state = State::Discarded,
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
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

    #[test]
    fn a_result_wakes_the_waiting_call() {
        let mut calls = HostCalls::new(4);
        let wakes = WakeCount::new();
        let waker = Waker::from(Arc::clone(&wakes));

        calls.insert(7);
        assert!(calls.poll(7, &waker).is_pending());

        calls.check_result(7).unwrap();
        calls.complete(7, result(17));
        assert_eq!(wakes.get(), 1);

        let Poll::Ready(result) = calls.poll(7, &waker) else {
            panic!("expected the result");
        };

        assert_eq!(result.into_inner().unwrap().as_slice(), [Value::UInt(17)]);
    }

    #[test]
    fn a_result_wakes_only_the_latest_waker() {
        let mut calls = HostCalls::new(4);
        let first = WakeCount::new();
        let latest = WakeCount::new();

        calls.insert(7);
        assert!(calls.poll(7, &Waker::from(Arc::clone(&first))).is_pending());
        assert!(
            calls
                .poll(7, &Waker::from(Arc::clone(&latest)))
                .is_pending()
        );

        calls.complete(7, result(17));
        assert_eq!(first.get(), 0);
        assert_eq!(latest.get(), 1);
    }

    #[test]
    fn taking_a_result_frees_the_call() {
        let mut calls = HostCalls::new(1);

        calls.insert(7);
        calls.complete(7, result(17));
        assert!(calls.is_full());

        assert!(calls.poll(7, Waker::noop()).is_ready());
        assert!(!calls.is_full());
        assert!(calls.check_result(7).is_err());
    }

    #[test]
    fn a_discarded_call_counts_until_its_result_arrives() {
        let mut calls = HostCalls::new(1);

        calls.insert(7);
        calls.discard(7);
        assert!(calls.is_full());

        calls.check_result(7).unwrap();
        calls.complete(7, result(17));
        assert!(!calls.is_full());
        assert!(calls.check_result(7).is_err());
    }

    #[test]
    fn discarding_a_finished_call_frees_it() {
        let mut calls = HostCalls::new(1);

        calls.insert(7);
        calls.complete(7, result(17));
        calls.discard(7);

        assert!(!calls.is_full());
        assert!(calls.check_result(7).is_err());
    }

    #[test]
    fn every_outstanding_call_counts_toward_the_limit() {
        let mut calls = HostCalls::new(3);

        calls.insert(1);
        calls.insert(2);
        calls.complete(2, result(17));
        assert!(!calls.is_full());

        calls.insert(3);
        calls.discard(3);
        assert!(calls.is_full());
    }

    #[test]
    fn a_result_for_an_unknown_call_fails() {
        let calls = HostCalls::new(4);
        assert!(calls.check_result(7).is_err());
    }

    #[test]
    fn a_second_result_fails() {
        let mut calls = HostCalls::new(4);

        calls.insert(7);
        calls.complete(7, result(17));

        assert!(calls.check_result(7).is_err());
    }

    #[test]
    fn free_ids_skip_zero_and_outstanding_calls() {
        let mut calls = HostCalls::new(4);

        calls.insert(u32::MAX);
        calls.insert(1);

        assert_eq!(calls.next_free(u32::MAX - 1), u32::MAX - 1);
        assert_eq!(calls.next_free(u32::MAX), 2);
    }
}
