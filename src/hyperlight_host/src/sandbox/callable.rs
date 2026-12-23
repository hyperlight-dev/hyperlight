// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::cell::RefCell;
use std::pin::pin;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use hyperlight_common::access::SyncHandle;

#[cfg(feature = "async-calls")]
use super::session::CallHandle;
use crate::func::ValueTuple;
use crate::{Result, new_error};

/// Trait used by the macros to paper over the differences between hyperlight and hyperlight-wasm
pub trait Callable {
    /// Call a guest function dynamically
    fn call<Output: ValueTuple>(
        &mut self,
        func_name: &str,
        args: impl ValueTuple,
    ) -> Result<Output>;
}

/// A [`Callable`] with async guest calls. The macros use it to call async guest functions.
#[cfg(feature = "async-calls")]
pub trait AsyncCallable: Callable {
    /// Get a handle whose calls run while a drive runs the guest.
    fn call_handle(&mut self) -> Result<CallHandle>;
}

/// A [`Callable`] that runs async work. The macros use it to wait for async guest functions.
///
/// [`Sandbox`](crate::Sandbox) implements it with the `streams` or `async-calls` feature.
pub trait BlockOn: Callable + Sized {
    /// Drive the future that `work` returns until it completes. The [`SyncHandle`] lends `self`
    /// to that future while it is polled.
    fn run_until<T, E, F>(
        &mut self,
        work: impl FnOnce(SyncHandle<Self>) -> F,
    ) -> impl Future<Output = std::result::Result<T, E>>
    where
        F: Future<Output = std::result::Result<T, E>>,
        E: From<crate::HyperlightError>;

    /// Like [`run_until`](Self::run_until), but runs on this thread and parks it while the
    /// drive waits.
    fn block_on<T, E, F>(
        &mut self,
        work: impl FnOnce(SyncHandle<Self>) -> F,
    ) -> std::result::Result<T, E>
    where
        F: Future<Output = std::result::Result<T, E>>,
        E: From<crate::HyperlightError>,
    {
        park(self.run_until(work))
    }
}

/// Wakes the thread that [`park`] runs on.
struct BlockOnWaker {
    /// The thread that parks while the future waits.
    thread: Thread,
    /// Set by each wake, so a future that consumes the thread's park token cannot lose a wake.
    notified: AtomicBool,
}

impl Wake for BlockOnWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notified.store(true, Ordering::Release);
        self.thread.unpark();
    }
}

/// Poll `future` to completion on this thread, and park the thread until a wake after each
/// pending poll.
pub(crate) fn park<F: Future>(future: F) -> F::Output {
    let wake = Arc::new(BlockOnWaker {
        thread: thread::current(),
        notified: AtomicBool::new(false),
    });

    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }

        while !wake.notified.swap(false, Ordering::Acquire) {
            thread::park();
        }
    }
}

thread_local! {
    /// The addresses of the resource tables that this thread's [`ReentryGuard`]s mark.
    static GUARDED_TABLES: RefCell<Vec<*const ()>> = const { RefCell::new(Vec::new()) };
}

/// Marks a `host_bindgen!` resource table as locked by this thread until it drops.
///
/// A host function with a borrowed parameter runs with the table locked, since the borrow
/// points into it. The future codecs that the function runs lock the table through
/// [`lock_table`], which fails for a marked table instead of deadlocking. The mark belongs to
/// this thread, so the type is not `Send`.
#[doc(hidden)]
pub struct ReentryGuard(*const ());

impl ReentryGuard {
    /// Mark `table` as locked by this thread.
    pub fn new<T>(table: &Mutex<T>) -> Self {
        let table = ptr::from_ref(table).cast::<()>();
        GUARDED_TABLES.with_borrow_mut(|guarded| guarded.push(table));
        Self(table)
    }
}

impl Drop for ReentryGuard {
    /// Remove the mark.
    fn drop(&mut self) {
        GUARDED_TABLES.with_borrow_mut(|guarded| {
            if let Some(index) = guarded.iter().rposition(|&table| table == self.0) {
                guarded.swap_remove(index);
            }
        });
    }
}

/// Lock a `host_bindgen!` resource table. Fails when a [`ReentryGuard`] on this thread marks it.
///
/// The glue locks the table for one access at a time. A value that drops because a later one is
/// malformed runs its destructor, which can need the table.
///
/// A poisoned table stays usable. A panic leaves every entry valid, and lent entries stay gated
/// by their own flag.
#[doc(hidden)]
pub fn lock_table<T>(table: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    let address = ptr::from_ref(table).cast::<()>();

    if GUARDED_TABLES.with_borrow(|guarded| guarded.contains(&address)) {
        return Err(new_error!(
            "resource table is in use by a host function with a borrowed parameter"
        ));
    }

    Ok(table.lock().unwrap_or_else(PoisonError::into_inner))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_table_fails_for_a_table_this_thread_guards() {
        let table = Mutex::new(0);
        let _lock = table.lock().unwrap();
        let _guard = ReentryGuard::new(&table);

        assert!(lock_table(&table).is_err());
    }

    #[test]
    fn lock_table_locks_a_table_after_its_guard_drops() {
        let table = Mutex::new(0);
        drop(ReentryGuard::new(&table));

        assert!(lock_table(&table).is_ok());
    }

    #[test]
    fn lock_table_locks_another_table_while_one_is_guarded() {
        let guarded_table = Mutex::new(0);
        let other_table = Mutex::new(0);
        let _guard = ReentryGuard::new(&guarded_table);

        assert!(lock_table(&other_table).is_ok());
    }

    /// This thread marks the table without locking it, so the other thread's lock succeeds.
    #[test]
    fn lock_table_locks_a_table_that_another_thread_guards() {
        let table = Mutex::new(0);
        let _guard = ReentryGuard::new(&table);

        let locked =
            thread::scope(|scope| scope.spawn(|| lock_table(&table).is_ok()).join().unwrap());

        assert!(locked);
    }
}
