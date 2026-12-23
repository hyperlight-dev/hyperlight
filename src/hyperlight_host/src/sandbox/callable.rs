// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::cell::RefCell;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::{mem, ptr};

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
        wake.notified.swap(false, Ordering::Acquire);

        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }

        while !wake.notified.swap(false, Ordering::Acquire) {
            thread::park();
        }
    }
}

/// A task that [`HostTasks`] polls.
type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The tasks that run the async host functions that a guest calls.
///
/// A `host_bindgen!` async host function returns a future at once, and spawns a task that runs
/// the function and writes its result to the future. The sandbox holds the tasks. Its
/// `run_until` polls them after its work, and a restore drops them.
#[derive(Clone, Default)]
pub(crate) struct HostTasks {
    queue: Arc<Mutex<Queue>>,
}

/// The tasks of a [`HostTasks`], and the waker of its last poll.
#[derive(Default)]
struct Queue {
    tasks: Vec<Task>,
    waker: Option<Waker>,
}

impl HostTasks {
    /// Add `task`, which the next [`poll`](Self::poll) polls, and wake the last poll's waker.
    pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut queue = self.lock();
        queue.tasks.push(Box::pin(task));
        let waker = queue.waker.take();
        drop(queue);

        // A waker can reenter, so it wakes after the lock.
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Poll each task once, and drop the tasks that complete.
    ///
    /// The next [`spawn`](Self::spawn) wakes the waker of `cx`. The tasks run without the lock
    /// held, so a task can spawn another. The next poll polls it.
    #[cfg_attr(not(async_driver), allow(dead_code))]
    pub(crate) fn poll(&self, cx: &mut Context<'_>) {
        let mut queue = self.lock();

        let replaced = match &mut queue.waker {
            Some(waker) if waker.will_wake(cx.waker()) => None,
            slot => slot.replace(cx.waker().clone()),
        };

        let mut tasks = mem::take(&mut queue.tasks);
        drop(queue);

        // A waker can reenter when it drops, so the replaced one drops after the lock.
        drop(replaced);

        tasks.retain_mut(|task| task.as_mut().poll(cx).is_pending());

        // Tasks spawned during the polls follow the older ones.
        let mut queue = self.lock();
        tasks.append(&mut queue.tasks);
        queue.tasks = tasks;
    }

    /// Make these tasks the ones that [`spawn_host_task`] spawns on, until the returned scope
    /// drops.
    pub(crate) fn enter(&self) -> TasksScope {
        TasksScope(CURRENT_TASKS.replace(Some(self.clone())))
    }

    /// Lock the queue. A poisoned lock stays usable, since a panic leaves the queue valid.
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

thread_local! {
    /// The tasks that [`spawn_host_task`] spawns on, set by [`HostTasks::enter`].
    static CURRENT_TASKS: RefCell<Option<HostTasks>> = const { RefCell::new(None) };
}

/// The scope of a [`HostTasks::enter`]. It holds the tasks that were current before it.
pub(crate) struct TasksScope(Option<HostTasks>);

impl Drop for TasksScope {
    /// Make the earlier tasks current again, so scopes nest.
    fn drop(&mut self) {
        CURRENT_TASKS.replace(self.0.take());
    }
}

/// Spawn `task` on the tasks of the sandbox whose host function runs on this thread.
///
/// The glue of `host_bindgen!` async host functions spawns their tasks with it. It fails
/// outside a host function call.
// TODO: the glue spawns through a thread-local, since the host function registry has no async
// host functions. Remove this, `CURRENT_TASKS` and `TasksScope` once the dispatcher spawns them.
#[doc(hidden)]
pub fn spawn_host_task(task: impl Future<Output = ()> + Send + 'static) -> Result<()> {
    let Some(tasks) = CURRENT_TASKS.with_borrow(Option::clone) else {
        return Err(new_error!(
            "spawn_host_task called outside a host function call"
        ));
    };

    tasks.spawn(task);

    Ok(())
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
    use std::future::pending;

    use super::*;

    /// A context whose waker does nothing.
    fn noop_context() -> Context<'static> {
        Context::from_waker(Waker::noop())
    }

    /// A waker that records that it woke.
    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn poll_drops_complete_tasks() {
        let tasks = HostTasks::default();
        tasks.spawn(async {});

        tasks.poll(&mut noop_context());

        assert!(tasks.lock().tasks.is_empty());
    }

    #[test]
    fn poll_keeps_pending_tasks() {
        let tasks = HostTasks::default();
        tasks.spawn(pending());

        tasks.poll(&mut noop_context());

        assert_eq!(tasks.lock().tasks.len(), 1);
    }

    #[test]
    fn poll_runs_a_task_spawned_during_a_poll_on_the_next_poll() {
        let tasks = HostTasks::default();
        let ran = Arc::new(AtomicBool::new(false));
        let spawned = {
            let ran = Arc::clone(&ran);
            async move { ran.store(true, Ordering::Relaxed) }
        };
        let spawner = tasks.clone();
        tasks.spawn(async move { spawner.spawn(spawned) });

        tasks.poll(&mut noop_context());
        assert!(!ran.load(Ordering::Relaxed));

        tasks.poll(&mut noop_context());
        assert!(ran.load(Ordering::Relaxed));
        assert!(tasks.lock().tasks.is_empty());
    }

    #[test]
    fn a_task_spawned_during_a_poll_wakes_the_poll() {
        let tasks = HostTasks::default();
        let spawner = tasks.clone();
        tasks.spawn(async move { spawner.spawn(async {}) });
        let flag = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&flag));

        tasks.poll(&mut Context::from_waker(&waker));

        assert!(flag.0.load(Ordering::Relaxed));
    }

    #[test]
    fn a_task_spawned_after_a_poll_wakes_the_poll() {
        let tasks = HostTasks::default();
        let flag = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&flag));
        tasks.poll(&mut Context::from_waker(&waker));

        tasks.spawn(async {});

        assert!(flag.0.load(Ordering::Relaxed));
    }

    #[test]
    fn spawn_host_task_fails_outside_a_host_function_call() {
        assert!(spawn_host_task(async {}).is_err());
    }

    #[test]
    fn a_nested_scope_puts_back_the_outer_tasks() {
        let outer = HostTasks::default();
        let inner = HostTasks::default();
        let _outer_scope = outer.enter();
        drop(inner.enter());

        spawn_host_task(async {}).unwrap();

        assert_eq!(outer.lock().tasks.len(), 1);
        assert!(inner.lock().tasks.is_empty());
    }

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
