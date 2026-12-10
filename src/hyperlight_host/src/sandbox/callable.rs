// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::mem;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Context;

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

/// A task that [`HostTasks`] polls.
type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The tasks that run the async host functions that a guest calls.
///
/// A `host_bindgen!` async host function returns a future at once, and spawns a task that runs
/// the function and writes its result to the future. The exports wrapper's `block_on` polls the
/// tasks after its own future. A plain [`BlockOn::block_on`] does not poll them.
#[derive(Clone, Default)]
pub struct HostTasks {
    tasks: Arc<Mutex<Vec<Task>>>,
}

impl HostTasks {
    /// Add `task`, which the next [`poll`](Self::poll) polls.
    pub fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        self.lock().push(Box::pin(task));
    }

    /// Poll each task once, and drop the tasks that complete.
    ///
    /// The tasks run without the lock held, so a task can spawn another. The next poll polls it.
    pub fn poll(&self, cx: &mut Context<'_>) {
        let mut tasks = mem::take(&mut *self.lock());

        tasks.retain_mut(|task| task.as_mut().poll(cx).is_pending());

        // Tasks spawned during the polls follow the older ones.
        let mut spawned = self.lock();
        tasks.append(&mut spawned);
        *spawned = tasks;
    }

    /// Lock the task list. A poisoned lock stays usable, since a panic leaves the list valid.
    fn lock(&self) -> MutexGuard<'_, Vec<Task>> {
        self.tasks.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Waker;

    use super::*;

    /// A context whose waker does nothing.
    fn noop_context() -> Context<'static> {
        Context::from_waker(Waker::noop())
    }

    #[test]
    fn poll_drops_complete_tasks() {
        let tasks = HostTasks::default();
        tasks.spawn(async {});

        tasks.poll(&mut noop_context());

        assert!(tasks.lock().is_empty());
    }

    #[test]
    fn poll_keeps_pending_tasks() {
        let tasks = HostTasks::default();
        tasks.spawn(pending());

        tasks.poll(&mut noop_context());

        assert_eq!(tasks.lock().len(), 1);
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
        assert!(tasks.lock().is_empty());
    }
}
