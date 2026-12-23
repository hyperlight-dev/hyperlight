// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Scoped `&mut` access to a value from code that cannot borrow it, such as a future.

use slot::Slot;

/// Lends a `&mut T` to holders of this handle while a [`with`](Self::with) call runs.
///
/// A driver lends the value around each poll of a future, and the future borrows it with
/// [`get`](Self::get). This works like `wasmtime::component::Accessor`. With the `std` feature,
/// the pointer lives in thread-local storage, so the handle is `Send + Sync`. Without it, the
/// pointer lives in a heap cell that the clones share.
pub struct SyncHandle<T> {
    ptr: Slot<T>,
}

impl<T> SyncHandle<T> {
    /// Create a handle with no value lent.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        SyncHandle { ptr: slot::new() }
    }

    /// Set the lent pointer to `t` while `f` runs, then restore the previous one, also on unwind.
    fn with_raw<R>(&self, t: *mut T, f: impl FnOnce() -> R) -> R {
        struct DropGuard<'a, T> {
            cell: &'a Slot<T>,
            orig: *mut T,
        }

        impl<T> Drop for DropGuard<'_, T> {
            fn drop(&mut self) {
                self.cell.set(self.orig);
            }
        }

        let _guard = DropGuard {
            cell: &self.ptr,
            orig: self.ptr.get(),
        };

        self.ptr.set(t);
        f()
    }

    /// Call `f` with the value that the innermost running [`with`](Self::with) lends.
    ///
    /// # Panics
    ///
    /// Panics if no value is lent, including inside another `get` on this handle or a clone.
    /// With the `std` feature, a value lent on another thread counts as not lent.
    pub fn get<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let ptr = self.ptr.get();

        self.with_raw(core::ptr::null_mut(), move || {
            // SAFETY: A non-null pointer is the `&mut T` of a running `with` call on this
            // thread, which restores the previous pointer on return. The handle holds null
            // while `f` runs, so this is the only reference, and `f` cannot return it.
            #[allow(clippy::expect_used)] // Misuse panics, like `RefCell::borrow_mut`.
            let t = unsafe { ptr.as_mut() }.expect("SyncHandle::get called with no value lent");

            f(t)
        })
    }

    /// Lend `t` to this handle and its clones while `f` runs.
    pub fn with<R>(&self, t: &mut T, f: impl FnOnce() -> R) -> R {
        self.with_raw(t as *mut T, f)
    }
}

// TODO: consider getting rid of this Clone derive. Like
// wasmtime::component::Accessor, it is probably usual for cloning it
// to be a misuse, but it is used internally in a couple of places.
//
// One of those is because the rtypes generated trait for async fns
// unconditionally uses SyncHandle<Self> & this means that the host
// bindings end up with basically a nested SyncHandle & need to get
// the inner one out.  Changing the traits to allow specifying the
// type to be used for async calls or something like that would
// probably make more sense (but causes further trouble for async host
// calls).
impl<T> Clone for SyncHandle<T> {
    fn clone(&self) -> Self {
        Self {
            ptr: self.ptr.clone(),
        }
    }
}

/// The lent pointer of a handle and its clones, in a heap cell that they share.
#[cfg(not(feature = "std"))]
mod slot {
    use alloc::rc::Rc;
    use core::cell::Cell;

    /// Holds the lent pointer, or null.
    pub(crate) type Slot<T> = Rc<Cell<*mut T>>;

    /// Create a slot that holds null.
    pub(crate) fn new<T>() -> Slot<T> {
        Rc::new(Cell::new(core::ptr::null_mut()))
    }
}

/// The lent pointer of a handle and its clones, in thread-local storage.
#[cfg(feature = "std")]
mod slot {
    extern crate std;

    use alloc::vec::Vec;
    use core::cell::RefCell;
    use core::marker::PhantomData;
    use core::sync::atomic::{AtomicU64, Ordering};

    std::thread_local! {
        /// The non-null pointers lent on this thread, with their slot keys.
        static LENT: RefCell<Vec<(u64, *mut ())>> = const { RefCell::new(Vec::new()) };
    }

    /// The key of the next slot.
    static NEXT_KEY: AtomicU64 = AtomicU64::new(0);

    /// A key into the pointers lent on the current thread. Other threads hold null for it.
    pub(crate) struct Slot<T> {
        key: u64,
        // Invariant in `T` like `&mut T`, and `Send + Sync` whatever `T` is.
        _value: PhantomData<fn(&mut T)>,
    }

    /// Create a slot with a new key, which holds null on every thread.
    pub(crate) fn new<T>() -> Slot<T> {
        Slot {
            key: NEXT_KEY.fetch_add(1, Ordering::Relaxed),
            _value: PhantomData,
        }
    }

    impl<T> Slot<T> {
        /// The pointer lent on the current thread, or null.
        pub(crate) fn get(&self) -> *mut T {
            LENT.with_borrow(|lent| {
                lent.iter()
                    .find(|(key, _)| *key == self.key)
                    .map_or(core::ptr::null_mut(), |&(_, ptr)| ptr.cast())
            })
        }

        /// Store `ptr` for the current thread.
        pub(crate) fn set(&self, ptr: *mut T) {
            LENT.with_borrow_mut(|lent| {
                lent.retain(|(key, _)| *key != self.key);

                if !ptr.is_null() {
                    lent.push((self.key, ptr.cast()));
                }
            });
        }
    }

    impl<T> Clone for Slot<T> {
        fn clone(&self) -> Self {
            Slot {
                key: self.key,
                _value: PhantomData,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SyncHandle;

    #[test]
    #[should_panic(expected = "no value lent")]
    fn get_after_with_returns_panics() {
        let handle = SyncHandle::new();
        let mut value = 1;

        handle.with(&mut value, || ());
        handle.get(|_| ());
    }

    #[test]
    #[should_panic(expected = "no value lent")]
    fn get_inside_get_panics() {
        let handle = SyncHandle::new();
        let mut value = 1;

        handle.with(&mut value, || handle.get(|_| handle.clone().get(|_| ())));
    }

    #[test]
    fn nested_with_restores_outer_value() {
        let handle = SyncHandle::new();
        let mut outer = 1;
        let mut inner = 2;

        handle.with(&mut outer, || {
            handle.with(&mut inner, || handle.get(|value| *value += 10));
            handle.get(|value| *value += 100);
        });

        assert_eq!(outer, 101);
        assert_eq!(inner, 12);
    }

    #[test]
    fn handles_lend_their_own_values() {
        let first = SyncHandle::new();
        let second = SyncHandle::new();
        let mut a = 1;
        let mut b = 2;

        first.with(&mut a, || {
            second.with(&mut b, || {
                first.get(|value| *value += 10);
                second.get(|value| *value += 20);
            })
        });

        assert_eq!(a, 11);
        assert_eq!(b, 22);
    }

    #[cfg(feature = "std")]
    #[test]
    fn get_on_another_thread_panics() {
        let handle = SyncHandle::new();
        let mut value = 1;

        handle.with(&mut value, || {
            let other = handle.clone();
            let result = std::thread::spawn(move || other.get(|_| ())).join();

            assert!(result.is_err());
            handle.get(|value| *value += 1);
        });

        assert_eq!(value, 2);
    }
}
