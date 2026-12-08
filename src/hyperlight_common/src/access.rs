// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Scoped `&mut` access to a value from code that cannot borrow it, such as a future.

use alloc::rc::Rc;
use core::cell::RefCell;

/// Lends a `&mut T` to holders of this handle while a [`with`](Self::with) call runs.
///
/// A driver lends the value around each poll of a future, and the future borrows it with
/// [`get`](Self::get). This works like `wasmtime::component::Accessor`, but keeps the
/// pointer in a shared heap cell, since `no_std` has no thread-local storage.
pub struct SyncHandle<T> {
    ptr: Rc<RefCell<*mut T>>,
}

impl<T> SyncHandle<T> {
    /// Create a handle with no value lent.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        SyncHandle {
            ptr: Rc::new(RefCell::new(core::ptr::null_mut())),
        }
    }

    /// Set the lent pointer to `t` while `f` runs, then restore the previous one, also on unwind.
    fn with_raw<R>(&self, t: *mut T, f: impl FnOnce() -> R) -> R {
        struct DropGuard<T: Copy> {
            cell: Rc<RefCell<T>>,
            orig: T,
        }

        impl<T: Copy> Drop for DropGuard<T> {
            fn drop(&mut self) {
                *self.cell.borrow_mut() = self.orig;
            }
        }

        let _guard = DropGuard {
            cell: self.ptr.clone(),
            orig: *self.ptr.borrow(),
        };

        *self.ptr.borrow_mut() = t;
        f()
    }

    /// Call `f` with the value that the innermost running [`with`](Self::with) lends.
    ///
    /// # Panics
    ///
    /// Panics if no value is lent, including inside another `get` on this handle or a clone.
    pub fn get<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let ptr = *self.ptr.borrow();

        self.with_raw(core::ptr::null_mut(), move || {
            // SAFETY: A non-null pointer is the `&mut T` of a running `with` call, which
            // restores the previous pointer on return. The handle holds null while `f` runs,
            // so this is the only reference, and `f` cannot return it.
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
}
