use alloc::rc::Rc;
use core::cell::RefCell;

/// This module is sort of like wasmtime::component::Accessor. It does
/// not require std::tls (which we do not have), but makes heap
/// allocations.
pub struct SyncHandle<T> {
    ptr: Rc<RefCell<*mut T>>,
}

impl<T> SyncHandle<T> {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        SyncHandle {
            ptr: Rc::new(RefCell::new(core::ptr::null_mut())),
        }
    }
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
    pub fn get<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let ptr = *self.ptr.borrow();
        self.with_raw(core::ptr::null_mut(), move || {
            f(unsafe { ptr.as_mut().unwrap() })
        })
    }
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
