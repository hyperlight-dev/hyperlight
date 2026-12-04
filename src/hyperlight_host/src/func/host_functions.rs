// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

#[cfg(feature = "async-calls")]
use std::future::ready;
#[cfg(feature = "async-calls")]
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use hyperlight_common::flatbuffer_wrappers::function_types::Values;
use hyperlight_common::for_each_tuple;
use hyperlight_common::func::{Error as FuncError, Function, ResultType};

use super::ValueTuple;
#[cfg(feature = "async-calls")]
use crate::metrics::{maybe_time_and_emit_async_host_call, maybe_time_and_emit_host_call};
#[allow(deprecated)]
use crate::sandbox::UninitializedSandbox;
use crate::sandbox::host_funcs::FunctionEntry;
use crate::{HyperlightError, Result, new_error};

/// A sandbox on which (primitive) host functions can be registered
///
pub trait Registerable {
    /// Register a primitive host function.
    ///
    /// Use `Vec<Bytes>` for byte parameters and return values. See
    /// [supported types](crate::func::Arguments#supported-types).
    fn register_host_function<Args: ValueTuple, Output: ValueTuple>(
        &mut self,
        name: &str,
        hf: impl Into<HostFunction<Output, Args>>,
    ) -> Result<()>;

    /// Register an async host function.
    ///
    /// See [`SandboxBuilder::host_function_async`](crate::SandboxBuilder::host_function_async).
    #[cfg(feature = "async-calls")]
    fn register_host_function_async<Args: ValueTuple, Output: ValueTuple>(
        &mut self,
        name: &str,
        hf: impl AsyncHostFunction<Output, Args>,
    ) -> Result<()> {
        self.register_host_function(name, HostFunction::new_async(hf))
    }
}
#[allow(deprecated)]
impl Registerable for UninitializedSandbox {
    fn register_host_function<Args: ValueTuple, Output: ValueTuple>(
        &mut self,
        name: &str,
        hf: impl Into<HostFunction<Output, Args>>,
    ) -> Result<()> {
        let mut hfs = self
            .host_funcs
            .try_lock()
            .map_err(|e| new_error!("Error locking at {}:{}: {}", file!(), line!(), e))?;

        let entry = FunctionEntry {
            function: hf.into().into(),
            parameter_types: Args::TYPES,
            return_types: Output::TYPES,
        };

        (*hfs).register_host_function(name.to_string(), entry);
        Ok(())
    }
}

/// Allow registering host functions on an already-evolved
/// [`crate::Sandbox`].
///
/// The primary entry point for host-function registration is
/// [`crate::SandboxBuilder::host_function`] — that's the lifecycle
/// phase where the guest hasn't yet been allowed to issue host calls.
/// There are, however, cases where a `Sandbox` is obtained
/// without going through the builder:
///
/// - Sandboxes loaded from a persisted snapshot.
/// - Any future API that yields a `Sandbox` directly.
///
/// In those cases the caller never had a chance to register up front,
/// so we expose the same trait implementation here for late
/// registration.
/// The guest's host-function dispatcher resolves by name at call
/// time, so inserting into the registry after the sandbox is built is
/// semantically safe as long as the first host-function invocation
/// happens after registration completes.
impl Registerable for crate::Sandbox {
    fn register_host_function<Args: ValueTuple, Output: ValueTuple>(
        &mut self,
        name: &str,
        hf: impl Into<HostFunction<Output, Args>>,
    ) -> Result<()> {
        let mut hfs = self
            .host_funcs
            .try_lock()
            .map_err(|e| new_error!("Error locking at {}:{}: {}", file!(), line!(), e))?;

        let entry = FunctionEntry {
            function: hf.into().into(),
            parameter_types: Args::TYPES,
            return_types: Output::TYPES,
        };

        (*hfs).register_host_function(name.to_string(), entry);

        // Registration mutates the host-function set captured in
        // snapshots. Invalidate the cached snapshot so the next
        // `snapshot()` call reflects the updated registry.
        self.snapshot = None;
        Ok(())
    }
}

impl Registerable for crate::HostFunctions {
    fn register_host_function<Args: ValueTuple, Output: ValueTuple>(
        &mut self,
        name: &str,
        hf: impl Into<HostFunction<Output, Args>>,
    ) -> Result<()> {
        let entry = FunctionEntry {
            function: hf.into().into(),
            parameter_types: Args::TYPES,
            return_types: Output::TYPES,
        };

        self.inner_mut()
            .register_host_function(name.to_string(), entry);
        Ok(())
    }
}

/// A representation of a host function.
/// This is a thin wrapper around a `Fn(Args) -> Result<Output>`.
#[derive(Clone)]
pub struct HostFunction<Output, Args>
where
    Args: ValueTuple,
    Output: ValueTuple,
{
    // This is a thin wrapper around a `Function<Output, Args, HyperlightError>`.
    // But unlike `Function<..>` which is a trait, this is a concrete type.
    // This allows us to:
    //  1. Impose constraints on the function arguments and return type.
    //  2. Impose a single function signature.
    //
    // This second point is important because the `Function<..>` trait is generic
    // over the function arguments and return type.
    // This means that a given type could implement `Function<..>` for multiple
    // function signatures.
    // This means we can't do something like:
    // ```rust,ignore
    // impl<Args, Output, F> SomeTrait for F
    // where
    //     F: Function<Output, Args, HyperlightError>,
    // { ... }
    // ```
    // because the concrete type F might implement `Function<..>` for multiple
    // arguments and return types, and that would means implementing `SomeTrait`
    // multiple times for the same type F.
    func: Callback<Output, Args>,
}

/// A synchronous or async host function.
///
/// The variants hold an `Arc` so a cloned [`HostFunction`] can be used
/// across different sandboxes.
#[derive(Clone)]
enum Callback<Output, Args>
where
    Args: ValueTuple,
    Output: ValueTuple,
{
    Sync(Arc<dyn Function<Output, Args, HyperlightError> + Send + Sync + 'static>),
    #[cfg(feature = "async-calls")]
    Async(Arc<dyn Fn(Args) -> Result<HostFuture> + Send + Sync + 'static>),
}

/// A started async host call with its result erased to [`Values`].
#[cfg(feature = "async-calls")]
pub(crate) type HostFuture = Pin<Box<dyn Future<Output = Result<Values>> + Send + 'static>>;

/// A host function with its argument and result types erased.
pub(crate) enum TypeErasedHostFunction {
    Sync(Box<dyn Fn(Values) -> Result<Values> + Send + Sync + 'static>),
    #[cfg(feature = "async-calls")]
    Async(Box<dyn Fn(Values) -> Result<HostFuture> + Send + Sync + 'static>),
}

impl<Args, Output> HostFunction<Output, Args>
where
    Args: ValueTuple,
    Output: ValueTuple,
{
    /// Create a host function from an async closure.
    ///
    /// See [`SandboxBuilder::host_function_async`](crate::SandboxBuilder::host_function_async).
    #[cfg(feature = "async-calls")]
    pub fn new_async(func: impl AsyncHostFunction<Output, Args>) -> Self {
        let func = Mutex::new(func);

        let start = move |args: Args| -> Result<HostFuture> {
            let mut func = func
                .lock()
                .map_err(|e| new_error!("Error locking at {}:{}: {}", file!(), line!(), e))?;

            Ok(func.start(args))
        };

        HostFunction {
            func: Callback::Async(Arc::new(start)),
        }
    }

    /// Call the host function with the given arguments.
    ///
    /// An async function returns an error without running.
    pub fn call(&self, args: Args) -> Result<Output> {
        match &self.func {
            Callback::Sync(func) => func.call(args),

            #[cfg(feature = "async-calls")]
            Callback::Async(_) => Err(new_error!("Host function requires an async call")),
        }
    }
}

impl TypeErasedHostFunction {
    pub(crate) fn call(&self, args: Values) -> Result<Values> {
        match self {
            Self::Sync(func) => func(args),

            #[cfg(feature = "async-calls")]
            Self::Async(_) => Err(new_error!("Host function requires an async call")),
        }
    }

    /// Start an async call. A sync function runs to completion here. Its result, like a failed
    /// start, is a ready future.
    ///
    /// The call's duration is recorded under `name`. For a sync function, it excludes the wait
    /// until the result is polled.
    #[cfg(feature = "async-calls")]
    pub(crate) fn start(&self, name: &str, args: Values) -> HostFuture {
        match self {
            Self::Sync(func) => {
                let result = maybe_time_and_emit_host_call(name, || func(args));
                Box::pin(ready(result))
            }
            Self::Async(start) => maybe_time_and_emit_async_host_call(name, || {
                start(args).unwrap_or_else(|err| Box::pin(ready(Err(err))))
            }),
        }
    }
}

impl From<FuncError> for HyperlightError {
    fn from(e: FuncError) -> Self {
        match e {
            FuncError::UnexpectedNoOfValues(got, expected) => {
                HyperlightError::UnexpectedNoOfValues(got, expected)
            }
            FuncError::ValueConversionFailure(from, to) => {
                HyperlightError::ValueConversionFailure(from, to)
            }
        }
    }
}

impl<Args, Output> From<HostFunction<Output, Args>> for TypeErasedHostFunction
where
    Args: ValueTuple,
    Output: ValueTuple,
{
    fn from(func: HostFunction<Output, Args>) -> TypeErasedHostFunction {
        match func.func {
            Callback::Sync(func) => TypeErasedHostFunction::Sync(Box::new(move |args: Values| {
                let args = Args::from_value(args)?;
                Ok(func.call(args)?.into_value())
            })),

            #[cfg(feature = "async-calls")]
            Callback::Async(start) => {
                TypeErasedHostFunction::Async(Box::new(move |args: Values| {
                    start(Args::from_value(args)?)
                }))
            }
        }
    }
}

macro_rules! impl_host_function {
    ([$N:expr] ($($p:ident: $P:ident),*)) => {
        /*
        // Normally for a `Fn + Send + Sync` we don't need to use a Mutex
        // like we do in the case of a `FnMut`.
        // However, we can't implement `IntoHostFunction` for `Fn` and `FnMut`
        // because `FnMut` is a supertrait of `Fn`.
         */

        impl<F, R, $($P),*> From<F> for HostFunction<R::ReturnType, ($($P,)*)>
        where
            F: FnMut($($P),*) -> R + Send + 'static,
            ($($P,)*): ValueTuple,
            R: ResultType<HyperlightError>,
        {
            fn from(func: F) -> HostFunction<R::ReturnType, ($($P,)*)> {
                let func = Mutex::new(func);
                let func = move |$($p: $P,)*| {
                    let mut func = func.lock().map_err(|e| new_error!("Error locking at {}:{}: {}", file!(), line!(), e))?;
                    (func)($($p),*).into_result()
                };
                let func = Arc::new(func);
                HostFunction { func: Callback::Sync(func) }
            }
        }
    };
}

for_each_tuple!(impl_host_function);

/// An async closure that can be registered as a host function.
///
/// It is implemented for `FnMut` closures with supported argument types that
/// return a `Send + 'static` future. The future outputs a supported value or a
/// [`Result`] of one. The future cannot borrow from the closure, so clone
/// captured state into it.
#[cfg(feature = "async-calls")]
pub trait AsyncHostFunction<Output, Args>: Send + 'static {
    /// Run the closure and erase the result type of its future.
    #[doc(hidden)]
    fn start(&mut self, args: Args) -> HostFuture;
}

#[cfg(feature = "async-calls")]
macro_rules! impl_async_host_function {
    ([$N:expr] ($($p:ident: $P:ident),*)) => {
        impl<F, Fut, R, $($P),*> AsyncHostFunction<R::ReturnType, ($($P,)*)> for F
        where
            F: FnMut($($P),*) -> Fut + Send + 'static,
            Fut: Future<Output = R> + Send + 'static,
            ($($P,)*): ValueTuple,
            R: ResultType<HyperlightError>,
        {
            fn start(&mut self, ($($p,)*): ($($P,)*)) -> HostFuture {
                let future = (self)($($p),*);

                Box::pin(async move { future.await.into_result().map(|output| output.into_value()) })
            }
        }
    };
}

#[cfg(feature = "async-calls")]
for_each_tuple!(impl_async_host_function);

#[allow(deprecated)]
pub(crate) fn register_host_function<Args: ValueTuple, Output: ValueTuple>(
    func: impl Into<HostFunction<Output, Args>>,
    sandbox: &mut UninitializedSandbox,
    name: &str,
) -> Result<()> {
    let func = func.into().into();

    let entry = FunctionEntry {
        function: func,
        parameter_types: Args::TYPES,
        return_types: Output::TYPES,
    };

    sandbox
        .host_funcs
        .try_lock()
        .map_err(|e| new_error!("Error locking at {}:{}: {}", file!(), line!(), e))?
        .register_host_function(name.to_string(), entry);

    Ok(())
}

#[cfg(all(test, feature = "async-calls"))]
mod tests {
    use std::assert_matches;
    #[cfg(feature = "function_call_metrics")]
    use std::future::pending;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(feature = "function_call_metrics")]
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};

    use super::*;

    /// The number of durations recorded since the last snapshot.
    #[cfg(feature = "function_call_metrics")]
    fn new_durations(snapshotter: &Snapshotter) -> usize {
        let metrics = snapshotter.snapshot().into_vec();

        metrics
            .into_iter()
            .map(|(.., value)| match value {
                DebugValue::Histogram(samples) => samples.len(),
                _ => 0,
            })
            .sum()
    }

    #[test]
    fn a_synchronous_call_does_not_start_an_async_function() {
        let started = Arc::new(AtomicBool::new(false));
        let flag = started.clone();

        let func = HostFunction::new_async(move |value: i32| {
            flag.store(true, Ordering::Relaxed);
            async move { Ok(value) }
        });

        assert_matches!(
            func.call((1,)),
            Err(HyperlightError::Error(message)) if message.contains("requires an async call")
        );
        assert!(!started.load(Ordering::Relaxed));
    }

    #[cfg(feature = "function_call_metrics")]
    #[test]
    fn a_synchronous_function_records_its_duration_before_the_first_poll() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let func = TypeErasedHostFunction::from(HostFunction::from(|value: i32| value));

        metrics::with_local_recorder(&recorder, || {
            let result = func.start("Echo", 1i32.into_value());
            assert_eq!(new_durations(&snapshotter), 1);

            drop(result);
            assert_eq!(new_durations(&snapshotter), 0);
        });
    }

    #[cfg(feature = "function_call_metrics")]
    #[test]
    fn an_async_function_records_its_duration_when_dropped() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let func = TypeErasedHostFunction::from(HostFunction::new_async(pending::<i32>));

        metrics::with_local_recorder(&recorder, || {
            let running = func.start("Wait", ().into_value());
            assert_eq!(new_durations(&snapshotter), 0);

            drop(running);
            assert_eq!(new_durations(&snapshotter), 1);
        });
    }
}
