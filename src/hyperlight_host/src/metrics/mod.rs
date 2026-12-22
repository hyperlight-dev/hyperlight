// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

#[cfg(feature = "function_call_metrics")]
use std::time::Instant;

#[cfg(feature = "async-calls")]
use crate::func::host_functions::HostFuture;

// Counter metric that counter number of times a guest error occurred
pub(crate) static METRIC_GUEST_ERROR: &str = "guest_errors_total";
pub(crate) static METRIC_GUEST_ERROR_LABEL_CODE: &str = "code";

// Counter metric that counts the number of times a guest function was called due to timing out
pub(crate) static METRIC_GUEST_CANCELLATION: &str = "guest_cancellations_total";

// Counter metric that counts the number of times a vCPU was erroneously kicked by a stale cancellation
// This can happen in two scenarios:
// 1. Linux: A signal from a previous guest call arrives late and interrupts a new call
// 2. Windows: WHvCancelRunVirtualProcessor is called right after vCPU exits but RUNNING_BIT is still true
pub(crate) static METRIC_ERRONEOUS_VCPU_KICKS: &str = "erroneous_vcpu_kicks_total";

// Histogram metric that measures the duration of guest function calls
#[cfg(feature = "function_call_metrics")]
pub(crate) static METRIC_GUEST_FUNC_DURATION: &str = "guest_call_duration_seconds";

// Histogram metric that measures the duration of host function calls
#[cfg(feature = "function_call_metrics")]
pub(crate) static METRIC_HOST_FUNC_DURATION: &str = "host_call_duration_seconds";

/// If the the `function_call_metrics` feature is enabled, this function measures
/// the time it takes to execute the given closure, and will then emit a guest call metric
/// with the given function name.
///
/// If the feature is not enabled, the given closure is executed without any additional metrics being emitted,
/// and the result of the closure is returned directly.
pub(crate) fn maybe_time_and_emit_guest_call<T, F: FnOnce() -> T>(name: &str, f: F) -> T {
    let _timer = GuestCallTimer::start(name);
    f()
}

/// Records the duration of a guest call when dropped, even if the call failed.
/// Compiles to nothing without the `function_call_metrics` feature.
pub(crate) struct GuestCallTimer {
    #[cfg(feature = "function_call_metrics")]
    name: String,
    #[cfg(feature = "function_call_metrics")]
    start: Instant,
}

impl GuestCallTimer {
    /// Start timing a call to the guest function `name`.
    pub(crate) fn start(#[allow(unused_variables)] name: &str) -> Self {
        Self {
            #[cfg(feature = "function_call_metrics")]
            name: name.to_string(),
            #[cfg(feature = "function_call_metrics")]
            start: Instant::now(),
        }
    }
}

#[cfg(feature = "function_call_metrics")]
impl Drop for GuestCallTimer {
    fn drop(&mut self) {
        let duration = self.start.elapsed();
        let name = std::mem::take(&mut self.name);

        static LABEL_GUEST_FUNC_NAME: &str = "function_name";
        metrics::histogram!(METRIC_GUEST_FUNC_DURATION, LABEL_GUEST_FUNC_NAME => name)
            .record(duration);
    }
}

/// If the the `function_call_metrics` feature is enabled, this function measures
/// the time it takes to execute the given closure, and will then emit a host call metric
/// with the given function name.
///
/// If the feature is not enabled, the given closure is executed without any additional metrics being emitted,
/// and the result of the closure is returned directly.
pub(crate) fn maybe_time_and_emit_host_call<T, F: FnOnce() -> T>(name: &str, f: F) -> T {
    let _timer = HostCallTimer::start(name);
    f()
}

/// Like [`maybe_time_and_emit_host_call`], but the call runs until the future that `f` returns
/// completes or drops.
///
/// Without the `function_call_metrics` feature, this returns the future as it is.
#[cfg(feature = "async-calls")]
pub(crate) fn maybe_time_and_emit_async_host_call<F: FnOnce() -> HostFuture>(
    #[allow(unused_variables)] name: &str,
    f: F,
) -> HostFuture {
    cfg_if::cfg_if! {
        if #[cfg(feature = "function_call_metrics")] {
            let timer = HostCallTimer::start(name);
            let future = f();

            Box::pin(async move {
                let _timer = timer;
                future.await
            })
        } else {
            f()
        }
    }
}

/// Records the duration of a host call when dropped, even if the call failed.
/// Compiles to nothing without the `function_call_metrics` feature.
struct HostCallTimer {
    #[cfg(feature = "function_call_metrics")]
    name: String,
    #[cfg(feature = "function_call_metrics")]
    start: Instant,
}

impl HostCallTimer {
    /// Start timing a call to the host function `name`.
    fn start(#[allow(unused_variables)] name: &str) -> Self {
        Self {
            #[cfg(feature = "function_call_metrics")]
            name: name.to_string(),
            #[cfg(feature = "function_call_metrics")]
            start: Instant::now(),
        }
    }
}

#[cfg(feature = "function_call_metrics")]
impl Drop for HostCallTimer {
    fn drop(&mut self) {
        let duration = self.start.elapsed();
        let name = std::mem::take(&mut self.name);

        static LABEL_HOST_FUNC_NAME: &str = "function_name";
        metrics::histogram!(METRIC_HOST_FUNC_DURATION, LABEL_HOST_FUNC_NAME => name)
            .record(duration);
    }
}

#[cfg(test)]
mod tests {
    use hyperlight_testing::simple_guest_as_pathbuf;
    use metrics::{Key, with_local_recorder};
    use metrics_util::CompositeKey;

    use super::*;
    use crate::func::Registerable;
    use crate::{HyperlightError, SandboxBuilder};

    #[test]
    fn test_metrics_are_emitted() {
        let recorder = metrics_util::debugging::DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let snapshot = with_local_recorder(&recorder, || {
            let mut multi = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            multi
                .call::<i32>("PrintOutput", "Hello".to_string())
                .unwrap();

            let interrupt_handle = multi.interrupt_handle();
            multi
                .register_host_function("CancelGuest", move || {
                    // The VM observes this cancellation before re-entering the guest.
                    interrupt_handle.kill();
                    Ok(())
                })
                .unwrap();

            let result = multi.call::<()>("CallHostThenSpin", "CancelGuest".to_string());
            assert!(
                matches!(result, Err(HyperlightError::ExecutionCanceledByHost())),
                "Expected guest cancellation, got {result:?}"
            );

            snapshotter.snapshot()
        });

        // Key hashes exclude the mutable label cache.
        #[allow(clippy::mutable_key_type)]
        let snapshot = snapshot.into_hashmap();

        cfg_if::cfg_if! {
            if #[cfg(feature = "function_call_metrics")] {
                use metrics::Label;

                let expected_num_metrics = 5;

                // Verify that the histogram metrics are recorded correctly
                assert_eq!(snapshot.len(), expected_num_metrics);

                // 1. Guest call duration
                let histogram_key = CompositeKey::new(
                    metrics_util::MetricKind::Histogram,
                    Key::from_parts(
                        METRIC_GUEST_FUNC_DURATION,
                        vec![Label::new("function_name", "PrintOutput")],
                    ),
                );
                let histogram_value = &snapshot.get(&histogram_key).unwrap().2;
                assert!(
                    matches!(
                        histogram_value,
                        metrics_util::debugging::DebugValue::Histogram(histogram) if histogram.len() == 1
                    ),
                    "Histogram metric does not match expected value"
                );

                // 2. Guest cancellation
                let counter_key = CompositeKey::new(
                    metrics_util::MetricKind::Counter,
                    Key::from_name(METRIC_GUEST_CANCELLATION),
                );
                assert_eq!(
                    snapshot.get(&counter_key).unwrap().2,
                    metrics_util::debugging::DebugValue::Counter(1)
                );

                // 3. Guest call duration
                let histogram_key = CompositeKey::new(
                    metrics_util::MetricKind::Histogram,
                    Key::from_parts(
                        METRIC_GUEST_FUNC_DURATION,
                        vec![Label::new("function_name", "CallHostThenSpin")],
                    ),
                );
                let histogram_value = &snapshot.get(&histogram_key).unwrap().2;
                assert!(
                    matches!(
                        histogram_value,
                        metrics_util::debugging::DebugValue::Histogram(histogram) if histogram.len() == 1
                    ),
                    "Histogram metric does not match expected value"
                );

                for function_name in ["HostPrint", "CancelGuest"] {
                    let histogram_key = CompositeKey::new(
                        metrics_util::MetricKind::Histogram,
                        Key::from_parts(
                            METRIC_HOST_FUNC_DURATION,
                            vec![Label::new("function_name", function_name)],
                        ),
                    );
                    let histogram_value = &snapshot.get(&histogram_key).unwrap().2;
                    assert!(
                        matches!(
                            histogram_value,
                            metrics_util::debugging::DebugValue::Histogram(histogram) if histogram.len() == 1
                        ),
                        "Histogram metric does not match expected value for {function_name}"
                    );
                }
            } else {
                // Verify that the counter metrics are recorded correctly
                assert_eq!(snapshot.len(), 1);

                let counter_key = CompositeKey::new(
                    metrics_util::MetricKind::Counter,
                    Key::from_name(METRIC_GUEST_CANCELLATION),
                );
                assert_eq!(
                    snapshot.get(&counter_key).unwrap().2,
                    metrics_util::debugging::DebugValue::Counter(1)
                );
            }
        }
    }
}
