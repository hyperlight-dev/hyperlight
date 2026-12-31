// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Async calls driven by the sandbox.

#![cfg(feature = "async-calls")]

extern crate alloc;

use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::Poll;
use std::{assert_matches, thread};

use hyperlight_common::access::SyncHandle;
use hyperlight_common::component::Negative;
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_host::sandbox::snapshot::SnapshotOptions;
use hyperlight_host::{HyperlightError, Result, new_error};
use metrics::Key;
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use tokio::sync::{Notify, watch};

pub mod common;
use common::{build_rust_sandbox, new_rust_sandbox, poll_once, with_c_sandbox};

/// Async WIT functions without streams or futures, which need only the `async-calls` feature.
mod wit_bindings {
    hyperlight_component_macro::host_bindgen!({
        inline: r#"
            package test:async-calls;

            interface echo {
                echo: async func(value: u32) -> u32;
            }

            world w {
                import echo;
                export echo;
            }
        "#,
        world: "w",
    });
}

/// The host functions of the `wit_bindings`.
struct WitHost;

impl wit_bindings::test::async_calls::Echo<Negative> for WitHost {
    async fn echo(_slf: SyncHandle<Self>, value: u32) -> u32 {
        value
    }
}

#[allow(refining_impl_trait)]
impl wit_bindings::test::async_calls::WImports<Negative> for WitHost {
    type Echo = Self;
    fn echo(&mut self) -> &mut Self {
        self
    }
}

/// Run `test` and return what it recorded for the metric with this name and label.
fn recorded(
    name: &'static str,
    label: (&'static str, &'static str),
    test: impl FnOnce(),
) -> Option<DebugValue> {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    metrics::with_local_recorder(&recorder, test);

    let expected = Key::from_parts(name, &[label]);
    let metrics = snapshotter.snapshot().into_vec();

    metrics
        .into_iter()
        .find(|(key, ..)| *key.key() == expected)
        .map(|(.., value)| value)
}

/// The first task stays runnable while a second call completes.
#[test]
fn calls_finish_out_of_order() {
    let mut sandbox = new_rust_sandbox();
    let calls = sandbox.call_handle().unwrap();
    let other = calls.clone();
    let mut slow = pin!(calls.call::<u32>("AsyncEcho", (11u32, true)));

    let fast = sandbox.block_on(async {
        tokio::select! {
            biased;
            _ = &mut slow => panic!("the delayed call finished first"),
            result = other.call::<u32>("AsyncEcho", (22u32, false)) => result,
        }
    });

    assert_eq!(fast.unwrap(), 22);
    assert_matches!(
        sandbox.snapshot().err(),
        Some(HyperlightError::StreamsActive)
    );
    assert_eq!(sandbox.block_on(slow).unwrap(), 11);
    sandbox.snapshot().unwrap();
}

/// The delayed call finishes in the synchronous call's turn. Two results fill the ring and force a
/// wait to publish the idle status.
#[test]
fn a_synchronous_call_can_drain_a_dropped_async_call() {
    let mut sandbox = build_rust_sandbox(|builder| builder.guest_to_host_queue_size(2));
    let calls = sandbox.call_handle().unwrap();

    let fast = sandbox.block_on(async {
        tokio::select! {
            biased;
            _ = calls.call::<u32>("AsyncEcho", (1u32, true)) => panic!("expected a pending call"),
            result = calls.call::<u32>("EchoU32", 2u32) => result,
        }
    });

    assert_eq!(fast.unwrap(), 2);

    // The delayed call shared its first turn with the fast call and needs a second.
    sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();

    assert_matches!(
        sandbox.snapshot().err(),
        Some(HyperlightError::StreamsActive)
    );
    assert_eq!(sandbox.call::<u32>("EchoU32", 3u32).unwrap(), 3);
    sandbox.snapshot().unwrap();
}

#[test]
fn dropping_a_queued_call_skips_its_side_effects() {
    let mut sandbox = new_rust_sandbox();
    let calls = sandbox.call_handle().unwrap();

    assert!(poll_once(calls.call::<i32>("AddToStatic", 1i32)).is_pending());
    let value = sandbox
        .block_on(calls.call::<i32>("GetStatic", ()))
        .unwrap();

    assert_eq!(value, 0);
}

#[test]
fn a_synchronous_request_cannot_start_an_async_task() {
    let mut sandbox = new_rust_sandbox();

    let result = sandbox.call::<u32>("AsyncEcho", (1u32, true));

    assert_matches!(result, Err(HyperlightError::GuestError(ErrorCode::GuestError, message))
        if message.contains("requires an async call"));
    sandbox.snapshot().unwrap();
}

#[test]
fn a_synchronous_host_call_cannot_start_an_async_host_function() {
    let started = Arc::new(AtomicBool::new(false));
    let flag = started.clone();

    let mut sandbox = build_rust_sandbox(|builder| {
        builder.host_function_async("HostEchoI32", move |value: i32| {
            flag.store(true, Ordering::Relaxed);
            async move { Ok(value) }
        })
    });

    let result = sandbox.call::<i32>("RoundTripHostI32", 1i32);

    assert_matches!(result, Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
        if message.contains("requires an async call"));
    assert!(!started.load(Ordering::Relaxed));
    assert!(!sandbox.status().is_poisoned());
}

#[test]
fn a_guest_task_awaits_an_async_host_function() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder.host_function_async("HostEchoI32", |value: i32| async move { value })
    });
    let calls = sandbox.call_handle().unwrap();

    let value = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32", 7i32));

    assert_eq!(value.unwrap(), 7);
    sandbox.snapshot().unwrap();
}

/// An async request runs a synchronous host function at once.
#[test]
fn a_guest_task_awaits_a_synchronous_host_function() {
    let mut sandbox =
        build_rust_sandbox(|builder| builder.host_function("HostEchoI32", |value: i32| value));
    let calls = sandbox.call_handle().unwrap();

    let value = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32", 7i32));

    assert_eq!(value.unwrap(), 7);
    sandbox.snapshot().unwrap();
}

#[test]
fn host_calls_finish_out_of_order() {
    let gate = Arc::new(Notify::new());
    let opened = gate.clone();

    let mut sandbox = build_rust_sandbox(|builder| {
        builder.host_function_async("HostEchoI32", move |value: i32| {
            let gate = opened.clone();

            async move {
                if value == 1 {
                    gate.notified().await;
                }

                value
            }
        })
    });
    let calls = sandbox.call_handle().unwrap();
    let other = calls.clone();
    let mut slow = pin!(calls.call::<i32>("AwaitHostEchoI32", 1i32));

    let fast = sandbox.block_on(async {
        tokio::select! {
            biased;
            _ = &mut slow => panic!("the gated call finished first"),
            result = other.call::<i32>("AwaitHostEchoI32", 2i32) => result,
        }
    });

    assert_eq!(fast.unwrap(), 2);
    gate.notify_one();
    assert_eq!(sandbox.block_on(slow).unwrap(), 1);
    sandbox.snapshot().unwrap();
}

#[test]
fn a_host_function_error_fails_the_awaiting_task() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder.host_function_async("HostEchoI32", |_: i32| async move {
            Err::<i32, _>(new_error!("host failed"))
        })
    });
    let calls = sandbox.call_handle().unwrap();

    let result = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32", 1i32));

    assert_matches!(result, Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
        if message == "host failed");
    assert!(!sandbox.status().is_poisoned());
}

#[test]
fn awaiting_a_missing_host_function_fails_the_task() {
    let mut sandbox = new_rust_sandbox();
    let calls = sandbox.call_handle().unwrap();

    let result = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32", 1i32));

    assert_matches!(result, Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
        if message == "HostFunction HostEchoI32 was not found");
    assert!(!sandbox.status().is_poisoned());
}

#[test]
fn a_guest_task_awaits_an_async_wit_function() {
    let mut sandbox = new_rust_sandbox();
    wit_bindings::register_host_functions(&mut sandbox, WitHost).unwrap();
    let calls = sandbox.call_handle().unwrap();

    let param = 7u32.to_le_bytes().to_vec();
    let args = ("test:async-calls/echo#echo".to_string(), param.clone());
    let value = sandbox.block_on(calls.call::<Vec<u8>>("AwaitHostBytes", args));

    assert_eq!(value.unwrap(), param);
}

/// A guest can send bytes that do not encode the parameter.
#[test]
fn an_async_wit_function_rejects_a_malformed_parameter() {
    let mut sandbox = new_rust_sandbox();
    wit_bindings::register_host_functions(&mut sandbox, WitHost).unwrap();
    let calls = sandbox.call_handle().unwrap();

    let args = ("test:async-calls/echo#echo".to_string(), vec![7u8]);
    let result = sandbox.block_on(calls.call::<Vec<u8>>("AwaitHostBytes", args));

    assert_matches!(result, Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
        if message == "truncated value");
    assert!(!sandbox.status().is_poisoned());
}

/// The host does not check return types, so the guest rejects a mismatched value.
#[test]
fn awaiting_a_host_function_checks_its_return_type() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder.host_function_async("HostEchoI32", |value: i32| async move { value.to_string() })
    });
    let calls = sandbox.call_handle().unwrap();

    let result = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32", 1i32));

    assert_matches!(result, Err(HyperlightError::GuestError(ErrorCode::GuestError, message))
        if message.starts_with("G2H: host return value type mismatch"));
    assert!(!sandbox.status().is_poisoned());
}

/// The host serves a synchronous request that follows a deferred async request at the same wait.
#[test]
fn a_guest_task_calls_the_host_while_its_async_host_call_waits() {
    let mut sandbox =
        build_rust_sandbox(|builder| builder.host_function("HostEchoI32", |value: i32| value));
    let calls = sandbox.call_handle().unwrap();

    let value = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32AroundSyncCall", 7i32));

    assert_eq!(value.unwrap(), 14);
    sandbox.snapshot().unwrap();
}

/// A dropped call still runs on the host. The guest discards its result, which frees its slot.
#[test]
fn dropped_host_calls_run_and_free_their_slots() {
    let finished = Arc::new(AtomicUsize::new(0));
    let count = finished.clone();

    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .guest_to_host_queue_size(2)
            .host_function_async("HostEchoI32", move |value: i32| {
                let count = count.clone();

                async move {
                    count.fetch_add(1, Ordering::Relaxed);
                    value
                }
            })
    });
    let calls = sandbox.call_handle().unwrap();

    sandbox.call::<()>("DropHostEchoI32", 1i32).unwrap();

    assert_matches!(
        sandbox.snapshot().err(),
        Some(HyperlightError::StreamsActive)
    );

    // The next turn delivers the result, which the guest discards.
    sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();
    sandbox.snapshot().unwrap();

    sandbox.call::<()>("DropHostEchoI32", 2i32).unwrap();
    sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();

    assert_eq!(finished.load(Ordering::Relaxed), 2);

    // G2H has two descriptors, so this call never starts if discarded results keep their slots.
    let value = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32", 3i32));

    assert_eq!(value.unwrap(), 3);
}

/// The guest drops three calls while it borrows its transport. The third is over the limit, so it
/// never starts.
#[test]
fn host_calls_can_drop_inside_a_transport_borrow() {
    let (start, started) = mpsc::channel();

    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .guest_to_host_queue_size(2)
            .host_function_async("HostEchoI32", move |value: i32| {
                start.send(value).unwrap();
                async move { value }
            })
    });
    let calls = sandbox.call_handle().unwrap();

    sandbox
        .call::<()>("DropHostEchoI32InTransportBorrow", 3i32)
        .unwrap();

    // The next turn delivers both results, which the guest discards.
    sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();

    let value = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32", 3i32));

    assert_eq!(value.unwrap(), 3);
    assert_eq!(started.try_iter().collect::<Vec<_>>(), [0, 1, 3]);
}

/// The guest wakes the task after it releases its transport, so the waker can call the host.
#[test]
fn a_waker_can_call_the_host_when_a_result_arrives() {
    let wakes = Arc::new(AtomicUsize::new(0));
    let count = wakes.clone();

    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .host_function_async("HostEchoI32", |value: i32| async move { value })
            .host_function("HostNoOp", move || {
                count.fetch_add(1, Ordering::Relaxed);
            })
    });
    let calls = sandbox.call_handle().unwrap();

    let value = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32WithCallingWaker", 7i32));

    assert_eq!(value.unwrap(), 7);
    assert_eq!(wakes.load(Ordering::Relaxed), 1);
}

/// G2H has two descriptors, so the guest holds back two of four calls until results arrive.
#[test]
fn host_calls_over_the_limit_start_in_call_order_as_results_arrive() {
    let (start, started) = mpsc::channel();
    let (open, gate) = watch::channel(false);

    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .guest_to_host_queue_size(2)
            .host_function_async("HostEchoI32", move |value: i32| {
                let mut gate = gate.clone();
                start.send(value).unwrap();

                async move {
                    gate.wait_for(|open| *open).await.unwrap();
                    value
                }
            })
    });
    let calls = sandbox.call_handle().unwrap();

    let (first, second, third, fourth, before) = sandbox
        .block_on(async {
            let first = calls.call::<i32>("AwaitHostEchoI32", 1i32);
            let second = calls.call::<i32>("AwaitHostEchoI32", 2i32);
            let third = calls.call::<i32>("AwaitHostEchoI32", 3i32);
            let fourth = calls.call::<i32>("AwaitHostEchoI32", 4i32);
            let open_gate = async {
                // Its result follows every request the guest sent in the same turn.
                calls.call::<()>("NoOp", ()).await?;

                let before = started.try_iter().collect::<Vec<_>>();
                open.send_replace(true);

                Result::Ok(before)
            };

            tokio::try_join!(biased; first, second, third, fourth, open_gate)
        })
        .unwrap();

    assert_eq!(before, [1, 2]);
    assert_eq!(started.try_iter().collect::<Vec<_>>(), [3, 4]);
    assert_eq!([first, second, third, fourth], [1, 2, 3, 4]);
}

/// The third call waits for a result before the guest finds that G2H cannot fit it.
#[test]
fn a_send_error_of_a_waiting_host_call_fails_only_its_task() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .guest_to_host_queue_size(2)
            .host_function_async("HostEchoI32", |value: i32| async move { value })
            .host_function_async("HostEchoVecBytes", |value: Vec<u8>| async move { value })
    });
    let calls = sandbox.call_handle().unwrap();
    let large = vec![0u8; 3 * 4096];

    let (first, second, third) = sandbox
        .block_on(async {
            let first = calls.call::<i32>("AwaitHostEchoI32", 1i32);
            let second = calls.call::<i32>("AwaitHostEchoI32", 2i32);
            let third = calls.call::<Vec<u8>>("AwaitHostEchoVecBytes", large);

            Result::Ok(tokio::join!(biased; first, second, third))
        })
        .unwrap();

    assert_eq!(first.unwrap(), 1);
    assert_eq!(second.unwrap(), 2);
    assert_matches!(third, Err(HyperlightError::GuestError(ErrorCode::GuestError, message))
        if message.starts_with("G2H async call"));
    assert!(!sandbox.status().is_poisoned());
}

/// Each call takes every H2G buffer. A host call result waits only for the calls queued before it.
#[test]
fn calls_cannot_starve_a_host_call_result() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .host_to_guest_queue_size(2)
            .host_to_guest_buffer_size(4096)
            .host_function_async("HostEchoI32", |value: i32| async move { value })
    });
    let calls = sandbox.call_handle().unwrap();
    let large = vec![0u8; 6000];

    let value = sandbox.block_on(async {
        let awaited = calls.call::<i32>("AwaitHostEchoI32", 1i32);
        let filling = async {
            let first = calls
                .call::<Vec<u8>>("EchoGuestVecBytes", large.clone())
                .await;
            let second = calls
                .call::<Vec<u8>>("EchoGuestVecBytes", large.clone())
                .await;
            (first, second)
        };

        tokio::select! {
            biased;
            value = awaited => value,
            _ = filling => panic!("calls starved the host call result"),
        }
    });

    assert_eq!(value.unwrap(), 1);
}

/// Restore drops running host calls and fails the guest calls that await them.
#[test]
fn restore_drops_running_host_calls() {
    let started = Arc::new(Notify::new());
    let signal = started.clone();

    let mut sandbox = build_rust_sandbox(|builder| {
        builder.host_function_async("HostEchoI32", move |_: i32| {
            let signal = signal.clone();

            async move {
                signal.notify_one();
                std::future::pending::<i32>().await
            }
        })
    });
    let snapshot = sandbox.snapshot().unwrap();
    let calls = sandbox.call_handle().unwrap();
    let mut call = pin!(calls.call::<i32>("AwaitHostEchoI32", 1i32));

    sandbox
        .block_on(async {
            tokio::select! {
                biased;
                _ = &mut call => panic!("the host call finished"),
                _ = started.notified() => Result::Ok(()),
            }
        })
        .unwrap();

    assert_matches!(
        sandbox.snapshot().err(),
        Some(HyperlightError::StreamsActive)
    );

    // The test, the registered closure and the running call each hold `started`.
    assert_eq!(Arc::strong_count(&started), 3);

    sandbox.restore(snapshot).unwrap();

    assert_eq!(Arc::strong_count(&started), 2);
    assert_matches!(poll_once(call), Poll::Ready(Err(_)));
}

/// Poisoning drops running host calls and fails the guest calls that await them.
#[test]
fn poisoning_drops_running_host_calls() {
    let started = Arc::new(Notify::new());
    let signal = started.clone();

    let mut sandbox = build_rust_sandbox(|builder| {
        builder.host_function_async("HostEchoI32", move |_: i32| {
            let signal = signal.clone();

            async move {
                signal.notify_one();
                std::future::pending::<i32>().await
            }
        })
    });
    let calls = sandbox.call_handle().unwrap();
    let mut call = pin!(calls.call::<i32>("AwaitHostEchoI32", 1i32));

    sandbox
        .block_on(async {
            tokio::select! {
                biased;
                _ = &mut call => panic!("the host call finished"),
                _ = started.notified() => Result::Ok(()),
            }
        })
        .unwrap();

    // The test, the registered closure and the running call each hold `started`.
    assert_eq!(Arc::strong_count(&started), 3);

    let abort = sandbox.call::<()>("guest_panic", String::from("abort"));

    assert_matches!(abort, Err(HyperlightError::GuestAborted(..)));
    assert!(sandbox.status().is_poisoned());
    assert_eq!(Arc::strong_count(&started), 2);
    assert_matches!(poll_once(call), Poll::Ready(Err(_)));
}

/// A guest without an executor can reply to an async request in the same turn.
#[test]
fn a_call_handle_can_call_a_synchronous_c_function() {
    with_c_sandbox(|mut sandbox| {
        let calls = sandbox.call_handle().unwrap();
        let value = sandbox.block_on(calls.call::<f64>("EchoDouble", 0.5f64));

        assert_eq!(value.unwrap(), 0.5);
    });
}

#[test]
fn resized_capture_keeps_queued_calls_and_handles() {
    let mut sandbox = build_rust_sandbox(|builder| builder.scratch_size(8 << 20));
    let calls = sandbox.call_handle().unwrap();
    let mut queued = pin!(calls.call::<u32>("EchoU32", 42u32));
    assert!(poll_once(&mut queued).is_pending());

    let options = SnapshotOptions::default().scratch_size(4 << 20);
    sandbox.snapshot_with_options(&options).unwrap();

    assert_eq!(sandbox.block_on(queued).unwrap(), 42);
    sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();
}

#[test]
fn restore_closes_pending_calls_and_old_handles() {
    let mut sandbox = new_rust_sandbox();
    let snapshot = sandbox.snapshot().unwrap();
    let calls = sandbox.call_handle().unwrap();
    let mut slow = pin!(calls.call::<u32>("AsyncEcho", (1u32, true)));

    assert!(poll_once(&mut slow).is_pending());
    sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();
    assert!(poll_once(&mut slow).is_pending());

    sandbox.restore(snapshot).unwrap();

    assert_matches!(poll_once(slow), Poll::Ready(Err(_)));
    assert_matches!(poll_once(calls.call::<()>("NoOp", ())), Poll::Ready(Err(_)));
    let fresh = sandbox.call_handle().unwrap();
    sandbox.block_on(fresh.call::<()>("NoOp", ())).unwrap();
}

#[test]
fn poisoning_closes_dispatched_and_queued_calls() {
    let mut sandbox = new_rust_sandbox();
    let calls = sandbox.call_handle().unwrap();
    let mut slow = pin!(calls.call::<u32>("AsyncEcho", (1u32, true)));
    let mut abort = pin!(calls.call::<()>("guest_panic", String::from("abort")));
    let mut queued = pin!(calls.call::<()>("NoOp", ()));

    assert!(poll_once(&mut slow).is_pending());
    assert!(poll_once(&mut abort).is_pending());
    assert!(poll_once(&mut queued).is_pending());

    assert_matches!(
        sandbox.block_on(abort),
        Err(HyperlightError::GuestAborted(..))
    );
    assert!(sandbox.status().is_poisoned());
    assert_matches!(poll_once(slow), Poll::Ready(Err(_)));
    assert_matches!(poll_once(queued), Poll::Ready(Err(_)));
    assert_matches!(
        sandbox.call_handle().err(),
        Some(HyperlightError::PoisonedSandbox)
    );
}

#[test]
fn a_kill_before_a_call_starts_keeps_it_queued() {
    let mut sandbox = new_rust_sandbox();
    let interrupt = sandbox.interrupt_handle();
    let calls = sandbox.call_handle().unwrap();
    let mut queued = pin!(calls.call::<i32>("AddToStatic", 1i32));

    let result = sandbox.block_on(async {
        assert!(!interrupt.kill());
        queued.as_mut().await
    });

    assert_matches!(result, Err(HyperlightError::ExecutionCanceledByHost()));
    // Capture would fail if the call had started.
    sandbox.snapshot().unwrap();
    assert_eq!(sandbox.block_on(queued).unwrap(), 1);
}

#[test]
fn a_kill_between_turns_keeps_a_started_call() {
    let mut sandbox = new_rust_sandbox();
    let interrupt = sandbox.interrupt_handle();
    let calls = sandbox.call_handle().unwrap();
    let mut slow = pin!(calls.call::<u32>("AsyncEcho", (7u32, true)));
    assert!(poll_once(&mut slow).is_pending());

    let result = sandbox.block_on(async {
        calls.call::<()>("NoOp", ()).await?;
        assert!(!interrupt.kill());
        slow.as_mut().await
    });

    assert_matches!(result, Err(HyperlightError::ExecutionCanceledByHost()));
    assert_matches!(
        sandbox.snapshot().err(),
        Some(HyperlightError::StreamsActive)
    );
    assert_eq!(sandbox.block_on(slow).unwrap(), 7);
}

/// The guest never returns, so only the kill can end its turn.
#[test]
fn a_kill_while_the_guest_runs_poisons_the_sandbox() {
    let (started_tx, started_rx) = mpsc::channel();
    let mut sandbox = build_rust_sandbox(|builder| {
        builder.host_function("Started", move || started_tx.send(()).unwrap())
    });

    let interrupt = sandbox.interrupt_handle();
    let calls = sandbox.call_handle().unwrap();

    let killer = thread::spawn(move || {
        started_rx.recv().unwrap();
        interrupt.kill();
    });

    let result = sandbox.block_on(calls.call::<()>("CallHostThenSpin", "Started".to_string()));
    killer.join().unwrap();

    assert_matches!(result, Err(HyperlightError::ExecutionCanceledByHost()));
    assert!(sandbox.status().is_poisoned());
}

#[test]
fn admission_failure_only_fails_its_caller() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .host_to_guest_queue_size(2)
            .host_to_guest_buffer_size(4096)
    });
    let calls = sandbox.call_handle().unwrap();

    let (large, small) = sandbox
        .block_on(async {
            let large = calls.call::<Vec<u8>>("EchoGuestVecBytes", vec![0u8; 8192]);
            let small = calls.call::<u32>("EchoU32", 42u32);
            Result::Ok(tokio::join!(biased; large, small))
        })
        .unwrap();

    assert_matches!(large, Err(HyperlightError::Error(message)) if message.contains("H2G capacity"));
    assert_eq!(small.unwrap(), 42);
}

/// The first caller never observes the error that its call returned.
#[test]
fn an_unobserved_guest_error_is_counted() {
    let not_found = ("code", "4");

    let errors = recorded("guest_errors_total", not_found, || {
        let mut sandbox = new_rust_sandbox();
        let calls = sandbox.call_handle().unwrap();
        let mut missing = pin!(calls.call::<()>("MissingFunction", ()));
        assert!(poll_once(&mut missing).is_pending());

        sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();
    });

    assert_eq!(errors, Some(DebugValue::Counter(1)));
}

#[cfg(feature = "function_call_metrics")]
#[test]
fn a_call_across_turns_records_one_duration() {
    let function = ("function_name", "AsyncEcho");

    let durations = recorded("guest_call_duration_seconds", function, || {
        let mut sandbox = new_rust_sandbox();
        let calls = sandbox.call_handle().unwrap();
        let value = sandbox.block_on(calls.call::<u32>("AsyncEcho", (7u32, true)));

        assert_eq!(value.unwrap(), 7);
    });

    assert_matches!(durations, Some(DebugValue::Histogram(samples)) if samples.len() == 1);
}

#[cfg(feature = "function_call_metrics")]
#[test]
fn an_aborted_call_records_its_duration() {
    let function = ("function_name", "guest_panic");

    let durations = recorded("guest_call_duration_seconds", function, || {
        let mut sandbox = new_rust_sandbox();
        let calls = sandbox.call_handle().unwrap();
        let result = sandbox.block_on(calls.call::<()>("guest_panic", String::from("abort")));

        assert_matches!(result, Err(HyperlightError::GuestAborted(..)));
    });

    assert_matches!(durations, Some(DebugValue::Histogram(samples)) if samples.len() == 1);
}

#[cfg(feature = "function_call_metrics")]
#[test]
fn an_awaited_host_call_records_one_duration() {
    let function = ("function_name", "HostEchoI32");

    let durations = recorded("host_call_duration_seconds", function, || {
        let mut sandbox = build_rust_sandbox(|builder| {
            builder.host_function_async("HostEchoI32", |value: i32| async move { value })
        });
        let calls = sandbox.call_handle().unwrap();
        let value = sandbox.block_on(calls.call::<i32>("AwaitHostEchoI32", 7i32));

        assert_eq!(value.unwrap(), 7);
    });

    assert_matches!(durations, Some(DebugValue::Histogram(samples)) if samples.len() == 1);
}

/// Each call takes every H2G buffer, so the second waits in the outbox for the next turn.
#[test]
fn a_call_that_does_not_fit_waits_for_the_next_turn() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .host_to_guest_queue_size(2)
            .host_to_guest_buffer_size(4096)
    });
    let calls = sandbox.call_handle().unwrap();

    let (first, second) = sandbox
        .block_on(async {
            let first = calls.call::<Vec<u8>>("EchoGuestVecBytes", vec![1u8; 6000]);
            let second = calls.call::<Vec<u8>>("EchoGuestVecBytes", vec![2u8; 6000]);
            Result::Ok(tokio::join!(first, second))
        })
        .unwrap();

    assert_eq!(first.unwrap(), vec![1u8; 6000]);
    assert_eq!(second.unwrap(), vec![2u8; 6000]);
}

/// The echo takes every H2G buffer, so the add waits in the outbox until the select drops it.
#[test]
fn a_call_dropped_in_the_outbox_never_runs() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .host_to_guest_queue_size(2)
            .host_to_guest_buffer_size(4096)
    });
    let calls = sandbox.call_handle().unwrap();

    let echoed = sandbox.block_on(async {
        tokio::select! {
            biased;
            echoed = calls.call::<Vec<u8>>("EchoGuestVecBytes", vec![0u8; 6000]) => echoed,
            _ = calls.call::<i32>("AddToStatic", 1i32) => panic!("the add finished first"),
        }
    });

    assert_eq!(echoed.unwrap().len(), 6000);

    let value = sandbox.block_on(calls.call::<i32>("GetStatic", ()));

    assert_eq!(value.unwrap(), 0);
    sandbox.snapshot().unwrap();
}

/// The guest can wait for a stream value while the host starts another call.
#[cfg(feature = "streams")]
#[test]
fn an_async_function_awaits_input_across_turns() {
    let mut sandbox = new_rust_sandbox();
    let calls = sandbox.call_handle().unwrap();
    let (reader, writer) = hyperlight_host::future::new::<String>();

    let value = sandbox
        .block_on(async {
            let read = calls.call::<String>("AwaitFuture", reader);
            let write = async {
                calls.call::<()>("NoOp", ()).await?;
                writer.write("ready".to_string()).unwrap();
                Result::Ok(())
            };
            let (value, ()) = tokio::try_join!(biased; read, write)?;
            Result::Ok(value)
        })
        .unwrap();

    assert_eq!(value, "ready");
}

#[cfg(feature = "streams")]
#[test]
fn a_guest_task_error_reaches_its_caller_without_poisoning() {
    let mut sandbox = new_rust_sandbox();
    let calls = sandbox.call_handle().unwrap();
    let (reader, writer) = hyperlight_host::future::new::<String>();
    drop(writer);

    let result = sandbox.block_on(calls.call::<String>("AwaitFuture", reader));

    assert_matches!(result, Err(HyperlightError::GuestError(ErrorCode::GuestError, message))
        if message == hyperlight_host::stream::StreamError::Aborted.to_string());
    sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();
}

/// Each call takes every H2G buffer. Stream records wait only for the call ahead of them.
#[cfg(feature = "streams")]
#[test]
fn calls_cannot_starve_stream_records() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .host_to_guest_queue_size(2)
            .host_to_guest_buffer_size(4096)
    });
    let calls = sandbox.call_handle().unwrap();
    let (reader, writer) = hyperlight_host::future::new::<String>();
    let mut awaited = pin!(calls.call::<String>("AwaitFuture", reader));

    // Start the guest task, which then waits for the value.
    sandbox
        .block_on(async {
            tokio::select! {
                biased;
                _ = &mut awaited => panic!("the task finished without a value"),
                result = calls.call::<()>("NoOp", ()) => result,
            }
        })
        .unwrap();

    writer.write("ready".to_string()).unwrap();
    let large = vec![0u8; 6000];

    let value = sandbox.block_on(async {
        let filling = async {
            let first = calls
                .call::<Vec<u8>>("EchoGuestVecBytes", large.clone())
                .await;
            let second = calls
                .call::<Vec<u8>>("EchoGuestVecBytes", large.clone())
                .await;
            (first, second)
        };

        tokio::select! {
            biased;
            value = &mut awaited => value,
            _ = filling => panic!("calls starved the stream records"),
        }
    });

    assert_eq!(value.unwrap(), "ready");
}

/// Each result takes every G2H descriptor. The guest makes room for stream records in its turn.
#[cfg(feature = "streams")]
#[test]
fn results_cannot_starve_stream_records() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .guest_to_host_queue_size(2)
            .guest_to_host_buffer_size(4096)
            .guest_log_level(tracing_core::LevelFilter::OFF)
    });
    let calls = sandbox.call_handle().unwrap();
    let (input, mut writer) = hyperlight_host::stream::new::<u8>();
    let mut output: hyperlight_host::stream::StreamReader<u8> =
        sandbox.call("EchoStream", input).unwrap();

    assert_matches!(poll_once(writer.write_all(b"hello")), Poll::Ready(Ok(())));
    let large = vec![0u8; 6000];

    let chunk = sandbox
        .block_on(async {
            let filling = async {
                let first = calls
                    .call::<Vec<u8>>("EchoGuestVecBytes", large.clone())
                    .await;
                let second = calls
                    .call::<Vec<u8>>("EchoGuestVecBytes", large.clone())
                    .await;
                (first, second)
            };

            tokio::select! {
                biased;
                chunk = output.read_chunk() => Result::Ok(chunk),
                _ = filling => panic!("results starved the stream records"),
            }
        })
        .unwrap();

    assert_eq!(chunk.unwrap().as_deref(), Some(&b"hello"[..]));
}
