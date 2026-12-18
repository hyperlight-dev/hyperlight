// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Async calls driven by the sandbox.

#![cfg(feature = "async-calls")]

use std::assert_matches;
use std::pin::pin;
use std::task::Poll;

use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_host::sandbox::snapshot::SnapshotOptions;
use hyperlight_host::{HyperlightError, Result};

pub mod common;
use common::{build_rust_sandbox, new_rust_sandbox, poll_once, with_c_sandbox};

/// The first task stays runnable while a second call completes.
#[test]
fn calls_finish_out_of_order() {
    let mut sandbox = new_rust_sandbox();
    let calls = sandbox.call_handle();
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

/// Two results fill the ring and force a wait to publish the idle status.
#[test]
fn a_synchronous_call_can_drain_a_dropped_async_call() {
    let mut sandbox = build_rust_sandbox(|builder| builder.guest_to_host_queue_size(2));
    let calls = sandbox.call_handle();

    let fast = sandbox.block_on(async {
        tokio::select! {
            biased;
            _ = calls.call::<u32>("AsyncEcho", (1u32, true)) => panic!("expected a pending call"),
            result = calls.call::<u32>("EchoU32", 2u32) => result,
        }
    });

    assert_eq!(fast.unwrap(), 2);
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
    let calls = sandbox.call_handle();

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

/// A guest without an executor can reply to an async request in the same turn.
#[test]
fn a_call_handle_can_call_a_synchronous_c_function() {
    with_c_sandbox(|mut sandbox| {
        let calls = sandbox.call_handle();
        let value = sandbox.block_on(calls.call::<f64>("EchoDouble", 0.5f64));

        assert_eq!(value.unwrap(), 0.5);
    });
}

#[test]
fn resized_capture_keeps_queued_calls_and_handles() {
    let mut sandbox = build_rust_sandbox(|builder| builder.scratch_size(8 << 20));
    let calls = sandbox.call_handle();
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
    let calls = sandbox.call_handle();
    let mut slow = pin!(calls.call::<u32>("AsyncEcho", (1u32, true)));

    assert!(poll_once(&mut slow).is_pending());
    sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();
    assert!(poll_once(&mut slow).is_pending());

    sandbox.restore(snapshot).unwrap();

    assert_matches!(poll_once(slow), Poll::Ready(Err(_)));
    assert_matches!(poll_once(calls.call::<()>("NoOp", ())), Poll::Ready(Err(_)));
    let fresh = sandbox.call_handle();
    sandbox.block_on(fresh.call::<()>("NoOp", ())).unwrap();
}

#[test]
fn poisoning_closes_dispatched_and_queued_calls() {
    let mut sandbox = new_rust_sandbox();
    let calls = sandbox.call_handle();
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
        poll_once(sandbox.call_handle().call::<()>("NoOp", ())),
        Poll::Ready(Err(_))
    );
}

#[test]
fn admission_failure_only_fails_its_caller() {
    let mut sandbox = build_rust_sandbox(|builder| {
        builder
            .host_to_guest_queue_size(2)
            .host_to_guest_buffer_size(4096)
    });
    let calls = sandbox.call_handle();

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

/// The guest can wait for a stream value while the host starts another call.
#[cfg(feature = "streams")]
#[test]
fn an_async_function_awaits_input_across_turns() {
    let mut sandbox = new_rust_sandbox();
    let calls = sandbox.call_handle();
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
    let calls = sandbox.call_handle();
    let (reader, writer) = hyperlight_host::future::new::<String>();
    drop(writer);

    let result = sandbox.block_on(calls.call::<String>("AwaitFuture", reader));

    assert_matches!(result, Err(HyperlightError::GuestError(ErrorCode::GuestError, message))
        if message == hyperlight_host::stream::StreamError::Aborted.to_string());
    sandbox.block_on(calls.call::<()>("NoOp", ())).unwrap();
}
