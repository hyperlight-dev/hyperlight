// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Streams, futures and async functions of the `streams.wit` bindings.

#![cfg(all(feature = "streams", feature = "async-calls"))]

extern crate alloc;

use std::assert_matches;
use std::cell::RefCell;
use std::future::poll_fn;
use std::sync::{Arc, mpsc};
use std::task::Poll;

use hyperlight_common::access::SyncHandle;
use hyperlight_common::component::Negative;
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::ValueTuple;
use hyperlight_common::resource::BorrowedResourceGuard;
use hyperlight_common::stream::DEFAULT_WINDOW;
use hyperlight_host::future::{self, FutureReader, MAX_VALUE};
use hyperlight_host::sandbox::{AsyncCallable, CallHandle, Callable};
use hyperlight_host::stream::{self, StreamError, StreamReader};
#[allow(deprecated)]
use hyperlight_host::{GuestBinary, HostFunctions, HyperlightError, Sandbox, UninitializedSandbox};
use hyperlight_testing::{simple_guest_as_pathbuf, wit_guest_as_pathbuf};

pub mod common; // pub to disable dead_code warning
use crate::common::poll_once;
use crate::common::streams::{closed_stream, read_ended};

mod wit_bindings {
    hyperlight_component_macro::host_bindgen!(wit: "../tests/rust_guests/witguest/streams.wit");
}
use crate::wit_bindings::test::streams::guest_streams::{Body, Framed};
use crate::wit_bindings::test::streams::{
    GuestStreams, HostStreams, Streams, StreamsExports, StreamsImports, host_streams,
};

/// Return pending once, and wake the task so that it polls again.
async fn yield_once() {
    let mut yielded = false;

    poll_fn(|cx| {
        if yielded {
            return Poll::Ready(());
        }

        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

thread_local! {
    /// The values of the tokens that this thread dropped.
    static DROPPED_TOKENS: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    /// Runs when this thread drops its next token.
    static ON_TOKEN_DROP: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// A host token of `streams.wit`.
#[derive(Debug, PartialEq)]
struct WitToken(u32);

impl Drop for WitToken {
    fn drop(&mut self) {
        DROPPED_TOKENS.with_borrow_mut(|tokens| tokens.push(self.0));

        if let Some(on_drop) = ON_TOKEN_DROP.take() {
            on_drop();
        }
    }
}

/// The host functions of `streams.wit`.
#[derive(Default)]
struct WitHost {
    /// Receives the futures that `keep-token` keeps.
    kept_tokens: Option<mpsc::Sender<FutureReader<WitToken>>>,
    /// The future that `wait-gate` awaits.
    gate: Option<FutureReader<u32>>,
    /// Runs in `resolve`, inside a host call.
    on_resolve: Option<Box<dyn FnOnce() + Send>>,
    /// Runs in `token.value`, inside a host call with a borrowed parameter.
    on_value: Option<Box<dyn FnOnce() + Send>>,
    /// Runs in `delay` before it returns its future.
    on_delay: Option<Box<dyn FnOnce() + Send>>,
}

impl HostStreams<Negative> for WitHost {
    fn swap(
        &mut self,
        a: StreamReader<u8>,
        b: StreamReader<u8>,
    ) -> (StreamReader<u8>, StreamReader<u8>) {
        (b, a)
    }

    fn resolve(
        &mut self,
        outcome: Result<(), host_streams::ErrorCode>,
    ) -> FutureReader<Result<(), host_streams::ErrorCode>> {
        if let Some(on_resolve) = self.on_resolve.take() {
            on_resolve();
        }

        let (reader, writer) = future::new();
        writer.write(outcome).unwrap();
        reader
    }

    fn make_token(&mut self, value: u32) -> FutureReader<WitToken> {
        let (reader, writer) = future::new();
        writer.write(WitToken(value)).unwrap();
        reader
    }

    fn keep_token(&mut self, f: FutureReader<WitToken>) {
        if let Some(kept_tokens) = &self.kept_tokens {
            kept_tokens.send(f).unwrap();
        }
    }

    fn delay(slf: SyncHandle<Self>, x: u32) -> impl Future<Output = u32> + Send {
        if let Some(on_delay) = slf.get(|host| host.on_delay.take()) {
            on_delay();
        }

        async move {
            yield_once().await;
            x
        }
    }

    async fn consume(
        _slf: SyncHandle<Self>,
        mut data: StreamReader<u8>,
        limit: u32,
    ) -> Result<u32, host_streams::ErrorCode> {
        let mut count = 0;

        while let Some(chunk) = data.read_chunk().await.unwrap() {
            count += chunk.len();
        }

        if count > limit as usize {
            return Err(host_streams::ErrorCode::TooLarge(count as u64));
        }

        Ok(count as u32)
    }

    async fn async_make_token(_slf: SyncHandle<Self>, value: u32) -> WitToken {
        WitToken(value)
    }

    async fn wait_gate(slf: SyncHandle<Self>) -> u32 {
        let gate = slf.get(|host| host.gate.take()).unwrap();
        gate.await.unwrap()
    }
}

impl host_streams::Token<Negative> for WitHost {
    type T = WitToken;

    fn new(&mut self, value: u32) -> WitToken {
        WitToken(value)
    }

    fn value(&mut self, self_: BorrowedResourceGuard<'_, WitToken>) -> u32 {
        if let Some(on_value) = self.on_value.take() {
            on_value();
        }

        self_.0
    }
}

impl host_streams::Ticket<Negative> for WitHost {
    type T = WitToken;
}

#[allow(refining_impl_trait)]
impl StreamsImports<Negative> for WitHost {
    type HostStreams = Self;
    fn host_streams(&mut self) -> &mut Self {
        self
    }
}

/// A WIT guest sandbox with the bindings of `streams.wit`.
fn wit_sandbox() -> wit_bindings::StreamsSandbox<WitHost, Sandbox> {
    wit_sandbox_with(WitHost {
        kept_tokens: None,
        gate: None,
        on_resolve: None,
        on_value: None,
        on_delay: None,
    })
}

/// A WIT guest sandbox with the bindings of `streams.wit` and the host functions of `host`.
#[allow(deprecated)]
fn wit_sandbox_with(host: WitHost) -> wit_bindings::StreamsSandbox<WitHost, Sandbox> {
    let guest = GuestBinary::FilePath(wit_guest_as_pathbuf());
    let mut cfg: hyperlight_host::sandbox::SandboxConfiguration = Default::default();
    cfg.set_scratch_size(0xc8000);
    let uninit = UninitializedSandbox::new(guest, Some(cfg)).unwrap();

    Streams::instantiate(uninit, host).unwrap()
}

#[test]
fn wit_guest_function_returns_its_stream_parameter() {
    let mut sandbox = wit_sandbox();
    let mut output = sandbox
        .guest_streams()
        .forward(closed_stream(b"one"))
        .unwrap();

    assert_eq!(read_ended(&mut output), b"one");
}

/// The guest passes both streams to the host function, which swaps them.
#[test]
fn wit_host_function_swaps_streams() {
    let mut sandbox = wit_sandbox();
    let (mut a, mut b) = sandbox
        .guest_streams()
        .swap_on_host(closed_stream(b"one"), closed_stream(b"two"))
        .unwrap();

    assert_eq!(read_ended(&mut a), b"two");
    assert_eq!(read_ended(&mut b), b"one");
}

#[test]
fn wit_guest_function_reverses_a_stream_list() {
    let mut sandbox = wit_sandbox();
    let mut outputs = sandbox
        .guest_streams()
        .reverse(vec![closed_stream(b"one"), closed_stream(b"two")])
        .unwrap();

    assert_eq!(outputs.len(), 2);
    assert_eq!(read_ended(&mut outputs[0]), b"two");
    assert_eq!(read_ended(&mut outputs[1]), b"one");
}

#[test]
fn wit_guest_function_returns_some_stream() {
    let mut sandbox = wit_sandbox();
    let output = sandbox
        .guest_streams()
        .forward_option(Some(closed_stream(b"one")))
        .unwrap();

    let Some(mut output) = output else {
        panic!("expected a stream");
    };

    assert_eq!(read_ended(&mut output), b"one");
}

#[test]
fn wit_guest_function_returns_no_stream() {
    let mut sandbox = wit_sandbox();

    assert!(
        sandbox
            .guest_streams()
            .forward_option(None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn wit_guest_function_returns_a_record_with_a_stream() {
    let mut sandbox = wit_sandbox();
    let framed = Framed {
        name: "frame".to_string(),
        body: closed_stream(b"one"),
    };
    let mut output = sandbox.guest_streams().forward_framed(framed).unwrap();

    assert_eq!(output.name, "frame");
    assert_eq!(read_ended(&mut output.body), b"one");
}

#[test]
fn wit_guest_function_returns_a_produced_stream() {
    let mut sandbox = wit_sandbox();
    let mut output = sandbox.guest_streams().produce(b"one".to_vec()).unwrap();

    assert_eq!(read_ended(&mut output), b"one");
}

#[test]
fn wit_guest_function_returns_its_future_parameter() {
    let mut sandbox = wit_sandbox();
    let (input, writer) = future::new();
    writer.write("one".to_string()).unwrap();

    let output = sandbox.guest_streams().forward_future(input).unwrap();

    assert_eq!(
        poll_once(output.into_future()),
        Poll::Ready(Ok("one".to_string()))
    );
}

#[test]
fn wit_guest_function_returns_a_future_of_a_one_element_tuple() {
    let mut sandbox = wit_sandbox();
    let (input, writer) = future::new();
    writer.write((7,)).unwrap();

    let output = sandbox.guest_streams().forward_count(input).unwrap();

    assert_eq!(poll_once(output.into_future()), Poll::Ready(Ok((7,))));
}

#[test]
fn wit_guest_function_returns_a_future_without_a_value() {
    let mut sandbox = wit_sandbox();
    let output = sandbox.guest_streams().ready().unwrap();

    assert_eq!(poll_once(output.into_future()), Poll::Ready(Ok(())));
}

/// The guest encodes the value, and the host decodes it.
#[test]
fn wit_guest_function_resolves_a_future() {
    let mut sandbox = wit_sandbox();
    let output = sandbox
        .guest_streams()
        .resolve(Err(host_streams::ErrorCode::TooLarge(7)))
        .unwrap();

    assert_matches!(
        poll_once(output.into_future()),
        Poll::Ready(Ok(Err(host_streams::ErrorCode::TooLarge(7))))
    );
}

/// The guest returns the host function's future to its origin.
#[test]
fn wit_host_function_resolves_a_future() {
    let mut sandbox = wit_sandbox();
    let output = sandbox
        .guest_streams()
        .resolve_on_host(Err(host_streams::ErrorCode::Closed))
        .unwrap();

    assert_matches!(
        poll_once(output.into_future()),
        Poll::Ready(Ok(Err(host_streams::ErrorCode::Closed)))
    );
}

/// The host encodes the value, and the guest decodes it.
#[test]
fn wit_guest_function_reads_a_host_future() {
    let mut sandbox = wit_sandbox();
    let (input, writer) = future::new();
    writer
        .write(Err(host_streams::ErrorCode::TooLarge(7)))
        .unwrap();

    let outcome = sandbox.guest_streams().read_outcome(input).unwrap();

    assert_matches!(outcome, Err(host_streams::ErrorCode::TooLarge(7)));
}

#[test]
fn wit_guest_function_returns_a_record_with_a_future() {
    let mut sandbox = wit_sandbox();
    let (outcome, writer) = future::new();
    writer.write(Ok(())).unwrap();
    let body = Body {
        contents: closed_stream(b"one"),
        outcome,
    };

    let mut output = sandbox.guest_streams().forward_body(body).unwrap();

    assert_eq!(read_ended(&mut output.contents), b"one");
    assert_matches!(
        poll_once(output.outcome.into_future()),
        Poll::Ready(Ok(Ok(())))
    );
}

/// The host puts the token in its table before the call, and the guest reads its value.
#[test]
fn wit_guest_function_reads_a_host_token_future() {
    let mut sandbox = wit_sandbox();
    let (input, writer) = future::new();
    writer.write(WitToken(7)).unwrap();

    let value = sandbox.guest_streams().read_token(input).unwrap();

    assert_eq!(value, 7);
}

/// The write after the call locks the table to put the token in it.
#[test]
fn wit_guest_function_returns_a_token_future_written_after_it_crosses() {
    let mut sandbox = wit_sandbox();
    let (input, writer) = future::new();
    let output = sandbox.guest_streams().forward_token(input).unwrap();

    writer.write(WitToken(7)).unwrap();

    assert_eq!(
        poll_once(output.into_future()),
        Poll::Ready(Ok(WitToken(7)))
    );
}

/// The guest writes the handle of a host token, and the host takes the token from its table.
#[test]
fn wit_guest_function_returns_a_token_future() {
    let mut sandbox = wit_sandbox();
    let output = sandbox.guest_streams().make_token(7).unwrap();

    assert_eq!(
        poll_once(output.into_future()),
        Poll::Ready(Ok(WitToken(7)))
    );
}

/// The guest returns the host function's token future to its origin.
#[test]
fn wit_host_function_returns_a_token_future() {
    let mut sandbox = wit_sandbox();
    let output = sandbox.guest_streams().make_token_on_host(7).unwrap();

    assert_eq!(
        poll_once(output.into_future()),
        Poll::Ready(Ok(WitToken(7)))
    );
}

/// A guest can send an index that its reader list does not have.
#[test]
#[allow(deprecated)]
fn wit_host_function_rejects_an_invalid_stream_index() {
    let guest = GuestBinary::FilePath(simple_guest_as_pathbuf());
    let mut uninit = UninitializedSandbox::new(guest, None).unwrap();
    wit_bindings::register_host_functions(&mut uninit, WitHost::default()).unwrap();
    let mut sandbox: Sandbox = uninit.evolve().unwrap();

    let name = "test:streams/host-streams#keep-token".to_string();
    let result = sandbox.call::<Vec<u8>>("SendStreamIndex", (name, 0u32));

    assert_matches!(result, Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
        if message == "invalid stream index");
}

/// The token follows the Response, so the test reads it after the call.
#[test]
fn wit_host_function_receives_a_token_future() {
    let (sender, receiver) = mpsc::channel();
    let mut sandbox = wit_sandbox_with(WitHost {
        kept_tokens: Some(sender),
        gate: None,
        on_resolve: None,
        on_value: None,
        on_delay: None,
    });

    sandbox.guest_streams().send_token(7).unwrap();
    let reader = receiver.try_recv().unwrap();

    assert_eq!(
        poll_once(reader.into_future()),
        Poll::Ready(Ok(WitToken(7)))
    );
}

/// The token nests in a result and an option, as in wasi:http trailers.
#[test]
fn wit_guest_function_returns_a_trailers_future_written_after_it_crosses() {
    let mut sandbox = wit_sandbox();
    let (input, writer) = future::new();
    let output = sandbox.guest_streams().forward_trailers(input).unwrap();

    writer.write(Ok(Some(WitToken(7)))).unwrap();

    assert_matches!(
        poll_once(output.into_future()),
        Poll::Ready(Ok(Ok(Some(WitToken(7)))))
    );
}

/// The write puts the token in the table while `resolve` runs.
#[test]
fn wit_host_function_writes_a_token_future_that_crossed() {
    let (input, writer) = future::new();
    let mut sandbox = wit_sandbox_with(WitHost {
        kept_tokens: None,
        gate: None,
        on_resolve: Some(Box::new(move || writer.write(WitToken(7)).unwrap())),
        on_value: None,
        on_delay: None,
    });

    let output = sandbox.guest_streams().forward_token(input).unwrap();
    sandbox.guest_streams().resolve_on_host(Ok(())).unwrap();

    assert_eq!(
        poll_once(output.into_future()),
        Poll::Ready(Ok(WitToken(7)))
    );
}

/// `token.value` holds the table, so the write fails instead of deadlocking.
#[test]
fn wit_host_function_with_a_borrow_fails_to_write_a_token_future_that_crossed() {
    let (input, writer) = future::new();
    let (sender, receiver) = mpsc::channel();
    let mut sandbox = wit_sandbox_with(WitHost {
        kept_tokens: None,
        gate: None,
        on_resolve: None,
        on_value: Some(Box::new(move || {
            sender.send(writer.write(WitToken(8))).unwrap();
        })),
        on_delay: None,
    });
    let output = sandbox.guest_streams().forward_token(input).unwrap();
    let (token, token_writer) = future::new();
    token_writer.write(WitToken(7)).unwrap();

    let value = sandbox.guest_streams().read_token(token).unwrap();

    assert_eq!(value, 7);
    assert_eq!(receiver.try_recv().unwrap(), Err(StreamError::ReaderClosed));
    assert_eq!(
        poll_once(output.into_future()),
        Poll::Ready(Err(StreamError::Aborted))
    );
}

/// `token.value` holds the table, so the read fails instead of deadlocking.
#[test]
fn wit_host_function_with_a_borrow_fails_to_read_a_token_future_that_crossed() {
    let (input_sender, input_receiver) = mpsc::channel::<FutureReader<WitToken>>();
    let (sender, receiver) = mpsc::channel();
    let mut sandbox = wit_sandbox_with(WitHost {
        kept_tokens: None,
        gate: None,
        on_resolve: None,
        on_value: Some(Box::new(move || {
            let input = input_receiver.try_recv().unwrap();
            sender.send(poll_once(input.into_future())).unwrap();
        })),
        on_delay: None,
    });
    let input = sandbox.guest_streams().make_token(8).unwrap();
    input_sender.send(input).unwrap();
    let (token, token_writer) = future::new();
    token_writer.write(WitToken(7)).unwrap();

    let value = sandbox.guest_streams().read_token(token).unwrap();

    assert_eq!(value, 7);
    assert_eq!(
        receiver.try_recv().unwrap(),
        Poll::Ready(Err(StreamError::InvalidValue))
    );
}

/// Stands in for a guest that returns a malformed future. Its payload is the handle of the first
/// token, and a trailing byte.
struct TrailingByteGuest;

impl Callable for TrailingByteGuest {
    fn call<Output: ValueTuple>(
        &mut self,
        _func_name: &str,
        _args: impl ValueTuple,
    ) -> hyperlight_host::Result<Output> {
        let index = 0u32.to_le_bytes().to_vec();
        let payload = closed_stream(&[0; 5]);

        Ok(Output::from_value((index, vec![payload]).into_value())?)
    }
}

impl AsyncCallable for TrailingByteGuest {
    fn call_handle(&mut self) -> hyperlight_host::Result<CallHandle> {
        unreachable!("the test calls no async function")
    }
}

/// The token's destructor can write a future of another token that crossed, which locks the table.
#[test]
fn wit_token_of_a_malformed_future_drops_with_the_table_unlocked() {
    let host = WitHost::default();
    let rt = wit_bindings::register_host_functions(&mut HostFunctions::empty(), host).unwrap();
    let mut sandbox = wit_bindings::StreamsSandbox::new(TrailingByteGuest, Arc::clone(&rt));
    let (input, writer) = future::new();
    writer.write(WitToken(7)).unwrap();
    let output = sandbox.guest_streams().forward_token(input).unwrap();

    let (sender, receiver) = mpsc::channel();
    ON_TOKEN_DROP.set(Some(Box::new(move || {
        sender.send(rt.try_lock().is_ok()).unwrap();
    })));

    assert_eq!(
        poll_once(output.into_future()),
        Poll::Ready(Err(StreamError::InvalidValue))
    );
    assert_eq!(receiver.try_recv(), Ok(true));
}

/// The host forwards the stream that the guest wrote, since the payload type matches.
#[test]
fn wit_guest_function_reads_a_token_future_that_it_returned() {
    let mut sandbox = wit_sandbox();
    let token = sandbox.guest_streams().make_token(7).unwrap();

    let value = sandbox.guest_streams().read_token(token).unwrap();
    assert_eq!(value, 7);
}

/// A ticket has the token's host type, so the stream of a token future would decode as a ticket.
#[test]
fn wit_guest_function_fails_to_read_a_token_future_as_a_ticket() {
    let mut sandbox = wit_sandbox();
    let token = sandbox.guest_streams().make_token(7).unwrap();

    let has_ticket = sandbox.guest_streams().has_ticket(token).unwrap();
    assert!(!has_ticket);
}

#[test]
fn async_primitive() {
    let mut sb = wit_sandbox();
    sb.block_on(|sh| async {
        let ret = GuestStreams::async_primitive(sh, 5).await.unwrap();
        assert_eq!(ret, 5);
        hyperlight_host::Result::Ok(())
    })
    .unwrap()
}

#[test]
fn async_function_without_a_result_resolves() {
    let mut sb = wit_sandbox();

    sb.block_on(|sh| async { GuestStreams::async_unit(sh).await })
        .unwrap();
}

/// The data spans several windows, so the guest task reads most of it after the call returns.
#[test]
fn async_function_reads_its_stream_after_the_call() {
    let window = DEFAULT_WINDOW.get() as usize;
    let data = vec![7; 4 * window + 17];
    let (input, mut writer) = stream::new();
    let mut sb = wit_sandbox();

    let count = sb
        .block_on(|sh| async {
            let count = GuestStreams::async_count(sh, input);
            let send = async {
                writer.write_all(&data).await?;
                writer.close();
                anyhow::Ok(())
            };
            let (count, ()) = tokio::try_join!(count, send)?;

            anyhow::Ok(count)
        })
        .unwrap();

    assert_eq!(count as usize, data.len());
}

/// The result is larger than the value of a future can be.
#[test]
fn async_function_returns_a_large_result() {
    let size = 2 * MAX_VALUE;
    let mut sb = wit_sandbox();

    let bytes = sb
        .block_on(|sh| async { GuestStreams::async_bytes(sh, size as u32).await })
        .unwrap();

    assert_eq!(bytes, vec![7; size]);
}

#[test]
fn async_function_returns_its_token() {
    let mut sb = wit_sandbox();

    let token = sb
        .block_on(|sh| async { GuestStreams::async_token(sh, WitToken(7)).await })
        .unwrap();

    assert_eq!(token, WitToken(7));
}

/// The table holds the token when the caller goes away, so the guest must still run the call.
#[test]
fn async_function_dropped_before_the_guest_runs_drops_its_token() {
    let mut sb = wit_sandbox();

    sb.block_on(|sh| async {
        assert!(poll_once(GuestStreams::async_token(sh, WitToken(7))).is_pending());
        yield_once().await;
        anyhow::Ok(())
    })
    .unwrap();

    assert_eq!(DROPPED_TOKENS.take(), [7]);
}

/// The caller never sees the reply, which gives the token back to the host.
#[test]
fn async_function_dropped_after_its_reply_drops_its_token() {
    let mut sb = wit_sandbox();

    sb.block_on(|sh| async {
        let mut call = Box::pin(GuestStreams::async_token(sh, WitToken(7)));
        assert!(poll_once(call.as_mut()).is_pending());
        yield_once().await;
        drop(call);
        anyhow::Ok(())
    })
    .unwrap();

    assert_eq!(DROPPED_TOKENS.take(), [7]);
}

/// `async-eager` is a `fn` returning `impl Future`, so it runs code before its future exists.
#[test]
fn async_function_reads_its_state_when_called_and_polled() {
    let mut sb = wit_sandbox();

    let ret = sb
        .block_on(|sh| async { GuestStreams::async_eager(sh, 5).await })
        .unwrap();

    assert_eq!(ret, 5);
}

#[test]
fn exports_wrapper_runs_async_calls_on_another_thread() {
    let mut sb = wit_sandbox();

    let ret = std::thread::spawn(move || {
        sb.block_on(|sh| async { GuestStreams::async_primitive(sh, 5).await })
    })
    .join()
    .unwrap()
    .unwrap();

    assert_eq!(ret, 5);
}

/// A multi-threaded runtime spawns only `Send` futures.
#[test]
fn exports_wrapper_run_until_runs_in_a_spawned_task() {
    let runtime = tokio::runtime::Builder::new_multi_thread().build().unwrap();
    let mut sb = wit_sandbox();

    let task = runtime.spawn(async move {
        sb.run_until(|sh| async { GuestStreams::delay_on_host(sh, 5).await })
            .await
    });

    assert_eq!(runtime.block_on(task).unwrap().unwrap(), 5);
}

/// `delay` yields once, so the guest awaits its result over several turns.
#[test]
fn async_host_function_returns_its_result() {
    let mut sb = wit_sandbox();

    let ret = sb
        .block_on(|sh| async { GuestStreams::delay_on_host(sh, 5).await })
        .unwrap();

    assert_eq!(ret, 5);
}

/// The write puts the token in the table before `delay` returns its future.
#[test]
fn async_host_function_writes_a_token_future_that_crossed_when_called() {
    let (input, writer) = future::new();
    let mut sb = wit_sandbox_with(WitHost {
        kept_tokens: None,
        gate: None,
        on_resolve: None,
        on_value: None,
        on_delay: Some(Box::new(move || writer.write(WitToken(7)).unwrap())),
    });
    let output = sb.guest_streams().forward_token(input).unwrap();

    let ret = sb
        .block_on(|sh| async { GuestStreams::delay_on_host(sh, 5).await })
        .unwrap();

    assert_eq!(ret, 5);
    assert_eq!(
        poll_once(output.into_future()),
        Poll::Ready(Ok(WitToken(7)))
    );
}

/// The data spans several windows, so the guest writes it over several turns.
#[test]
fn async_host_function_reads_its_stream_across_turns() {
    let size = 4 * DEFAULT_WINDOW.get() + 17;
    let mut sb = wit_sandbox();

    let count = sb
        .block_on(|sh| async { GuestStreams::consume_on_host(sh, size, size).await })
        .unwrap();

    assert_matches!(count, Ok(count) if count == size);
}

#[test]
fn async_host_function_returns_an_error() {
    let mut sb = wit_sandbox();

    let count = sb
        .block_on(|sh| async { GuestStreams::consume_on_host(sh, 8, 4).await })
        .unwrap();

    assert_matches!(count, Err(host_streams::ErrorCode::TooLarge(8)));
}

/// The guest reads the token with a sync host call.
#[test]
fn async_host_function_returns_a_token() {
    let mut sb = wit_sandbox();

    let value = sb
        .block_on(|sh| async { GuestStreams::token_on_host(sh, 7).await })
        .unwrap();

    assert_eq!(value, 7);
}

/// The guest gives the token back when it arrives, since nothing awaits it.
#[test]
fn async_host_function_dropped_by_the_guest_drops_its_token() {
    let mut sb = wit_sandbox();

    sb.guest_streams().drop_token_on_host(7).unwrap();
    sb.block_on(|_| async {
        yield_once().await;
        anyhow::Ok(())
    })
    .unwrap();

    assert_eq!(DROPPED_TOKENS.take(), [7]);
}

/// A sync call starts the host function, and a later `Sandbox::block_on` finishes it.
#[test]
fn async_host_function_started_by_a_sync_call_finishes_in_block_on() {
    let (gate, writer) = future::new();
    let mut sb = wit_sandbox_with(WitHost {
        kept_tokens: None,
        gate: Some(gate),
        on_resolve: None,
        on_value: None,
        on_delay: None,
    });

    let output = sb.guest_streams().wait_on_host().unwrap();
    writer.write(7).unwrap();
    let value = sb
        .sb
        .with_sync(|sb| sb.block_on(async { anyhow::Ok(output.await?) }))
        .unwrap();

    assert_eq!(value, 7);
}

/// `wait-gate` takes the gate on its first poll, so dropping its future closes the gate.
#[test]
fn restore_drops_a_pending_async_host_function() {
    let (gate, writer) = future::new();
    let mut sb = wit_sandbox_with(WitHost {
        kept_tokens: None,
        gate: Some(gate),
        on_resolve: None,
        on_value: None,
        on_delay: None,
    });
    let snapshot = sb.sb.with_sync(|sb| sb.snapshot()).unwrap();

    let _output = sb.guest_streams().wait_on_host().unwrap();
    sb.block_on(|_| async {
        yield_once().await;
        anyhow::Ok(())
    })
    .unwrap();
    sb.sb.with_sync(|sb| sb.restore(snapshot)).unwrap();

    assert_eq!(writer.write(7), Err(StreamError::ReaderClosed));
}

/// The sandbox holds the future of `async-make-token`, which uses the table.
#[test]
fn resource_table_drops_with_a_pending_async_host_function() {
    let mut sb = wit_sandbox();
    let table = Arc::downgrade(&sb.rt);

    drop(sb.guest_streams().async_make_token_on_host(7).unwrap());
    drop(sb);

    assert!(table.upgrade().is_none());
}

/// The token's future needs the table to decode it, so it fails after the table drops.
#[test]
fn resource_table_drops_while_the_host_holds_a_token_future() {
    let mut sb = wit_sandbox();
    let table = Arc::downgrade(&sb.rt);

    let output = sb.guest_streams().make_token(7).unwrap();
    drop(sb);

    assert!(table.upgrade().is_none());
    assert_eq!(
        poll_once(output.into_future()),
        Poll::Ready(Err(StreamError::InvalidValue))
    );
}

mod async_params_named_like_generated_locals {
    hyperlight_component_macro::host_bindgen!({
        inline: r#"
            package test:async-param-names;

            interface names {
                async-slf: async func(slf: u32);
                async-hl-handle: async func(hl-handle: u32);
            }

            world w {
                import names;
                export names;
            }
        "#,
        world: "w",
    });
}

mod borrows_before_futures_of_resources {
    hyperlight_component_macro::host_bindgen!({
        inline: r#"
            package test:borrow-future;

            interface i {
                resource res {
                    replace: func(f: future<res>);
                }
            }

            world w {
                import i;
            }
        "#,
        world: "w",
    });
}
