// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Guest functions of `streams.wit`, whose values hold streams and futures.

use alloc::string::String;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::future::{Future, IntoFuture};
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use hyperlight_common::access::SyncHandle;
use hyperlight_common::component::{Negative, Positive};
use hyperlight_guest::future::{self, FutureReader};
use hyperlight_guest::stream::{self, StreamReader};

pub(crate) mod bindings {
    hyperlight_component_macro::guest_bindgen!(wit: "streams.wit");
}

use bindings::Host;
use bindings::test::streams::guest_streams::{Body, Framed};
use bindings::test::streams::host_streams::{ErrorCode, Ticket, Token};
use bindings::test::streams::{GuestStreams, HostStreams, StreamsExports};

/// The guest's handle to a host token.
type HostToken = <Host as Token<Negative>>::T;

/// The guest's handle to a host ticket.
type HostTicket = <Host as Ticket<Negative>>::T;

/// Return the value of `f`, which must be ready.
fn ready_value<T>(f: FutureReader<T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());

    match pin!(f.into_future()).poll(&mut cx) {
        Poll::Ready(Ok(value)) => value,
        Poll::Ready(Err(error)) => panic!("future failed: {error}"),
        Poll::Pending => panic!("future is pending"),
    }
}

/// Return a future of a new host token of `value`.
fn token_future(value: u32) -> FutureReader<HostToken> {
    let token = <Host as Token<Negative>>::new(&mut Host {}, value);
    let (reader, writer) = future::new();
    writer.write(token).unwrap();
    reader
}

pub(crate) struct Guest {}

impl GuestStreams<Positive, ErrorCode, HostTicket, HostToken> for Guest {
    fn forward(&mut self, s: StreamReader<u8>) -> StreamReader<u8> {
        s
    }

    fn swap_on_host(
        &mut self,
        a: StreamReader<u8>,
        b: StreamReader<u8>,
    ) -> (StreamReader<u8>, StreamReader<u8>) {
        (Host {}).swap(a, b)
    }

    fn reverse(&mut self, s: Vec<StreamReader<u8>>) -> Vec<StreamReader<u8>> {
        s.into_iter().rev().collect()
    }

    fn forward_option(&mut self, s: Option<StreamReader<u8>>) -> Option<StreamReader<u8>> {
        s
    }

    fn forward_framed(&mut self, f: Framed) -> Framed {
        f
    }

    fn produce(&mut self, data: Vec<u8>) -> StreamReader<u8> {
        stream::produce(async move |writer| writer.write_chunk(data.into()).await)
    }

    fn forward_future(&mut self, f: FutureReader<String>) -> FutureReader<String> {
        f
    }

    fn forward_count(&mut self, f: FutureReader<(u32,)>) -> FutureReader<(u32,)> {
        f
    }

    fn ready(&mut self) -> FutureReader<()> {
        let (reader, writer) = future::new();
        writer.write(()).unwrap();
        reader
    }

    fn resolve(&mut self, outcome: Result<(), ErrorCode>) -> FutureReader<Result<(), ErrorCode>> {
        let (reader, writer) = future::new();
        writer.write(outcome).unwrap();
        reader
    }

    fn resolve_on_host(
        &mut self,
        outcome: Result<(), ErrorCode>,
    ) -> FutureReader<Result<(), ErrorCode>> {
        (Host {}).resolve(outcome)
    }

    fn read_outcome(&mut self, f: FutureReader<Result<(), ErrorCode>>) -> Result<(), ErrorCode> {
        ready_value(f)
    }

    fn forward_body(&mut self, body: Body<ErrorCode>) -> Body<ErrorCode> {
        body
    }

    fn forward_token(&mut self, f: FutureReader<HostToken>) -> FutureReader<HostToken> {
        f
    }

    fn make_token(&mut self, value: u32) -> FutureReader<HostToken> {
        token_future(value)
    }

    fn make_token_on_host(&mut self, value: u32) -> FutureReader<HostToken> {
        (Host {}).make_token(value)
    }

    fn read_token(&mut self, f: FutureReader<HostToken>) -> u32 {
        let token = ready_value(f);
        <Host as Token<Negative>>::value(&mut Host {}, &token)
    }

    fn has_ticket(&mut self, f: FutureReader<HostTicket>) -> bool {
        let mut cx = Context::from_waker(Waker::noop());

        match pin!(f.into_future()).poll(&mut cx) {
            Poll::Ready(value) => value.is_ok(),
            Poll::Pending => panic!("future is pending"),
        }
    }

    fn send_token(&mut self, value: u32) {
        (Host {}).keep_token(token_future(value));
    }

    fn forward_trailers(
        &mut self,
        f: FutureReader<Result<Option<HostToken>, ErrorCode>>,
    ) -> FutureReader<Result<Option<HostToken>, ErrorCode>> {
        f
    }

    async fn async_primitive(_slf: SyncHandle<Self>, x: u32) -> u32 {
        x
    }

    async fn async_unit(_slf: SyncHandle<Self>) {}

    async fn async_count(_slf: SyncHandle<Self>, mut s: StreamReader<u8>) -> u32 {
        let mut count = 0;

        while let Some(chunk) = s.read_chunk().await.unwrap() {
            count += chunk.len();
        }

        count as u32
    }

    async fn async_token(_slf: SyncHandle<Self>, t: HostToken) -> HostToken {
        t
    }

    async fn async_bytes(_slf: SyncHandle<Self>, size: u32) -> Vec<u8> {
        alloc::vec![7; size as usize]
    }

    fn async_eager(slf: SyncHandle<Self>, x: u32) -> impl Future<Output = u32> {
        slf.get(|_| ());

        async move {
            slf.get(|_| ());
            x
        }
    }

    async fn delay_on_host(_slf: SyncHandle<Self>, x: u32) -> u32 {
        <Host as HostStreams<Negative>>::delay(SyncHandle::new(), x).await
    }

    async fn consume_on_host(
        _slf: SyncHandle<Self>,
        size: u32,
        limit: u32,
    ) -> Result<u32, ErrorCode> {
        let data = alloc::vec![7u8; size as usize];
        let data = stream::produce(async move |writer| writer.write_chunk(data.into()).await);
        <Host as HostStreams<Negative>>::consume(SyncHandle::new(), data, limit).await
    }

    async fn token_on_host(_slf: SyncHandle<Self>, value: u32) -> u32 {
        let token =
            <Host as HostStreams<Negative>>::async_make_token(SyncHandle::new(), value).await;
        <Host as Token<Negative>>::value(&mut Host {}, &token)
    }

    fn drop_token_on_host(&mut self, value: u32) {
        let token = <Host as HostStreams<Negative>>::async_make_token(SyncHandle::new(), value);
        let mut cx = Context::from_waker(Waker::noop());

        // The first poll sends the call.
        assert!(pin!(token).poll(&mut cx).is_pending());
    }

    fn wait_on_host(&mut self) -> FutureReader<u32> {
        let value = <Host as HostStreams<Negative>>::wait_gate(SyncHandle::new());
        future::produce(async move { Ok::<_, Infallible>(value.await) })
    }

    fn async_make_token_on_host(&mut self, value: u32) -> FutureReader<HostToken> {
        let token = <Host as HostStreams<Negative>>::async_make_token(SyncHandle::new(), value);
        future::produce(async move { Ok::<_, Infallible>(token.await) })
    }
}

#[allow(refining_impl_trait)]
impl StreamsExports<Positive, Host> for Guest {
    type GuestStreams = Self;
    fn guest_streams(&mut self) -> &mut Self {
        self
    }
}

impl bindings::Guest for Guest {
    fn with_guest_state<R, F: FnOnce(&mut Self) -> R>(f: F) -> R {
        f(&mut Guest {})
    }
}
