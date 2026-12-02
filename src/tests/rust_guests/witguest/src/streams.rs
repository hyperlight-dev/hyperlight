// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Guest functions of `streams.wit`, whose values hold streams.

use alloc::vec::Vec;

use hyperlight_common::component::Positive;
use hyperlight_guest::stream::{self, StreamReader};

pub(crate) mod bindings {
    hyperlight_component_macro::guest_bindgen!(wit: "streams.wit");
}

use bindings::Host;
use bindings::test::streams::guest_streams::Framed;
use bindings::test::streams::{GuestStreams, HostStreams, StreamsExports};

pub(crate) struct Guest {}

impl GuestStreams<Positive> for Guest {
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
