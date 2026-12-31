// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! The wasi:http `service` world, with a guest handler that echoes requests to `/echo` and greets
//! other paths.

#![cfg(all(feature = "streams", feature = "async-calls"))]

extern crate alloc;

use std::assert_matches;

use hyperlight_common::access::SyncHandle;
use hyperlight_common::component::Negative;
use hyperlight_common::resource::BorrowedResourceGuard;
use hyperlight_host::future::{self, FutureReader};
#[allow(deprecated)]
use hyperlight_host::sandbox::SandboxConfiguration;
use hyperlight_host::stream::{self, StreamReader};
#[allow(deprecated)]
use hyperlight_host::{GuestBinary, Sandbox, UninitializedSandbox};
use hyperlight_testing::wit_guest_as_pathbuf;

mod bindings {
    hyperlight_component_macro::host_bindgen!({
        wit: "../tests/rust_guests/witguest/wasi-http.wit",
        world: "service",
    });
}

use crate::bindings::wasi::cli::{self, Stderr, Stdin, Stdout};
use crate::bindings::wasi::clocks::monotonic_clock::Mark;
use crate::bindings::wasi::clocks::system_clock::Instant;
use crate::bindings::wasi::clocks::types::Duration;
use crate::bindings::wasi::clocks::{self, MonotonicClock, SystemClock};
use crate::bindings::wasi::http::types::{
    ErrorCode, FieldName, FieldValue, HeaderError, Method, RequestOptionsError, Scheme, StatusCode,
};
use crate::bindings::wasi::http::{self, Client, Handler, Service, ServiceImports};
use crate::bindings::wasi::random::{Insecure, InsecureSeed, Random};

/// Header fields.
#[derive(Debug, PartialEq)]
struct Fields(Vec<(FieldName, FieldValue)>);

/// A request, with the parts that the guest handler uses.
struct Request {
    path_with_query: Option<String>,
    contents: StreamReader<u8>,
    trailers: FutureReader<Result<Option<Fields>, ErrorCode>>,
}

/// Request options, which the guest handler never creates.
struct RequestOptions;

/// A response, with the body and trailers that the guest gives to `response.new`.
struct Response {
    status_code: StatusCode,
    headers: Fields,
    contents: Option<StreamReader<u8>>,
    trailers: FutureReader<Result<Option<Fields>, ErrorCode>>,
}

/// The imports of the `service` world. Only the functions that the guest handler calls work.
struct Host;

impl cli::Types<Negative> for Host {}

impl Stdout<Negative, cli::types::ErrorCode> for Host {
    fn write_via_stream(
        &mut self,
        _: StreamReader<u8>,
    ) -> FutureReader<Result<(), cli::types::ErrorCode>> {
        unimplemented!()
    }
}

impl Stderr<Negative, cli::types::ErrorCode> for Host {
    fn write_via_stream(
        &mut self,
        _: StreamReader<u8>,
    ) -> FutureReader<Result<(), cli::types::ErrorCode>> {
        unimplemented!()
    }
}

impl Stdin<Negative, cli::types::ErrorCode> for Host {
    fn read_via_stream(
        &mut self,
    ) -> (
        StreamReader<u8>,
        FutureReader<Result<(), cli::types::ErrorCode>>,
    ) {
        unimplemented!()
    }
}

impl clocks::Types<Negative> for Host {}

impl MonotonicClock<Negative, Duration> for Host {
    fn now(&mut self) -> Mark {
        unimplemented!()
    }

    fn get_resolution(&mut self) -> Duration {
        unimplemented!()
    }

    async fn wait_until(_: SyncHandle<Self>, _: Mark) {
        unimplemented!()
    }

    async fn wait_for(_: SyncHandle<Self>, _: Duration) {
        unimplemented!()
    }
}

impl SystemClock<Negative, Duration> for Host {
    fn now(&mut self) -> Instant {
        unimplemented!()
    }

    fn get_resolution(&mut self) -> Duration {
        unimplemented!()
    }
}

impl http::types::Fields<Negative> for Host {
    type T = Fields;

    fn new(&mut self) -> Fields {
        Fields(Vec::new())
    }

    fn from_list(&mut self, entries: Vec<(FieldName, FieldValue)>) -> Result<Fields, HeaderError> {
        Ok(Fields(entries))
    }

    fn get(&mut self, _: BorrowedResourceGuard<'_, Fields>, _: FieldName) -> Vec<FieldValue> {
        unimplemented!()
    }

    fn has(&mut self, _: BorrowedResourceGuard<'_, Fields>, _: FieldName) -> bool {
        unimplemented!()
    }

    fn set(
        &mut self,
        _: BorrowedResourceGuard<'_, Fields>,
        _: FieldName,
        _: Vec<FieldValue>,
    ) -> Result<(), HeaderError> {
        unimplemented!()
    }

    fn delete(
        &mut self,
        _: BorrowedResourceGuard<'_, Fields>,
        _: FieldName,
    ) -> Result<(), HeaderError> {
        unimplemented!()
    }

    fn get_and_delete(
        &mut self,
        _: BorrowedResourceGuard<'_, Fields>,
        _: FieldName,
    ) -> Result<Vec<FieldValue>, HeaderError> {
        unimplemented!()
    }

    fn append(
        &mut self,
        _: BorrowedResourceGuard<'_, Fields>,
        _: FieldName,
        _: FieldValue,
    ) -> Result<(), HeaderError> {
        unimplemented!()
    }

    fn copy_all(&mut self, _: BorrowedResourceGuard<'_, Fields>) -> Vec<(FieldName, FieldValue)> {
        unimplemented!()
    }

    fn clone(&mut self, _: BorrowedResourceGuard<'_, Fields>) -> Fields {
        unimplemented!()
    }
}

impl http::types::Request<Negative, Fields, RequestOptions> for Host {
    type T = Request;

    fn new(
        &mut self,
        _: Fields,
        _: Option<StreamReader<u8>>,
        _: FutureReader<Result<Option<Fields>, ErrorCode>>,
        _: Option<RequestOptions>,
    ) -> (Request, FutureReader<Result<(), ErrorCode>>) {
        unimplemented!()
    }

    fn get_method(&mut self, _: BorrowedResourceGuard<'_, Request>) -> Method {
        unimplemented!()
    }

    fn set_method(&mut self, _: BorrowedResourceGuard<'_, Request>, _: Method) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_path_with_query(&mut self, self_: BorrowedResourceGuard<'_, Request>) -> Option<String> {
        self_.path_with_query.clone()
    }

    fn set_path_with_query(
        &mut self,
        _: BorrowedResourceGuard<'_, Request>,
        _: Option<String>,
    ) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_scheme(&mut self, _: BorrowedResourceGuard<'_, Request>) -> Option<Scheme> {
        unimplemented!()
    }

    fn set_scheme(
        &mut self,
        _: BorrowedResourceGuard<'_, Request>,
        _: Option<Scheme>,
    ) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_authority(&mut self, _: BorrowedResourceGuard<'_, Request>) -> Option<String> {
        unimplemented!()
    }

    fn set_authority(
        &mut self,
        _: BorrowedResourceGuard<'_, Request>,
        _: Option<String>,
    ) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_options(&mut self, _: BorrowedResourceGuard<'_, Request>) -> Option<RequestOptions> {
        unimplemented!()
    }

    fn get_headers(&mut self, _: BorrowedResourceGuard<'_, Request>) -> Fields {
        unimplemented!()
    }

    fn consume_body(
        &mut self,
        request: Request,
        _: FutureReader<Result<(), ErrorCode>>,
    ) -> (
        StreamReader<u8>,
        FutureReader<Result<Option<Fields>, ErrorCode>>,
    ) {
        (request.contents, request.trailers)
    }
}

impl http::types::RequestOptions<Negative, Duration> for Host {
    type T = RequestOptions;

    fn new(&mut self) -> RequestOptions {
        unimplemented!()
    }

    fn get_connect_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, RequestOptions>,
    ) -> Option<Duration> {
        unimplemented!()
    }

    fn set_connect_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, RequestOptions>,
        _: Option<Duration>,
    ) -> Result<(), RequestOptionsError> {
        unimplemented!()
    }

    fn get_first_byte_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, RequestOptions>,
    ) -> Option<Duration> {
        unimplemented!()
    }

    fn set_first_byte_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, RequestOptions>,
        _: Option<Duration>,
    ) -> Result<(), RequestOptionsError> {
        unimplemented!()
    }

    fn get_between_bytes_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, RequestOptions>,
    ) -> Option<Duration> {
        unimplemented!()
    }

    fn set_between_bytes_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, RequestOptions>,
        _: Option<Duration>,
    ) -> Result<(), RequestOptionsError> {
        unimplemented!()
    }

    fn clone(&mut self, _: BorrowedResourceGuard<'_, RequestOptions>) -> RequestOptions {
        unimplemented!()
    }
}

impl http::types::Response<Negative, Fields> for Host {
    type T = Response;

    fn new(
        &mut self,
        headers: Fields,
        contents: Option<StreamReader<u8>>,
        trailers: FutureReader<Result<Option<Fields>, ErrorCode>>,
    ) -> (Response, FutureReader<Result<(), ErrorCode>>) {
        let response = Response {
            status_code: 200,
            headers,
            contents,
            trailers,
        };

        // The test reads the body itself, so there is no transmission to fail.
        let (transmitted, writer) = future::new();
        writer.write(Ok(())).unwrap();

        (response, transmitted)
    }

    fn get_status_code(&mut self, _: BorrowedResourceGuard<'_, Response>) -> StatusCode {
        unimplemented!()
    }

    fn set_status_code(
        &mut self,
        _: BorrowedResourceGuard<'_, Response>,
        _: StatusCode,
    ) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_headers(&mut self, _: BorrowedResourceGuard<'_, Response>) -> Fields {
        unimplemented!()
    }

    fn consume_body(
        &mut self,
        _: Response,
        _: FutureReader<Result<(), ErrorCode>>,
    ) -> (
        StreamReader<u8>,
        FutureReader<Result<Option<Fields>, ErrorCode>>,
    ) {
        unimplemented!()
    }
}

impl http::Types<Negative, Duration> for Host {}

impl Client<Negative, ErrorCode, Request, Response> for Host {
    async fn send(_: SyncHandle<Self>, _: Request) -> Result<Response, ErrorCode> {
        unimplemented!()
    }
}

impl Random<Negative> for Host {
    fn get_random_bytes(&mut self, _: u64) -> Vec<u8> {
        unimplemented!()
    }

    fn get_random_u64(&mut self) -> u64 {
        unimplemented!()
    }
}

impl Insecure<Negative> for Host {
    fn get_insecure_random_bytes(&mut self, _: u64) -> Vec<u8> {
        unimplemented!()
    }

    fn get_insecure_random_u64(&mut self) -> u64 {
        unimplemented!()
    }
}

impl InsecureSeed<Negative> for Host {
    fn get_insecure_seed(&mut self) -> (u64, u64) {
        unimplemented!()
    }
}

#[allow(refining_impl_trait)]
impl ServiceImports<Negative> for Host {
    type WasiCliTypesV033 = Self;
    fn wasi_cli_types_v0_3_3(&mut self) -> &mut Self {
        self
    }

    type Stdout = Self;
    fn stdout(&mut self) -> &mut Self {
        self
    }

    type Stderr = Self;
    fn stderr(&mut self) -> &mut Self {
        self
    }

    type Stdin = Self;
    fn stdin(&mut self) -> &mut Self {
        self
    }

    type WasiClocksTypesV033 = Self;
    fn wasi_clocks_types_v0_3_3(&mut self) -> &mut Self {
        self
    }

    type WasiHttpTypesV033 = Self;
    fn wasi_http_types_v0_3_3(&mut self) -> &mut Self {
        self
    }

    type Client = Self;
    fn client(&mut self) -> &mut Self {
        self
    }

    type MonotonicClock = Self;
    fn monotonic_clock(&mut self) -> &mut Self {
        self
    }

    type SystemClock = Self;
    fn system_clock(&mut self) -> &mut Self {
        self
    }

    type Random = Self;
    fn random(&mut self) -> &mut Self {
        self
    }

    type Insecure = Self;
    fn insecure(&mut self) -> &mut Self {
        self
    }

    type InsecureSeed = Self;
    fn insecure_seed(&mut self) -> &mut Self {
        self
    }
}

/// A WIT guest sandbox with the bindings of the `service` world.
#[allow(deprecated)]
fn service_sandbox() -> bindings::ServiceSandbox<Host, Sandbox> {
    let guest = GuestBinary::FilePath(wit_guest_as_pathbuf());
    let mut cfg = SandboxConfiguration::default();
    cfg.set_scratch_size(0xc8000);
    let uninit = UninitializedSandbox::new(guest, Some(cfg)).unwrap();

    Service::instantiate(uninit, Host).unwrap()
}

/// The host reads the body and then the trailers, which the guest provides after `handle` returns.
#[test]
fn handler_answers_a_request() {
    let mut sb = service_sandbox();

    // An empty body, ended by dropping its writer, and no trailers.
    let (contents, _) = stream::new();
    let (trailers, writer) = future::new();
    writer.write(Ok(None)).unwrap();

    let request = Request {
        path_with_query: Some("/smoke".to_string()),
        contents,
        trailers,
    };

    let (status_code, headers, body, trailers) = sb
        .block_on(|sh| async {
            let response = Handler::handle(sh, request).await?.unwrap();
            let mut contents = response.contents.unwrap();
            let mut body = Vec::new();

            while let Some(chunk) = contents.read_chunk().await? {
                body.extend_from_slice(&chunk);
            }

            let trailers = response.trailers.await?;
            anyhow::Ok((response.status_code, response.headers, body, trailers))
        })
        .unwrap();

    assert_eq!(status_code, 200);
    assert_eq!(
        headers,
        Fields(vec![("content-type".to_string(), b"text/plain".to_vec())])
    );
    assert_eq!(body, b"hello /smoke");
    assert_matches!(trailers, Ok(None));
}

/// The body and trailers cross to the guest and back. The host writes the trailers after `handle`
/// returns.
#[test]
fn handler_echoes_a_request() {
    let mut sb = service_sandbox();
    let (contents, mut contents_writer) = stream::new();
    let (trailers, trailers_writer) = future::new();
    let request = Request {
        path_with_query: Some("/echo".to_string()),
        contents,
        trailers,
    };
    let trailer = ("x-trailer".to_string(), b"done".to_vec());

    let (headers, body, trailers) = sb
        .block_on(|sh| async {
            contents_writer.write_all(b"ping").await?;
            contents_writer.close();

            let response = Handler::handle(sh, request).await?.unwrap();
            trailers_writer.write(Ok(Some(Fields(vec![trailer.clone()]))))?;

            let mut contents = response.contents.unwrap();
            let mut body = Vec::new();

            while let Some(chunk) = contents.read_chunk().await? {
                body.extend_from_slice(&chunk);
            }

            let trailers = response.trailers.await?;
            anyhow::Ok((response.headers, body, trailers))
        })
        .unwrap();

    assert_eq!(headers, Fields(Vec::new()));
    assert_eq!(body, b"ping");
    assert_matches!(trailers, Ok(Some(Fields(fields))) if fields == [trailer]);
}
