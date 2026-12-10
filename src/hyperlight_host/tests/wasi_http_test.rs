// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! The wasi:http `service` world, with a guest handler that echoes requests to `/echo` and greets
//! other paths.

#![cfg(feature = "streams")]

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
    ErrorCode, FieldName, FieldValue, Fields, HeaderError, Method, Request, RequestOptions,
    RequestOptionsError, Response, Scheme, StatusCode,
};
use crate::bindings::wasi::http::{self, Client, Handler, Service, ServiceImports};
use crate::bindings::wasi::random::{Insecure, InsecureSeed, Random};

/// Header fields.
#[derive(Debug, PartialEq)]
struct WasiFields(Vec<(FieldName, FieldValue)>);

/// A request, with the parts that the guest handler uses.
struct WasiRequest {
    path_with_query: Option<String>,
    contents: StreamReader<u8>,
    trailers: FutureReader<Result<Option<WasiFields>, ErrorCode>>,
}

/// Request options, which the guest handler never creates.
struct WasiRequestOptions;

/// A response, with the body and trailers that the guest gives to `response.new`.
struct WasiResponse {
    status_code: StatusCode,
    headers: WasiFields,
    contents: Option<StreamReader<u8>>,
    trailers: FutureReader<Result<Option<WasiFields>, ErrorCode>>,
}

/// The imports of the `service` world. Only the functions that the guest handler calls work.
struct WasiHost;

impl cli::Types<Negative> for WasiHost {}

impl Stdout<Negative, cli::types::ErrorCode> for WasiHost {
    fn write_via_stream(
        &mut self,
        _: StreamReader<u8>,
    ) -> FutureReader<Result<(), cli::types::ErrorCode>> {
        unimplemented!()
    }
}

impl Stderr<Negative, cli::types::ErrorCode> for WasiHost {
    fn write_via_stream(
        &mut self,
        _: StreamReader<u8>,
    ) -> FutureReader<Result<(), cli::types::ErrorCode>> {
        unimplemented!()
    }
}

impl Stdin<Negative, cli::types::ErrorCode> for WasiHost {
    fn read_via_stream(
        &mut self,
    ) -> (
        StreamReader<u8>,
        FutureReader<Result<(), cli::types::ErrorCode>>,
    ) {
        unimplemented!()
    }
}

impl clocks::Types<Negative> for WasiHost {}

impl MonotonicClock<Negative, Duration> for WasiHost {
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

impl SystemClock<Negative, Duration> for WasiHost {
    fn now(&mut self) -> Instant {
        unimplemented!()
    }

    fn get_resolution(&mut self) -> Duration {
        unimplemented!()
    }
}

impl Fields<Negative> for WasiHost {
    type T = WasiFields;

    fn new(&mut self) -> WasiFields {
        WasiFields(Vec::new())
    }

    fn from_list(
        &mut self,
        entries: Vec<(FieldName, FieldValue)>,
    ) -> Result<WasiFields, HeaderError> {
        Ok(WasiFields(entries))
    }

    fn get(&mut self, _: BorrowedResourceGuard<'_, WasiFields>, _: FieldName) -> Vec<FieldValue> {
        unimplemented!()
    }

    fn has(&mut self, _: BorrowedResourceGuard<'_, WasiFields>, _: FieldName) -> bool {
        unimplemented!()
    }

    fn set(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiFields>,
        _: FieldName,
        _: Vec<FieldValue>,
    ) -> Result<(), HeaderError> {
        unimplemented!()
    }

    fn delete(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiFields>,
        _: FieldName,
    ) -> Result<(), HeaderError> {
        unimplemented!()
    }

    fn get_and_delete(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiFields>,
        _: FieldName,
    ) -> Result<Vec<FieldValue>, HeaderError> {
        unimplemented!()
    }

    fn append(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiFields>,
        _: FieldName,
        _: FieldValue,
    ) -> Result<(), HeaderError> {
        unimplemented!()
    }

    fn copy_all(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiFields>,
    ) -> Vec<(FieldName, FieldValue)> {
        unimplemented!()
    }

    fn clone(&mut self, _: BorrowedResourceGuard<'_, WasiFields>) -> WasiFields {
        unimplemented!()
    }
}

impl Request<Negative, WasiFields, WasiRequestOptions> for WasiHost {
    type T = WasiRequest;

    fn new(
        &mut self,
        _: WasiFields,
        _: Option<StreamReader<u8>>,
        _: FutureReader<Result<Option<WasiFields>, ErrorCode>>,
        _: Option<WasiRequestOptions>,
    ) -> (WasiRequest, FutureReader<Result<(), ErrorCode>>) {
        unimplemented!()
    }

    fn get_method(&mut self, _: BorrowedResourceGuard<'_, WasiRequest>) -> Method {
        unimplemented!()
    }

    fn set_method(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequest>,
        _: Method,
    ) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_path_with_query(
        &mut self,
        self_: BorrowedResourceGuard<'_, WasiRequest>,
    ) -> Option<String> {
        self_.path_with_query.clone()
    }

    fn set_path_with_query(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequest>,
        _: Option<String>,
    ) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_scheme(&mut self, _: BorrowedResourceGuard<'_, WasiRequest>) -> Option<Scheme> {
        unimplemented!()
    }

    fn set_scheme(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequest>,
        _: Option<Scheme>,
    ) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_authority(&mut self, _: BorrowedResourceGuard<'_, WasiRequest>) -> Option<String> {
        unimplemented!()
    }

    fn set_authority(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequest>,
        _: Option<String>,
    ) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_options(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequest>,
    ) -> Option<WasiRequestOptions> {
        unimplemented!()
    }

    fn get_headers(&mut self, _: BorrowedResourceGuard<'_, WasiRequest>) -> WasiFields {
        unimplemented!()
    }

    fn consume_body(
        &mut self,
        request: WasiRequest,
        _: FutureReader<Result<(), ErrorCode>>,
    ) -> (
        StreamReader<u8>,
        FutureReader<Result<Option<WasiFields>, ErrorCode>>,
    ) {
        (request.contents, request.trailers)
    }
}

impl RequestOptions<Negative, Duration> for WasiHost {
    type T = WasiRequestOptions;

    fn new(&mut self) -> WasiRequestOptions {
        unimplemented!()
    }

    fn get_connect_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequestOptions>,
    ) -> Option<Duration> {
        unimplemented!()
    }

    fn set_connect_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequestOptions>,
        _: Option<Duration>,
    ) -> Result<(), RequestOptionsError> {
        unimplemented!()
    }

    fn get_first_byte_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequestOptions>,
    ) -> Option<Duration> {
        unimplemented!()
    }

    fn set_first_byte_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequestOptions>,
        _: Option<Duration>,
    ) -> Result<(), RequestOptionsError> {
        unimplemented!()
    }

    fn get_between_bytes_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequestOptions>,
    ) -> Option<Duration> {
        unimplemented!()
    }

    fn set_between_bytes_timeout(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiRequestOptions>,
        _: Option<Duration>,
    ) -> Result<(), RequestOptionsError> {
        unimplemented!()
    }

    fn clone(&mut self, _: BorrowedResourceGuard<'_, WasiRequestOptions>) -> WasiRequestOptions {
        unimplemented!()
    }
}

impl Response<Negative, WasiFields> for WasiHost {
    type T = WasiResponse;

    fn new(
        &mut self,
        headers: WasiFields,
        contents: Option<StreamReader<u8>>,
        trailers: FutureReader<Result<Option<WasiFields>, ErrorCode>>,
    ) -> (WasiResponse, FutureReader<Result<(), ErrorCode>>) {
        let response = WasiResponse {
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

    fn get_status_code(&mut self, _: BorrowedResourceGuard<'_, WasiResponse>) -> StatusCode {
        unimplemented!()
    }

    fn set_status_code(
        &mut self,
        _: BorrowedResourceGuard<'_, WasiResponse>,
        _: StatusCode,
    ) -> Result<(), ()> {
        unimplemented!()
    }

    fn get_headers(&mut self, _: BorrowedResourceGuard<'_, WasiResponse>) -> WasiFields {
        unimplemented!()
    }

    fn consume_body(
        &mut self,
        _: WasiResponse,
        _: FutureReader<Result<(), ErrorCode>>,
    ) -> (
        StreamReader<u8>,
        FutureReader<Result<Option<WasiFields>, ErrorCode>>,
    ) {
        unimplemented!()
    }
}

impl http::Types<Negative, Duration> for WasiHost {}

impl Client<Negative, ErrorCode, WasiRequest, WasiResponse> for WasiHost {
    async fn send(_: SyncHandle<Self>, _: WasiRequest) -> Result<WasiResponse, ErrorCode> {
        unimplemented!()
    }
}

impl Random<Negative> for WasiHost {
    fn get_random_bytes(&mut self, _: u64) -> Vec<u8> {
        unimplemented!()
    }

    fn get_random_u64(&mut self) -> u64 {
        unimplemented!()
    }
}

impl Insecure<Negative> for WasiHost {
    fn get_insecure_random_bytes(&mut self, _: u64) -> Vec<u8> {
        unimplemented!()
    }

    fn get_insecure_random_u64(&mut self) -> u64 {
        unimplemented!()
    }
}

impl InsecureSeed<Negative> for WasiHost {
    fn get_insecure_seed(&mut self) -> (u64, u64) {
        unimplemented!()
    }
}

#[allow(refining_impl_trait)]
impl ServiceImports<Negative> for WasiHost {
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
fn service_sandbox() -> bindings::ServiceSandbox<WasiHost, Sandbox> {
    let guest = GuestBinary::FilePath(wit_guest_as_pathbuf());
    let mut cfg = SandboxConfiguration::default();
    cfg.set_scratch_size(0xc8000);
    let uninit = UninitializedSandbox::new(guest, Some(cfg)).unwrap();

    Service::instantiate(uninit, WasiHost).unwrap()
}

/// The host reads the body and then the trailers, which the guest provides after `handle` returns.
#[test]
fn handler_answers_a_request() {
    let mut sb = service_sandbox();

    // An empty body, ended by dropping its writer, and no trailers.
    let (contents, _) = stream::new();
    let (trailers, writer) = future::new();
    writer.write(Ok(None)).unwrap();

    let request = WasiRequest {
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
        WasiFields(vec![("content-type".to_string(), b"text/plain".to_vec())])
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
    let request = WasiRequest {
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
            trailers_writer.write(Ok(Some(WasiFields(vec![trailer.clone()]))))?;

            let mut contents = response.contents.unwrap();
            let mut body = Vec::new();

            while let Some(chunk) = contents.read_chunk().await? {
                body.extend_from_slice(&chunk);
            }

            let trailers = response.trailers.await?;
            anyhow::Ok((response.headers, body, trailers))
        })
        .unwrap();

    assert_eq!(headers, WasiFields(Vec::new()));
    assert_eq!(body, b"ping");
    assert_matches!(trailers, Ok(Some(WasiFields(fields))) if fields == [trailer]);
}
