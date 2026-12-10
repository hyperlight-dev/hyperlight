// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! The `handler` export of the wasi:http `service` world.

use alloc::string::ToString;
use alloc::{format, vec};

use hyperlight_common::access::SyncHandle;
use hyperlight_common::component::{Negative, Positive};
use hyperlight_guest::{future, stream};

pub(crate) mod bindings {
    hyperlight_component_macro::guest_bindgen!({ wit: "wasi-http.wit", world: "service" });
}

use bindings::Host;
use bindings::wasi::clocks::types::Duration;
use bindings::wasi::http::types::{ErrorCode, Fields, Request, RequestOptions, Response};
use bindings::wasi::http::{Handler, ServiceExports};

/// The guest's handle to host header fields.
type HostFields = <Host as Fields<Negative>>::T;

/// The guest's handle to host request options.
type HostRequestOptions = <Host as RequestOptions<Negative, Duration>>::T;

/// The guest's handle to a host request.
type HostRequest = <Host as Request<Negative, HostFields, HostRequestOptions>>::T;

/// The guest's handle to a host response.
type HostResponse = <Host as Response<Negative, HostFields>>::T;

/// The state of the `service` world guest, which has none.
pub(crate) struct Guest {}

impl Handler<Positive, ErrorCode, HostRequest, HostResponse> for Guest {
    /// Answer with a `text/plain` body that greets the request path.
    async fn handle(
        _slf: SyncHandle<Self>,
        request: HostRequest,
    ) -> Result<HostResponse, ErrorCode> {
        let path =
            <Host as Request<Negative, HostFields, HostRequestOptions>>::get_path_with_query(
                &mut Host {},
                &request,
            )
            .unwrap_or_default();

        let content_type = ("content-type".to_string(), b"text/plain".to_vec());
        let headers = <Host as Fields<Negative>>::from_list(&mut Host {}, vec![content_type])
            .map_err(|_| ErrorCode::InternalError(None))?;

        let body = format!("hello {path}").into_bytes();
        let contents = stream::produce(async move |writer| writer.write_chunk(body.into()).await);

        let (trailers, writer) = future::new();
        writer.write(Ok(None)).unwrap();

        let (response, _transmitted) = <Host as Response<Negative, HostFields>>::new(
            &mut Host {},
            headers,
            Some(contents),
            trailers,
        );

        Ok(response)
    }
}

#[allow(refining_impl_trait)]
impl ServiceExports<Positive, Host> for Guest {
    type Handler = Self;
    fn handler(&mut self) -> &mut Self {
        self
    }
}

impl bindings::Guest for Guest {
    fn with_guest_state<R, F: FnOnce(&mut Self) -> R>(f: F) -> R {
        f(&mut Guest {})
    }
}
