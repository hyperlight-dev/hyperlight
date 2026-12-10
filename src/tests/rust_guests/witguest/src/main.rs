// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

#![no_std]
#![no_main]

extern crate alloc;
extern crate hyperlight_common;
extern crate hyperlight_guest;

use alloc::string::String;

use spin::Mutex;

mod bindings;
mod streams;
mod wasi_http;
use bindings::*;
use hyperlight_common::component::{Negative, Positive};

struct Guest {
    host_resource: Option<<Host as Testresource<Negative>>::T>,
}

impl test::wit::Roundtrip<Positive> for Guest {
    fn roundtrip_bool(&mut self, x: bool) -> bool {
        (Host {}).roundtrip_bool(x)
    }
    fn roundtrip_s8(&mut self, x: i8) -> i8 {
        (Host {}).roundtrip_s8(x)
    }
    fn roundtrip_s16(&mut self, x: i16) -> i16 {
        (Host {}).roundtrip_s16(x)
    }
    fn roundtrip_s32(&mut self, x: i32) -> i32 {
        (Host {}).roundtrip_s32(x)
    }
    fn roundtrip_s64(&mut self, x: i64) -> i64 {
        (Host {}).roundtrip_s64(x)
    }
    fn roundtrip_u8(&mut self, x: u8) -> u8 {
        (Host {}).roundtrip_u8(x)
    }
    fn roundtrip_u16(&mut self, x: u16) -> u16 {
        (Host {}).roundtrip_u16(x)
    }
    fn roundtrip_u32(&mut self, x: u32) -> u32 {
        (Host {}).roundtrip_u32(x)
    }
    fn roundtrip_u64(&mut self, x: u64) -> u64 {
        (Host {}).roundtrip_u64(x)
    }
    fn roundtrip_f32(&mut self, x: f32) -> f32 {
        (Host {}).roundtrip_f32(x)
    }
    fn roundtrip_f64(&mut self, x: f64) -> f64 {
        (Host {}).roundtrip_f64(x)
    }
    fn roundtrip_char(&mut self, x: char) -> char {
        (Host {}).roundtrip_char(x)
    }
    fn roundtrip_string(&mut self, x: alloc::string::String) -> alloc::string::String {
        (Host {}).roundtrip_string(x)
    }
    fn roundtrip_list(&mut self, x: alloc::vec::Vec<u8>) -> alloc::vec::Vec<u8> {
        (Host {}).roundtrip_list(x)
    }
    fn roundtrip_tuple(&mut self, x: (alloc::string::String, u8)) -> (alloc::string::String, u8) {
        (Host {}).roundtrip_tuple(x)
    }
    fn roundtrip_option(
        &mut self,
        x: ::core::option::Option<alloc::string::String>,
    ) -> ::core::option::Option<alloc::string::String> {
        (Host {}).roundtrip_option(x)
    }
    fn roundtrip_result(
        &mut self,
        x: ::core::result::Result<char, alloc::string::String>,
    ) -> ::core::result::Result<char, alloc::string::String> {
        (Host {}).roundtrip_result(x)
    }
    fn roundtrip_record(
        &mut self,
        x: test::wit::roundtrip::Testrecord,
    ) -> test::wit::roundtrip::Testrecord {
        (Host {}).roundtrip_record(x)
    }
    fn roundtrip_flags_small(
        &mut self,
        x: test::wit::roundtrip::Smallflags,
    ) -> test::wit::roundtrip::Smallflags {
        (Host {}).roundtrip_flags_small(x)
    }
    fn roundtrip_flags_large(
        &mut self,
        x: test::wit::roundtrip::Largeflags,
    ) -> test::wit::roundtrip::Largeflags {
        (Host {}).roundtrip_flags_large(x)
    }
    fn roundtrip_variant(
        &mut self,
        x: test::wit::roundtrip::Testvariant,
    ) -> test::wit::roundtrip::Testvariant {
        (Host {}).roundtrip_variant(x)
    }
    fn roundtrip_enum(
        &mut self,
        x: test::wit::roundtrip::Testenum,
    ) -> test::wit::roundtrip::Testenum {
        (Host {}).roundtrip_enum(x)
    }
    fn roundtrip_fix_list(&mut self, x: [u8; 4]) -> [u8; 4] {
        (Host {}).roundtrip_fix_list(x)
    }
    fn roundtrip_fix_list_u32(&mut self, x: [u32; 4]) -> [u32; 4] {
        (Host {}).roundtrip_fix_list_u32(x)
    }
    fn roundtrip_fix_list_u64(&mut self, x: [u64; 4]) -> [u64; 4] {
        (Host {}).roundtrip_fix_list_u64(x)
    }
    fn roundtrip_fix_list_i8(&mut self, x: [i8; 4]) -> [i8; 4] {
        (Host {}).roundtrip_fix_list_i8(x)
    }
    fn roundtrip_fix_list_i16(&mut self, x: [i16; 4]) -> [i16; 4] {
        (Host {}).roundtrip_fix_list_i16(x)
    }
    fn roundtrip_fix_list_i32(&mut self, x: [i32; 4]) -> [i32; 4] {
        (Host {}).roundtrip_fix_list_i32(x)
    }
    fn roundtrip_fix_list_i64(&mut self, x: [i64; 4]) -> [i64; 4] {
        (Host {}).roundtrip_fix_list_i64(x)
    }
    fn roundtrip_fix_list_f32(&mut self, x: [f32; 4]) -> [f32; 4] {
        (Host {}).roundtrip_fix_list_f32(x)
    }
    fn roundtrip_fix_list_f64(&mut self, x: [f64; 4]) -> [f64; 4] {
        (Host {}).roundtrip_fix_list_f64(x)
    }
    fn roundtrip_fix_list_u8_size8(&mut self, x: [u8; 8]) -> [u8; 8] {
        (Host {}).roundtrip_fix_list_u8_size8(x)
    }
    fn roundtrip_fix_list_u64_size2(&mut self, x: [u64; 2]) -> [u64; 2] {
        (Host {}).roundtrip_fix_list_u64_size2(x)
    }
    fn roundtrip_fix_list_string(&mut self, x: [String; 4]) -> [String; 4] {
        (Host {}).roundtrip_fix_list_string(x)
    }
    fn roundtrip_fix_array_of_lists(&mut self, x: [Vec<u8>; 3]) -> [Vec<u8>; 3] {
        x
    }
    fn roundtrip_fix_array_of_string_lists(&mut self, x: [Vec<String>; 2]) -> [Vec<String>; 2] {
        x
    }
    fn roundtrip_no_result(&mut self, x: u32) {
        (Host {}).roundtrip_no_result(x)
    }
    fn roundtrip_flags_medium(
        &mut self,
        x: test::wit::roundtrip::Mediumflags,
    ) -> test::wit::roundtrip::Mediumflags {
        (Host {}).roundtrip_flags_medium(x)
    }
    fn roundtrip_nested_option(&mut self, x: Option<Option<String>>) -> Option<Option<String>> {
        (Host {}).roundtrip_nested_option(x)
    }
    fn roundtrip_nested_list(&mut self, x: Vec<Vec<String>>) -> Vec<Vec<String>> {
        (Host {}).roundtrip_nested_list(x)
    }
    fn roundtrip_record_list(
        &mut self,
        x: Vec<test::wit::roundtrip::Testrecord>,
    ) -> Vec<test::wit::roundtrip::Testrecord> {
        (Host {}).roundtrip_record_list(x)
    }
    fn roundtrip_result_unit(
        &mut self,
        x: ::core::result::Result<(), String>,
    ) -> ::core::result::Result<(), String> {
        (Host {}).roundtrip_result_unit(x)
    }
    fn roundtrip_result_empty(
        &mut self,
        x: ::core::result::Result<(), ()>,
    ) -> ::core::result::Result<(), ()> {
        (Host {}).roundtrip_result_empty(x)
    }
    fn roundtrip_two_args(&mut self, first: u32, second: String) -> (u32, String) {
        (Host {}).roundtrip_two_args(first, second)
    }
    fn roundtrip_no_args(&mut self) -> u32 {
        (Host {}).roundtrip_no_args()
    }
    fn roundtrip_composite(
        &mut self,
        x: test::wit::roundtrip::Testcomposite,
    ) -> test::wit::roundtrip::Testcomposite {
        (Host {}).roundtrip_composite(x)
    }
}

use alloc::string::ToString;

use test::wit::host_resource::Testresource;
impl test::wit::TestHostResource<Positive, <Host as Testresource<Negative>>::T> for Guest {
    fn test_uses_locally(&mut self) -> bool {
        let mut host = Host {};
        let r = <Host as Testresource<Negative>>::new(&mut host, "str".to_string(), 'z');
        <Host as Testresource<Negative>>::append_char(&mut host, &r, 'a');
        <Host as Testresource<Negative>>::append_char(&mut host, &r, 'b');
        let r = <Host as test::wit::HostResource<Negative>>::roundtrip_own(&mut host, r);
        let r = <Host as test::wit::HostResource<Negative>>::roundtrip_own(&mut host, r);
        <Host as Testresource<Negative>>::append_char(&mut host, &r, 'c');
        <Host as test::wit::HostResource<Negative>>::return_own(&mut host, r);
        true
    }
    fn test_makes(&mut self) -> <Host as Testresource<Negative>>::T {
        let mut host = Host {};
        <Host as Testresource<Negative>>::new(&mut host, "str".to_string(), 'z')
    }
    fn test_accepts_borrow(&mut self, r: &<Host as Testresource<Negative>>::T) {
        let mut host = Host {};
        <Host as Testresource<Negative>>::append_char(&mut host, r, 'a');
    }
    fn test_accepts_own(&mut self, r: <Host as Testresource<Negative>>::T) {
        let mut host = Host {};
        // TODO: add test about the old contents of this being
        // dropped, when #810 is fixed.
        <Host as Testresource<Negative>>::append_char(&mut host, &r, 'b');
        self.host_resource = Some(r);
    }
    fn test_returns(&mut self) -> <Host as Testresource<Negative>>::T {
        let mut host = Host {};
        let r = self.host_resource.take().unwrap();
        <Host as Testresource<Negative>>::append_char(&mut host, &r, 'c');
        r
    }
}

impl test::wit::Failable<Positive> for Guest {
    fn will_trap(&mut self) -> String {
        panic!("deliberate guest crash")
    }
}

#[allow(refining_impl_trait)]
impl test::wit::TestExports<Positive, Host> for Guest {
    type Roundtrip = Self;
    fn roundtrip(&mut self) -> &mut Self {
        self
    }
    type TestHostResource = Self;
    fn test_host_resource(&mut self) -> &mut Self {
        self
    }
    type Failable = Self;
    fn failable(&mut self) -> &mut Self {
        self
    }
    type Extra = Self;
    fn extra(&mut self) -> &mut Self {
        self
    }
    fn run(&mut self, input: String) -> ::core::result::Result<String, String> {
        if input.is_empty() {
            return Err("empty input".to_string());
        }
        Ok(alloc::format!(
            "{input} {}",
            <Host as test::wit::TestImports<Negative>>::now(&mut Host {})
        ))
    }
}

impl Extra<Positive> for Guest {
    fn ping(&mut self, x: u8) -> u8 {
        x
    }
}

static GUEST_STATE: Mutex<Guest> = Mutex::new(Guest {
    host_resource: None,
});

impl bindings::Guest for Guest {
    fn with_guest_state<R, F: FnOnce(&mut Self) -> R>(f: F) -> R {
        let mut g = GUEST_STATE.lock();
        f(&mut g)
    }
}

#[no_mangle]
pub extern "C" fn hyperlight_main() {
    bindings::hyperlight_guest_init::<Guest>();
    streams::bindings::hyperlight_guest_init::<streams::Guest>();
    wasi_http::bindings::hyperlight_guest_init::<wasi_http::Guest>();
}

use ::alloc::vec::Vec;
use ::hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use ::hyperlight_common::flatbuffer_wrappers::function_types::Values;
use ::hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use ::hyperlight_guest::error::{HyperlightGuestError, Result};
#[no_mangle]
pub fn guest_dispatch_function(function_call: FunctionCall) -> Result<Values> {
    Err(HyperlightGuestError::new(
        ErrorCode::GuestFunctionNotFound,
        function_call.function_name.clone(),
    ))
}

// Tests that bindgen at least compiles for some interesting cases
// that may not yet be expressible in the WIT syntax
mod deeply_nested {
    hyperlight_component_macro::guest_bindgen!({
        inline: r#"
            (component
              (type (export "world") (component
                (export "test:deeply-nested/world" (component
                  (import "test:deeply-nested/int1" (instance $I1
                    (export "test:deeply-nested/int2" (instance
                      (export "r" (type $R (sub resource)))
                      (export "f" (func (param "r" (own $R))))))))
                  (alias export $I1 "test:deeply-nested/int2" (instance $I2))
                  (alias export $I2 "r" (type $R))
                  (import "test:deeply-nested/int3" (instance
                    (export "test:deeply-nested/int4" (instance
                      (export "r4" (type $R4 (eq $R)))
                      (export "g" (func (param "r4" (own $R4))))))))
                  (export "h" (func (param "r" (own $R)))))))))
        "#,
    });
}

mod imports_exports_same_interface_with_host_resource {
    hyperlight_component_macro::guest_bindgen!({
        inline: r#"
          (component
            (type (export "world") (component
              (export "test:rie/world" (component
                (import "test:rie/definer" (instance $DI
                  (export "r" (type $R (sub resource)))
                  (export "f" (func (param "r" (own $R))))))
                (alias export $DI "r" (type $R))
                (import "test:rie/user" (instance
                  (export "r2" (type $R2 (eq $R)))
                  (export "g" (func (param "r" (borrow $R2))))))
                (export "test:rie/user" (instance
                  (export "r2" (type $R2 (eq $R)))
                  (export "g" (func (param "r" (borrow $R2)))))))))))
        "#,
    });
}

mod world_level_types {
    hyperlight_component_macro::guest_bindgen!({
        inline: r#"
            package test:world-types;

            world w {
                record r {
                    x: u32,
                }

                variant v {
                    a(r),
                    b,
                }

                enum e {
                    a,
                    b,
                }

                flags f {
                    a,
                    b,
                }

                type t = list<v>;

                import g: func(x: r, y: v, z: e, fl: f, xs: t) -> r;
                export h: func(x: r, y: v, z: e, fl: f, xs: t) -> r;
            }
        "#,
        world: "w",
    });
}

mod world_level_use {
    hyperlight_component_macro::guest_bindgen!({
        inline: r#"
            package test:world-use;

            interface types {
                record r {
                    x: u32,
                }
            }

            world w {
                use types.{r};

                import f: func(x: r) -> r;
                export g: func(x: r) -> r;
            }
        "#,
        world: "w",
    });
}

mod world_level_resources {
    hyperlight_component_macro::guest_bindgen!({
        inline: r#"
            package test:world-resources;

            world w {
                resource res {
                    constructor();
                    get: func() -> u32;
                }

                import make: func() -> res;
                export take: func(x: res) -> u32;
                export give: func() -> res;
            }
        "#,
        world: "w",
    });
}

mod imported_resources_using_other_types {
    hyperlight_component_macro::guest_bindgen!({
        inline: r#"
            package test:resource-args;

            interface clock {
                type duration = u64;
            }

            interface types {
                use clock.{duration};

                resource fields {
                    constructor();
                }

                resource request {
                    constructor(headers: fields);
                    headers: func() -> fields;
                    timeout: func() -> duration;
                }
            }

            world w {
                import types;
            }
        "#,
        world: "w",
    });
}

mod params_named_like_generated_locals {
    hyperlight_component_macro::guest_bindgen!({
        inline: r#"
            package test:param-names;

            interface names {
                u32-args: func(args: u32);
                u32-fc: func(fc: u32, x: u32);
                u32-state: func(state: u32);
                stream-hl-readers: func(hl-readers: stream<u8>);
                async-state: async func(state: u32);
                async-sh: async func(sh: u32);
            }

            world w {
                import names;
                export names;
            }
        "#,
        world: "w",
    });
}
