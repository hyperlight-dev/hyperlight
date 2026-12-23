// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use hyperlight_common::component::{Negative, Positive};
use hyperlight_common::resource::BorrowedResourceGuard;
#[allow(deprecated)]
use hyperlight_host::{GuestBinary, Sandbox, UninitializedSandbox};
use hyperlight_testing::{
    c_simple_guest_as_pathbuf, simple_guest_as_pathbuf, wit_guest_as_pathbuf,
};

extern crate alloc;
mod bindings {
    hyperlight_component_macro::host_bindgen!(wit: "../tests/rust_guests/witguest/guest.wit");
}

mod char_array_bindings {
    hyperlight_component_macro::host_bindgen!(
        inline: r#"
            package test:char-array;

            world test {
                import roundtrip: func(x: list<char, 2>) -> list<char, 2>;
                import roundtrip-arr: func(arr: list<char, 2>) -> list<char, 2>;
                import roundtrip-elem: func(elem: list<char, 2>) -> list<char, 2>;
                import roundtrip-empty: func(x: list<string, 0>) -> list<string, 0>;
                import resources;
            }

            interface resources {
                resource tracked {
                    constructor();
                }

                consume: func(x: list<tuple<own<tracked>, char>, 2>);
            }
        "#
    );
}

use bindings::test::wit::roundtrip::{Testcomposite, Testrecord, Testvariant};
use bindings::*;

#[derive(Default)]
struct CharArrayHost {
    drops: Arc<[AtomicUsize; 2]>,
    next_resource: usize,
}

struct CharArrayResource {
    drops: Arc<[AtomicUsize; 2]>,
    id: usize,
}

impl Drop for CharArrayResource {
    fn drop(&mut self) {
        self.drops[self.id].fetch_add(1, Relaxed);
    }
}

#[allow(refining_impl_trait)]
impl char_array_bindings::test::char_array::TestImports<Negative> for CharArrayHost {
    type Resources = Self;

    fn resources(&mut self) -> &mut Self {
        self
    }

    fn roundtrip(&mut self, x: [char; 2]) -> [char; 2] {
        x
    }

    fn roundtrip_arr(&mut self, arr: [char; 2]) -> [char; 2] {
        arr
    }

    fn roundtrip_elem(&mut self, elem: [char; 2]) -> [char; 2] {
        elem
    }

    fn roundtrip_empty(&mut self, x: [String; 0]) -> [String; 0] {
        x
    }
}

impl char_array_bindings::test::char_array::resources::Tracked<Negative> for CharArrayHost {
    type T = CharArrayResource;

    fn new(&mut self) -> Self::T {
        let id = self.next_resource;
        self.next_resource += 1;
        CharArrayResource {
            drops: self.drops.clone(),
            id,
        }
    }
}

impl char_array_bindings::test::char_array::Resources<Negative> for CharArrayHost {
    fn consume(&mut self, _x: [(CharArrayResource, char); 2]) {}
}

impl PartialEq for Testrecord {
    fn eq(&self, other: &Self) -> bool {
        self.contents == other.contents && self.length == other.length
    }
}

impl PartialEq for Testvariant {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Testvariant::VariantA, Testvariant::VariantA) => true,
            (Testvariant::VariantB(s1), Testvariant::VariantB(s2)) => s1 == s2,
            (Testvariant::VariantC(c1), Testvariant::VariantC(c2)) => c1 == c2,
            (Testvariant::VariantD(r1), Testvariant::VariantD(r2)) => r1 == r2,
            _ => false,
        }
    }
}

impl PartialEq for Testcomposite {
    fn eq(&self, other: &Self) -> bool {
        self.nested == other.nested
            && self.records == other.records
            && self.fixed == other.fixed
            && self.res == other.res
            && self.tup == other.tup
            && self.choice == other.choice
            && self.kind == other.kind
            && self.mask == other.mask
            && self.c == other.c
            && self.b == other.b
    }
}

impl Clone for Testrecord {
    fn clone(&self) -> Self {
        Self {
            contents: self.contents.clone(),
            length: self.length,
        }
    }
}

impl Clone for Testvariant {
    fn clone(&self) -> Self {
        match self {
            Self::VariantA => Self::VariantA,
            Self::VariantB(s) => Self::VariantB(s.clone()),
            Self::VariantC(c) => Self::VariantC(*c),
            Self::VariantD(r) => Self::VariantD(r.clone()),
        }
    }
}

impl Clone for Testcomposite {
    fn clone(&self) -> Self {
        Self {
            nested: self.nested,
            records: self.records.clone(),
            fixed: self.fixed,
            res: self.res.clone(),
            tup: self.tup.clone(),
            choice: self.choice.clone(),
            kind: self.kind,
            mask: self.mask.clone(),
            c: self.c,
            b: self.b,
        }
    }
}

struct Host {}

impl test::wit::Roundtrip<Negative> for Host {
    fn roundtrip_bool(&mut self, x: bool) -> bool {
        x
    }
    fn roundtrip_s8(&mut self, x: i8) -> i8 {
        x
    }
    fn roundtrip_s16(&mut self, x: i16) -> i16 {
        x
    }
    fn roundtrip_s32(&mut self, x: i32) -> i32 {
        x
    }
    fn roundtrip_s64(&mut self, x: i64) -> i64 {
        x
    }
    fn roundtrip_u8(&mut self, x: u8) -> u8 {
        x
    }
    fn roundtrip_u16(&mut self, x: u16) -> u16 {
        x
    }
    fn roundtrip_u32(&mut self, x: u32) -> u32 {
        x
    }
    fn roundtrip_u64(&mut self, x: u64) -> u64 {
        x
    }
    fn roundtrip_f32(&mut self, x: f32) -> f32 {
        x
    }
    fn roundtrip_f64(&mut self, x: f64) -> f64 {
        x
    }
    fn roundtrip_char(&mut self, x: char) -> char {
        x
    }
    fn roundtrip_string(&mut self, x: alloc::string::String) -> alloc::string::String {
        x
    }
    fn roundtrip_list(&mut self, x: alloc::vec::Vec<u8>) -> alloc::vec::Vec<u8> {
        x
    }
    fn roundtrip_tuple(&mut self, x: (alloc::string::String, u8)) -> (alloc::string::String, u8) {
        x
    }
    fn roundtrip_option(
        &mut self,
        x: ::core::option::Option<alloc::string::String>,
    ) -> ::core::option::Option<alloc::string::String> {
        x
    }
    fn roundtrip_result(
        &mut self,
        x: ::core::result::Result<char, alloc::string::String>,
    ) -> ::core::result::Result<char, alloc::string::String> {
        x
    }
    fn roundtrip_record(
        &mut self,
        x: test::wit::roundtrip::Testrecord,
    ) -> test::wit::roundtrip::Testrecord {
        x
    }
    fn roundtrip_flags_small(
        &mut self,
        x: test::wit::roundtrip::Smallflags,
    ) -> test::wit::roundtrip::Smallflags {
        x
    }
    fn roundtrip_flags_large(
        &mut self,
        x: test::wit::roundtrip::Largeflags,
    ) -> test::wit::roundtrip::Largeflags {
        x
    }
    fn roundtrip_variant(
        &mut self,
        x: test::wit::roundtrip::Testvariant,
    ) -> test::wit::roundtrip::Testvariant {
        x
    }
    fn roundtrip_enum(
        &mut self,
        x: test::wit::roundtrip::Testenum,
    ) -> test::wit::roundtrip::Testenum {
        x
    }
    fn roundtrip_fix_list(&mut self, x: [u8; 4]) -> [u8; 4] {
        x
    }
    fn roundtrip_fix_list_u32(&mut self, x: [u32; 4]) -> [u32; 4] {
        x
    }
    fn roundtrip_fix_list_u64(&mut self, x: [u64; 4]) -> [u64; 4] {
        x
    }
    fn roundtrip_fix_list_i8(&mut self, x: [i8; 4]) -> [i8; 4] {
        x
    }
    fn roundtrip_fix_list_i16(&mut self, x: [i16; 4]) -> [i16; 4] {
        x
    }
    fn roundtrip_fix_list_i32(&mut self, x: [i32; 4]) -> [i32; 4] {
        x
    }
    fn roundtrip_fix_list_i64(&mut self, x: [i64; 4]) -> [i64; 4] {
        x
    }
    fn roundtrip_fix_list_f32(&mut self, x: [f32; 4]) -> [f32; 4] {
        x
    }
    fn roundtrip_fix_list_f64(&mut self, x: [f64; 4]) -> [f64; 4] {
        x
    }
    fn roundtrip_fix_list_u8_size8(&mut self, x: [u8; 8]) -> [u8; 8] {
        x
    }
    fn roundtrip_fix_list_u64_size2(&mut self, x: [u64; 2]) -> [u64; 2] {
        x
    }
    fn roundtrip_fix_list_string(&mut self, x: [String; 4]) -> [String; 4] {
        x
    }
    fn roundtrip_fix_array_of_lists(&mut self, x: [Vec<u8>; 3]) -> [Vec<u8>; 3] {
        x
    }
    fn roundtrip_fix_array_of_string_lists(&mut self, x: [Vec<String>; 2]) -> [Vec<String>; 2] {
        x
    }

    fn roundtrip_no_result(&mut self, _x: u32) {}

    fn roundtrip_flags_medium(
        &mut self,
        x: test::wit::roundtrip::Mediumflags,
    ) -> test::wit::roundtrip::Mediumflags {
        x
    }
    fn roundtrip_nested_option(&mut self, x: Option<Option<String>>) -> Option<Option<String>> {
        x
    }
    fn roundtrip_nested_list(&mut self, x: Vec<Vec<String>>) -> Vec<Vec<String>> {
        x
    }
    fn roundtrip_record_list(&mut self, x: Vec<Testrecord>) -> Vec<Testrecord> {
        x
    }
    fn roundtrip_result_unit(&mut self, x: Result<(), String>) -> Result<(), String> {
        x
    }
    fn roundtrip_result_empty(&mut self, x: Result<(), ()>) -> Result<(), ()> {
        x
    }
    fn roundtrip_two_args(&mut self, first: u32, second: String) -> (u32, String) {
        (first, second)
    }
    fn roundtrip_no_args(&mut self) -> u32 {
        42
    }
    fn roundtrip_composite(&mut self, x: Testcomposite) -> Testcomposite {
        x
    }
}

struct TestResource {
    n_calls: u32,
    x: String,
    last: char,
}
impl TestResource {
    fn new(x: String, last: char) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(TestResource {
            n_calls: 0,
            x,
            last,
        }))
    }
}

use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
// We use some care below in the tests that use HAS_BEEN_DROPPED to
// synchronise on this mutex to avoid them stepping on each other
static SERIALIZE_TEST_RESOURCE_TESTS: Mutex<()> = Mutex::new(());
static HAS_BEEN_DROPPED: AtomicBool = AtomicBool::new(false);

impl Drop for TestResource {
    fn drop(&mut self) {
        assert_eq!(self.x, "strabc");
        assert_eq!(self.last, 'c');
        assert!(!HAS_BEEN_DROPPED.swap(true, Relaxed));
    }
}

impl test::wit::host_resource::Testresource<Negative> for Host {
    type T = Arc<Mutex<TestResource>>;
    fn new(&mut self, x: String, last: char) -> Self::T {
        TestResource::new(x, last)
    }
    fn append_char(&mut self, self_: BorrowedResourceGuard<'_, Self::T>, c: char) {
        let mut self_ = self_.lock().unwrap();
        match self_.n_calls {
            // These line up to the initial values and calls made by
            // witguest.rs. Mostly, this just checks that (even after
            // round-tripping an owned reference through the host), we
            // do always seem to get the correct structure.
            0 => {
                assert_eq!(self_.x, "str");
                assert_eq!(self_.last, 'z');
            }
            1 => {
                assert_eq!(self_.x, "stra");
                assert_eq!(self_.last, 'a');
            }
            2 => {
                assert_eq!(self_.x, "strab");
                assert_eq!(self_.last, 'b');
            }
            _ => panic!(),
        };
        self_.n_calls += 1;
        self_.x.push(c);
        self_.last = c;
    }
}

impl test::wit::HostResource<Negative> for Host {
    fn roundtrip_own(&mut self, owned: Arc<Mutex<TestResource>>) -> Arc<Mutex<TestResource>> {
        owned
    }

    fn return_own(&mut self, _: Arc<Mutex<TestResource>>) {
        // Not much to do here other than let it be dropped
    }
}

#[allow(refining_impl_trait)]
impl test::wit::TestImports<Negative> for Host {
    type Roundtrip = Self;
    fn roundtrip(&mut self) -> &mut Self {
        self
    }
    type HostResource = Self;
    fn host_resource(&mut self) -> &mut Self {
        self
    }
    fn now(&mut self) -> u64 {
        7
    }
}

fn sb() -> TestSandbox<Host, Sandbox> {
    sb_from_guest(wit_guest_as_pathbuf())
}

#[allow(deprecated)]
fn sb_from_guest(path: PathBuf) -> TestSandbox<Host, Sandbox> {
    let guest_path = GuestBinary::FilePath(path);
    let uninit = UninitializedSandbox::new(guest_path, None).unwrap();
    test::wit::Test::instantiate(uninit, Host {}).unwrap()
}

mod wit_test {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use hyperlight_common::access::SyncHandle;
    use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
    use hyperlight_host::func::ValueTuple;
    use hyperlight_host::sandbox::Callable;
    use hyperlight_host::{HostFunctions, HyperlightError, SandboxBuilder};
    use proptest::prelude::*;

    use crate::bindings::test::wit::{
        Failable, Roundtrip, TestExports, TestHostResource, TestImports, roundtrip,
    };
    #[allow(deprecated)]
    use crate::{
        GuestBinary, Host, Negative, Sandbox, SyncOrAsync, TestSandbox, UninitializedSandbox,
        c_simple_guest_as_pathbuf, register_host_functions, sb, sb_from_guest,
        simple_guest_as_pathbuf, wit_guest_as_pathbuf,
    };

    #[test]
    fn restore_wit_snapshot_replaces_rust_and_c_guests() {
        let mut source = sb();
        assert_eq!(
            source
                .roundtrip()
                .roundtrip_string("before snapshot".to_string())
                .unwrap(),
            "before snapshot"
        );
        let snapshot = source.sb.with_sync(|sb| sb.snapshot().unwrap());

        let mut rust_target = sb_from_guest(simple_guest_as_pathbuf());
        assert_eq!(
            rust_target
                .sb
                .with_sync(|sb| sb.call::<i32>("AddToStatic", 17i32).unwrap()),
            17
        );
        rust_target
            .sb
            .with_sync(|sb| sb.restore(snapshot.clone()).unwrap());
        assert_eq!(
            rust_target
                .roundtrip()
                .roundtrip_string("restored over Rust".to_string())
                .unwrap(),
            "restored over Rust"
        );
        assert!(matches!(
            rust_target.sb.with_sync(|sb| sb.call::<i32>("GetStatic", ())),
            Err(HyperlightError::GuestError(
                ErrorCode::GuestFunctionNotFound,
                name
            )) if name == "GetStatic"
        ));

        let mut c_target = sb_from_guest(c_simple_guest_as_pathbuf());
        assert_eq!(
            c_target
                .sb
                .with_sync(|sb| sb.call::<i32>("StackAllocate", 256i32).unwrap()),
            256
        );
        c_target.sb.with_sync(|sb| sb.restore(snapshot).unwrap());
        assert_eq!(
            c_target
                .roundtrip()
                .roundtrip_string("restored over C".to_string())
                .unwrap(),
            "restored over C"
        );
        assert!(matches!(
            c_target.sb.with_sync(|sb| sb.call::<i32>("StackAllocate", 512i32)),
            Err(HyperlightError::GuestError(
                ErrorCode::GuestFunctionNotFound,
                name
            )) if name == "StackAllocate"
        ));
    }

    #[test]
    #[allow(deprecated)]
    fn restore_rust_and_c_snapshots_replace_wit_guest() {
        let mut rust_source =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        assert_eq!(rust_source.call::<i32>("AddToStatic", 42i32).unwrap(), 42);
        let rust_snapshot = rust_source.snapshot().unwrap();

        let mut rust_target = sb();
        assert_eq!(
            rust_target
                .roundtrip()
                .roundtrip_string("WIT before Rust".to_string())
                .unwrap(),
            "WIT before Rust"
        );
        rust_target
            .sb
            .with_sync(|sb| sb.restore(rust_snapshot).unwrap());
        assert_eq!(
            rust_target
                .sb
                .with_sync(|sb| sb.call::<i32>("GetStatic", ()).unwrap()),
            42
        );

        let mut c_source =
            UninitializedSandbox::new(GuestBinary::FilePath(c_simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        assert_eq!(c_source.call::<i32>("StackAllocate", 256i32).unwrap(), 256);
        let c_snapshot = c_source.snapshot().unwrap();

        let mut c_target = sb();
        assert_eq!(
            c_target
                .roundtrip()
                .roundtrip_string("WIT before C".to_string())
                .unwrap(),
            "WIT before C"
        );
        c_target.sb.with_sync(|sb| sb.restore(c_snapshot).unwrap());
        assert_eq!(
            c_target
                .sb
                .with_sync(|sb| sb.call::<i32>("StackAllocate", 512i32).unwrap()),
            512
        );
    }

    #[test]
    #[allow(deprecated)]
    fn restore_chain_replaces_each_guest() {
        let mut rust_source =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        assert_eq!(rust_source.call::<i32>("AddToStatic", 42i32).unwrap(), 42);
        let rust_snapshot = rust_source.snapshot().unwrap();

        let mut wit_source = sb();
        assert_eq!(
            wit_source
                .roundtrip()
                .roundtrip_string("WIT source".to_string())
                .unwrap(),
            "WIT source"
        );
        let wit_snapshot = wit_source.sb.with_sync(|sb| sb.snapshot().unwrap());

        let mut target = sb_from_guest(c_simple_guest_as_pathbuf());
        assert_eq!(
            target
                .sb
                .with_sync(|sb| sb.call::<i32>("StackAllocate", 256i32).unwrap()),
            256
        );

        target.sb.with_sync(|sb| sb.restore(rust_snapshot).unwrap());
        assert_eq!(
            target
                .sb
                .with_sync(|sb| sb.call::<i32>("GetStatic", ()).unwrap()),
            42
        );
        assert!(matches!(
            target.sb.with_sync(|sb| sb.call::<i32>("StackAllocate", 512i32)),
            Err(HyperlightError::GuestError(
                ErrorCode::GuestFunctionNotFound,
                name
            )) if name == "StackAllocate"
        ));

        target.sb.with_sync(|sb| sb.restore(wit_snapshot).unwrap());
        assert_eq!(
            target
                .roundtrip()
                .roundtrip_string("WIT restored".to_string())
                .unwrap(),
            "WIT restored"
        );
        assert!(matches!(
            target.sb.with_sync(|sb| sb.call::<i32>("GetStatic", ())),
            Err(HyperlightError::GuestError(
                ErrorCode::GuestFunctionNotFound,
                name
            )) if name == "GetStatic"
        ));
    }

    #[test]
    fn host_rejects_an_invalid_char_from_the_guest() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());
        target
            .sb
            .with_sync(|sb| {
                crate::char_array_bindings::register_host_functions(
                    sb,
                    crate::CharArrayHost::default(),
                )
            })
            .unwrap();

        // `FuzzHostFunc` forwards raw bytes that the bindings cannot produce.
        for (function, prefix) in [
            ("test:wit/roundtrip#roundtrip-char", vec![]),
            ("test:wit/roundtrip#roundtrip-result", vec![0]),
            (
                "test:wit/roundtrip#roundtrip-variant",
                2u32.to_le_bytes().to_vec(),
            ),
            ("roundtrip", u32::from('a').to_le_bytes().to_vec()),
            ("roundtrip-arr", u32::from('a').to_le_bytes().to_vec()),
            ("roundtrip-elem", u32::from('a').to_le_bytes().to_vec()),
        ] {
            for invalid in [0xD800u32, 0xDFFF, 0x110000, u32::MAX] {
                let mut bytes = prefix.clone();
                bytes.extend(invalid.to_le_bytes());
                let result = target.sb.with_sync(|sb| {
                    sb.call::<Vec<u8>>("FuzzHostFunc", (function.to_string(), bytes))
                });
                assert!(matches!(
                    result,
                    Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                        if message == "invalid char"
                ));

                // Reuse the prefix with a valid char to check sandbox recovery.
                let mut valid = prefix.clone();
                valid.extend(u32::from('a').to_le_bytes());
                assert_eq!(
                    target
                        .sb
                        .with_sync(|sb| {
                            sb.call::<Vec<u8>>(
                                "FuzzHostFunc",
                                (function.to_string(), valid.clone()),
                            )
                        })
                        .unwrap(),
                    valid
                );
            }
        }
    }

    #[test]
    fn host_roundtrips_an_empty_fixed_array() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());
        target
            .sb
            .with_sync(|sb| {
                crate::char_array_bindings::register_host_functions(
                    sb,
                    crate::CharArrayHost::default(),
                )
            })
            .unwrap();

        assert_eq!(
            target
                .sb
                .with_sync(|sb| {
                    sb.call::<Vec<u8>>(
                        "FuzzHostFunc",
                        ("roundtrip-empty".to_string(), Vec::<u8>::new()),
                    )
                })
                .unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn host_drops_owned_fixed_array_elements_on_success_and_error() {
        for invalid_index in [None, Some(0), Some(1)] {
            let drops = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
            let drop_counts = || drops.each_ref().map(|count| count.load(Relaxed));
            let mut target = sb_from_guest(simple_guest_as_pathbuf());
            target
                .sb
                .with_sync(|sb| {
                    crate::char_array_bindings::register_host_functions(
                        sb,
                        crate::CharArrayHost {
                            drops: drops.clone(),
                            next_resource: 0,
                        },
                    )
                })
                .unwrap();

            let mut bytes = Vec::new();
            for index in 0..2 {
                let handle = target
                    .sb
                    .with_sync(|sb| {
                        sb.call::<Vec<u8>>(
                            "FuzzHostFunc",
                            "test:char-array/resources#[constructor]tracked".to_string(),
                        )
                    })
                    .unwrap();
                bytes.extend(handle);
                let scalar = if invalid_index == Some(index) {
                    0xD800
                } else {
                    u32::from('a')
                };
                bytes.extend(scalar.to_le_bytes());
            }
            assert_eq!(drop_counts(), [0, 0]);

            let result = target.sb.with_sync(|sb| {
                sb.call::<Vec<u8>>(
                    "FuzzHostFunc",
                    ("test:char-array/resources#consume".to_string(), bytes),
                )
            });
            if invalid_index.is_some() {
                assert!(matches!(
                    result,
                    Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                        if message == "invalid char"
                ));
            } else {
                assert!(result.unwrap().is_empty());
            }
            assert_eq!(
                drop_counts(),
                if invalid_index == Some(0) {
                    [1, 0]
                } else {
                    [1, 1]
                }
            );

            drop(target);
            assert_eq!(drop_counts(), [1, 1]);
        }
    }

    #[test]
    fn host_rejects_dropping_an_invalid_resource_handle() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());

        // The guest owns no handles, so any handle is invalid.
        let handle = u32::MAX.to_le_bytes().to_vec();
        let err = target
            .sb
            .with_sync(|sb| {
                sb.call::<Vec<u8>>(
                    "FuzzHostFunc",
                    (
                        "test:wit/host-resource#[resource-drop]testresource".to_string(),
                        handle,
                    ),
                )
            })
            .unwrap_err();

        assert!(matches!(
            &err,
            HyperlightError::GuestError(ErrorCode::HostFunctionError, msg)
                if msg == "invalid resource handle"
        ));
    }

    #[test]
    fn host_rejects_a_truncated_value_from_the_guest() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());

        let result = target.sb.with_sync(|sb| {
            sb.call::<Vec<u8>>(
                "FuzzHostFunc",
                ("test:wit/roundtrip#roundtrip-u32".to_string(), vec![1u8, 2]),
            )
        });
        assert!(matches!(
            result,
            Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                if message == "truncated value"
        ));
    }

    #[test]
    fn host_rejects_a_string_longer_than_its_buffer() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());

        let result = target.sb.with_sync(|sb| {
            sb.call::<Vec<u8>>(
                "FuzzHostFunc",
                (
                    "test:wit/roundtrip#roundtrip-string".to_string(),
                    vec![5, 0, 0, 0, b'a'],
                ),
            )
        });
        assert!(matches!(
            result,
            Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                if message == "truncated value"
        ));
    }

    #[test]
    fn host_rejects_a_byte_list_longer_than_its_buffer() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());

        let result = target.sb.with_sync(|sb| {
            sb.call::<Vec<u8>>(
                "FuzzHostFunc",
                (
                    "test:wit/roundtrip#roundtrip-list".to_string(),
                    u32::MAX.to_le_bytes().to_vec(),
                ),
            )
        });
        assert!(matches!(
            result,
            Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                if message == "truncated value"
        ));
    }

    #[test]
    fn host_rejects_invalid_utf8_from_the_guest() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());

        let result = target.sb.with_sync(|sb| {
            sb.call::<Vec<u8>>(
                "FuzzHostFunc",
                (
                    "test:wit/roundtrip#roundtrip-string".to_string(),
                    vec![1u8, 0, 0, 0, 0xff],
                ),
            )
        });
        assert!(matches!(
            result,
            Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                if message == "invalid utf-8 string"
        ));
    }

    #[test]
    fn host_rejects_an_unknown_enum_case_from_the_guest() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());

        let result = target.sb.with_sync(|sb| {
            sb.call::<Vec<u8>>(
                "FuzzHostFunc",
                (
                    "test:wit/roundtrip#roundtrip-enum".to_string(),
                    3u32.to_le_bytes().to_vec(),
                ),
            )
        });
        assert!(matches!(
            result,
            Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                if message == "invalid value for enum"
        ));
    }

    #[test]
    fn host_rejects_an_unknown_variant_case_from_the_guest() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());
        let function = "test:wit/roundtrip#roundtrip-variant";

        let result = target.sb.with_sync(|sb| {
            sb.call::<Vec<u8>>(
                "FuzzHostFunc",
                (function.to_string(), 4u32.to_le_bytes().to_vec()),
            )
        });

        assert!(matches!(
            result,
            Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                if message == "invalid value for variant"
        ));

        let variant_a = 0u32.to_le_bytes().to_vec();
        assert_eq!(
            target
                .sb
                .with_sync(|sb| {
                    sb.call::<Vec<u8>>("FuzzHostFunc", (function.to_string(), variant_a.clone()))
                })
                .unwrap(),
            variant_a
        );
    }

    #[test]
    fn host_rejects_a_truncated_variant_tag_from_the_guest() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());
        let function = "test:wit/roundtrip#roundtrip-variant";

        let result = target.sb.with_sync(|sb| {
            sb.call::<Vec<u8>>("FuzzHostFunc", (function.to_string(), vec![0u8; 3]))
        });

        assert!(matches!(
            result,
            Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                if message == "truncated value"
        ));

        let variant_a = 0u32.to_le_bytes().to_vec();
        assert_eq!(
            target
                .sb
                .with_sync(|sb| {
                    sb.call::<Vec<u8>>("FuzzHostFunc", (function.to_string(), variant_a.clone()))
                })
                .unwrap(),
            variant_a
        );
    }

    #[test]
    fn host_rejects_an_invalid_owned_handle_from_the_guest() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());

        let result = target.sb.with_sync(|sb| {
            sb.call::<Vec<u8>>(
                "FuzzHostFunc",
                (
                    "test:wit/host-resource#return-own".to_string(),
                    99u32.to_le_bytes().to_vec(),
                ),
            )
        });
        assert!(matches!(
            result,
            Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                if message == "invalid resource handle"
        ));
    }

    #[test]
    fn host_rejects_an_invalid_borrowed_handle_from_the_guest() {
        let mut target = sb_from_guest(simple_guest_as_pathbuf());

        let result = target.sb.with_sync(|sb| {
            sb.call::<Vec<u8>>(
                "FuzzHostFunc",
                (
                    "test:wit/host-resource#[method]testresource.append-char".to_string(),
                    99u32.to_le_bytes().to_vec(),
                    u32::from('a').to_le_bytes().to_vec(),
                ),
            )
        });
        assert!(matches!(
            result,
            Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                if message == "invalid resource handle"
        ));
    }

    mod borrowed_resource {
        use hyperlight_common::component::Negative;
        use hyperlight_common::resource::BorrowedResourceGuard;
        use hyperlight_host::{Sandbox, SandboxBuilder};

        use super::{Callable, ErrorCode, HyperlightError, ValueTuple, simple_guest_as_pathbuf};

        mod bindings {
            hyperlight_component_macro::host_bindgen!(
                inline: r#"
                    package test:borrowed-resource;

                    world test {
                        import resources;
                        export guest;
                    }

                    interface resources {
                        resource item;
                        consume: func(x: own<item>);
                        read: func(x: borrow<item>) -> u32;
                    }

                    interface guest {
                        use resources.{item};
                        read: func(x: borrow<item>) -> u32;
                    }
                "#
            );
        }

        use bindings::test::borrowed_resource::{
            Guest, Resources, TestExports, TestImports, resources,
        };

        /// Supplies a resource with a readable value.
        struct Host;

        #[allow(refining_impl_trait)]
        impl TestImports<Negative> for Host {
            type Resources = Self;

            fn resources(&mut self) -> &mut Self {
                self
            }
        }

        impl resources::Item<Negative> for Host {
            type T = u32;
        }

        impl Resources<Negative> for Host {
            fn consume(&mut self, _x: u32) {}

            fn read(&mut self, x: BorrowedResourceGuard<'_, u32>) -> u32 {
                *x
            }
        }

        /// Makes two host calls while the generated export keeps the loan active.
        struct ReadAfterRejectedConsume(Sandbox);

        impl Callable for ReadAfterRejectedConsume {
            fn call<Output: ValueTuple>(
                &mut self,
                _func_name: &str,
                args: impl ValueTuple,
            ) -> hyperlight_host::Result<Output> {
                let (handle,) = <(Vec<u8>,)>::from_value(args.into_value())?;

                let result = self.0.call::<Vec<u8>>(
                    "FuzzHostFunc",
                    (
                        "test:borrowed-resource/resources#consume".to_string(),
                        handle.clone(),
                    ),
                );
                assert!(matches!(
                    result,
                    Err(HyperlightError::GuestError(ErrorCode::HostFunctionError, message))
                        if message == "invalid resource handle"
                ));

                self.0.call(
                    "FuzzHostFunc",
                    ("test:borrowed-resource/resources#read".to_string(), handle),
                )
            }
        }

        #[test]
        fn host_preserves_a_borrowed_handle_rejected_as_owned() {
            let mut sb = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            let rt = bindings::register_host_functions(&mut sb, Host).unwrap();
            let mut target = bindings::TestSandbox {
                sb: bindings::SyncOrAsync::Sync(ReadAfterRejectedConsume(sb)),
                rt,
            };

            assert_eq!(target.guest().read(&42).unwrap(), 42);
        }
    }

    /// A [`Callable`] that answers every call with the same result bytes,
    /// standing in for a guest that returns them.
    struct ReplyWith(Vec<u8>);

    impl Callable for ReplyWith {
        fn call<Output: ValueTuple>(
            &mut self,
            _func_name: &str,
            _args: impl ValueTuple,
        ) -> hyperlight_host::Result<Output> {
            Ok(Output::from_value(self.0.clone().into_value())?)
        }
    }

    #[test]
    fn host_rejects_a_malformed_result_from_the_guest() {
        let rt =
            crate::bindings::register_host_functions(&mut HostFunctions::empty(), crate::Host {})
                .unwrap();
        let mut target = crate::TestSandbox {
            sb: crate::SyncOrAsync::Sync(ReplyWith(5u32.to_le_bytes().to_vec())),
            rt,
        };

        let err = target
            .roundtrip()
            .roundtrip_string("a".to_string())
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<HyperlightError>(),
            Some(HyperlightError::Error(message)) if message == "truncated value"
        ));
    }

    /// Malformed values that hold a resource before the byte that they lack.
    ///
    /// The glue takes the resource out of the table, then drops it. A destructor can lock the
    /// table, for example to write a future of a resource that crossed.
    mod truncated_after_a_resource {
        use std::sync::{Arc, Mutex, mpsc};

        use hyperlight_common::component::Negative;
        use hyperlight_host::Sandbox;

        use super::{
            Callable, HostFunctions, ReplyWith, SandboxBuilder, ValueTuple, simple_guest_as_pathbuf,
        };

        mod bindings {
            hyperlight_component_macro::host_bindgen!(
                inline: r#"
                    package test:truncated;

                    world test {
                        import resources;
                        export guest;
                    }

                    interface resources {
                        resource item;
                        consume: func(x: tuple<item, bool>);
                    }

                    interface guest {
                        use resources.{item};
                        swap: func(x: item) -> tuple<item, bool>;
                    }
                "#
            );
        }

        use bindings::test::truncated::{Guest, Resources, TestExports, TestImports, resources};

        /// Sends whether its table is unlocked when it drops.
        struct Item {
            table: Arc<Mutex<bindings::TestResources<Host>>>,
            unlocked: mpsc::Sender<bool>,
        }

        impl Drop for Item {
            fn drop(&mut self) {
                self.unlocked.send(self.table.try_lock().is_ok()).unwrap();
            }
        }

        struct Host;

        #[allow(refining_impl_trait)]
        impl TestImports<Negative> for Host {
            type Resources = Self;

            fn resources(&mut self) -> &mut Self {
                self
            }
        }

        impl resources::Item<Negative> for Host {
            type T = Item;
        }

        impl Resources<Negative> for Host {
            fn consume(&mut self, _x: (Item, bool)) {}
        }

        /// Stands in for a guest that passes its argument, a handle, to `consume`.
        struct ConsumeHandle(Sandbox);

        impl Callable for ConsumeHandle {
            fn call<Output: ValueTuple>(
                &mut self,
                _func_name: &str,
                args: impl ValueTuple,
            ) -> hyperlight_host::Result<Output> {
                let (handle,) = <(Vec<u8>,)>::from_value(args.into_value())?;
                let name = "test:truncated/resources#consume".to_string();

                self.0.call("FuzzHostFunc", (name, handle))
            }
        }

        #[test]
        fn argument_drops_its_resource_with_the_table_unlocked() {
            let mut sb = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            let table = bindings::register_host_functions(&mut sb, Host).unwrap();
            let mut target = bindings::TestSandbox::new(ConsumeHandle(sb), table.clone());
            let (unlocked, receiver) = mpsc::channel();

            assert!(target.guest().swap(Item { table, unlocked }).is_err());
            assert_eq!(receiver.try_recv(), Ok(true));
        }

        #[test]
        fn result_drops_its_resource_with_the_table_unlocked() {
            let table =
                bindings::register_host_functions(&mut HostFunctions::empty(), Host).unwrap();
            let first_handle = ReplyWith(0u32.to_le_bytes().to_vec());
            let mut target = bindings::TestSandbox::new(first_handle, table.clone());
            let (unlocked, receiver) = mpsc::channel();

            assert!(target.guest().swap(Item { table, unlocked }).is_err());
            assert_eq!(receiver.try_recv(), Ok(true));
        }
    }

    /// Two resources in one value. The glue locks the table once for each of them.
    mod two_resources {
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;

        use hyperlight_common::component::Negative;

        use super::{Callable, HostFunctions, ValueTuple};

        mod bindings {
            hyperlight_component_macro::host_bindgen!(
                inline: r#"
                    package test:two-resources;

                    world test {
                        import resources;
                        export guest;
                    }

                    interface resources {
                        resource item;
                    }

                    interface guest {
                        use resources.{item};
                        echo: func(x: tuple<item, item>) -> tuple<item, item>;
                    }
                "#
            );
        }

        use bindings::test::two_resources::{
            Guest, Resources, TestExports, TestImports, resources,
        };

        struct Host;

        #[allow(refining_impl_trait)]
        impl TestImports<Negative> for Host {
            type Resources = Self;

            fn resources(&mut self) -> &mut Self {
                self
            }
        }

        impl resources::Item<Negative> for Host {
            type T = u32;
        }

        impl Resources<Negative> for Host {}

        /// Stands in for a guest that returns its argument.
        struct Echo;

        impl Callable for Echo {
            fn call<Output: ValueTuple>(
                &mut self,
                _func_name: &str,
                args: impl ValueTuple,
            ) -> hyperlight_host::Result<Output> {
                Ok(Output::from_value(args.into_value())?)
            }
        }

        #[test]
        fn cross_in_one_value() {
            let table =
                bindings::register_host_functions(&mut HostFunctions::empty(), Host).unwrap();
            let mut target = bindings::TestSandbox::new(Echo, table);
            let (sender, receiver) = mpsc::channel();

            // A second lock hangs the thread that holds the first one.
            thread::spawn(move || sender.send(target.guest().echo((1, 2)).unwrap()));

            assert_eq!(receiver.recv_timeout(Duration::from_secs(5)), Ok((1, 2)));
        }
    }

    prop_compose! {
        fn arb_testrecord()(contents in ".*", length in any::<u64>()) -> roundtrip::Testrecord {
            roundtrip::Testrecord { contents, length }
        }
    }

    prop_compose! {
        fn arb_smallflags()(flag_a: bool, flag_b: bool, flag_c: bool) -> roundtrip::Smallflags {
            roundtrip::Smallflags { flag_a, flag_b, flag_c }
        }
    }

    prop_compose! {
        fn arb_largeflags()(
            flag00: bool, flag01: bool, flag02: bool, flag03: bool, flag04: bool, flag05: bool, flag06: bool, flag07: bool,
            flag08: bool, flag09: bool, flag0a: bool, flag0b: bool, flag0c: bool, flag0d: bool, flag0e: bool, flag0f: bool,

            flag10: bool, flag11: bool, flag12: bool, flag13: bool, flag14: bool, flag15: bool, flag16: bool, flag17: bool,
            flag18: bool, flag19: bool, flag1a: bool, flag1b: bool, flag1c: bool, flag1d: bool, flag1e: bool, flag1f: bool,
       ) -> roundtrip::Largeflags {
            roundtrip::Largeflags {
                flag00, flag01, flag02, flag03, flag04, flag05, flag06, flag07,
                flag08, flag09, flag0a, flag0b, flag0c, flag0d, flag0e, flag0f,

                flag10, flag11, flag12, flag13, flag14, flag15, flag16, flag17,
                flag18, flag19, flag1a, flag1b, flag1c, flag1d, flag1e, flag1f,
            }
        }
    }

    fn arb_testvariant() -> impl Strategy<Value = roundtrip::Testvariant> {
        use roundtrip::Testvariant::*;
        prop_oneof![
            Just(VariantA),
            any::<String>().prop_map(VariantB),
            any::<char>().prop_map(VariantC),
            arb_testrecord().prop_map(VariantD),
        ]
    }

    fn arb_testenum() -> impl Strategy<Value = roundtrip::Testenum> {
        use roundtrip::Testenum::*;
        prop_oneof![Just(EnumA), Just(EnumB), Just(EnumC),]
    }

    prop_compose! {
        fn arb_mediumflags()(
            m0: bool, m1: bool, m2: bool, m3: bool, m4: bool,
            m5: bool, m6: bool, m7: bool, m8: bool, m9: bool,
        ) -> roundtrip::Mediumflags {
            roundtrip::Mediumflags { m0, m1, m2, m3, m4, m5, m6, m7, m8, m9 }
        }
    }

    fn arb_testrecords() -> impl Strategy<Value = Vec<roundtrip::Testrecord>> {
        proptest::collection::vec(arb_testrecord(), 0..4)
    }

    fn arb_nested_list() -> impl Strategy<Value = Vec<Vec<String>>> {
        proptest::collection::vec(proptest::collection::vec(".*", 0..4), 0..4)
    }

    prop_compose! {
        fn arb_testcomposite()(
            nested: Option<Option<u32>>,
            records in arb_testrecords(),
            fixed: [u8; 3],
            res in prop_oneof![
                arb_testrecord().prop_map(Ok),
                any::<String>().prop_map(Err),
            ],
            tup in (any::<String>(), any::<u8>(), arb_testrecord()),
            choice in arb_testvariant(),
            kind in arb_testenum(),
            mask in arb_mediumflags(),
            c: char,
            b: bool,
        ) -> roundtrip::Testcomposite {
            roundtrip::Testcomposite { nested, records, fixed, res, tup, choice, kind, mask, c, b }
        }
    }

    /// 32 instead of default 256 to speed up ci
    const ROUNDTRIP_CASES: u32 = 32;

    macro_rules! make_test {
        ($fn:ident, $($ty:tt)*) => {
            proptest! {
                #![proptest_config(ProptestConfig::with_cases(ROUNDTRIP_CASES))]
                #[test]
                fn $fn(x $($ty)*) {
                    assert_eq!(x, sb().roundtrip().$fn(x.clone()).unwrap())
                }
            }
        }
    }

    make_test! { roundtrip_bool,        : bool }
    make_test! { roundtrip_u8,          : u8 }
    make_test! { roundtrip_u16,         : u16 }
    make_test! { roundtrip_u32,         : u32 }
    make_test! { roundtrip_u64,         : u64 }
    make_test! { roundtrip_s8,          : i8 }
    make_test! { roundtrip_s16,         : i16 }
    make_test! { roundtrip_s32,         : i32 }
    make_test! { roundtrip_s64,         : i64 }
    make_test! { roundtrip_f32,         : f32 }
    make_test! { roundtrip_f64,         : f64 }
    make_test! { roundtrip_char,        : char }
    make_test! { roundtrip_string,      : String }

    make_test! { roundtrip_list,        : Vec<u8> }
    make_test! { roundtrip_tuple,       : (String, u8) }
    make_test! { roundtrip_option,      : Option<String> }
    make_test! { roundtrip_result,      : Result<char, String> }

    make_test! { roundtrip_record,      in arb_testrecord() }
    make_test! { roundtrip_flags_small, in arb_smallflags() }
    make_test! { roundtrip_flags_large, in arb_largeflags() }
    make_test! { roundtrip_variant,     in arb_testvariant() }
    make_test! { roundtrip_enum,        in arb_testenum() }
    make_test! { roundtrip_fix_list,    : [u8; 4] }
    make_test! { roundtrip_fix_list_u32, : [u32; 4] }
    make_test! { roundtrip_fix_list_u64, : [u64; 4] }
    make_test! { roundtrip_fix_list_i8,  : [i8; 4] }
    make_test! { roundtrip_fix_list_i16, : [i16; 4] }
    make_test! { roundtrip_fix_list_i32, : [i32; 4] }
    make_test! { roundtrip_fix_list_i64, : [i64; 4] }
    make_test! { roundtrip_fix_list_f32, : [f32; 4] }
    make_test! { roundtrip_fix_list_f64, : [f64; 4] }
    make_test! { roundtrip_fix_list_u8_size8, : [u8; 8] }
    make_test! { roundtrip_fix_list_u64_size2, : [u64; 2] }
    make_test! { roundtrip_fix_list_string, : [String; 4] }
    make_test! { roundtrip_fix_array_of_lists, : [Vec<u8>; 3] }
    make_test! { roundtrip_fix_array_of_string_lists, : [Vec<String>; 2] }
    make_test! { roundtrip_flags_medium, in arb_mediumflags() }
    make_test! { roundtrip_nested_option, : Option<Option<String>> }
    make_test! { roundtrip_nested_list, in arb_nested_list() }
    make_test! { roundtrip_record_list, in arb_testrecords() }
    make_test! { roundtrip_result_unit, : Result<(), String> }
    make_test! { roundtrip_result_empty, : Result<(), ()> }
    make_test! { roundtrip_composite, in arb_testcomposite() }

    #[test]
    fn test_roundtrip_two_args() {
        let result = sb().roundtrip().roundtrip_two_args(5, "five".to_string());
        assert_eq!(result.unwrap(), (5, "five".to_string()));
    }

    #[test]
    fn test_roundtrip_no_args() {
        assert_eq!(sb().roundtrip().roundtrip_no_args().unwrap(), 42);
    }

    #[test]
    fn test_world_functions() {
        use crate::bindings::Extra;

        let mut sb = sb();
        assert_eq!(sb.run("go".to_string()).unwrap(), Ok("go 7".to_string()));
        assert_eq!(
            sb.run(String::new()).unwrap(),
            Err("empty input".to_string())
        );
        assert_eq!(sb.extra().ping(0xa5).unwrap(), 0xa5);
    }

    #[test]
    fn test_roundtrip_no_result() {
        sb().roundtrip().roundtrip_no_result(42).unwrap();
    }

    #[test]
    fn test_guest_trap_returns_error() {
        let err = sb().failable().will_trap().unwrap_err();
        assert!(
            format!("{err:?}").contains("Guest aborted"),
            "unexpected error: {err:?}"
        );
    }

    use std::sync::atomic::Ordering::Relaxed;

    #[test]
    fn test_host_resource_uses_locally() {
        let guard = crate::SERIALIZE_TEST_RESOURCE_TESTS.lock();
        crate::HAS_BEEN_DROPPED.store(false, Relaxed);
        {
            sb().test_host_resource().test_uses_locally().unwrap();
        }
        assert!(crate::HAS_BEEN_DROPPED.load(Relaxed));
        drop(guard);
    }
    #[test]
    fn test_host_resource_passed_in_out() {
        let guard = crate::SERIALIZE_TEST_RESOURCE_TESTS.lock();
        crate::HAS_BEEN_DROPPED.store(false, Relaxed);
        {
            let mut sb = sb();
            let inst = sb.test_host_resource();
            let r = inst.test_makes().unwrap();
            inst.test_accepts_borrow(&r).unwrap();
            inst.test_accepts_own(r).unwrap();
            inst.test_returns().unwrap();
        }
        assert!(crate::HAS_BEEN_DROPPED.load(Relaxed));
        drop(guard);
    }

    #[test]
    fn test_host_resource_dropped_by_the_guest() {
        let guard = crate::SERIALIZE_TEST_RESOURCE_TESTS.lock();
        crate::HAS_BEEN_DROPPED.store(false, Relaxed);

        let mut sb = sb();
        let r = crate::TestResource::new("strabc".to_string(), 'c');
        sb.test_host_resource().test_drops_own(r).unwrap();

        // The value drops while the sandbox that holds its table lives.
        assert!(crate::HAS_BEEN_DROPPED.load(Relaxed));
        drop(sb);
        drop(guard);
    }

    /// The wrapper marshals into a table that the host functions do not use, so the guest drops
    /// a handle that the host does not know.
    #[test]
    fn a_failed_resource_drop_poisons_the_sandbox() {
        let guard = crate::SERIALIZE_TEST_RESOURCE_TESTS.lock();
        crate::HAS_BEEN_DROPPED.store(false, Relaxed);

        let mut funcs = HostFunctions::default();
        register_host_functions(&mut funcs, Host {}).unwrap();
        let sandbox = SandboxBuilder::from_file(wit_guest_as_pathbuf())
            .host_functions(funcs)
            .build()
            .unwrap();
        let other_rt = register_host_functions(&mut HostFunctions::default(), Host {}).unwrap();
        let mut sb = TestSandbox::new(sandbox, other_rt);

        let r = crate::TestResource::new("strabc".to_string(), 'c');
        let err = sb.test_host_resource().test_drops_own(r).unwrap_err();

        let msg = err.to_string();
        assert!(
            msg.contains("Posted host function test:wit/host-resource#[resource-drop]testresource failed: invalid resource handle"),
            "{msg}"
        );
        assert!(sb.sb.with_sync(|sb| sb.status().is_poisoned()));

        drop(sb);
        drop(guard);
    }

    #[test]
    fn wrapper_new_and_into_parts_keep_the_resource_table() {
        let guard = crate::SERIALIZE_TEST_RESOURCE_TESTS.lock();
        crate::HAS_BEEN_DROPPED.store(false, Relaxed);

        {
            let mut funcs = HostFunctions::default();
            let rt = register_host_functions(&mut funcs, Host {}).unwrap();
            let sandbox = SandboxBuilder::from_file(wit_guest_as_pathbuf())
                .host_functions(funcs)
                .build()
                .unwrap();
            let mut sb = TestSandbox::new(sandbox, rt);
            let inst = sb.test_host_resource();
            let r = inst.test_makes().unwrap();
            inst.test_accepts_borrow(&r).unwrap();

            let (sandbox, rt) = sb.into_parts();
            let mut sb = TestSandbox::new(sandbox, rt);
            let inst = sb.test_host_resource();
            inst.test_accepts_own(r).unwrap();
            inst.test_returns().unwrap();
        }

        assert!(crate::HAS_BEEN_DROPPED.load(Relaxed));
        drop(guard);
    }

    /// The imports trait is the only bound that code over any imports needs.
    #[test]
    fn exports_are_callable_with_any_imports() {
        fn roundtrip<I: TestImports<Negative>, S: Callable>(
            sb: &mut TestSandbox<I, S>,
        ) -> anyhow::Result<bool> {
            sb.roundtrip().roundtrip_bool(true)
        }

        assert!(roundtrip(&mut sb()).unwrap());
    }

    #[test]
    #[should_panic(expected = "into_parts cannot take apart the wrapper that a drive lends")]
    fn into_parts_panics_on_a_lent_wrapper() {
        let rt = register_host_functions(&mut HostFunctions::default(), Host {}).unwrap();
        let lent: TestSandbox<Host, Sandbox> = TestSandbox {
            sb: SyncOrAsync::Async(SyncHandle::new()),
            rt,
        };

        lent.into_parts();
    }
}

mod pick_world_bindings {
    hyperlight_component_macro::host_bindgen!({
        wit: "../tests/rust_guests/witguest/two_worlds.wit",
        world: "firstworld",
    });
}
mod pick_world_binding_test {
    use crate::pick_world_bindings::r#twoworlds::r#wit::r#first_import::RecFirstImport;

    impl crate::pick_world_bindings::r#twoworlds::r#wit::r#first_import::RecFirstImport {
        fn new() -> Self {
            Self {
                r#key: String::from("dummyKey"),
                r#value: String::from("dummyValue"),
            }
        }
    }

    #[test]
    fn test_first_import_instance() {
        let first_import = RecFirstImport::new();
        assert_eq!(first_import.r#key, "dummyKey");
        assert_eq!(first_import.r#value, "dummyValue");
    }
}

mod pick_world_bindings2 {
    hyperlight_component_macro::host_bindgen!({
        wit: "../tests/rust_guests/witguest/two_worlds.wit",
        world: "secondworld",
    });
}
mod pick_world_binding_test2 {
    use crate::pick_world_bindings2::r#twoworlds::r#wit::r#second_export::RecSecondExport;

    impl crate::pick_world_bindings2::r#twoworlds::r#wit::r#second_export::RecSecondExport {
        fn new() -> Self {
            Self {
                r#key: String::from("dummyKey"),
                r#value: String::from("dummyValue"),
            }
        }
    }

    #[test]
    fn test_second_export_instance() {
        let first_import = RecSecondExport::new();
        assert_eq!(first_import.r#key, "dummyKey");
        assert_eq!(first_import.r#value, "dummyValue");
    }
}

mod bindgen_test_case_bindings {
    hyperlight_component_macro::host_bindgen!(wit: "../tests/rust_guests/witguest/bindgen-test-cases");
}
mod bindgen_test_cases {
    use super::{Negative, Positive};
    use crate::bindgen_test_case_bindings::*;

    #[test]
    fn plain_export_interface_types_are_generated() {
        let result = test::bindgen_test_cases::executor::ExecutionResult {
            message: String::from("executed"),
        };
        assert_eq!(result.message, "executed");
    }

    #[allow(dead_code)]
    struct ExportHost;

    impl test::bindgen_test_cases::Executor<Positive> for ExportHost {
        fn execute(
            &mut self,
        ) -> anyhow::Result<test::bindgen_test_cases::executor::ExecutionResult> {
            Ok(test::bindgen_test_cases::executor::ExecutionResult {
                message: String::from("executed"),
            })
        }
    }

    impl test::bindgen_test_cases::Types<Positive> for ExportHost {
        fn get_status(&mut self) -> anyhow::Result<test::bindgen_test_cases::types::Status> {
            Ok(test::bindgen_test_cases::types::Status {
                message: String::from("ok"),
            })
        }
    }

    impl
        test::bindgen_test_cases::UsesExportedTypes<
            Positive,
            test::bindgen_test_cases::types::Status,
        > for ExportHost
    {
        fn get_status(&mut self) -> anyhow::Result<test::bindgen_test_cases::types::Status> {
            Ok(test::bindgen_test_cases::types::Status {
                message: String::from("ok"),
            })
        }
    }

    #[allow(refining_impl_trait)]
    impl<I: test::bindgen_test_cases::BindgenTestCasesImports<Negative>>
        test::bindgen_test_cases::BindgenTestCasesExports<Positive, I> for ExportHost
    {
        type Executor = Self;
        fn executor(&mut self) -> &mut Self {
            self
        }

        type Types = Self;
        fn types(&mut self) -> &mut Self {
            self
        }

        type UsesExportedTypes = Self;
        fn uses_exported_types(&mut self) -> &mut Self {
            self
        }
    }
}

mod inline_bindings {
    hyperlight_component_macro::host_bindgen!({
        inline: r#"
            package test:inline-bindgen;

            world inline-world {
                export types;
            }

            interface types {
                record inline-record {
                    value: string,
                }
            }
        "#,
        world: "inline-world",
    });
}
mod inline_bindgen_test {
    use crate::inline_bindings::test::inline_bindgen::types::InlineRecord;

    #[test]
    fn inline_wit_types_are_generated() {
        let result = InlineRecord {
            value: String::from("inline"),
        };
        assert_eq!(result.value, "inline");
    }
}

mod alias_used_across_interfaces {
    hyperlight_component_macro::host_bindgen!({
        inline: r#"
            package test:alias-use;

            interface t {
                record p {
                    x: u32,
                }

                type q = p;
            }

            interface h {
                use t.{q};

                f: func(x: q) -> q;
            }

            world w {
                import h;
                export h;
            }
        "#,
        world: "w",
    });
}

mod one_element_tuples {
    use super::Negative;

    hyperlight_component_macro::host_bindgen!({
        inline: r#"
            package test:one-element-tuple;

            interface single {
                f: func(x: tuple<u16>) -> tuple<u16>;
            }

            world w {
                import single;
                export single;
            }
        "#,
        world: "w",
    });

    #[allow(dead_code)]
    struct Host;

    impl test::one_element_tuple::Single<Negative> for Host {
        fn f(&mut self, x: (u16,)) -> (u16,) {
            x
        }
    }
}

mod params_named_like_generated_locals {
    hyperlight_component_macro::host_bindgen!({
        inline: r#"
            package test:param-names;

            interface types {
                record r {
                    x: u32,
                }

                variant v {
                    a(u32),
                    b,
                }

                flags f {
                    a,
                }

                resource res;
            }

            interface names {
                use types.{r, v, f, res};

                record-b: func(b: r);
                variant-n: func(n: v);
                flags-bytes: func(bytes: f);
                string-n: func(n: string);
                list-n: func(n: list<u32>);
                list-cursor: func(cursor: list<u32>);
                list-i: func(i: list<u32>);
                fix-list-cursor: func(cursor: list<u32, 2>);
                option-n: func(n: option<u32>);
                result-i: func(i: result<u32>);
                own-i: func(i: res);
                borrow-i: func(i: borrow<res>);
                own-rts: func(rts: u32, i: res);
                borrow-rts: func(rts: u32, i: borrow<res>);
                borrow-to-cleanup: func(to-cleanup: u32, i: borrow<res>);
                u32-captured-rts: func(captured-rts: u32);
                u32-captured-imports: func(captured-imports: u32);
                u32-slf: func(slf: u32);
            }

            world w {
                import names;
                export names;
            }
        "#,
        world: "w",
    });
}

mod world_level_types {
    hyperlight_component_macro::host_bindgen!({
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
    hyperlight_component_macro::host_bindgen!({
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
    hyperlight_component_macro::host_bindgen!({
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

mod borrows_before_owned_resources {
    hyperlight_component_macro::host_bindgen!({
        inline: r#"
            package test:borrow-own;

            interface i {
                resource res {
                    constructor();
                    merge: func(other: res);
                    attach: func(x: other);
                }

                resource other;

                list-then-own: func(xs: list<borrow<res>>, x: res);
                in-one-param: func(x: tuple<borrow<res>, res>);
            }

            world w {
                import i;
            }
        "#,
        world: "w",
    });
}

mod deeply_nested {
    hyperlight_component_macro::host_bindgen!({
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
    hyperlight_component_macro::host_bindgen!({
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
