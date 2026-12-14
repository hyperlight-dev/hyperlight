// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hyperlight_component_util::etypes::{
    Defined, ExternDesc, Func, Handleable, ImportExport, IntWidth, TypeBound, Tyvar, Value,
};
use hyperlight_component_util::{emit, guest, hl, host, rtypes, util};
use proc_macro2::TokenStream;
use quote::{format_ident, quote};

static TEMP_WASM_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture_path(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// Runs `f` in the state of wasmtime guest glue whose stream bridge is `crate::bridge`, and
/// returns the code that `f` emits, pretty-printed in the body of a function.
fn emit_wasmtime_glue(mut f: impl FnMut(&mut emit::State) -> TokenStream) -> String {
    let mut glue = TokenStream::new();

    emit::run_state(true, true, |s| {
        s.stream_bridge = Some(quote! { crate::bridge });
        glue = f(s);
    });

    let glue: syn::File =
        syn::parse2(quote! { fn glue() { #glue; } }).expect("generated Rust should parse");
    prettyplease::unparse(&glue)
}

/// Returns the generic parameters of the trait `name` in pretty-printed `generated` code, the
/// text between `pub trait <name><` and the trait's body.
///
/// Guest type aliases bound their parameters by `'static` too, so a search of the whole code
/// could match an alias instead of the trait.
fn trait_generics<'a>(generated: &'a str, name: &str) -> &'a str {
    let (_, rest) = generated
        .split_once(&format!("pub trait {name}<"))
        .unwrap_or_else(|| panic!("generated code should have a {name} trait"));
    let (generics, _) = rest
        .split_once('{')
        .expect("generated trait should have a body");

    generics
}

fn encode_wit_fixture_to_wasm(path: &Path) -> PathBuf {
    let mut resolve = wit_parser::Resolve::default();
    let (package, _) = resolve
        .push_path(path)
        .expect("WIT fixture should parse successfully");
    let wasm = wit_component::encode(&resolve, package, false).expect("WIT fixture should encode");
    let wasm_path = std::env::temp_dir().join(format!(
        "hyperlight-component-util-{}-{}-wit-fixture.wasm",
        std::process::id(),
        TEMP_WASM_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&wasm_path, wasm).expect("temporary wasm fixture should be written");
    wasm_path
}

#[test]
fn wasmtime_guest_codegen_emits_wasmtime_flags_macro() {
    let generated = util::read_wit_type(
        util::WitSource::Wit(PathBuf::from("../tests/rust_guests/witguest/guest.wit")),
        None,
        |kebab_name, ct| {
            // Mirrors the hyperlight-wasm guest-bindgen expansion path:
            // https://github.com/hyperlight-dev/hyperlight-wasm/blob/81e72f5920ebc23584097abfe24d05a40bf084cc/src/hyperlight_wasm_macro/src/lib.rs#L37-L38
            emit::run_state(true, true, |s| {
                rtypes::emit_toplevel(s, &kebab_name, ct);
                guest::emit_toplevel(s, &kebab_name, ct);
            })
        },
    );
    let generated: syn::File = syn::parse2(generated).expect("generated Rust should parse");
    let generated = prettyplease::unparse(&generated);

    assert!(generated.contains("::wasmtime::component::flags! {"));
    assert!(generated.contains("Smallflags {"));
    assert!(generated.contains("\"flag-a\""));
    assert!(generated.contains("const FLAG_A;"));
    assert!(generated.contains("\"flag-b\""));
    assert!(generated.contains("const FLAG_B;"));
    assert!(generated.contains("\"flag-c\""));
    assert!(generated.contains("const FLAG_C;"));
    assert!(!generated.contains("pub flag_a: bool"));
    assert!(!generated.contains("pub flag_b: bool"));
    assert!(!generated.contains("pub flag_c: bool"));
}

#[test]
fn read_wit_type_accepts_wasm_encoded_wit() {
    let wasm_path =
        encode_wit_fixture_to_wasm(&fixture_path("../tests/rust_guests/witguest/guest.wit"));
    let (kebab_name, has_import_or_export) = util::read_wit_type(
        util::WitSource::Wasm(wasm_path.clone()),
        None,
        |kebab_name, ct| {
            (
                kebab_name,
                !ct.imports.is_empty() || !ct.instance.unqualified.exports.is_empty(),
            )
        },
    );
    std::fs::remove_file(&wasm_path).expect("temporary wasm fixture should be removed");

    assert!(has_import_or_export);
    assert_eq!(kebab_name, "test:wit/test");
}

#[test]
fn read_wit_type_resolves_wit_package_deps() {
    util::read_wit_type(
        util::WitSource::Wit(PathBuf::from("../tests/rust_guests/witguest/with-deps")),
        None,
        |kebab_name, ct| {
            assert_eq!(kebab_name, "test:with-deps/with-deps");
            let shared_types = ct
                .imports
                .iter()
                .find(|import| import.kebab_name == "deps:shared/types")
                .expect("dependency interface should be imported");

            let ExternDesc::Instance(shared_types) = &shared_types.desc else {
                panic!("dependency import should be an interface instance");
            };
            let dep_record = shared_types
                .exports
                .iter()
                .find(|export| export.kebab_name == "dep-record")
                .expect("dependency interface type should be resolved");
            let ExternDesc::Type(Defined::Handleable(Handleable::Var(Tyvar::Bound(0)))) =
                &dep_record.desc
            else {
                panic!("dependency type should resolve to an imported type variable");
            };
            let TypeBound::Eq(Defined::Value(Value::Record(fields))) = &ct.uvars[0].bound else {
                panic!("dependency type variable should be bound to the resolved record");
            };
            assert_eq!(
                ct.uvars[0].origin.path.as_deref(),
                Some(
                    [
                        ImportExport::Export("dep-record"),
                        ImportExport::Import("deps:shared/types")
                    ]
                    .as_slice()
                )
            );
            assert_eq!(fields.len(), 1);
            assert_eq!(fields[0].name.name, "value");
            assert!(matches!(fields[0].ty, Value::String));
        },
    );
}

#[test]
fn read_wit_type_accepts_inline_wit() {
    let kebab_name = util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:inline-bindgen;

                world inline-world {
                    export types;
                }

                interface types {
                    record inline-record {
                        value: string,
                    }
                }
            "#
            .to_string(),
        ),
        Some("inline-world".to_string()),
        |kebab_name, ct| {
            assert!(
                ct.instance
                    .unqualified
                    .exports
                    .iter()
                    .any(|export| export.kebab_name == "test:inline-bindgen/types")
            );
            kebab_name
        },
    );

    assert_eq!(kebab_name, "test:inline-bindgen/inline-world");
}

#[test]
fn codegen_resolves_alias_chains_across_interfaces() {
    let source = r#"
        package test:alias-chain;

        interface types {
            type duration = u64;
        }

        interface clock {
            use types.{duration};

            now: func() -> duration;
        }

        interface api {
            use clock.{duration};

            wait: func(how-long: duration) -> duration;
        }

        world alias-chain {
            import api;
            export api;
        }
    "#;

    util::read_wit_type(
        util::WitSource::Inline(source.to_string()),
        Some("alias-chain".to_string()),
        |kebab_name, ct| {
            emit::run_state(false, false, |s| {
                rtypes::emit_toplevel(s, &kebab_name, ct);
                host::emit_toplevel(s, &kebab_name, ct);
            })
        },
    );

    util::read_wit_type(
        util::WitSource::Inline(source.to_string()),
        Some("alias-chain".to_string()),
        |kebab_name, ct| {
            emit::run_state(true, false, |s| {
                rtypes::emit_toplevel(s, &kebab_name, ct);
                guest::emit_toplevel(s, &kebab_name, ct);
            })
        },
    );
}

#[test]
fn read_wit_type_keeps_stream_and_future_payloads() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:payloads;

                world payloads {
                    export forward: func(s: stream<string>) -> future<stream<u8>>;
                }
            "#
            .to_string(),
        ),
        Some("payloads".to_string()),
        |_, ct| {
            let forward = ct
                .instance
                .unqualified
                .exports
                .iter()
                .find(|export| export.kebab_name == "forward")
                .expect("forward should be exported");
            let ExternDesc::Func(ft) = &forward.desc else {
                panic!("forward should be a function");
            };

            let Value::Stream(param) = &ft.params[0].ty else {
                panic!("the parameter should be a stream");
            };
            assert!(matches!(param.as_ref(), Some(Value::String)));

            let Some(Value::Future(result)) = &ft.result else {
                panic!("the result should be a future");
            };
            let Some(Value::Stream(result)) = result.as_ref() else {
                panic!("the future payload should be a stream");
            };
            assert!(matches!(result.as_ref(), Some(Value::U(IntWidth::I8))));
        },
    );
}

#[test]
#[should_panic(expected = "BorrowOutsideParam")]
fn read_wit_type_rejects_futures_of_borrows() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:futures;

                interface handles {
                    resource handle;

                    forward: func(f: future<borrow<handle>>);
                }

                world futures {
                    export handles;
                }
            "#
            .to_string(),
        ),
        Some("futures".to_string()),
        |_, _| (),
    );
}

#[test]
#[should_panic(expected = "BorrowOutsideParam")]
fn read_wit_type_rejects_streams_of_borrows() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:streams;

                interface handles {
                    resource handle;

                    forward: func(s: stream<borrow<handle>>);
                }

                world streams {
                    export handles;
                }
            "#
            .to_string(),
        ),
        Some("streams".to_string()),
        |_, _| (),
    );
}

#[test]
#[should_panic(expected = "AsyncConstructor")]
fn read_wit_type_rejects_async_constructors() {
    // WIT has no syntax for an async constructor.
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                (component
                  (type (component
                    (type (component
                      (type (instance
                        (export "r" (type (sub resource)))
                        (type (own 0))
                        (type (func async (result 1)))
                        (export "[constructor]r" (func (type 2)))
                      ))
                      (export "t:t/i" (instance (type 0)))
                    ))
                    (export "t:t/w" (component (type 0)))
                  ))
                  (export "w" (type 0))
                )
            "#
            .to_string(),
        ),
        None,
        |_, _| (),
    );
}

#[test]
#[should_panic(expected = "only stream<u8> is supported")]
fn rtypes_rejects_non_byte_streams() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:streams;

                world streams {
                    export forward: func(s: stream<string>) -> stream<string>;
                }
            "#
            .to_string(),
        ),
        Some("streams".to_string()),
        |kebab_name, ct| {
            emit::run_state(false, false, |s| rtypes::emit_toplevel(s, &kebab_name, ct))
        },
    );
}

#[test]
#[should_panic(expected = "future payloads cannot hold streams or futures")]
fn rtypes_rejects_futures_of_records_with_streams() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:futures;

                interface bodies {
                    record body {
                        contents: stream<u8>,
                    }

                    forward: func(f: future<body>);
                }

                world futures {
                    export bodies;
                }
            "#
            .to_string(),
        ),
        Some("futures".to_string()),
        |kebab_name, ct| {
            emit::run_state(false, false, |s| rtypes::emit_toplevel(s, &kebab_name, ct))
        },
    );
}

#[test]
#[should_panic(expected = "future payloads cannot hold streams or futures")]
fn rtypes_rejects_futures_of_futures() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:futures;

                world futures {
                    export forward: func(f: future<future<u8>>);
                }
            "#
            .to_string(),
        ),
        Some("futures".to_string()),
        |kebab_name, ct| {
            emit::run_state(false, false, |s| rtypes::emit_toplevel(s, &kebab_name, ct))
        },
    );
}

#[test]
fn wasmtime_guest_codegen_maps_streams_to_bridge_readers() {
    let generated = util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:streams;

                world streams {
                    export forward: func(contents: stream<u8>) -> stream<u8>;
                }
            "#
            .to_string(),
        ),
        Some("streams".to_string()),
        |kebab_name, ct| {
            emit::run_state(true, true, |s| {
                s.stream_bridge = Some(quote! { crate::bridge });
                rtypes::emit_toplevel(s, &kebab_name, ct);
            })
        },
    );
    let generated: syn::File = syn::parse2(generated).expect("generated Rust should parse");
    let generated = prettyplease::unparse(&generated);

    assert!(generated.contains("r#contents: crate::bridge::StreamReader<u8>,"));
    assert_eq!(
        generated.matches("crate::bridge::StreamReader<u8>").count(),
        2
    );
    assert!(!generated.contains("::hyperlight_common::stream::StreamReader"));
}

#[test]
fn wasmtime_guest_codegen_maps_futures_to_bridge_readers() {
    let generated = util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:futures;

                world futures {
                    export forward: func(
                        value: future<u32>,
                        text: future<string>,
                        done: future,
                    ) -> future<u32>;
                }
            "#
            .to_string(),
        ),
        Some("futures".to_string()),
        |kebab_name, ct| {
            emit::run_state(true, true, |s| {
                s.stream_bridge = Some(quote! { crate::bridge });
                rtypes::emit_toplevel(s, &kebab_name, ct);
            })
        },
    );
    let generated: syn::File = syn::parse2(generated).expect("generated Rust should parse");
    let generated = prettyplease::unparse(&generated);

    assert!(generated.contains("r#value: crate::bridge::FutureReader<u32>,"));
    assert!(generated.contains("r#text: crate::bridge::FutureReader<alloc::string::String>,"));
    assert!(generated.contains("r#done: crate::bridge::FutureReader<()>,"));
    assert_eq!(
        generated
            .matches("crate::bridge::FutureReader<u32>")
            .count(),
        2
    );
    assert!(!generated.contains("::hyperlight_common::future::FutureReader"));
}

#[test]
fn rtypes_maps_streams_and_futures_to_bridge_readers() {
    let generated = util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:streams;

                world streams {
                    export forward: func(contents: stream<u8>, done: future<u32>) -> stream<u8>;
                }
            "#
            .to_string(),
        ),
        Some("streams".to_string()),
        |kebab_name, ct| {
            emit::run_state(true, false, |s| {
                s.stream_bridge = Some(quote! { crate::bridge });
                rtypes::emit_toplevel(s, &kebab_name, ct);
            })
        },
    );
    let generated: syn::File = syn::parse2(generated).expect("generated Rust should parse");
    let generated = prettyplease::unparse(&generated);

    assert!(generated.contains("r#contents: crate::bridge::StreamReader<u8>,"));
    assert!(generated.contains("r#done: crate::bridge::FutureReader<u32>,"));
    assert!(!generated.contains("::hyperlight_common::stream::StreamReader"));
    assert!(!generated.contains("::hyperlight_common::future::FutureReader"));
}

#[test]
#[should_panic(expected = "wasmtime guest streams and futures need a bridge")]
fn wasmtime_guest_codegen_requires_a_bridge_for_stream_types() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:streams;

                world streams {
                    export forward: func(contents: stream<u8>) -> stream<u8>;
                }
            "#
            .to_string(),
        ),
        Some("streams".to_string()),
        |kebab_name, ct| emit::run_state(true, true, |s| rtypes::emit_toplevel(s, &kebab_name, ct)),
    );
}

#[test]
#[should_panic(expected = "only stream<u8> is supported")]
fn wasmtime_guest_codegen_rejects_non_byte_streams() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:streams;

                world streams {
                    export forward: func(s: stream<string>) -> stream<string>;
                }
            "#
            .to_string(),
        ),
        Some("streams".to_string()),
        |kebab_name, ct| {
            emit::run_state(true, true, |s| {
                s.stream_bridge = Some(quote! { crate::bridge });
                rtypes::emit_toplevel(s, &kebab_name, ct);
            })
        },
    );
}

#[test]
#[should_panic(expected = "async function results cannot hold streams or futures")]
fn rtypes_rejects_async_stream_results() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:streams;

                world streams {
                    export forward: async func() -> stream<u8>;
                }
            "#
            .to_string(),
        ),
        Some("streams".to_string()),
        |kebab_name, ct| {
            emit::run_state(false, false, |s| rtypes::emit_toplevel(s, &kebab_name, ct))
        },
    );
}

#[test]
#[should_panic(expected = "async function parameters cannot hold borrows")]
fn rtypes_rejects_async_borrow_params() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:calls;

                interface handles {
                    resource handle;

                    inspect: async func(h: borrow<handle>) -> u32;
                }

                world calls {
                    import handles;
                }
            "#
            .to_string(),
        ),
        Some("calls".to_string()),
        |kebab_name, ct| {
            emit::run_state(false, false, |s| rtypes::emit_toplevel(s, &kebab_name, ct))
        },
    );
}

#[test]
#[should_panic(expected = "async function parameters cannot hold borrows")]
fn rtypes_rejects_async_methods() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:calls;

                interface handles {
                    resource handle {
                        get: async func() -> u32;
                    }
                }

                world calls {
                    import handles;
                }
            "#
            .to_string(),
        ),
        Some("calls".to_string()),
        |kebab_name, ct| {
            emit::run_state(false, false, |s| rtypes::emit_toplevel(s, &kebab_name, ct))
        },
    );
}

#[test]
fn wasmtime_guest_codegen_accepts_async_functions() {
    let generated = util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:calls;

                world calls {
                    export add-one: async func(x: u32) -> u32;
                }
            "#
            .to_string(),
        ),
        Some("calls".to_string()),
        |kebab_name, ct| emit::run_state(true, true, |s| rtypes::emit_toplevel(s, &kebab_name, ct)),
    );
    let generated: syn::File = syn::parse2(generated).expect("generated Rust should parse");
    let generated = prettyplease::unparse(&generated);

    assert!(generated.contains("fn r#add_one("));
    assert!(generated.contains(") -> impl core::future::Future<"));
}

#[test]
fn wasmtime_guest_codegen_bounds_interface_trait_parameters_by_static() {
    let generated = util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:calls;

                interface types {
                    resource response;
                }

                interface handler {
                    use types.{response};

                    handle: async func() -> response;
                }

                world calls {
                    export handler;
                }
            "#
            .to_string(),
        ),
        Some("calls".to_string()),
        |kebab_name, ct| emit::run_state(true, true, |s| rtypes::emit_toplevel(s, &kebab_name, ct)),
    );
    let generated: syn::File = syn::parse2(generated).expect("generated Rust should parse");
    let generated = prettyplease::unparse(&generated);

    assert!(trait_generics(&generated, "Handler").contains("Response: 'static"));
}

#[test]
fn wasmtime_guest_codegen_bounds_resource_trait_parameters_by_static() {
    let generated = util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:calls;

                interface types {
                    resource response;
                }

                interface handler {
                    use types.{response};

                    resource responder {
                        respond: static async func() -> response;
                    }
                }

                world calls {
                    export handler;
                }
            "#
            .to_string(),
        ),
        Some("calls".to_string()),
        |kebab_name, ct| emit::run_state(true, true, |s| rtypes::emit_toplevel(s, &kebab_name, ct)),
    );
    let generated: syn::File = syn::parse2(generated).expect("generated Rust should parse");
    let generated = prettyplease::unparse(&generated);

    assert!(trait_generics(&generated, "Responder").contains("Response: 'static"));
}

#[test]
fn wasmtime_guest_codegen_bounds_resource_types_by_static() {
    let generated = util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:calls;

                interface types {
                    resource response;
                }

                world calls {
                    import types;
                }
            "#
            .to_string(),
        ),
        Some("calls".to_string()),
        |kebab_name, ct| emit::run_state(true, true, |s| rtypes::emit_toplevel(s, &kebab_name, ct)),
    );
    let generated: syn::File = syn::parse2(generated).expect("generated Rust should parse");
    let generated = prettyplease::unparse(&generated);

    assert!(generated.contains("type T: ::core::marker::Send + 'static;"));
}

#[test]
fn wasmtime_guest_codegen_bridges_marshaled_streams() {
    let stream = Value::Stream(Box::new(Some(Value::U(IntWidth::I8))));

    let glue =
        emit_wasmtime_glue(|s| hl::emit_hl_marshal_param(s, format_ident!("contents"), &stream));

    assert!(glue.contains(
        "let contents_reader = crate::bridge::stream_to_hl(&mut __hl_bridge_cx, contents);"
    ));
    assert!(glue.contains("__hl_readers.push(contents_reader);"));
}

#[test]
fn wasmtime_guest_codegen_bridges_unmarshaled_streams() {
    let stream = Value::Stream(Box::new(Some(Value::U(IntWidth::I8))));

    let glue =
        emit_wasmtime_glue(|s| hl::emit_hl_unmarshal_param(s, format_ident!("contents"), &stream));

    assert!(
        glue.contains("(crate::bridge::stream_from_hl(&mut __hl_bridge_cx, contents_reader), 4)")
    );
}

#[test]
fn wasmtime_guest_codegen_bridges_marshaled_futures() {
    let future = Value::Future(Box::new(Some(Value::U(IntWidth::I32))));

    let glue =
        emit_wasmtime_glue(|s| hl::emit_hl_marshal_param(s, format_ident!("value"), &future));

    assert!(
        glue.contains(
            "let value_future = crate::bridge::future_to_hl(&mut __hl_bridge_cx, value);"
        )
    );
    assert!(glue.contains("::hyperlight_common::future::FutureReader::into_stream_with("));
    assert!(glue.contains("value_future,"));
    assert!(glue.contains("__hl_readers.push(value_future_stream);"));
    assert!(!glue.contains("stream_to_hl"));
}

#[test]
fn wasmtime_guest_codegen_bridges_unmarshaled_futures() {
    let future = Value::Future(Box::new(Some(Value::U(IntWidth::I32))));

    let glue =
        emit_wasmtime_glue(|s| hl::emit_hl_unmarshal_param(s, format_ident!("value"), &future));

    assert!(glue.contains("crate::bridge::future_from_hl("));
    assert!(glue.contains("&mut __hl_bridge_cx,"));
    assert!(glue.contains("::hyperlight_common::future::FutureReader::from_stream_with("));
    assert!(glue.contains("value_reader,"));
    assert!(!glue.contains("stream_from_hl"));
}

#[test]
fn wasmtime_guest_codegen_skips_the_bridge_for_async_results() {
    let ft = Func {
        async_: true,
        params: Vec::new(),
        result: Some(Value::U(IntWidth::I32)),
    };

    let glue =
        emit_wasmtime_glue(|s| hl::emit_hl_marshal_lowered_result(s, format_ident!("ret"), &ft));

    assert!(glue.contains("::hyperlight_common::future::FutureReader::into_stream_with("));
    assert!(glue.contains("__hl_readers.push(ret_stream);"));
    assert!(!glue.contains("future_to_hl"));
}

#[test]
fn wasmtime_guest_codegen_bridges_futures_in_sync_results() {
    let ft = Func {
        async_: false,
        params: Vec::new(),
        result: Some(Value::Future(Box::new(Some(Value::U(IntWidth::I32))))),
    };

    let glue =
        emit_wasmtime_glue(|s| hl::emit_hl_marshal_lowered_result(s, format_ident!("ret"), &ft));

    assert!(
        glue.contains("let ret_future = crate::bridge::future_to_hl(&mut __hl_bridge_cx, ret);")
    );
}

#[test]
fn wasmtime_guest_codegen_skips_the_bridge_for_unmarshaled_async_results() {
    let ft = Func {
        async_: true,
        params: Vec::new(),
        result: Some(Value::U(IntWidth::I32)),
    };

    let glue =
        emit_wasmtime_glue(|s| hl::emit_hl_unmarshal_lowered_result(s, format_ident!("ret"), &ft));

    assert!(glue.contains("::hyperlight_common::future::FutureReader::from_stream_with("));
    assert!(glue.contains("ret_reader,"));
    assert!(!glue.contains("future_from_hl"));
}

#[test]
fn wasmtime_guest_codegen_bridges_futures_in_unmarshaled_sync_results() {
    let ft = Func {
        async_: false,
        params: Vec::new(),
        result: Some(Value::Future(Box::new(Some(Value::U(IntWidth::I32))))),
    };

    let glue =
        emit_wasmtime_glue(|s| hl::emit_hl_unmarshal_lowered_result(s, format_ident!("ret"), &ft));

    assert!(glue.contains("crate::bridge::future_from_hl("));
    assert!(glue.contains("&mut __hl_bridge_cx,"));
}

#[test]
#[should_panic(expected = "wasmtime guest streams and futures need a bridge")]
fn wasmtime_guest_codegen_requires_a_bridge_to_marshal_streams() {
    let stream = Value::Stream(Box::new(Some(Value::U(IntWidth::I8))));

    emit::run_state(true, true, |s| {
        hl::emit_hl_marshal_param(s, format_ident!("contents"), &stream);
    });
}
