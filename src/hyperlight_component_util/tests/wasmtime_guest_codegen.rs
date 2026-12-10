// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hyperlight_component_util::etypes::{
    Defined, ExternDesc, Handleable, ImportExport, IntWidth, TypeBound, Tyvar, Value,
};
use hyperlight_component_util::{emit, guest, host, rtypes, util};

static TEMP_WASM_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fixture_path(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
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
#[should_panic(expected = "streams are not supported in wasmtime guest bindings")]
fn wasmtime_guest_codegen_rejects_streams() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:streams;

                world streams {
                    export forward: func(s: stream<u8>) -> stream<u8>;
                }
            "#
            .to_string(),
        ),
        Some("streams".to_string()),
        |kebab_name, ct| {
            emit::run_state(true, true, |s| {
                rtypes::emit_toplevel(s, &kebab_name, ct);
                guest::emit_toplevel(s, &kebab_name, ct);
            })
        },
    );
}

#[test]
#[should_panic(expected = "futures are not supported in wasmtime guest bindings")]
fn wasmtime_guest_codegen_rejects_futures() {
    util::read_wit_type(
        util::WitSource::Inline(
            r#"
                package test:futures;

                world futures {
                    export forward: func(f: future<u8>) -> future<u8>;
                }
            "#
            .to_string(),
        ),
        Some("futures".to_string()),
        |kebab_name, ct| {
            emit::run_state(true, true, |s| {
                rtypes::emit_toplevel(s, &kebab_name, ct);
                guest::emit_toplevel(s, &kebab_name, ct);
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
#[should_panic(expected = "async functions are not supported in wasmtime guest bindings")]
fn wasmtime_guest_codegen_rejects_async_functions() {
    util::read_wit_type(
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
        |kebab_name, ct| {
            emit::run_state(true, true, |s| {
                rtypes::emit_toplevel(s, &kebab_name, ct);
                guest::emit_toplevel(s, &kebab_name, ct);
            })
        },
    );
}
