// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::func::Bytes;
#[allow(deprecated)]
use hyperlight_host::sandbox::SandboxConfiguration;
use hyperlight_host::{HyperlightError, Result, Sandbox, SandboxBuilder, new_error};
use hyperlight_testing::{c_simple_guest_as_pathbuf, simple_guest_as_pathbuf};

pub mod common; // pub to disable dead_code warning
use crate::common::{
    with_all_guests, with_all_sandboxes, with_c_sandbox, with_c_sandbox_from, with_rust_sandbox,
    with_rust_sandbox_from, with_rust_uninit_sandbox, with_rust_uninit_sandbox_cfg,
    with_test_entropy,
};

#[test]
fn libc_stubs_handle_empty_writes_and_clock_outputs() {
    with_c_sandbox(|mut sandbox| {
        let result: i32 = sandbox.call("CheckLibcStubs", ()).unwrap();
        assert_eq!(result, 0);
    });
}

#[test]
fn guest_getentropy_fills_buffer() {
    with_c_sandbox(|mut sandbox| {
        let filled: bool = sandbox.call("CheckGetentropy", ()).unwrap();
        assert!(filled, "Guest entropy is unavailable");
    });
}

#[test]
fn c_sandbox_registers_host_entropy_only_without_hardware_rng() {
    with_c_sandbox(|mut sandbox| {
        let has_hardware_entropy: bool = sandbox.call("HasHardwareEntropy", ()).unwrap();
        let result: i32 = sandbox
            .call("CheckHostGetentropy", !has_hardware_entropy)
            .unwrap();
        assert_eq!(result, 0);
    });
}

#[test]
fn guest_host_entropy_fills_buffer() {
    with_c_sandbox_from(with_test_entropy, |mut sandbox| {
        let result: i32 = sandbox.call("CheckHostGetentropy", true).unwrap();
        assert_eq!(result, 0);
    });
}

#[test]
fn guest_host_entropy_checks_chunked_response_length() {
    for len in [255, 256, 257] {
        with_c_sandbox_from(
            |builder| {
                builder.host_function("HostGetEntropy", move |_requested: i32| {
                    vec![
                        Bytes::from(vec![0x42; len / 2]),
                        Bytes::from(vec![0x43; len - len / 2]),
                    ]
                })
            },
            |mut sandbox| {
                let result: i32 = sandbox.call("CheckHostGetentropy", len == 256).unwrap();
                assert_eq!(result, 0);
            },
        );
    }
}

#[test]
fn guest_host_entropy_is_not_registered_by_default() {
    let mut sandbox = SandboxBuilder::from_file(c_simple_guest_as_pathbuf())
        .build()
        .unwrap();
    let result: i32 = sandbox.call("CheckHostGetentropy", false).unwrap();
    assert_eq!(result, 0);
}

#[test]
fn guest_host_entropy_failure_preserves_buffer() {
    with_c_sandbox_from(
        |builder| {
            builder.host_function("HostGetEntropy", |_len: i32| -> Result<Vec<Bytes>> {
                Err(new_error!("entropy source unavailable"))
            })
        },
        |mut sandbox| {
            let result: i32 = sandbox.call("CheckHostGetentropy", false).unwrap();
            assert_eq!(result, 0);
        },
    );
}

#[test]
fn guest_host_entropy_rejects_bad_response_lengths() {
    for len in [0, 255, 257] {
        with_c_sandbox_from(
            |builder| {
                builder.host_function("HostGetEntropy", move |_requested: i32| {
                    vec![Bytes::from(vec![0x42; len])]
                })
            },
            |mut sandbox| {
                let result: i32 = sandbox.call("CheckHostGetentropy", false).unwrap();
                assert_eq!(result, 0);
            },
        );
    }
}

#[test]
fn arc4random_abort_reports_entropy_failure() {
    with_c_sandbox(|mut sandbox| {
        let error = sandbox.call::<i32>("CheckArc4randomAbort", ()).unwrap_err();
        assert!(
            matches!(error, HyperlightError::GuestAborted(_, ref message)
                if message == "arc4random: getentropy failed"),
            "{error:?}"
        );
    });
}

#[test]
fn arc4random_entropy_failure_aborts_without_hardware_rng() {
    let mut sandbox = SandboxBuilder::from_file(c_simple_guest_as_pathbuf())
        .build()
        .unwrap();
    if sandbox.call::<bool>("HasHardwareEntropy", ()).unwrap() {
        return;
    }
    let error = sandbox.call::<String>("NextArc4random", ()).unwrap_err();
    assert!(
        matches!(error, HyperlightError::GuestAborted(_, ref message)
            if message == "arc4random: getentropy failed"),
        "{error:?}"
    );
}

#[test]
fn arc4random_reseeds_buffered_state_on_every_restore() {
    with_c_sandbox(|mut sandbox| {
        let _: String = sandbox.call("NextArc4random", ()).unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        let original: String = sandbox.call("NextArc4random", ()).unwrap();
        sandbox.restore(snapshot.clone()).unwrap();
        let first: String = sandbox.call("NextArc4random", ()).unwrap();
        sandbox.restore(snapshot).unwrap();
        let second: String = sandbox.call("NextArc4random", ()).unwrap();
        assert_ne!(original, first);
        assert_ne!(first, second);
    });
}

#[test]
fn arc4random_reseeds_buffered_state_in_persisted_clones() {
    with_c_sandbox_from(with_test_entropy, |mut sandbox| {
        let _: String = sandbox.call("NextArc4random", ()).unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let tag = hyperlight_host::sandbox::snapshot::OciTag::new("latest").unwrap();
        snapshot.save(directory.path(), &tag).unwrap();
        let snapshot = Arc::new(
            hyperlight_host::sandbox::snapshot::Snapshot::checked_load(directory.path(), tag)
                .unwrap(),
        );
        let mut first = with_test_entropy(SandboxBuilder::from_snapshot(snapshot.clone()))
            .build()
            .unwrap();
        let mut second = with_test_entropy(SandboxBuilder::from_snapshot(snapshot))
            .build()
            .unwrap();
        let first: String = first.call("NextArc4random", ()).unwrap();
        let second: String = second.call("NextArc4random", ()).unwrap();
        assert_ne!(first, second);
    });
}

#[test]
fn pass_byte_array() {
    with_all_sandboxes(|mut sandbox| {
        const LEN: usize = 10;
        let bytes = vec![1u8; LEN];
        let res = sandbox
            .call::<Vec<Bytes>>("SetByteArrayToZero", &bytes)
            .expect("Expected bytes")
            .concat();
        assert_eq!(res, [0; LEN]);

        sandbox
            .call::<i32>("SetByteArrayToZeroNoLength", &bytes)
            .unwrap_err(); // missing length param
    });
}

#[test]
#[allow(deprecated)]
fn fragmented_control_round_trip_releases_buffers() {
    // The control body exceeds the four inline segment slots.
    let input = "x".repeat(5 * SandboxConfiguration::DEFAULT_H2G_BUFFER_SIZE);

    with_all_guests(|path| {
        let mut sbox = SandboxBuilder::from_file(path)
            .scratch_size(512 * 1024)
            .build()
            .unwrap();

        for _ in 0..3 {
            let output: String = sbox.call("Echo", input.as_str()).unwrap();
            assert_eq!(output, input);
        }

        sbox.snapshot().unwrap();
    });
}

#[test]
fn float_roundtrip() {
    let doubles = [
        0.0,
        -0.0,
        1.0,
        -1.0,
        std::f64::consts::PI,
        -std::f64::consts::PI,
        -1231.43821,
        f64::MAX,
        f64::MIN,
        f64::EPSILON,
        f64::INFINITY,
        -f64::INFINITY,
        f64::NAN,
        -f64::NAN,
    ];
    let floats = [
        0.0,
        -0.0,
        1.0,
        -1.0,
        std::f32::consts::PI,
        -std::f32::consts::PI,
        -1231.4382,
        f32::MAX,
        f32::MIN,
        f32::EPSILON,
        f32::INFINITY,
        -f32::INFINITY,
        f32::NAN,
        -f32::NAN,
    ];
    with_all_sandboxes(|mut sandbox| {
        for f in doubles.iter() {
            let res: f64 = sandbox.call("EchoDouble", *f).unwrap();

            assert_eq!(
                res.to_bits(),
                f.to_bits(),
                "Expected {:?} but got {:?}",
                f,
                res
            );
        }
        for f in floats.iter() {
            let res: f32 = sandbox.call("EchoFloat", *f).unwrap();

            assert_eq!(
                res.to_bits(),
                f.to_bits(),
                "Expected {:?} but got {:?}",
                f,
                res
            );
        }
    });
}

#[test]
fn invalid_guest_function_name() {
    with_all_sandboxes(|mut sandbox| {
        let fn_name = "FunctionDoesntExist";
        let res = sandbox.call::<i32>(fn_name, ());
        assert!(
            matches!(res.unwrap_err(), HyperlightError::GuestError(hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode::GuestFunctionNotFound, error_name) if error_name == fn_name)
        );
    });
}

#[test]
fn set_static() {
    with_all_guests(|path| {
        let mut sandbox = SandboxBuilder::from_file(path)
            .scratch_size(0x100C000)
            .build()
            .unwrap();
        let fn_name = "SetStatic";
        let res = sandbox.call::<i32>(fn_name, ());
        assert!(res.is_ok());
        // the result is the size of the static array in the guest
        assert_eq!(res.unwrap(), 1024 * 1024);
    });
}

#[test]
fn multiple_parameters() {
    let (tx, rx) = channel();
    let writer = move |msg: String| {
        tx.send(msg).unwrap();
        0
    };

    let args = (
        ("1", "arg1:1"),
        (2_i32, "arg2:2"),
        (3_i64, "arg3:3"),
        ("4", "arg4:4"),
        ("5", "arg5:5"),
        (true, "arg6:true"),
        (false, "arg7:false"),
        (8_u32, "arg8:8"),
        (9_u64, "arg9:9"),
        (10_i32, "arg10:10"),
        (3.123_f32, "arg11:3.123"),
    );

    macro_rules! test_case {
        ($sandbox:ident, $rx:ident, $name:literal, ($($p:ident),+)) => {{
            let ($($p),+, ..) = args;
            let _res: i32 = $sandbox.call($name, ($($p.0,)+)).unwrap();
            let output = $rx.try_recv().unwrap();
            assert_eq!(output, format!("Message: {}.", [$($p.1),+].join(" ")));
        }};
    }

    with_all_guests(|path| {
        let mut sb = SandboxBuilder::from_file(path)
            .host_print(writer.clone())
            .build()
            .unwrap();
        test_case!(sb, rx, "PrintTwoArgs", (a, b));
        test_case!(sb, rx, "PrintThreeArgs", (a, b, c));
        test_case!(sb, rx, "PrintFourArgs", (a, b, c, d));
        test_case!(sb, rx, "PrintFiveArgs", (a, b, c, d, e));
        test_case!(sb, rx, "PrintSixArgs", (a, b, c, d, e, f));
        test_case!(sb, rx, "PrintSevenArgs", (a, b, c, d, e, f, g));
        test_case!(sb, rx, "PrintEightArgs", (a, b, c, d, e, f, g, h));
        test_case!(sb, rx, "PrintNineArgs", (a, b, c, d, e, f, g, h, i));
        test_case!(sb, rx, "PrintTenArgs", (a, b, c, d, e, f, g, h, i, j));
        test_case!(sb, rx, "PrintElevenArgs", (a, b, c, d, e, f, g, h, i, j, k));
    });
}

#[test]
fn guest_function_with_thirty_two_parameters() {
    with_rust_sandbox(|mut sandbox| {
        let sum: i32 = sandbox
            .call(
                "SumThirtyTwoArgs",
                (
                    1_i32, 2_i32, 3_i32, 4_i32, 5_i32, 6_i32, 7_i32, 8_i32, 9_i32, 10_i32, 11_i32,
                    12_i32, 13_i32, 14_i32, 15_i32, 16_i32, 17_i32, 18_i32, 19_i32, 20_i32, 21_i32,
                    22_i32, 23_i32, 24_i32, 25_i32, 26_i32, 27_i32, 28_i32, 29_i32, 30_i32, 31_i32,
                    32_i32,
                ),
            )
            .unwrap();
        assert_eq!(sum, (1..=32).sum::<i32>());
    });
}

#[test]
fn incorrect_parameter_type() {
    with_all_sandboxes(|mut sandbox| {
        let res = sandbox.call::<i32>(
            "Echo", 2_i32, // should be string
        );

        assert!(matches!(
            res.unwrap_err(),
            HyperlightError::GuestError(
                hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode::GuestFunctionParameterTypeMismatch,
                msg
            ) if msg == "Expected parameter type String for parameter index 0 of function Echo but got Int."
        ));
    });
}

#[test]
fn incorrect_parameter_num() {
    with_all_sandboxes(|mut sandbox| {
        let res = sandbox.call::<i32>("Echo", ("1", 2_i32));
        assert!(matches!(
            res.unwrap_err(),
            HyperlightError::GuestError(
                hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode::GuestFunctionIncorrecNoOfParameters,
                msg
            ) if msg == "Called function Echo with 2 parameters but it takes 1."
        ));
    });
}

#[test]
fn small_scratch_sandbox() {
    let a = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .scratch_size(0x1000)
        .build();

    assert!(matches!(
        a.unwrap_err(),
        HyperlightError::MemoryRequestTooSmall(..)
    ));
}

#[test]
fn custom_guest_dispatch_is_working() {
    with_all_sandboxes(|mut sandbox| {
        let res: i32 = sandbox
            .call::<i32>("ThisIsNotARealFunctionButTheNameIsImportant", ())
            .unwrap();
        assert_eq!(res, 99);
    });
}

#[test]
fn host_call_name_conversion_can_log() {
    let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .guest_log_level(tracing_core::LevelFilter::INFO)
        .host_function("HostEchoI32", |value: i32| value)
        .build()
        .unwrap();

    assert_eq!(
        sandbox.call::<i32>("CallHostWithLoggingName", 42).unwrap(),
        42
    );
}

#[test]
fn host_return_conversion_can_call_host() {
    // The guest's TryFrom implementation calls HostNoOp while converting an integer.
    let calls = Arc::new(AtomicUsize::new(0));
    let callback_calls = calls.clone();
    let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .host_function("HostEchoI32", |value: i32| value)
        .host_function("HostNoOp", move || {
            callback_calls.fetch_add(1, Ordering::Relaxed);
        })
        .build()
        .unwrap();

    let value: i32 = sbox.call("ConvertHostReturnWithHostCall", 42).unwrap();
    assert_eq!(value, 42);
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    // Both calls release their transport state for the next guest entry.
    sbox.call::<()>("RoundTripHostNoOp", ()).unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[test]
fn dynamic_host_calls_borrow_payloads_and_propagate_errors() {
    let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .host_function("HostEchoVecBytes", |chunks: Vec<Bytes>| chunks)
        .host_function("DynamicEcho", |message: String, chunks: Vec<Bytes>| {
            assert_eq!(message, "borrowed text");
            chunks
        })
        .host_function("WrongReturn", |_: String, _: Vec<Bytes>| 42i32)
        .build()
        .unwrap();

    for len in [0, 6 * 1024] {
        let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let typed: Vec<Bytes> = sandbox.call("RoundTripHostVecBytes", &input).unwrap();
        let output: Vec<Bytes> = sandbox
            .call("CallHostDynamic", ("DynamicEcho", "borrowed text", &input))
            .unwrap();
        assert_eq!(output.concat(), input);
        assert_eq!(output.concat(), typed.concat());
    }

    // Both paths share the bounded space for a request and its response.
    let large = vec![0u8; 24 * 1024];
    let typed_error = sandbox
        .call::<Vec<Bytes>>("RoundTripHostVecBytes", &large)
        .unwrap_err();
    let dynamic_error = sandbox
        .call::<Vec<Bytes>>("CallHostDynamic", ("DynamicEcho", "borrowed text", &large))
        .unwrap_err();
    assert!(matches!(
        typed_error,
        HyperlightError::GuestError(ErrorCode::HostFunctionError, _)
    ));
    assert_eq!(typed_error.to_string(), dynamic_error.to_string());

    let error = sandbox
        .call::<Vec<Bytes>>("CallHostDynamic", ("Missing", "", b""))
        .unwrap_err();
    assert!(matches!(
        error,
        HyperlightError::GuestError(ErrorCode::HostFunctionError, _)
    ));

    let error = sandbox
        .call::<Vec<Bytes>>("CallHostDynamic", ("WrongReturn", "", b""))
        .unwrap_err();
    assert!(
        matches!(error, HyperlightError::GuestError(ErrorCode::GuestError, message)
        if message.contains("host return value type mismatch"))
    );

    let output: Vec<Bytes> = sandbox
        .call(
            "CallHostDynamic",
            ("DynamicEcho", "borrowed text", b"after errors"),
        )
        .unwrap();
    assert_eq!(output.concat(), b"after errors");
}

#[test]
fn c_byte_chunks_concat_keeps_contents_and_order() {
    with_c_sandbox(|mut sbox| {
        // 24 KiB spans several H2G buffers, so the guest receives several chunks.
        let input: Vec<u8> = (0..24 * 1024).map(|i| (i % 251) as u8).collect();
        let joined = sbox
            .call::<Vec<Bytes>>("ConcatByteChunks", &input)
            .unwrap()
            .concat();
        assert_eq!(joined, input);

        let empty = sbox.call::<Vec<Bytes>>("ConcatByteChunks", b"").unwrap();
        assert!(empty.concat().is_empty());
    });
}

#[test]
fn c_registered_null_returns_guest_error() {
    with_c_sandbox(|mut sbox| {
        // A registered callback has no implicit "function not found" fallback.
        let error = sbox.call::<()>("ReturnNull", ()).unwrap_err();
        assert!(matches!(
            error,
            HyperlightError::GuestError(ErrorCode::GuestError, message)
                if message == "C guest function \"ReturnNull\" returned null"
        ));

        // A callback error leaves the sandbox usable.
        let value: String = sbox.call("Echo", "ready").unwrap();
        assert_eq!(value, "ready");
    });
}

#[test]
fn c_registered_error_overrides_null() {
    with_c_sandbox(|mut sbox| {
        // The explicit error takes precedence over the registered-null diagnostic.
        let error = sbox.call::<()>("ReturnNullWithError", ()).unwrap_err();
        assert!(matches!(
            error,
            HyperlightError::GuestError(ErrorCode::GuestError, message)
                if message == "C registered error"
        ));

        // The next dispatch must not inherit the consumed error.
        let value: String = sbox.call("Echo", "ready").unwrap();
        assert_eq!(value, "ready");
    });
}

#[test]
fn c_fallback_error_overrides_null() {
    with_c_sandbox(|mut sbox| {
        // The fallback's explicit error takes precedence over function-not-found.
        let error = sbox.call::<()>("FallbackNullWithError", ()).unwrap_err();
        assert!(matches!(
            error,
            HyperlightError::GuestError(ErrorCode::GuestError, message)
                if message == "C fallback error"
        ));

        // The next dispatch must not inherit the consumed error.
        let value: String = sbox.call("Echo", "ready").unwrap();
        assert_eq!(value, "ready");
    });
}

/// Scratch small enough that leaked call results exhaust it.
const LEAK_TEST_SCRATCH_SIZE: usize = 400 * 1024;

#[test]
fn c_registered_error_drops_returned_value() {
    with_c_sandbox_from(
        |builder| builder.scratch_size(LEAK_TEST_SCRATCH_SIZE),
        |mut sbox| {
            // 32 leaked 16 KiB results would exceed `LEAK_TEST_SCRATCH_SIZE`.
            for _ in 0..32 {
                let error = sbox
                    .call::<Vec<Bytes>>("ReturnValueWithError", ())
                    .unwrap_err();
                assert!(matches!(
                    error,
                    HyperlightError::GuestError(ErrorCode::GuestError, message)
                        if message == "C registered error"
                ));
            }

            // The final error must also leave the next dispatch usable.
            let value: String = sbox.call("Echo", "ready").unwrap();
            assert_eq!(value, "ready");
        },
    );
}

#[test]
fn c_fallback_error_drops_returned_value() {
    with_c_sandbox_from(
        |builder| builder.scratch_size(LEAK_TEST_SCRATCH_SIZE),
        |mut sbox| {
            // 32 leaked 16 KiB results would exceed `LEAK_TEST_SCRATCH_SIZE`.
            for _ in 0..32 {
                let error = sbox
                    .call::<Vec<Bytes>>("FallbackValueWithError", ())
                    .unwrap_err();
                assert!(matches!(
                    error,
                    HyperlightError::GuestError(ErrorCode::GuestError, message)
                        if message == "C fallback error"
                ));
            }

            // The final error must also leave the next dispatch usable.
            let value: String = sbox.call("Echo", "ready").unwrap();
            assert_eq!(value, "ready");
        },
    );
}

#[test]
fn c_guest_error_preserves_saved_host_return() {
    with_c_sandbox_from(
        |builder| builder.host_function("HostInt", || 42),
        |mut sbox| {
            // Leave a host result unread while reporting a separate dispatch error.
            let error = sbox.call::<()>("StashHostReturnAndError", ()).unwrap_err();
            assert!(matches!(
                error,
                HyperlightError::GuestError(ErrorCode::GuestError, message)
                    if message == "C dispatch error"
            ));

            // Starting another dispatch clears errors, not the saved host result.
            let value: i32 = sbox.call("ReadStashedHostReturn", ()).unwrap();
            assert_eq!(value, 42);
        },
    );
}

#[test]
fn c_saved_host_return_survives_restore() {
    with_c_sandbox_from(
        |builder| builder.host_function("HostInt", || 42),
        |mut sbox| {
            // Capture the unread host result in ordinary guest state.
            let error = sbox.call::<()>("StashHostReturnAndError", ()).unwrap_err();
            assert!(matches!(
                error,
                HyperlightError::GuestError(ErrorCode::GuestError, message)
                    if message == "C dispatch error"
            ));
            let snapshot = sbox.snapshot().unwrap();

            // The getter consumes the saved result.
            let value: i32 = sbox.call("ReadStashedHostReturn", ()).unwrap();
            assert_eq!(value, 42);

            // Restoring the snapshot makes that result available again.
            sbox.restore(snapshot).unwrap();
            let value: i32 = sbox.call("ReadStashedHostReturn", ()).unwrap();
            assert_eq!(value, 42);
        },
    );
}

fn simple_test_helper() {
    let messages = Arc::new(Mutex::new(Vec::new()));
    let messages_clone = messages.clone();
    let writer = move |msg: String| {
        let len = msg.len();
        let mut lock = messages_clone
            .try_lock()
            .map_err(|_| new_error!("Error locking"))
            .unwrap();
        lock.push(msg);
        len as i32
    };

    let message = "hello";
    let message2 = "world";

    with_all_guests(|path| {
        let mut sandbox = SandboxBuilder::from_file(path)
            .host_print(writer.clone())
            .build()
            .unwrap();
        let res: i32 = sandbox.call("PrintOutput", message).unwrap();
        assert_eq!(res, 5);

        let res: String = sandbox.call("Echo", message2).unwrap();
        assert_eq!(res, "world");

        let buffer = [1u8, 2, 3, 4, 5, 6];
        let res = sandbox
            .call::<Vec<Bytes>>("GetSizePrefixedBuffer", &buffer)
            .unwrap()
            .concat();
        assert_eq!(res, buffer);
    });

    let expected_calls = 2; // Once per guest (rust + c)

    assert_eq!(messages.try_lock().unwrap().len(), expected_calls);

    assert!(
        messages
            .try_lock()
            .unwrap()
            .iter()
            .all(|msg| msg == message)
    );
}

#[test]
fn simple_test() {
    simple_test_helper();
}

#[test]
fn simple_test_parallel() {
    const NUM_RUNS: usize = 50;
    let num_threads: usize =
        if cfg!(target_arch = "aarch64") && hyperlight_host::__private::is_mshv() {
            24
        } else {
            NUM_RUNS
        };

    let handles: Vec<_> = (0..num_threads)
        .map(|worker| {
            std::thread::spawn(move || {
                for _ in (worker..NUM_RUNS).step_by(num_threads) {
                    simple_test_helper();
                }
            })
        })
        .collect();

    for handle in handles {
        handle.join().unwrap();
    }
}

fn callback_test_helper() {
    with_all_guests(|path| {
        // create host function
        let (tx, rx) = channel();
        let mut init_sandbox = SandboxBuilder::from_file(path)
            .host_function("HostMethod1", move |msg: String| {
                let len = msg.len();
                tx.send(msg).unwrap();
                Ok(len as i32)
            })
            .build()
            .unwrap();

        // call guest function that calls host function
        let msg = "Hello world";
        init_sandbox.call::<i32>("GuestMethod1", msg).unwrap();

        let messages = rx.try_iter().collect::<Vec<_>>();
        assert_eq!(messages, [format!("Hello from GuestFunction1, {msg}")]);
    });
}

#[test]
fn callback_test() {
    callback_test_helper();
}

#[test]
fn host_external_bytes_round_trip() {
    with_rust_uninit_sandbox(|mut sandbox| {
        sandbox
            .register("HostEchoVecBytes", |value: Vec<Bytes>| value)
            .unwrap();

        sandbox
            .register("HostEchoByteChunks", |value: Vec<Bytes>| value)
            .unwrap();

        sandbox.register("HostNoOp", || {}).unwrap();
        let mut sandbox = sandbox.evolve().unwrap();
        let expected: Vec<u8> = (0..6 * 1024).map(|index| (index % 251) as u8).collect();

        let contiguous = sandbox
            .call::<Vec<Bytes>>("RoundTripHostVecBytes", &expected)
            .unwrap()
            .concat();

        assert_eq!(contiguous, expected);

        let input = vec![
            Bytes::copy_from_slice(&expected[..2047]),
            Bytes::copy_from_slice(&expected[2047..4097]),
            Bytes::copy_from_slice(&expected[4097..]),
        ];

        for _ in 0..2 {
            let chunks: Vec<Bytes> = sandbox.call("RoundTripHostByteChunks", &input).unwrap();
            let flattened: Vec<u8> = chunks
                .iter()
                .flat_map(|chunk| chunk.iter().copied())
                .collect();
            assert_eq!(flattened, expected);
        }
    });
}

#[test]
fn guest_external_bytes_round_trip_and_retention() {
    with_rust_uninit_sandbox(|sandbox| {
        let mut sandbox = sandbox.evolve().unwrap();
        let expected: Vec<u8> = (0..9 * 1024).map(|index| (index % 251) as u8).collect();

        let contiguous = sandbox
            .call::<Vec<Bytes>>("EchoGuestByteChunks", &expected)
            .unwrap()
            .concat();
        assert_eq!(contiguous, expected);

        let input = vec![
            Bytes::copy_from_slice(&expected[..2047]),
            Bytes::copy_from_slice(&expected[2047..4097]),
            Bytes::copy_from_slice(&expected[4097..]),
        ];
        let chunks: Vec<Bytes> = sandbox.call("EchoGuestByteChunks", &input).unwrap();
        assert_eq!(
            chunks
                .iter()
                .flat_map(|chunk| chunk.iter().copied())
                .collect::<Vec<_>>(),
            expected
        );

        let retained: Vec<u8> = (0..12_000).map(|index| (index % 251) as u8).collect();
        let retained_len: i32 = sandbox.call("RetainGuestByteChunks", &retained).unwrap();
        assert_eq!(retained_len as usize, retained.len());

        let released_len: i32 = sandbox.call("ReleaseGuestByteChunks", ()).unwrap();
        assert_eq!(released_len as usize, retained.len());

        let retried = sandbox
            .call::<Vec<Bytes>>("EchoGuestByteChunks", &expected)
            .unwrap()
            .concat();
        assert_eq!(retried, expected);
    });
}

#[test]
#[allow(deprecated)]
fn h2g_capacity_failure_does_not_poison_sandbox() {
    let mut cfg = SandboxConfiguration::default();
    cfg.set_h2g_pool_pages(4);

    with_rust_uninit_sandbox_cfg(cfg, |sandbox| {
        let mut sandbox = sandbox.evolve().unwrap();

        // The request alone needs 5 of the 4 posted buffers.
        let error = sandbox
            .call::<Vec<Bytes>>("EchoGuestByteChunks", &[0u8; 16 * 1024])
            .unwrap_err();

        assert!(error.to_string().contains("H2G capacity"));
        assert!(!sandbox.status().is_poisoned());

        let expected = vec![0x5a; 9 * 1024];
        let actual: Vec<Bytes> = sandbox.call("EchoGuestByteChunks", &expected).unwrap();
        assert_eq!(actual.concat(), expected);
    });
}

/// Retain one more 1 KiB chunk, then fill every posted H2G buffer and read the chunks back.
fn append_and_fill_h2g(sandbox: &mut Sandbox, chunks: &mut Vec<Bytes>, fill: u8) {
    let chunk = Bytes::from(vec![fill; 1024]);
    chunks.push(chunk.clone());

    let retained: i32 = sandbox.call("AppendGuestByteChunks", &vec![chunk]).unwrap();
    assert_eq!(retained as usize, chunks.len() * 1024);

    // The request takes all 8 buffers the default H2G pool posts.
    let len: i32 = sandbox.call("ByteChunksLen", &[0x3c; 28 * 1024]).unwrap();
    assert_eq!(len, 28 * 1024);

    let actual: Vec<Bytes> = sandbox.call("ReadRetainedGuestByteChunks", ()).unwrap();
    assert_eq!(actual.concat(), chunks.concat());
}

/// Each retained chunk keeps its H2G buffer, and the guest posts another buffer in its place.
#[test]
fn retained_guest_byte_chunks_keep_h2g_capacity() {
    // Replacement slots take scratch pages. 1 MiB seems enough to avoid running out of scratch during the test.
    let configure = |builder: SandboxBuilder| builder.scratch_size(1 << 20);

    with_rust_sandbox_from(configure, |mut sandbox| {
        let mut chunks = Vec::new();

        // 12 retained buffers against the 8 in the pool.
        for fill in 1..=12 {
            append_and_fill_h2g(&mut sandbox, &mut chunks, fill);
        }

        // Buffers added after capture or restore leave the captured chunks intact.
        let snapshot = sandbox.snapshot().unwrap();
        append_and_fill_h2g(&mut sandbox, &mut chunks, 13);

        sandbox.restore(snapshot).unwrap();
        chunks.truncate(12);
        append_and_fill_h2g(&mut sandbox, &mut chunks, 14);

        let released: i32 = sandbox.call("ReleaseGuestByteChunks", ()).unwrap();
        assert_eq!(released, 13 * 1024);
    });
}

/// Retained guest chunks grow the H2G pool until scratch runs out, which aborts the guest.
#[test]
fn retained_guest_byte_chunks_abort_when_scratch_runs_out() {
    with_rust_sandbox(|mut sandbox| {
        let snapshot = sandbox.snapshot().unwrap();
        let chunk = Bytes::from(vec![0x5a; 1024]);
        let mut retained = 0;

        // Each chunk holds a 4 KiB slot, and 400 KiB of scratch holds fewer than 100.
        let error = loop {
            assert!(retained < 100, "scratch never ran out");

            match sandbox.call::<i32>("AppendGuestByteChunks", &vec![chunk.clone()]) {
                Ok(len) => {
                    retained += 1;
                    assert_eq!(len, retained * 1024);
                }
                Err(error) => break error,
            }
        };

        // More chunks than the 8 slots of the default H2G pool.
        assert!(retained > 8, "{retained}");
        assert!(
            matches!(&error, HyperlightError::GuestAborted(code, _) if *code == ErrorCode::MallocFailed as u8),
            "{error:?}"
        );
        assert!(sandbox.status().is_poisoned());

        sandbox.restore(snapshot).unwrap();
        let actual: Vec<Bytes> = sandbox.call("ReadRetainedGuestByteChunks", ()).unwrap();
        assert!(actual.is_empty());
    });
}

#[test]
#[allow(deprecated)]
fn retained_sub_page_h2g_slot_keeps_neighbors_available() {
    let mut cfg = SandboxConfiguration::default();
    cfg.set_h2g_buffer_size(256);
    cfg.set_h2g_pool_pages(1);

    with_rust_uninit_sandbox_cfg(cfg, |sandbox| {
        let mut sandbox = sandbox.evolve().unwrap();
        let expected = vec![0x5a; 16];

        // Every H2G slot shares the retained slot's page.
        let retained: i32 = sandbox.call("RetainGuestByteChunks", &expected).unwrap();
        assert_eq!(retained as usize, expected.len());

        let snapshot = sandbox.snapshot().unwrap();
        let echo: String = sandbox.call("Echo", "source").unwrap();
        assert_eq!(echo, "source");

        let released: i32 = sandbox.call("ReleaseGuestByteChunks", ()).unwrap();
        assert_eq!(released, retained);

        for _ in 0..2 {
            sandbox.restore(snapshot.clone()).unwrap();

            // The host writes this request beside the retained slot before guest entry.
            let echo: String = sandbox.call("Echo", "restored").unwrap();
            assert_eq!(echo, "restored");

            let actual: Vec<Bytes> = sandbox.call("ReadRetainedGuestByteChunks", ()).unwrap();
            assert_eq!(actual.concat(), expected);

            let released: i32 = sandbox.call("ReleaseGuestByteChunks", ()).unwrap();
            assert_eq!(released, retained);
        }
    });
}

#[allow(deprecated)]
fn assert_g2h_reply_capacity_failure_is_recoverable(queue_size: usize, pool_pages: usize) {
    let mut cfg = SandboxConfiguration::default();
    cfg.set_g2h_buffer_size(4096);
    cfg.set_g2h_queue_size(queue_size);
    cfg.set_g2h_pool_pages(pool_pages);

    with_rust_uninit_sandbox_cfg(cfg, |mut sandbox| {
        // Guest logs must not consume the capacity under test.
        sandbox.set_max_guest_log_level(tracing_core::LevelFilter::OFF);

        let calls = Arc::new(AtomicUsize::new(0));
        let host_calls = Arc::clone(&calls);
        sandbox
            .register("HostEchoVecBytes", move |value: Vec<Bytes>| {
                host_calls.fetch_add(1, Ordering::Relaxed);
                value
            })
            .unwrap();
        let mut sandbox = sandbox.evolve().unwrap();

        let error = sandbox
            .call::<Vec<Bytes>>("RoundTripHostVecBytes", &[0; 4096])
            .unwrap_err();

        assert!(
            matches!(&error, HyperlightError::GuestError(_, message) if message.contains("G2H call retry")),
            "{error}"
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        let expected = vec![1u8; 32];
        let result = sandbox
            .call::<Vec<Bytes>>("RoundTripHostVecBytes", &expected)
            .unwrap()
            .concat();

        assert_eq!(result, expected);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    });
}

#[test]
fn g2h_reply_capacity_pool_exhaustion_is_recoverable() {
    assert_g2h_reply_capacity_failure_is_recoverable(4, 2);
}

#[test]
fn g2h_reply_capacity_descriptor_exhaustion_is_recoverable() {
    assert_g2h_reply_capacity_failure_is_recoverable(2, 4);
}

#[test]
#[allow(deprecated)]
fn g2h_reply_capacity_retained_buffers_are_recoverable() {
    let mut cfg = SandboxConfiguration::default();
    cfg.set_g2h_buffer_size(4096);
    cfg.set_g2h_pool_pages(2);

    with_rust_uninit_sandbox_cfg(cfg, |mut sandbox| {
        sandbox.set_max_guest_log_level(tracing_core::LevelFilter::OFF);

        sandbox
            .register("HostEchoByteChunks", |_: Vec<Bytes>| {
                vec![Bytes::from_static(b"retained")]
            })
            .unwrap();
        sandbox
            .register("HostEchoVecBytes", |value: Vec<Bytes>| value)
            .unwrap();
        sandbox.register("HostNoOp", || {}).unwrap();
        let mut sandbox = sandbox.evolve().unwrap();

        let retained: i32 = sandbox.call("RetainHostByteChunks", b"").unwrap();
        assert_eq!(retained, 8);

        let error = sandbox
            .call::<Vec<Bytes>>("RoundTripHostVecBytes", b"")
            .unwrap_err();
        assert!(
            matches!(&error, HyperlightError::GuestError(_, message) if message.contains("G2H call retry")),
            "{error}"
        );

        sandbox.call::<()>("RoundTripHostNoOp", ()).unwrap();
        let released: i32 = sandbox.call("ReleaseHostByteChunks", ()).unwrap();
        assert_eq!(released, retained);

        let expected = vec![1u8; 32];
        let result = sandbox
            .call::<Vec<Bytes>>("RoundTripHostVecBytes", &expected)
            .unwrap()
            .concat();
        assert_eq!(result, expected);
    });
}

#[test]
#[allow(deprecated)]
fn retained_g2h_reply_on_every_page_keeps_neighbors_available() {
    let mut cfg = SandboxConfiguration::default();
    cfg.set_g2h_buffer_size(256);
    cfg.set_g2h_pool_pages(2);

    with_rust_uninit_sandbox_cfg(cfg, |mut sandbox| {
        sandbox.set_max_guest_log_level(tracing_core::LevelFilter::OFF);

        // The retained reply touches both pool pages.
        sandbox
            .register("HostEchoByteChunks", |_: Vec<Bytes>| {
                vec![Bytes::from(vec![0xa5; 6000])]
            })
            .unwrap();
        sandbox.register("HostNoOp", || {}).unwrap();
        let mut sandbox = sandbox.evolve().unwrap();

        let retained: i32 = sandbox.call("RetainHostByteChunks", b"").unwrap();
        assert_eq!(retained, 6000);

        let snapshot = sandbox.snapshot().unwrap();

        for restore in [false, true] {
            if restore {
                sandbox.restore(snapshot.clone()).unwrap();
            }

            sandbox.call::<()>("RoundTripHostNoOp", ()).unwrap();
            let released: i32 = sandbox.call("ReleaseHostByteChunks", ()).unwrap();
            assert_eq!(released, retained);
        }
    });
}

#[test]
#[allow(deprecated)]
fn g2h_reply_capacity_uses_available_upper_buffers() {
    let mut cfg = SandboxConfiguration::default();
    cfg.set_g2h_buffer_size(4096);
    cfg.set_g2h_queue_size(4);
    cfg.set_g2h_pool_pages(4);

    with_rust_uninit_sandbox_cfg(cfg, |mut sandbox| {
        sandbox.set_max_guest_log_level(tracing_core::LevelFilter::OFF);

        // The host reply holds all three upper-tier buffers.
        const REPLY_LEN: usize = 9 * 1024;
        let reply = vec![Bytes::from(vec![1; REPLY_LEN])];
        sandbox
            .register("HostEchoByteChunks", move |_: Vec<Bytes>| reply.clone())
            .unwrap();
        let mut sandbox = sandbox.evolve().unwrap();

        let forwarded: Vec<Bytes> = sandbox.call("ForwardHostBytesCopy", b"").unwrap();
        assert_eq!(forwarded.concat(), [1; REPLY_LEN]);
    });
}

#[test]
fn oversized_host_response_returns_transport_error() {
    with_rust_uninit_sandbox(|mut sandbox| {
        sandbox
            .register("HostOversizedVecBytes", || {
                vec![Bytes::from(vec![0u8; 64 * 1024])]
            })
            .unwrap();

        sandbox.register("HostNoOp", || {}).unwrap();
        let mut sandbox = sandbox.evolve().unwrap();

        let error = sandbox
            .call::<Vec<Bytes>>("GetOversizedHostVecBytes", ())
            .unwrap_err();

        assert!(matches!(
            error,
            HyperlightError::GuestError(_, message)
                if message == "Host response exceeds virtqueue capacity"
        ));
        sandbox.call::<()>("RoundTripHostNoOp", ()).unwrap();
    });
}

#[test]
fn oversized_guest_result_returns_guest_error() {
    // The default scratch cannot hold the pattern and its copy.
    let configure = |builder: SandboxBuilder| builder.scratch_size(1 << 20);

    with_rust_sandbox_from(configure, |mut sandbox| {
        // The result needs 16 G2H slots, and the default pool has 11.
        sandbox
            .call::<()>("AllocAndWritePattern", 64 * 1024_u64)
            .unwrap();

        let error = sandbox.call::<Vec<Bytes>>("ReadPattern", ()).unwrap_err();

        assert!(
            matches!(
                &error,
                HyperlightError::GuestError(ErrorCode::GuestError, message)
                    if message == "Guest response exceeds virtqueue capacity"
            ),
            "{error:?}"
        );
        assert!(sandbox.status().is_ready());

        sandbox
            .call::<()>("AllocAndWritePattern", 8 * 1024_u64)
            .unwrap();

        let pattern: Vec<Bytes> = sandbox.call("ReadPattern", ()).unwrap();
        assert_eq!(pattern.iter().map(Bytes::len).sum::<usize>(), 8 * 1024);
    });
}

#[test]
#[allow(deprecated)]
fn log_then_host_call_with_small_rings() {
    let mut cfg = SandboxConfiguration::default();
    cfg.set_g2h_queue_size(4);
    cfg.set_h2g_queue_size(4);
    cfg.set_g2h_pool_pages(2);

    with_rust_uninit_sandbox_cfg(cfg, |mut sandbox| {
        sandbox.set_max_guest_log_level(tracing_core::LevelFilter::INFO);
        sandbox.register("HostNoOp", || {}).unwrap();
        let mut sandbox = sandbox.evolve().unwrap();

        for _ in 0..20 {
            sandbox.call::<()>("LogThenHostNoOp", ()).unwrap();
        }
    });
}

#[test]
fn oversized_fixed_host_error_returns_transport_error() {
    with_rust_uninit_sandbox(|mut sandbox| {
        sandbox
            .register("HostNoOp", || -> Result<()> {
                Err(new_error!("host error {}", "x".repeat(1024)))
            })
            .unwrap();
        let mut sandbox = sandbox.evolve().unwrap();

        let error = sandbox.call::<()>("RoundTripHostNoOp", ()).unwrap_err();
        assert!(matches!(
            error,
            HyperlightError::GuestError(_, message)
                if message == "Host response exceeds virtqueue capacity"
        ));
    });
}

/// Return the call count so a synchronous caller observes the preceding posts.
fn host_record(builder: SandboxBuilder, records: &Arc<Mutex<Vec<i32>>>) -> SandboxBuilder {
    let records = records.clone();

    builder.host_function("HostRecord", move |value: i32| {
        let mut records = records.lock().unwrap();
        records.push(value);
        records.len() as i32
    })
}

#[test]
fn posts_run_before_the_guest_call_returns() {
    with_all_guests(|path| {
        let records = Arc::default();
        let mut sandbox = host_record(SandboxBuilder::from_file(path), &records)
            .build()
            .unwrap();

        sandbox.call::<()>("PostHostCalls", 3_i32).unwrap();

        assert_eq!(*records.lock().unwrap(), [0, 1, 2]);
    });
}

#[test]
fn posts_run_before_a_synchronous_host_call() {
    with_all_guests(|path| {
        let records = Arc::default();
        let mut sandbox = host_record(SandboxBuilder::from_file(path), &records)
            .build()
            .unwrap();

        let count: i32 = sandbox.call("PostHostCallsThenCallHost", 3_i32).unwrap();

        assert_eq!(count, 4);
        assert_eq!(*records.lock().unwrap(), [0, 1, 2, 3]);
    });
}

#[test]
fn unknown_post_poisons_the_sandbox() {
    with_all_sandboxes(|mut sandbox| {
        let err = sandbox.call::<()>("PostHostCalls", 1_i32).unwrap_err();
        let HyperlightError::HyperlightVmError(inner) = err else {
            panic!("Unexpected error: {err:?}");
        };

        let msg = inner.to_string();
        assert!(
            msg.contains("Posted host function HostRecord failed"),
            "{msg}"
        );
        assert!(sandbox.status().is_poisoned());
    });
}

/// Both the next post and the final result must be able to drain a full ring.
#[test]
fn posts_fill_and_reuse_the_queue() {
    let records = Arc::default();
    let configure = |builder: SandboxBuilder| {
        host_record(builder, &records)
            .guest_to_host_queue_size(4)
            .guest_log_level(tracing_core::LevelFilter::OFF)
    };

    with_rust_sandbox_from(configure, |mut sandbox| {
        sandbox.call::<()>("PostHostCalls", 64_i32).unwrap();
    });

    assert_eq!(*records.lock().unwrap(), (0..64).collect::<Vec<_>>());
}

#[test]
fn callback_test_parallel() {
    #[cfg(all(target_arch = "aarch64", target_os = "windows"))]
    let threads: usize = 64;
    #[cfg(not(all(target_arch = "aarch64", target_os = "windows")))]
    let threads: usize = if cfg!(target_arch = "aarch64") && hyperlight_host::__private::is_mshv() {
        16
    } else {
        100
    };

    let handles: Vec<_> = (0..threads)
        .map(|_| {
            std::thread::spawn(|| {
                callback_test_helper();
            })
        })
        .collect();

    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn host_function_error() {
    with_all_guests(|path| {
        // create host function
        let mut init_sandbox = SandboxBuilder::from_file(path)
            .host_function("HostMethod1", |_: String| -> Result<String> {
                Err(new_error!("Host function error!"))
            })
            .build()
            .unwrap();

        // call guest function that calls host function
        let msg = "Hello world";
        let snapshot = init_sandbox.snapshot().unwrap();

        for _ in 0..1000 {
            let res = init_sandbox.call::<i32>("GuestMethod1", msg).unwrap_err();
            assert!(
                matches!(&res, HyperlightError::GuestError(_, msg) if msg == "Host function error!") // rust guest
                || matches!(&res, HyperlightError::GuestAborted(_, msg) if msg.contains("Host function error!")), // c guest
                "expected something but got {}",
                res
            );
            // C guest panics in rust guest lib when host function returns error, which will poison the sandbox
            if init_sandbox.status().is_poisoned() {
                init_sandbox.restore(snapshot.clone()).unwrap();
            }
        }
    });
}
