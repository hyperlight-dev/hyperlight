// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

#![no_main]

use std::sync::{Mutex, OnceLock};

use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_host::func::{Value, ValueType};
use hyperlight_host::sandbox::SandboxConfiguration;
use hyperlight_host::{GuestBinary, HyperlightError, Sandbox, UninitializedSandbox};
use hyperlight_testing::simple_guest_for_fuzzing_as_pathbuf;
use libfuzzer_sys::fuzz_target;

static SANDBOX: OnceLock<Mutex<Sandbox>> = OnceLock::new();

// This fuzz target tests all combinations of ValueType and Parameters for `call_guest_function_by_name`.
// For fuzzing efficiency, we create one Sandbox and reuse it for all fuzzing iterations.
fuzz_target!(
    init: {
        let mut cfg = SandboxConfiguration::default();
        cfg.set_g2h_pool_pages(16);
        cfg.set_h2g_pool_pages(16);
        cfg.set_scratch_size(512 * 1024);
        let u_sbox = UninitializedSandbox::new(
            GuestBinary::FilePath(simple_guest_for_fuzzing_as_pathbuf()),
            Some(cfg)
        )
        .unwrap();
        let sandbox: Sandbox = u_sbox.evolve().unwrap();
        SANDBOX.set(Mutex::new(sandbox)).unwrap();
    },

    |data: (String, Vec<ValueType>, Vec<Value>)| {
        let (host_func_name, host_func_return, mut host_func_params) = data;

        // A call declares at most 32 return values. The host rejects more before the guest runs.
        if host_func_return.len() > 32 {
            return;
        }

        let mut sandbox = SANDBOX.get().unwrap().lock().unwrap();
        host_func_params.insert(0, Value::String(host_func_name.clone()));
        if let Err(e) = sandbox.call_type_erased_guest_function_by_name("FuzzHostFunc", host_func_params.into(), &host_func_return) {
            match e {
                // the following are expected errors and occur frequently since
                // we are randomly generating the function name and parameters
                // to call with.
                HyperlightError::HostFunctionNotFound(_) => {}
                HyperlightError::GuestError(ErrorCode::HostFunctionError, msg) if msg == format!("HostFunction {} was not found", host_func_name) => {}
                HyperlightError::GuestError(ErrorCode::HostFunctionError, msg) if msg.starts_with("Host response exceeds virtqueue capacity") => {}
                HyperlightError::UnexpectedNoOfValues(_, _) => {},
                HyperlightError::GuestError(ErrorCode::HostFunctionError, msg) if msg.contains("The number of values is wrong") => {}
                HyperlightError::ValueConversionFailure(_, _) => {},
                HyperlightError::GuestError(ErrorCode::HostFunctionError, msg) if msg.contains("Failed To Convert Value") => {}

                // any other error should be reported
                _ => panic!("Guest Aborted with Unexpected Error: {:?}", e),
            }
        }
    }
);
