// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::path::PathBuf;
use std::pin::pin;
use std::sync::LazyLock;
use std::task::{Context, Poll, Waker};

use hyperlight_common::func::Bytes;
#[allow(deprecated)]
use hyperlight_host::sandbox::SandboxConfiguration;
#[allow(deprecated)]
use hyperlight_host::{GuestBinary, Sandbox, SandboxBuilder, UninitializedSandbox};
use hyperlight_testing::{c_simple_guest_as_pathbuf, simple_guest_as_pathbuf};
use rand::TryRng;
use rand::rngs::SysRng;

/// Poll `future` once without driving the sandbox.
pub fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// Returns the path to the Rust simple guest binary.
fn rust_guest_path() -> PathBuf {
    simple_guest_as_pathbuf()
}

/// Returns the path to the C simple guest binary.
fn c_guest_path() -> PathBuf {
    c_simple_guest_as_pathbuf()
}

fn c_guest_has_hardware_entropy() -> bool {
    static HAS_HARDWARE_ENTROPY: LazyLock<bool> = LazyLock::new(|| {
        let mut sandbox = SandboxBuilder::from_file(c_guest_path()).build().unwrap();
        sandbox.call("HasHardwareEntropy", ()).unwrap()
    });
    *HAS_HARDWARE_ENTROPY
}

pub fn with_test_entropy(builder: SandboxBuilder) -> SandboxBuilder {
    builder.host_function("HostGetEntropy", |len: i32| {
        let len = usize::try_from(len)
            .ok()
            .filter(|&len| len <= 256)
            .ok_or_else(|| hyperlight_host::new_error!("invalid entropy length"))?;
        let mut bytes = vec![0; len];
        SysRng
            .try_fill_bytes(&mut bytes)
            .map_err(|error| hyperlight_host::new_error!("test entropy failed: {error}"))?;
        Ok::<_, hyperlight_host::HyperlightError>(vec![Bytes::from(bytes)])
    })
}

// =============================================================================
// Rust guest helpers
// =============================================================================

/// Builds a Rust guest Sandbox, applying `configure` to the builder.
pub fn build_rust_sandbox<C>(configure: C) -> Sandbox
where
    C: FnOnce(SandboxBuilder) -> SandboxBuilder,
{
    configure(SandboxBuilder::from_file(rust_guest_path()))
        .build()
        .unwrap()
}

/// Creates a new Rust guest Sandbox.
pub fn new_rust_sandbox() -> Sandbox {
    build_rust_sandbox(|builder| builder)
}

/// Runs a test with a Rust guest Sandbox.
pub fn with_rust_sandbox<F>(f: F)
where
    F: FnOnce(Sandbox),
{
    f(new_rust_sandbox());
}

/// Runs a test with a Rust guest Sandbox built with `configure`.
pub fn with_rust_sandbox_from<C, F>(configure: C, f: F)
where
    C: FnOnce(SandboxBuilder) -> SandboxBuilder,
    F: FnOnce(Sandbox),
{
    f(build_rust_sandbox(configure));
}

/// Runs a test with a Rust guest UninitializedSandbox.
#[allow(deprecated)]
pub fn with_rust_uninit_sandbox<F>(f: F)
where
    F: FnOnce(UninitializedSandbox),
{
    with_rust_uninit_sandbox_cfg(SandboxConfiguration::default(), f);
}

/// Runs a test with a Rust guest UninitializedSandbox using custom configuration.
#[allow(deprecated)]
pub fn with_rust_uninit_sandbox_cfg<F>(cfg: SandboxConfiguration, f: F)
where
    F: FnOnce(UninitializedSandbox),
{
    let sandbox =
        UninitializedSandbox::new(GuestBinary::FilePath(rust_guest_path()), Some(cfg)).unwrap();
    f(sandbox);
}

// =============================================================================
// C guest helpers
// =============================================================================

/// Builds a C guest Sandbox, applying `configure` to the builder.
pub fn build_c_sandbox<C>(configure: C) -> Sandbox
where
    C: FnOnce(SandboxBuilder) -> SandboxBuilder,
{
    let builder = SandboxBuilder::from_file(c_guest_path());
    let builder = if c_guest_has_hardware_entropy() {
        builder
    } else {
        with_test_entropy(builder)
    };
    configure(builder).build().unwrap()
}

/// Runs a test with a C guest Sandbox.
pub fn with_c_sandbox<F>(f: F)
where
    F: FnOnce(Sandbox),
{
    f(build_c_sandbox(|builder| builder));
}

/// Runs a test with a C guest Sandbox built with `configure`.
pub fn with_c_sandbox_from<C, F>(configure: C, f: F)
where
    C: FnOnce(SandboxBuilder) -> SandboxBuilder,
    F: FnOnce(Sandbox),
{
    f(build_c_sandbox(configure));
}

// =============================================================================
// Both guests helpers (run test with Rust AND C guests)
// =============================================================================

/// Runs a test once per guest binary, passing the path to it.
///
/// Use this when the test needs to configure the sandbox itself, for instance
/// to register a host function that owns per-guest state.
pub fn with_all_guests<F>(f: F)
where
    F: Fn(PathBuf),
{
    for path in [rust_guest_path(), c_guest_path()] {
        f(path);
    }
}

/// Runs a test with both Rust and C guest Sandboxes.
pub fn with_all_sandboxes<F>(f: F)
where
    F: Fn(Sandbox),
{
    with_all_guests(|path| {
        f(SandboxBuilder::from_file(path).build().unwrap());
    });
}
