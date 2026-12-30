# Building a Hyperlight guest binary

This document explains how to build a binary to be used as a Hyperlight guest.

A Hyperlight guest is a regular ELF binary built for a custom target. It runs
without an operating system, exposes functions that the host can call, and may
call functions registered by the host. Builds use `cargo hyperlight build`,
which sets up the target, sysroot, and environment variables.

Install [`cargo-hyperlight`](https://github.com/hyperlight-dev/cargo-hyperlight)
with:

```sh
cargo install --locked cargo-hyperlight
```

To scaffold a working host plus guest project, run:

```sh
cargo hyperlight new my-project
```

Pass `--no-host` to generate only a guest crate, or `--no-guest` to generate
only a host crate.

The rest of this document explains what the generated guest contains and how to
build one by hand.

## Raspberry Pi 4 and ARM64 CPUs without LSE

The default ARM64 guest target requires ARMv8.1 LSE atomics. The Pi 4's
Cortex-A72 does not support them. Disable LSE for the guest and its dependencies:

```sh
RUSTFLAGS="-C target-feature=-lse" cargo hyperlight build
```

To build this repository's Rust and C test guests on ARM64:

```sh
RUSTFLAGS="-C target-feature=-lse" just guests
just test
```

The physical-page allocator uses an exclusive load/store retry loop when LSE
is disabled. Default builds keep the LSE instruction. The loop can cost more
under contention. The host does not need this flag.

The Pi needs a 64-bit Linux kernel with readable and writable `/dev/kvm`.
Use a 64-bit userspace or a 64-bit build environment.

## Rust guest binary

### Minimal guest

A minimal Rust guest depends only on `hyperlight-guest-bin` and uses its
attribute macros to register guest functions and declare host functions.

`Cargo.toml`:

```toml
[package]
name = "my-guest"
version = "0.1.0"
edition = "2024"

[dependencies]
hyperlight-guest-bin = "*"  # use the latest version from crates.io
```

`src/main.rs`:

```rust
#![no_std]
#![no_main]
extern crate alloc;

use alloc::string::String;

use hyperlight_guest_bin::error::Result;
use hyperlight_guest_bin::{guest_function, host_function};

// Declare a host function the guest can call. The string is the name the
// host registered it under. If omitted, the Rust function name is used.
#[host_function("GetWeekday")]
fn get_weekday() -> Result<String>;

// Register a guest function the host can call.
#[guest_function("SayHello")]
fn say_hello(name: String) -> Result<String> {
    let weekday = get_weekday()?;
    Ok(alloc::format!("Hello, {name}! Today is {weekday}."))
}
```

Build with:

```sh
cargo hyperlight build
```

The resulting binary in `target/x86_64-hyperlight-none/<profile>/my-guest` is
what the host loads with `GuestBinary::FilePath(...)`.

#### What the macros generate

* `#[guest_function]` registers the function with the guest runtime so the host
  can call it by name. Argument and return types must be supported parameter
  and return types, or `Result<T, HyperlightGuestError>` wrapping one.
* `#[host_function]` turns an `extern`-style signature into a stub that
  marshals arguments to the host and returns the host's reply. Declare string
  and byte parameters as `&str`, `&[u8]`, or `&[Bytes]`. The host function
  receives bytes as `Vec<Bytes>`.
* The runtime provides a default `hyperlight_main` entry point and a default
  dispatch function. You do not need to write either one for a typical guest.

#### Required attributes

* `#![no_std]` because there is no operating system in the guest.
* `#![no_main]` because the entry point is `hyperlight_main`, not `main`.
* `extern crate alloc` to use `Vec`, `String`, and other heap types.

### Async guest functions

Enable `async-calls` on `hyperlight-guest-bin` to register an `async fn` with
`#[guest_function]`. The guest polls it as a task. A synchronous `Sandbox::call`
to an async function returns a guest error without starting the task.

On the host, enable `async-calls` on `hyperlight-host`. A `CallHandle` can
call both async and synchronous functions, including `SayHello` above:

```rust
let calls = sandbox.call_handle()?;
let greeting = sandbox.block_on(calls.call::<String>("SayHello", String::from("Bob")))?;
```

Clones of the handle share one queue. `block_on` drives the queued calls
until its future completes. Other calls can finish on a later drive. Calls
queued together start in the same guest turn when they fit the host-to-guest
queue.
Only calls that exchange stream or future readers also need `streams`.

### Async host functions

With `async-calls` on both `hyperlight-guest-bin` and `hyperlight-host`, guest
tasks can await host functions. Declare the host function as an `async fn`, or
call `host_comm::call_host_async`:

```rust
#[host_function("GetWeekday")]
async fn get_weekday() -> Result<String>;

#[guest_function("SayHello")]
async fn say_hello(name: String) -> Result<String> {
    let weekday = get_weekday().await?;
    Ok(alloc::format!("Hello, {name}! Today is {weekday}."))
}
```

The host registers the function with `host_function_async`. Its futures must
be `Send + 'static`, and `block_on` polls them on the calling thread:

```rust
let mut sandbox = SandboxBuilder::from_file("my-guest")
    .host_function_async("GetWeekday", || async { String::from("Monday") })
    .build()?;
```

The guest runs other tasks until the result arrives in a later turn. An
`async fn` can also await a function registered with `host_function`. A
synchronous host call to an async function returns an error.

`SandboxBuilder::guest_to_host_queue_size` caps how many async host calls run
at once. Further calls wait in the guest and start in call order as results
arrive. Dropping the future of a started call discards the result, but the
host function still runs. Snapshots fail while host functions run or their
results wait. Restore and poisoning drop the host futures.

### Advanced: manual entry point and dispatch

The macros are optional. A guest can define the underlying symbols directly,
which is useful for advanced setup work or custom dispatch logic (for example
the WIT-based guests in `src/tests/rust_guests/witguest`).

The runtime provides weak default definitions for two guest symbols. A guest
can override either definition:

* `pub extern "C" fn hyperlight_main()` runs once at guest startup. Use it to
  register functions or initialize global state.
* `pub extern "Rust" fn guest_dispatch_function(function_call: FunctionCall) -> Result<Values>`
  handles calls that do not match a registered guest function. Its default
  implementation returns `GuestFunctionNotFound`.

`hyperlight-guest-bin` exposes `#[main]` and `#[dispatch]` macros that generate
these symbols from a regular Rust function, so most "advanced" guests still use
the macros rather than defining the symbols directly. A generated or direct
definition overrides the runtime's weak default.

If you mix the manual form with `#[guest_function]`, registrations from the
macro still happen automatically. Your `hyperlight_main` only needs to do
whatever extra setup the macros do not cover.

### Startup data

A guest keeps host data by storing a `Vec<Bytes>`
(`hyperlight_common::func::Bytes`) in its state. The data reaches the guest by
one of two routes:

| | Host function reply | Guest function argument |
|---|---|---|
| Started by | The guest, in `hyperlight_main` | The host, in a guest call |
| Host code | Register the function before `SandboxBuilder::build` or `UninitializedSandbox::evolve` | Call the guest function with a borrowed byte argument (`&[u8]` or `&[Bytes]`) |
| Available | Before the first guest call | After the call that sends it |
| Pool size | `SandboxBuilder::g2h_pool_pages` | `SandboxBuilder::h2g_pool_pages` |

Use a host function reply for data the guest needs at startup. Use a guest
function argument for data the host supplies or replaces later.

Either route retains the transport buffers without copying. A `Vec<Bytes>`
stays valid across calls, snapshots, restores, and forks until the last clone
drops. Call `concat()` and drop the `Vec<Bytes>` to copy the data into guest
memory and release the transport buffers at once.

Retained buffers keep their pool slots. Retained host function replies reduce
the G2H capacity left for later calls. Size `g2h_pool_pages` for the retained
data plus normal traffic. Retained guest function arguments hold H2G slots. The
guest posts free slots in their place, and adds slots on scratch pages when none
are free. Leave room for them in `SandboxBuilder::scratch_size`. See
[Capacity and latency](./virtio-host-guest-communication.md#capacity-and-latency).

### Troubleshooting

#### "duplicate lang item `panic_impl`" error

This error means the standard library's panic handler is being linked
alongside `hyperlight_guest_bin`'s. To fix:

1. Ensure your crate has `#![no_std]` at the top of `main.rs`.
2. Confirm any transitive dependency on `hyperlight-common` uses
   `default-features = false`.
3. Run `cargo clean` to clear stale artifacts.
4. Build with `cargo hyperlight build`, not `cargo build`.

#### Build errors with dependencies

If you see errors building dependencies (such as `serde`), make sure you are
using `cargo hyperlight build`. It sets up the environment variables and
sysroot needed for the custom Hyperlight target.

## C guest binary

For the binary written in C, the generated C bindings can be downloaded from the
latest release page that contain: the `hyperlight_guest.h` header and the
C API library.
The `hyperlight_guest.h` header contains the corresponding APIs to register
guest functions and call host functions from within the guest.

Registered guest functions are checked first. When no registered function
matches, the runtime calls:

```c
hl_ReturnValue *c_guest_dispatch_function(const hl_FunctionCall *function_call);
```

The C API provides a weak default implementation that returns `NULL`, which the
runtime reports as `GuestFunctionNotFound`. Define this function only when the
guest needs custom dynamic dispatch. The guest definition overrides the weak
default and must return either `NULL` or a value created by an
`hl_result_from_*` function.

See [src/tests/c_guests/c_simpleguest/main.c](../src/tests/c_guests/c_simpleguest/main.c)
for a complete example.

## Version compatibility

Guest binaries built with `hyperlight-guest-bin` automatically embed the crate
version in an ELF note section (`.note.hyperlight-version`). When the host
loads a guest binary, it checks this version and rejects the binary if it does
not match the host's version of `hyperlight-host`.

Hyperlight currently provides no backwards compatibility guarantees for guest
binaries — the guest and host crate versions must match exactly. If you see a
`GuestBinVersionMismatch` error, rebuild the guest binary with a matching
version of `hyperlight-guest-bin`.
