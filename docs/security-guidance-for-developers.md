# Security Requirements for Hyperlight developers

This document discusses the security requirements and best practices for services building on Hyperlight. These requirements are designed to uphold the security promise around the guest to host boundary:

## Terminology
* _MUST_, _MUST NOT_ -- A security requirement that is mandatory to perform, or not to perform, respectively.
* _SHOULD_, _SHOULD NOT_ -- A security recommendation is encouraged to perform, or not perform, respectively.

## Brief Checklist
* All host functions that receive parameters from a guest, or operate indirectly on guest data _MUST_ be continuously fuzzed
* Host functions _MUST NOT_ call APIs or be used to expose functionality deemed risky in a multi-tenant context
* Guests and host processes _MUST_ use compatible Hyperlight versions
* The host _MUST_ successfully restore the sandbox before [switching tenants](#reusing-a-sandbox-for-another-tenant).

More detailed guidance on the requirements and best practices is detailed below.

## All host functions exposed to the guest _MUST_ be continuously fuzzed
In the case of the host function calling guest functions, there will be the need to mock callees. Thus, be aware it may not be an identical state machine, thus have different bugs.
A host exposed function should be able to execute at least 500 million of fuzz test cases iterations without any crash.

For rust code, Cargo-fuzz is the recommended way to harness and satisfy the fuzzing requirements. An example with a complete example implementation can be found [Fuzzing with cargo-fuzz - Rust Fuzz Book (rust-fuzz.github.io)](https://rust-fuzz.github.io/book/cargo-fuzz.html). 

```rust
#![no_main]
#[macro_use] extern crate libfuzzer_sys;
extern crate url;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = url::Url::parse(s);
    }
});
     
```

## Host functions _MUST NOT_ call APIs or expose functionality deemed risky in a multi-tenant context

In a multi-tenant context, the following operations are considered security sensitive:
* File creation and manipulation
* Shared Data store access
* Accessing network resources
* Resource allocation and usage: if not designed properly, one guest may exhaust the resources for other tenants
* Managing encryption keys

If any of these operations is performed in a host process, a security audit _MUST_ occur.

## Budgeting memory for guest binaries

Hyperlight reads the whole guest binary into host memory. The loaded image can be much larger than the file. Limit both sizes before loading an untrusted binary.

## Keeping secrets out of snapshots

Take snapshots before the guest receives secrets. Overwriting a secret in the guest does not remove it from later snapshots.

If a snapshot must contain secrets, protect it like the secrets themselves. Restore it only for the tenant that owns them.

## Reusing a sandbox for another tenant

[Snapshots](snapshot-oci-format.md) may contain secrets. [Restore isolation](threat-model.md#restore-isolation) applies to sandbox state managed by Hyperlight. Registered host functions persist across restore, as do external effects such as file writes.

Before running the next tenant's code:

1. Choose a snapshot from a trusted source. Check that the tenant may access its contents and use every registered host function.
2. Restore the snapshot. If restore fails, stop the handoff.
3. Reset any application state that could expose the previous tenant's data, including state held by host functions.

## Guests and host processes _MUST_ use compatible Hyperlight versions

Host and guest exchange [postcard](https://docs.rs/postcard) messages built from Rust types in `hyperlight-common` with [serde](https://serde.rs). The format has no schema evolution. Guests _MUST_ be built against a `hyperlight-guest` version that matches the host.

## Messages from the guest _MUST_ be copied and validated before use

The host copies guest data out of shared memory before decoding it. Decoding _MUST_ reject malformed input, trailing bytes, and lengths beyond the received data. Rejected input _MUST NOT_ be processed.

## A rust host process _SHOULD_ handle [panics](https://doc.rust-lang.org/book/ch09-03-to-panic-or-not-to-panic.html) or the service _SHOULD_ restart automatically
 
If the error is recoverable, the service _SHOULD_ process the next input. Otherwise, the service _SHOULD_ gracefully  restart.
