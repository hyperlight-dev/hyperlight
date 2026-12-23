# Component wire format

Bindings generated from WIT exchange values in this format. It is used by
`host_bindgen!`, `guest_bindgen!`, the hyperlight-wasm guest runtime, and the
C# generator in
[`hyperlight-component-csharp`](../src/hyperlight_component_csharp). The host
and guest must be built from the same Hyperlight version.

## Calls

A component function is a Hyperlight guest or host function. Each WIT
parameter is a separate `VecBytes` argument holding the encoded value. The
result is one `VecBytes` value. A function without a result returns an empty
buffer.

Stream readers travel next to the encoded values. If a parameter type holds a
stream or a future, a final `StreamReaders` argument lists the readers. If the
result type holds a stream or a future, the function returns the `VecBytes`
result followed by a `StreamReaders` list.

## Function names

| Function | Wire name | Example |
|---|---|---|
| Member of an imported or exported instance | `<instance>#<function>` | `wasi:http/types@0.2.0#[method]fields.get` |
| Imported or exported by the world itself | `<function>` | `run` |

`<instance>` and `<function>` are the import and export names in the
component type, including package versions and resource method prefixes.

## Values

Integers, floats and lengths are little-endian. Compound values concatenate
their parts with no alignment.

| WIT type | Encoding |
|---|---|
| `bool` | 1 byte, `0` or `1` |
| `s8`, `u8` | 1 byte |
| `s16`, `u16` | 2 bytes |
| `s32`, `u32`, `f32` | 4 bytes |
| `s64`, `u64`, `f64` | 8 bytes |
| `char` | Unicode scalar value as `u32` |
| `string` | `u32` byte length, then UTF-8 bytes |
| `list<T>` | `u32` element count, then each element |
| `list<T, N>` | `N` elements |
| `record`, `tuple` | Fields in declaration order |
| `option<T>` | `u8` tag. `0` is `none`. `1` is `some`, followed by the payload |
| `result<T, E>` | `u8` tag. `0` is `ok` and `1` is `err`, followed by the payload if the case has a type |
| `variant` | `u32` case index, followed by the payload if the case has a type |
| `enum` | `u32` case index |
| `flags` | Bitset of `ceil(n / 8)` bytes. Flag `i` is bit `i % 8` of byte `i / 8`. Other bits are zero |
| `own<R>`, `borrow<R>` | `u32` handle |
| `stream<u8>` | `u32` reader index |
| `future<T>`, `future` | `u32` reader index |

Receivers read a nonzero `bool`, `option` tag or `result` tag as `true`,
`some` or `err`. They ignore unused flag bits and trailing bytes.

Receivers reject other malformed values, such as a truncated buffer, invalid
UTF-8, an invalid `char`, an unknown case index or an invalid handle. Host
bindings return an error and guest bindings panic.

## Resources

Resources are defined by the host. A handle indexes the host's table for the
resource type. Passing `own<R>` to the guest adds the value to the table, and
passing `borrow<R>` adds it until the call returns. The guest returns a handle
to give the value back or to lend it to a host method. Resources defined by the
guest are not supported.

In a native Rust guest, `drop(handle)` and normal scope exit both run the
generated destructor for an `own<R>` handle. It
[posts](virtio-host-guest-communication.md#guest-posts-a-host-call)
`[resource-drop]R` to tell the host which entry to release. Ending a borrow or
transferring the handle back to the host does not post a drop.

The host bindings register one drop function per resource type. For example,
dropping `fields` handle `42` posts `wasi:http/types@0.2.0#[resource-drop]fields`
with `42` as a little-endian `u32`. The function name selects the `fields`
table for that interface. The argument selects the entry.

A drop needs no VM exit. The host runs it before any later call from the guest,
at the latest when the guest halts.

Both host bindings reject handles the guest does not own, which poisons the
sandbox like any failed post. The Rust host takes the value out of its table
and drops it. The C# host removes the table's reference without calling
`Dispose`.

A Wasm component drops its handle through Wasmtime. The hyperlight-wasm guest
runtime does not forward that drop to the host, so the value stays in the
host table.

## Streams

A `stream<u8>` value is the index of its reader in the `StreamReaders` list of
the parameters or the result. Each index appears at most once. Receivers drop
readers that no value references, which closes them. Bindings reject other
stream element types. The C# generator and the hyperlight-wasm guest runtime
reject streams.

## Futures

A future crosses as the stream that carries its value. A `future<T>` value is
the index of that stream's reader, like a `stream<u8>`. The writer sends the
encoded value and ends the stream. A `future` without a payload carries `()`.

| Payload | Value bytes |
|---|---|
| `()` | None |
| `string` | UTF-8 bytes |
| `list<u8>` | The bytes |
| Other types | The encoding in [Values](#values) |

The first three encodings match `FutureValue`. A value is at most `MAX_VALUE`
bytes. Bytes that do not encode exactly one value fail the read. Payloads cannot
hold borrows, streams or futures. The C# generator and the hyperlight-wasm
guest runtime reject futures.

A received future that crosses again passes on its stream, which carries the
bytes that the peer encoded. So it crosses only as the payload type that it
arrived as. Crossing as another payload type with the same Rust type, such as
another resource with the same host type, closes the stream and aborts the
future. To change the type, await the value and write it to a new future.

An owned resource in a payload crosses as its handle, as in
[Resources](#resources). The host adds the value to the table when it encodes
it and takes it out when it decodes it, which can happen after the call.

* A host function with a borrowed parameter runs with the table locked, since
  the borrow points into it. Its writes of futures of resources that crossed
  fail with `ReaderClosed` and abort the future. Its reads fail with
  `InvalidValue`. It deadlocks if it waits for another thread to do either.
* A value that crosses and is never read stays in the table until the sandbox
  drops.
* Handles index the table of the first sandbox that the future crosses into.
  The future must not cross into another sandbox.

## Async functions

An exported `async func(a: A) -> T` crosses like `func(a: A) -> T`, in an
[async guest call](virtio-host-guest-communication.md#async-guest-calls). The
guest runs the function as a task and replies with its result. The first poll
of a host call encodes the parameters and queues the call. If its future drops
after that, the call still runs, and the host drops the result when it arrives.

An imported `async func(a: A) -> T` crosses as `func(a: A) -> future<T>`, and
an `async func(a: A)` as `func(a: A) -> future`. The host decodes the
parameters and returns the future at once. A host task runs the function and
writes its result to the future. Dropping the future leaves the task running,
and drops its result.

Exports need the `async-calls` feature and imports need `streams`. Async
results cannot hold streams or futures. Borrowed parameters are not supported.
The C# generator and the hyperlight-wasm guest runtime reject async functions.

A guest call of an async import calls the host at once, and its future awaits
the result. The sandbox holds the host tasks and is `Send`, so host async trait
methods return `Send` futures. `Sandbox::run_until` and `Sandbox::block_on` poll
the tasks after their own future, and a restore drops them.

## Tests

The Rust and C# host bindings are both tested against
[`witguest`](../src/tests/rust_guests/witguest), which implements
[`guest.wit`](../src/tests/rust_guests/witguest/guest.wit). The Rust bindings
test streams, futures and async functions against its
[`streams.wit`](../src/tests/rust_guests/witguest/streams.wit).
[`edge.wit`](../src/tests/csharp_host/edge.wit) covers C# naming cases. After
`just guests`, `just test-csharp-bindings` runs the C# tests.
