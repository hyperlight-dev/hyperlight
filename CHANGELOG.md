# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Prerelease] - Unreleased

### Added
* The `async-calls` feature lets Rust guests export `async fn` with
  `#[guest_function]`. Hosts can use `Sandbox::call_handle` and
  `Sandbox::block_on` to run overlapping calls that finish in any order.
  This feature does not require `streams`.
* The `async-calls` feature lets Rust guest tasks await host functions
  through `host_comm::call_host_async` or an `async fn` declared with
  `#[host_function]`. This requires a host built with `async-calls`.
  Hosts register async host functions with
  `SandboxBuilder::host_function_async` or `HostFunction::new_async`, and
  `Sandbox::block_on` runs them by @syntactically and @andreiltd
* Add `hyperlight_common::transport::Message`, a call or result to publish.
  `PendingMessage::new` prepares one for publication.
* Add `transport::PendingMessage::into_message`, which takes back the call
  or result of an unpublished message with its readers open.
* Add `recv_h2g_dispatch`, `publish_h2g_result` and `finish_turn` to
  `hyperlight_guest::transport`. Each borrows the global `GuestContext` only
  while it runs.
* Rust guests can queue host calls without waiting for replies using
  `host_comm::post_host` or `host_comm::post_host_function`. C guests use
  `hl_post_host_function`. The host runs posts in queue order at the next
  guest notification or halt.
* Add an aarch64 devcontainer image. Both architectures run Hyperlight tests before publication.
* Add guest libc `getentropy` backed by `RDRAND` on x86-64 and `RNDR` on
  AArch64, with an optional consumer-provided `HostGetEntropy` fallback.
  Picolibc's `arc4random` aborts on entropy failure and reseeds after snapshot
  restore.
* `QueueConfig` groups transport queue settings with `DEFAULT_HOST_TO_GUEST`
  and `DEFAULT_GUEST_TO_HOST` defaults. `SandboxBuilder` accepts and
  reports normalized settings for each direction.
* `SandboxBuilder` exposes interrupt retry delay settings on macOS with HVF.
* `SandboxBuilder::shared_mem_size`, the size of the region that guest
  addresses passed to `mapped_file_cow` must avoid.
* Cross-boundary byte streams and futures require the `streams` Cargo feature on `hyperlight-host` and `hyperlight-guest-bin`. It is off by default. Poisoning the sandbox wakes stream waiters, closes host writes, and aborts unfinished reads after their buffered bytes.
* Add `hyperlight_guest::stream::produce`, which returns a stream reader and fills the stream in a guest task. The task lends the writer to an async closure. `Ok` closes the stream, `Err` aborts it, and closing the reader drops the closure's future. A guest function call polls ready tasks after the function returns. `hyperlight_guest::stream` re-exports the stream endpoints.
* Add `Sandbox::block_on`, which runs a future on the calling thread and drives stream traffic and ready guest tasks until it completes. The future returns `Result<T, E>`, and sandbox failures convert into `E`. `InterruptHandle::kill()` ends the drive, and poisons the sandbox only when it interrupts the guest. `hyperlight_host::stream` re-exports the stream endpoints.
* Add `Sandbox::block_on_with_self_access`. Its future gets a `hyperlight_common::access::SyncHandle` that lends it the sandbox while it is polled, so it can call guest functions between awaits. After `InterruptHandle::kill()`, such a call fails before it enters the guest, so the sandbox stays ready. On the host, `SyncHandle` is `Send + Sync`, and `get` reaches a value only on the thread that lends it.
* Add `Sandbox::run_until` and `Sandbox::run_until_with_self_access`, the async forms of `block_on` and `block_on_with_self_access` for executors such as tokio. Each poll runs at most one guest turn, then wakes its task, so the executor runs other tasks between turns. A turn blocks the polling thread while the guest runs. The future is `Send` when its work is.
* Add the `hyperlight_host::sandbox::BlockOn` trait. Implementors provide `run_until`, and the provided `block_on` parks the thread over it. `Sandbox` implements it with the `streams` or `async-calls` feature, and the `host_bindgen!` exports wrapper has `block_on` and `run_until` methods when its sandbox implements it.
* Add the `hyperlight_host::sandbox::AsyncCallable` trait with the `async-calls` feature. `host_bindgen!` calls async guest functions through its `call_handle`. `Sandbox` implements it.
* Add `hyperlight_common::future`, futures that carry one value. `future::new` returns a `FutureReader<T>` and a `FutureWriter<T>` of any `T`. `FutureWriter::write` writes the value and ends the future without waiting for room. Awaiting the reader returns the value. Completing or dropping the read closes the reader. Dropping an unwritten writer aborts the future. A reader that crosses a call carries the value as the bytes of a stream, and a value over `MAX_VALUE` bytes aborts the future. Guest and host functions take and return a `FutureReader<T>` of a `FutureValue`, which `()`, `Bytes`, `Vec<u8>`, and `String` implement. `hyperlight_guest::future` and `hyperlight_host::future` re-export the future types.
* Add `hyperlight_guest::future::produce`, which runs an async block in a guest task and returns a future of its outcome. `Ok` writes the value, and `Err` aborts the future. The task runs to completion even after the reader closes, so it never cuts short a stream it writes.
* Guest and host functions return tuples of up to 32 values, such as a stream with a future of its outcome. Each element implements `SupportedType`. A result moves at most `MAX_TRANSFERS` readers.
* Guest and host functions take and return `Vec<StreamReader<u8>>`, a list of readers in order. Each reader in a list counts toward the `MAX_TRANSFERS` readers that a call or result moves.
* `host_bindgen!` and `guest_bindgen!` map WIT `stream<u8>` to `StreamReader<u8>` in function parameters and results, including inside records, variants, lists, options, results and tuples. Bindings reject other stream element types. The C# guest bindings reject streams.
* `host_bindgen!` and `guest_bindgen!` map WIT `future<T>` to `FutureReader<T>` wherever they map `stream<u8>`, and `future` to `FutureReader<()>`. An owned resource in a payload crosses as its handle. A host function with a borrowed parameter runs with the resource table locked. Its writes of futures of resources that crossed fail with `ReaderClosed`, and its reads fail with `InvalidValue`. It deadlocks if it waits for another thread to do either. The host resource table drops with the exports wrapper. Reading a future of resources after that fails with `InvalidValue`. Passing a received future on as another payload type with the same Rust type, such as another resource with the same host type, aborts it. Bindings reject payloads that hold borrows, streams or futures. The C# guest bindings reject futures.
* `host_bindgen!` and `guest_bindgen!` support WIT `async func` imports and exports with the `async-calls` feature. The first poll of a call queues an async call, so calls that wait together cross in one guest turn. If its future drops after that, the call still runs, and its result drops when it arrives. Async trait methods take a `SyncHandle<Self>`. The bindings lend `self` through it while they call the method and poll its future. Host async trait methods return `Send` futures. Host calls run inside the exports wrapper's `block_on` or `run_until`. The sandbox holds the running async imports. `Sandbox::run_until` and `Sandbox::block_on` poll them, and a restore drops them. Bindings reject async results that hold streams or futures, and async parameters that hold borrows, which rules out async resource methods. The C# guest bindings reject async functions.
* The hyperlight-wasm guest bindings support WIT `stream<u8>`, `future<T>` and `async func`, with the restrictions of `guest_bindgen!`. They need a stream bridge, the module that `hyperlight_component_util::emit::State::stream_bridge` names. Its `StreamReader<u8>` and `FutureReader<T>` represent streams and futures in the glue, and its functions convert them to and from Hyperlight readers. Glue for any runtime can set a bridge.
* Add virtqueue `ChainBuilder::keep_free(n)`. `build` leaves `n` ring descriptors and pool slots free for later single-slot chains, or reports `Backpressure`.
* Add virtqueue `SlotPool::max_free_slot_size()`, the size of the largest free slot.
* Add virtqueue `SlotPool::add_slots(base_addr, count)`, an unsafe method that grows the upper tier with slots outside the pool's layout.

### Changed
* **Breaking:** Exhaustive matches on `hyperlight_common::transport::MsgKind`
  must handle `Post`, `Status` and `AsyncRequest`. Guests that post calls
  require a host that supports posts. Async calls require a guest that
  understands `AsyncRequest`.
* **Breaking:** `GuestContext::recv_h2g_dispatch` returns every call of an
  H2G batch as a `Vec<DispatchAction>` instead of one `DispatchAction`. The
  vector is empty on a turn without calls. Exhaustive matches on
  `hyperlight_guest::transport::DispatchAction` must handle `AsyncCall`.
* **Breaking:** `GuestContext::send_h2g_result` and `finish_progress_turn`
  are removed. Call `publish_h2g_result` for each result and `finish_turn`
  once per turn, even when there are no results.
* **Breaking:** `MsgKind::Status` replaces `stream::Record::Status`. Import
  `StatusFlags` from `hyperlight_common::transport`. The transport tracks
  guest activity without `Mux::status` or `PendingMessage::new_status`.
* Guest results and stream records can use the entire G2H queue. Activity
  reports no longer need a reserved descriptor or buffer.
* **Breaking:** `hyperlight_common::outb::VmAction::Wait` replaces
  `OutBAction::VirtqNotify`. The port stays 109.
* Sandboxes configured for debugging cannot create snapshots on x86_64 or ARM64, including after debugger detach.
* **Breaking:** Windows `HandleWrapper` conversions use raw handles (`*mut c_void`)
  instead of `windows::Win32::Foundation::HANDLE`. Windows error variants use
  `windows-result` 0.101.
* **Breaking:** Hyperlight metrics require a recorder compatible with `metrics` 0.25,
  such as `metrics-exporter-prometheus` 0.19. Applications using only a `metrics`
  0.24 recorder silently lose Hyperlight metrics.
* **Breaking:** `SandboxBuilder` queue methods and constants use
  `host_to_guest` and `guest_to_host` direction names.
* `SandboxBuilder` exposes sandbox configuration defaults.
  `SandboxConfiguration`, `UninitializedSandbox` and
  `MultiUseSandbox::from_snapshot` are deprecated.
* **Breaking:** Function calls, results and their values are not `Clone`, since a value can hold a stream reader. `SupportedParameterType`, `SupportedReturnType` and `ParameterTuple` do not require `Clone`. `ParameterType`, `ParameterValue`, `ReturnType` and `ReturnValue` have `StreamReader` and `StreamReaders` variants.
* **Breaking:** `ValueType` replaces `ParameterType` and `ReturnType`, and `Value` replaces `ParameterValue` and `ReturnValue`. `ValueType` does not implement `Default`. C guests use `hl_ValueType` instead of `hl_ParameterType` and `hl_ReturnType`, and `hl_Value` instead of `hl_ParameterValue` and `hl_ReturnValueUnion`. `hl_ValueType_Void` is only a return type.
* **Breaking:** `SupportedType` replaces `SupportedParameterType` and `SupportedReturnType`, and `ValueTuple` replaces `ParameterTuple`. `ValueTuple::TYPES` replaces `ParameterTuple::TYPE`. `ParameterTuple::SIZE` is removed. Use `TYPES.len()`.
* **Breaking:** `ValueConversionFailure` replaces `ParameterValueConversionFailure` and `ReturnValueConversionFailure`, and `UnexpectedNoOfValues` replaces `UnexpectedNoOfArguments`, in `HyperlightError` and `func::Error`.
* **Breaking:** `HostFunctionDefinition::parameter_types` is a `Cow<'static, [ValueType]>` instead of an `Option<Vec<ParameterType>>`. `return_types: Cow<'static, [ValueType]>` replaces `return_type` and lists one type per returned value. It is empty for `()`.
* **Breaking:** `GuestContext::call_host_function`, `host_comm::call_host_function`, `FunctionCall::new` and `GuestFunctionDefinition::new` take `return_types`, one type per returned value, instead of `return_type`. It is empty for `()`. `FunctionCall::return_types` and `GuestFunctionDefinition::return_types` replace `expected_return_type` and `return_type`. A reply holding no string or bytes reserves only its maximum size.
* **Breaking:** `FunctionCall::parameters`, `FunctionCall::new`, `GuestContext::call_host_function` and `host_comm::call_host_function` use a `Values` list instead of an `Option<Vec<ParameterValue>>`. An empty list means no arguments. `ValueTuple::into_value` and `from_value` use `Values` instead of `Vec<ParameterValue>`. Build a list with `smallvec!`, which `function_types` re-exports.
* **Breaking:** A result holds one value per returned value, so a tuple result is the list of its elements. `FunctionCallResult` holds `Values`, which is empty for `()`. `ReturnType::Void` and `ReturnValue::Void` are removed. `ValueTuple` replaces `SupportedReturnType` as the bound on function results and converts `()`, each `SupportedType` and tuples of up to 32 values. `()` does not implement `SupportedType`. A value count mismatch fails with `UnexpectedNoOfValues`.
* **Breaking:** `host_comm::call_host_function` returns `Values`. Use `call_host::<T>` for a typed result. `GuestFunc`, `guest_dispatch_function` and `#[dispatch]` functions return `Result<Values>` instead of `Result<ReturnValue>`.
* **Breaking:** Encode function calls and results through `transport::PendingMessage`, which owns their values until publication settles. `FunctionCall::decode` and `FunctionCallResult::decode` take `streams: &mut Mux` as their last argument.
* **Breaking:** The `sb` field of the `host_bindgen!` exports wrapper is a `SyncOrAsync<S>`. Code that builds the wrapper by hand calls `new(sb, rt)` with the resource table that `register_host_functions` returns, and takes it apart with `into_parts`, which panics on the wrapper that `block_on` or `run_until` lends.
* **Breaking:** `hyperlight_common::resource::ResourceEntry::take` takes `&self` instead of `&mut self`, and returns `None` while a `BorrowedResourceGuard` for the entry is alive. `ResourceEntry::Owned` holds a `RefCell<Option<T>>`, which is `None` once taken, in place of the `Empty` variant. `BorrowedResourceGuard` is no longer `Sync`.
* The safety contract of `hyperlight_common::resource::ResourceEntry::lend` also forbids racing uses of the lent value on different threads, unless it is `Sync`.
* `Sandbox::snapshot` and `snapshot_with_options` fail with `HyperlightError::StreamsActive` while cross-boundary streams or guest tasks are live, and leave the sandbox unchanged. Guest initialization that leaves either live fails sandbox creation.
* A guest function call fails with `HyperlightError::GuestError` and leaves the sandbox usable when its result exceeds the G2H virtqueue capacity, or when its returned stream reader cannot move to the host.
* Restoring, recreating, or dropping a sandbox fails host readers of guest streams with `StreamError::Aborted` after their buffered bytes, unless the stream already ended.
* Guest code that retains H2G buffers, such as `ByteChunks` arguments, leaves the host's H2G capacity intact. The guest posts a free slot in place of each retained buffer, adds slots on scratch pages when none are free, and aborts when scratch runs out.
* Guest function calls with `VecBytes` or `ByteChunks` arguments can use every posted H2G buffer. The host no longer keeps one spare for a later call to release retained values, since the guest reposts its buffers after every turn.
* **Breaking:** `VirtqConsumer::poll_batch` no longer takes `keep_avail`. Call `poll_batch(count, max_recv_len)`. To leave `n` chains available, check `avail_count() >= count + n` first.
* Guest stream reads use H2G slots directly for DATA records larger than 128 bytes.
* **Breaking:** Snapshots use ABI 15 and config v8. Rebuild guests and
  regenerate existing snapshots. Calls encode ordered return types, results
  encode a value count, and guest activity uses a standalone message.
* `load_in_lineage` and `checked_load_in_lineage` load an ancestor or descendant
  by reusing matching memory layers from the supplied snapshot.
* `Snapshot::compact` accepts only a declared ancestor as its base.
  Compacting without a base clears ancestry.
* Saves reject nonregular or wrong-length memory blobs. Ordinary saves trust
  declared digests. Checked saves reject content mismatches without repair.
* Component bindings marshal each parameter and result into one buffer, and copy `list<u8>` values in bulk.

### Removed
* **Breaking:** The `TryFrom<ParameterValue>` and `TryFrom<ReturnValue>` impls of value types such as `i32` and `String`. Use `SupportedType::from_value`.
* **Breaking:** `HyperlightError::UnexpectedParameterValueType` and `UnexpectedReturnValueType`, and the `func::Error` variants of the same names. Nothing constructed them.
* **Breaking:** `hyperlight_component_util::hl::emit_hl_marshal_value` and `emit_hl_marshal_toplevel_value`. Use `emit_hl_marshal_param` or `emit_hl_marshal_result`.
* **Breaking:** `hyperlight_component_util::resource::emit_tables`. Guest bindings never used the table that it defined.
* **Breaking:** `hyperlight_common::resource::LentResourceGuard::revoke_nonblocking`. Nothing called it. Drop the guard to end a lend.

### Fixed
* GDB memory reads and writes translate each guest page on hosts with larger pages.
* GDB snapshot recovery handles cancellation and crash detach. Restore rejects installed software breakpoints in ready sandboxes on x86_64 and ARM64.
* Component bindings return an error when a guest passes an invalid `char` to a host function.
* Dropping an owned host resource handle in a native Rust guest now removes the value from the host table. The guest posts `[resource-drop]R`, which needs no VM exit and requires Rust or C# host bindings from the same Hyperlight version. See https://github.com/hyperlight-dev/hyperlight/issues/810.
* Component bindings return an error instead of panicking when a guest sends a malformed value, such as a truncated buffer, invalid UTF-8, an unknown enum or variant case, or an invalid resource handle.
* A mapping the hypervisor rejects in `Sandbox::map_region` or `Sandbox::map_file_cow` no longer uses up a memory slot.
* `Sandbox::restore` no longer poisons the sandbox for a snapshot with incompatible MSRs or APIC base.
* `Sandbox::call` poisons the sandbox when it fails before the guest starts. The sandbox used to stay ready, and the leftover request broke the next call.
* `host_bindgen!` and `guest_bindgen!` no longer panic when an interface uses a type alias from another interface, as `wasi:http` 0.3 does with `duration`.
* `host_bindgen!` and `guest_bindgen!` no longer generate invalid Rust for one-element WIT tuples. A `tuple<u16>` maps to `(u16,)`.
* `host_bindgen!` and `guest_bindgen!` no longer generate invalid Rust when a WIT parameter shares a name with a local of the generated code, such as `b`, `n`, `i`, `rts` or `hl-readers`.
* `host_bindgen!` and `guest_bindgen!` no longer panic on types and resources defined or used directly in a world.
* `guest_bindgen!` no longer generates invalid Rust for an imported resource whose methods use another resource or a `use`d type, as `wasi:http` 0.3 `request` does.
* `host_bindgen!` no longer generates invalid Rust for an imported function that takes a borrowed resource before an owned one, such as a resource method with an owned resource parameter.

## [v0.20.0] - 2026-12-09

### Added
* Add .NET Framework 4.7.2 support to generated C# component bindings.
* ARM64 guests support CPUs without LSE atomics when built with `-C target-feature=-lse`.
* Add `SandboxBuilder::memory_reset_strategy` and sandbox configuration support for tuning snapshot restore and subsequent guest call performance.
* Add `HYPERLIGHT_SURROGATE_EXTRACT_DIR` to configure the surrogate extraction directory on Windows.
* Add `Sandbox::recreate()`, which rebuilds a sandbox's VM and memory from a snapshot. It recovers unrecoverable sandboxes and keeps configuration, host functions, and interrupt handles by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1751
* Add ARM64 Linux MSHV support by @cshung in https://github.com/hyperlight-dev/hyperlight/pull/1626
* Add `Snapshot::compact`, which packs a snapshot's live pages into a single memory layer. Pass a base snapshot to keep the layers the two share and pack the rest into at most one new layer.

### Changed
* Map WIT `char` to `Hyperlight.Component.UnicodeScalar` in generated C# bindings.
* Use `jiff` for crash-dump and build timestamps.
* `hyperlight-host` requires Rust 1.95.
* `Snapshot::save` caches memory-layer hashes and trusts existing same-length
  regular blobs by their content-addressed filenames without verifying their
  contents. Callers must keep blobs immutable. Use the new
  `Snapshot::checked_save` to recompute hashes, verify existing blobs, and
  atomically repair mismatched contents.
* **Breaking:** Snapshots use ABI 12. Guests must be rebuilt and existing
  snapshots regenerated. Capture and restore provide full H2G bootstrap
  capacity before guest entry, independent of retained buffers. Snapshot
  capture runs on the host while the guest is stopped.
  On-disk snapshots store transport geometry. Loading rebuilds the ring images.
  The checkpoint request, `prepare_snapshot`, `VirtqProducer::reclaim_slots`,
  and queue reset APIs are removed.
* `Snapshot::save` no longer synchronously flushes files to stable storage.
  Callers requiring power-loss durability must sync the snapshot files and
  directory hierarchy themselves after saving.
* **Breaking:** In the guest libc bindings, `timeval.tv_usec` is now
  `suseconds_t` (`i32`) instead of `c_long`. Use `suseconds_t` for values assigned
  to the field, or convert existing `c_long` values with
  `suseconds_t::try_from(value)`.
* **Breaking:** Snapshots use ABI 10 and config schema v6. Guests must be rebuilt
  and existing snapshots regenerated. Guest entry takes the random seed, host
  page size, and log level.
* **Breaking:** Encode function calls with serde/postcard instead of FlatBuffers.
* Stop resetting guest FPU state between guest calls to improve performance.
* Align scratch memory of 2 MiB or more with its guest address on Linux so
  KVM and MSHV can map it with 2 MiB pages when transparent huge pages are set
  to `always`. First heap use is up to 10× faster on KVM.

### Deprecated
* The `hw-interrupts` feature is deprecated and we plan to remove it.
  If you need it, please let us know at
  https://github.com/hyperlight-dev/hyperlight/issues/2144.
  Building with it requires `acknowledge-hw-interrupts-removal`.

### Fixed
* Fix surrogate process creation for Windows paths containing Unicode or spaces.
* Fix restore on WHP not rewinding the guest TSC on hosts with `TSC_ADJUST` support.
* HVF sandbox initialization accepts seeds that match Apple hypercall identifiers.
* Host-written snapshot memory has instruction-cache coherence before guest execution.
* Fix slow scratch zeroing on restore under KVM in default builds.
* Fix C# component bindings keeping an entry for every resource handle passed to or from the guest.

### Removed
* **Breaking:** `SandboxBuilder::init_data`, `GuestEnvironment`, `GuestBlob`,
  `GuestHandle`, `HyperlightPEB`, and `read_n_bytes_from_user_memory`.
  Pass startup data through a host function and retain its `ByteChunks` reply.
  `UninitializedSandbox::new` takes a `GuestBinary`.
* Remove Git details from build logs. These were not shipped on crates.io.
* Remove the `print_debug` feature and `hyperlight_host::debug!`. Use `tracing::debug!` instead.
* Breaking: Remove the `executable_heap` feature. To run code from the guest
  heap, write it, then map its pages executable with
  `hyperlight_guest_bin::paging::modify_mapping`. Flush them with
  `paging::barrier::downgrade_in_place`. On aarch64, also sync the instruction
  cache before running the code.

## [v0.19.0] - 2026-11-04

### Added
* `Sandbox::snapshot_with_options` takes a snapshot with `SnapshotOptions`. `SnapshotOptions::scratch_size` gives the sandbox, and later restores of the snapshot, a different scratch size. A guest can boot with the scratch its initialisation needs and run guest function calls from a snapshot with only the scratch they need, so each restore costs less. It can also give a guest more scratch than it booted with.
* `Sandbox::scratch_allocated_bytes` returns how much scratch the guest has allocated since the sandbox was last restored or snapshotted. The guest controls the value it is read from.
* `hyperlight-component-csharp` crate for generating C# host bindings from WIT worlds by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1946

### Changed

* Core dumps no longer record the guest binary path. The process name and command line are always `<unknown>`, as they already were for sandboxes created from snapshots by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1975

* **Breaking:** Generated libc bindings use `usize` for `size_t` arguments and return values, including `strlen` and `memcpy`. Rust callers that use `u64` or `c_ulong` need explicit conversions. The C ABI is unchanged.
* **Breaking:** Snapshots use ABI 9 and config schema v5. Existing snapshots
  must be regenerated.
* **Breaking:** `PtRootFinder` receives a `SnapshotMemoryReader` and returns a
  `Result<Vec<u64>>`. Read snapshot bytes with `snapshot.read_exact(gpa, buffer)?`
  and return roots with `Ok(roots)`.
* Related snapshots share immutable memory layers. This reduces capture time
  and memory use. A guest can read data it overwrote before a snapshot from the
  older layers of that snapshot.
* KVM: deleting a memory slot flushes only that slot's guest mappings on Linux
  6.12 and later. This speeds up the first guest call after a snapshot,
  restore, or unmap changes memory slots.
* **Breaking:** `Sandbox::snapshot` installs the captured snapshot into the
  sandbox and removes `map_region` and `map_file_cow` regions, which only
  `restore` removed before. Region pages the guest has not mapped into its page
  tables become unreachable at the snapshot instead of at the next restore.
* `vmem::walk_va_spaces` merges adjacent mappings of the same kind into one
  mapping.
* A new sandbox writes only the guest code, PEB and init data into its memory.
  The host populates other pages on first guest touch, which speeds up sandbox
  creation.
* Use `talc` as the guest heap allocator. Guest init writes only the start and
  end of the heap, which speeds up sandbox creation.
* **Breaking:** Snapshots no longer contain a zero-filled heap region, which
  makes them smaller and faster to create, save, and load. The guest heap is
  backed by scratch and has no fixed size. Running out of scratch aborts the
  guest with `MallocFailed` instead of failing the allocation.

* **Breaking:** The transport arena sits one unmapped guard page below the reserved scratch-top pages, at an address independent of the scratch size, and the page tables at the scratch base. The guest's page allocator stops at the arena GPA the host publishes in the scratch-top metadata, so guests must be rebuilt. `hyperlight_common::layout::scratch_allocator_limit_gpa` is renamed `scratch_reserved_top_gpa`, the start of the reserved pages. An allocator that stops there runs into the arena. The minimum scratch size grows by that guard page. Snapshot ABI 7: existing snapshots must be regenerated.

* **Breaking:** `hyperlight-component-macro`: `host_bindgen!` and `guest_bindgen!` encode values little-endian and qualify function names with their interface, such as `wasi:http/types@0.2.0#[method]fields.get` by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1946

### Removed
* **Breaking:** `SandboxConfiguration::set_heap_size`,
  `SandboxConfiguration::DEFAULT_HEAP_SIZE`, `SandboxBuilder::heap_size`, and
  `SandboxBuilder::get_heap_size`.

### Fixed

* Guest libc accepts null buffers for zero-length writes.
* Fix calls to guest functions with more than 11 parameters. Registration accepts up to 32, but every call with more than 11 failed.
* Fix restore on KVM not rewinding the guest TSC when restores are less than a second apart.

## [v0.18.0] - 2026-10-13

### Added
* Windows on ARM64 support using the WHP backend by @cshung in https://github.com/hyperlight-dev/hyperlight/pull/1638
* Virtqueue-based host-guest communication. Per-direction virtqueue configuration is available through `SandboxConfiguration` and `SandboxBuilder`, with allocations included in scratch sizing by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793 and https://github.com/hyperlight-dev/hyperlight/pull/1794
* Shared virtqueue framing with a 12-byte `MsgHeader` and external byte values, plus `ExternalValueSource` implementations for `RecvChain` and `Segments` by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1792, https://github.com/hyperlight-dev/hyperlight/pull/1793, and https://github.com/hyperlight-dev/hyperlight/pull/1794
* Producer batch completion without notification, and segmented payload assembly and extraction without flattening by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793 and https://github.com/hyperlight-dev/hyperlight/pull/1794
* `MailboxValue`, which defines the transport mailbox's allowed wire values, and `virtq::canonical::validate_canon_prefix`, which validates a bounded available descriptor prefix by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1891
* Retained guest `Bytes` and `ByteChunks` preserve contents and pointers across snapshot capture, restore, and cloning by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1891
* Namespaced application metadata on immutable snapshots by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1860
* Support overriding the guest log level when building or restoring initialized snapshots by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/1833
* Guest paging operations and AArch64 system-register macros in `hyperlight-guest` by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1889
* Architecture-independent page fault and undefined instruction exception hooks in `hyperlight-guest-bin` by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1877
* Guest virtual memory support for lazily zero-initialized regions and in-place mapping modification by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1873 and https://github.com/hyperlight-dev/hyperlight/pull/1874

### Changed
* **Breaking:** All guest logs and host and guest function calls now go through virtqueues. Virtqueue rings and pools occupy host-owned scratch before page tables, and canonical virtqueue rings are stored in versioned OCI transport layers. Retained-buffer checkpoints use ABI 6 and config schema v3, which rejects snapshots without transport state. Existing snapshots must be regenerated by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793, https://github.com/hyperlight-dev/hyperlight/pull/1794, and https://github.com/hyperlight-dev/hyperlight/pull/1891
* **Breaking:** `VirtqProducer::reset` and `GuestContext::prepare_snapshot` are unsafe. Peers must stay stopped with no live consumer-side chain handles until their consumers are reset or replaced by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793 and https://github.com/hyperlight-dev/hyperlight/pull/1794
* **Breaking:** Snapshot checkpoints reject host function calls. Violations poison the sandbox by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1896
* `Sandbox` is the primary initialized sandbox type and is reached through `hyperlight_host::Sandbox` or `hyperlight_host::sandbox::Sandbox`. `MultiUseSandbox` remains as a deprecated alias, and `sandbox::initialized_multi_use` remains as a deprecated public path by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/1866
* `hyperlight_guest_bin::exception::arch`, previously available on amd64 only, has been deprecated in favour of the new architecture-independent exception handling hooks. The new interfaces are significantly more limited, but more portable; they will be extended in the future by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1877
* ELF loading respects program header virtual addresses for non-PIE guest binaries by @cshung in https://github.com/hyperlight-dev/hyperlight/pull/1530
* Host virtqueue access uses checked copies and atomics across mapped scratch. Snapshot admission checks geometry, canonical rings, and distinct, aligned H2G pool slots. Consumers validate descriptors and payload accesses during use by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793 and https://github.com/hyperlight-dev/hyperlight/pull/1794
* Virtqueue producers use concrete `SlotPool` allocation and `BufferLease` ownership. `BufferMap` supplies complete owners exposing initialized bytes by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793
* `ChainBuilder::build()` allocates readable and writable requests. `writable_avail()` reserves available upper-tier slots within the descriptor budget. It may add zero slots to a nonempty chain by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793
* Guest transport aliases follow buffer ownership. Restored buffers keep captured backing while their scratch slots become reusable by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1891
* Running snapshots checkpoint dirty virtqueues before capture. Ordinary calls keep their deferred result path by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* Keep registered Rust guest return values typed until transport encoding so external byte results avoid intermediate FlatBuffer copies by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* Use the reclaimed stack pages to raise the default G2H and H2G pools to 12 and 8 pages by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* C guests may omit `c_guest_dispatch_function` when they do not need custom fallback dispatch by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1848
* Expose C guest `ByteChunks` values as pointer and length arrays, and return typed `hl_ReturnValue` objects from C guest functions through `hl_result_from_*` constructors by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1792
* Guest tracing skips its per-call and per-callsite work while the guest log level is `OFF`. `hyperlight_guest_tracing::is_trace_enabled` reports whether the configured level is above `OFF` rather than whether the tracing state was allocated by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/1840
* MSHV: vCPU creation reads the partition's XSAVE format once. This removes one hypercall from every restore by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1912

### Removed
* Legacy stack I/O, its `GuestHandle` methods, and its sandbox configuration and builder options by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* Embedded byte payload tables and their value-union variants by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* `RunPool` and the run-specific `AllocError::InvalidAlign` variant by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793

### Fixed
* Reserve 48 KiB for guest exception stacks and metadata to cover debug paging walks by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1891
* AMD64 exception handlers clear the direction flag before calling Rust by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1882
* Use a stronger TLB invalidation barrier when updating guest page tables by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1876
* The `gdb` feature is now a no-op in release builds by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1886
* Use checked arithmetic and conversions in `push_buffer` as defense in depth by @JM00NJ in https://github.com/hyperlight-dev/hyperlight/pull/1820 and https://github.com/hyperlight-dev/hyperlight/pull/1825
* Use a 16 KiB-aligned default scratch size for Apple Silicon compatibility by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793
* Guest virtqueue copies reject overlapping buffers before accessing memory by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1793
* Linear-time segment consumption for fragmented virtqueue messages by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* Allow reclaimed virtqueue completions to span multiple ring reuse cycles by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* Virtqueue consumers return errors when payload copies or runtime bookkeeping cannot be allocated by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* Keep sandboxes usable after an H2G request exceeds available virtqueue capacity, or when G2H calls exhaust reply capacity by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* Snapshot checkpoints ignore idle cancellation and clear partial abort state by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* Reject incompatible transport snapshots before changing sandbox state by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* Allow guest host-return conversions to call or log to the host by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1794
* `Sandbox::from_snapshot` now honours the guest log level set via `SandboxConfiguration::set_max_guest_log_level` instead of ignoring it and falling back to `RUST_LOG` by @sethryanrollins in https://github.com/hyperlight-dev/hyperlight/pull/1699

## [v0.17.0] - 2026-08-27

### Added
* macOS/Apple Silicon support using Hypervisor.framework (single-address-space backend) by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1674
* `SandboxBuilder`, the entry point for creating a sandbox. It gathers machine configuration, host functions, init data and memory mappings, then builds a `MultiUseSandbox` from a guest binary on disk, a guest binary in memory, or a snapshot by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/1725
* `MultiUseSandbox::status()`, which returns `SandboxStatus` for inspecting sandbox lifecycle state (poisoned, unrecoverable) by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1727
* Support WIT source inputs directly in `host_bindgen!` / `guest_bindgen!` component bindgen macros by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/1589

### Changed
* **Breaking:** Guest MSR state is now saved and restored across snapshots. `SandboxConfiguration::guest_msrs` declares the MSRs a guest depends on: declared MSRs are captured in a snapshot and restored, while every other MSR resets to a clean default. On KVM the guest may only read or write declared MSRs, on MSHV and WHP this is not enforced by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/991
* **Breaking:** Filesystem paths are now represented using `PathBuf`. `GuestBinary::FilePath` now stores a `PathBuf` instead of a `String`, and `MultiUseSandbox::generate_crashdump_to_dir` accepts `Into<PathBuf>` instead of `Into<String>`. Callers passing a `String` to `GuestBinary::FilePath` must convert it using `.into()` by @midsterx in https://github.com/hyperlight-dev/hyperlight/pull/1652
* **Breaking:** `GuestBinary::Buffer` owns its bytes as a `Vec<u8>`, so `GuestBinary` no longer borrows and carries no lifetime parameter by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/1760
* Deprecate `MultiUseSandbox::poisoned` in favor of `MultiUseSandbox::status().is_poisoned()` by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1727
* `MultiUseSandbox::restore` has been made more flexible and now accepts snapshots from any guest binary or memory layout when host functions are compatible by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1728
* Certain fixed guest addresses were changed on AArch64 to more easily accommodate 16k pages without wasting memory. Snapshots taken from sandboxes using the old addresses will not be loadable by new hyperlight versions by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1674
* Improvements to component bindgen: expose fallibility of host API calls, properly track positivity/negativity, disambiguate chains of associated types, support reading WAT text components by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1724, https://github.com/hyperlight-dev/hyperlight/pull/1723, https://github.com/hyperlight-dev/hyperlight/pull/1721, and https://github.com/hyperlight-dev/hyperlight/pull/1732

### Removed

### Fixed
* Improved snapshot/OCI validation, rejecting malformed metadata and non-regular artifact files during load by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1668
* Fix RSS peak on Windows by replacing scratch zeroing with a fresh allocation on restore by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/1765
* Mark a sandbox unrecoverable in rare cases when snapshot restore fails while updating its VM mappings by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1727
* Fix symbol resolution in guest core dumps for sandboxes created from snapshots by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1618
* Fix dynamic mapping ownership on unmap failure by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1675
* Reset XCR0 during x86 snapshot restore by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1718
* Reseed guest libc `rand()` and `random()` after restoring a snapshot to avoid multiple sandboxes sharing PRNG state by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1667
* Validate ELF program headers in `ElfInfo::new()` to prevent host process abort from malformed guest binaries. PT_LOAD segments are now bounds-checked, `base_va`/`va_size` are stored as fields, and `load_at()` uses fully checked arithmetic by @danbugs

## [v0.16.0] - 2026-06-26

### Added
* Initial aarch64/KVM guest and host support, including memory layout, virtual memory operations, exception handlers, MMIO exits, register handling, and CI workflows by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1474
* `Snapshot::save`, `Snapshot::load`, and `Snapshot::checked_load` for persisting and loading sandbox snapshots as OCI Image Layout directories by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1465. Note that Hyperlight is at version 0.x, so a snapshot taken on one version may not load on another version.
* Create sandboxes directly from snapshots by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1459
* Cross-sandbox snapshot restore (snapshots are no longer tied to the sandbox that created them) by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1499
* Support for WHP no-surrogate mode via `HYPERLIGHT_MAX_SURROGATES=0` by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/1578
* Wasmtime `flags!` macro support for WIT flags types by @jsturtevant in https://github.com/hyperlight-dev/hyperlight/pull/1327

### Changed
* **Breaking:** `MultiUseSandbox::map_file_cow` and `UninitializedSandbox::map_file_cow` no longer take a label argument. The APIs now accept only `(file_path, guest_base)` by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/1525.
* Updated Rust toolchain to 1.94 by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/1527
* Updated surrogate process to `no_std`, reducing overhead of loading unnecessary libraries by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/1533
* Replaced `tracing-log` with native `tracing` macros for guest log forwarding by @cshung in https://github.com/hyperlight-dev/hyperlight/pull/1500
* MSHV: use VP register page for RIP/RAX writes in `run_vcpu` for improved performance by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1366
* MSHV: skip RIP advance on `VmAction::Halt` fast path by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1476
* Faster `memcpy`/`memset` implementations by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1473

### Removed
* Removed the experimental `i686-guest`, `nanvix-unstable`, and `guest-counter` feature flags, along with 32-bit (i686) guest support and its page-table/snapshot code paths. Hyperlight guests are now 64-bit only (x86_64 and aarch64) by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/1525.

### Fixed
* Fix colliding WIT import names by @jsturtevant in https://github.com/hyperlight-dev/hyperlight/pull/1562
* Fix empty namespace paths in component codegen by @jsturtevant in https://github.com/hyperlight-dev/hyperlight/pull/1331
* Fix `nomem` constraint on `out32` OUT-trap asm by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1534
* Validate guest address ranges for overlapping regions in `map_region` by @Richard-Durkee in https://github.com/hyperlight-dev/hyperlight/pull/1464

## [v0.15.0] - 2026-05-06

### Added
* `#[main]` and `#[dispatch]` macros for type-safe guest entry points by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/1384
* Implement `Registerable` for `MultiUseSandbox` by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/1392
* Guest compilation support for aarch64 by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1297
* i686 page tables, snapshot compaction, and copy-on-write support by @danbugs and @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1385

### Changed
* **Breaking:** Replace musl with picolibc as C standard library for guests by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/831
* Replace `nanvix-unstable` feature flag with `i686-guest` and `guest-counter` features by @danbugs and @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1385

### Fixed
* Fix flaky gdb tests by detaching from inside the breakpoint commands by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1435
* Fix scratch memory overlapping APIC on i686 by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1393
* Several WHP fixes by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/1388, https://github.com/hyperlight-dev/hyperlight/pull/1387, and https://github.com/hyperlight-dev/hyperlight/pull/1386

## [v0.14.0] - 2026-04-01

### Changed
* Snapshot restore now uses copy-on-write, reducing restore latency by up to 99% (see [paging notes](https://github.com/hyperlight-dev/hyperlight/blob/v0.14.0/docs/paging-development-notes.md)) by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1315
* `map_region` on `MultiUseSandbox` now works on Windows by @jsturtevant in https://github.com/hyperlight-dev/hyperlight/pull/1330
* Maximum sandbox memory size increased from ~1 GiB to ~16 GiB by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/1340

### Fixed
* Windows surrogate process manager now uses SHA-stamped filenames to avoid conflicts when multiple Hyperlight versions coexist, and surrogate pool size is configurable via `HYPERLIGHT_INITIAL_SURROGATES` and `HYPERLIGHT_MAX_SURROGATES` environment variables by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/1339
* Fix a race where guest cancellation could cause a pending TLB flush to be lost by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1333
* Fix spurious `GuestAborted` errors after repeated cancel+restore cycles by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1335

## [v0.13.1] - 2026-03-19

### Fixed
* Explicitly error out on host-guest version mismatch by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1252

### Added
* Hardware interrupt support by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/1272
* Copy-on-write file mapping support with labels by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/1320, https://github.com/hyperlight-dev/hyperlight/pull/1322
* Re-export host functions from the `hyperlight_host` package by @jsturtevant in https://github.com/hyperlight-dev/hyperlight/pull/1314
* Make `map_region` public by @jsturtevant in https://github.com/hyperlight-dev/hyperlight/pull/1293
* Nanvix: `GuestCounter` API and i686 guest layout behind `nanvix-unstable` feature flag by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/1270, https://github.com/hyperlight-dev/hyperlight/pull/1271

## [v0.13.0] - 2026-03-06

### Fixed
* fix(windows): prevent WHvDeletePartition race by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1101
* Fix guest tracing filter by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/977
* Add crashdump example and include snapshot/scratch in core dumps by @jsturtevant in https://github.com/hyperlight-dev/hyperlight/pull/1264

### Changed
* Make mem::exe::LoadInfo a struct, instead of an alias by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/1099
* Update snapshots by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/1098
* **Breaking:** `GuestFunctionDefinition::new` now takes a typed function pointer instead of `usize` by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1241

### Added
* Enable CoW by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1229

### Removed
* Remove host function definition regions by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/1178

## [v0.12.0] - 2025-12-09

### Fixed
* Fix guest tracing deadlock when exception happens during tracing data serialization by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/1066
* Fix StackOverflow produced by guest logging by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/1067
* Fix guest call to `halt` not dropping allocated trace data leading to memory leak  by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/1072
* Update the interrupt handler for 16byte alignment by @jsturtevant in https://github.com/hyperlight-dev/hyperlight/pull/1037

### Added
* Guest function improvements and macros by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/851
* Add metric for erroneous vCPU kicks from stale cancellations by @Copilot in https://github.com/hyperlight-dev/hyperlight/pull/1034

### Removed
* Remove outdated `is_supported_platform` (use `is_hypervisor_present` instead) and unused `ExtraAllowedSyscall` by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/1062

## [v0.11.0] - 2025-11-04

### Fixed
* Fixes a race condition in killing Sandboxes by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/959

### Changed
* Unify register representation across hypervisors by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/907
* Guest tracing improvements to use `tracing` crate by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/844
* Serialize guest trace data using flatbuffers by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/999

### Added
* Add support for mmapped memory in crashdumps and guest debugging by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/943
* Add poison state to sandbox by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/931
* Crashdump on demand by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/972

### Removed
* Remove seccomp by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/971
* Remove mshv2 feature by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/973


## [v0.10.0] - 2025-10-02

### Fixed

- Fix error code conversion for Exception enum TryFrom implementation by @vshailesh in https://github.com/hyperlight-dev/hyperlight/pull/869
- Remove Allocations from Panic Handler by @adamperlin in https://github.com/hyperlight-dev/hyperlight/pull/818

### Changed

- Update rust to 1.89 by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/883
- Update mshv crates for Azure Linux to v0.6.1 (from v0.3.2) by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/891
- Only clear io buffer after unsuccessful guest call by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/811

## [v0.9.0] - 2025-08-28

### Fixed

- fix release blocker so it only blocks on release branches by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/777
- Enforce release builds for benchmarks and simplify command interface by @Copilot in https://github.com/hyperlight-dev/hyperlight/pull/741
- fix(guest-bin): align user memory allocations by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/753
- Fix unbounded growth of panic hook after each new sandbox by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/827
- Update the like-ci recipe by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/837
- Fixes to Host Call Fuzzing by @adamperlin in https://github.com/hyperlight-dev/hyperlight/pull/840

### Changed

- Optimize function call serializing by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/778
- Make the component macros support passing host resources to guests by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/839
- Build c guests as required by benchmarks by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/822

### Removed
- Remove DbgMemAccessHandlerCaller trait and DbgMemAccessHandlerWrapper abstractions by @Copilot in https://github.com/hyperlight-dev/hyperlight/pull/824

## [v0.8.0] - 2025-08-08

:warning: `hyperlight_component_macro::host_bindgen` and `hyperlight_component_macro::guest_bindgen` used the `Callable` trait which no longer restores state after each function call and requires an explicit Snapshot Restore using the newly exposed Snapshot API. See https://github.com/hyperlight-dev/hyperlight/pull/697 and https://github.com/hyperlight-dev/hyperlight/pull/761

### Fixed
- gdb: fix issue "Debug not enabled" when `gdb` feature was enabled by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/678
- Fix Windows build with `--no-default-features` by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/712
- fix(guest-bin): move logger initialization by @andreiltd in https://github.com/hyperlight-dev/hyperlight/pull/755
- Fix mem mgr not initialized by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/745

### Changed
- Remove some dev-dependencies and cargo features to speed up compilation by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/535
- Introduce a separate KVM error variant of HyperlightError. by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/771API. by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/697
- Evolving and Devolving apis replaced by Snapshot API
  - Remove sandbox evolving and devolving and replace it with snapshotting API. by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/697
  - Bring back the previous behavior of `call_guest_function_by_name` by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/761

### Added
- Memory Mapping Support 
  - Support mapping host memory into the guest by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/696
  - Make MultiUseSandbox::map_file_cow public by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/725
  - Add memory mapping support with KVM by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/709
  - Make sure mmapped memory is not mapped writable into sandbox in kvm by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/740
  - Make snapshots region aware by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/742
  - Restrict restoring sandboxes to snapshot taken on self by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/746
- Enable guest tracing  by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/695

### Removed
- Removed the OutBHandler and MemAccessHandler abstractions and related implementations. by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/732
  
## [v0.7.0] - 2025-06-26

### Fixed
- gdb: fix sandbox function cancellation when gdb enabled by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/621
- Let windows decide at which address to map shared memory in surrogate process by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/637
- Don't log expected error on each guest function call by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/662
- Adds a missing clippy allow by @jsturtevant in https://github.com/hyperlight-dev/hyperlight/pull/663

### Changed
- improve the performance of building page tables by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/635
- Make interrupt retry delay methods Linux-only by @copilot-swe-agent in https://github.com/hyperlight-dev/hyperlight/pull/647
  
### Added
- Support ELF core dump creation on guest crash by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/417
- Added capability to load extra blob data in sandbox by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/605
- Add license scan report and status by @fossabot in https://github.com/hyperlight-dev/hyperlight/pull/598
- Create GOVERNANCE.md by @benazirk in https://github.com/hyperlight-dev/hyperlight/pull/556
- [host] adds init-paging feature by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/639
- Enable guest debugging for HyperV on windows by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/478

### Removed  
- Remove support for building PE files from hyperlight-guest-bin build.rs by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/572

## [v0.6.1] - 2025-06-12

### Fixed

- Make OS_PAGE_SIZE public again by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/609
- Bring back HostFunctionDefinitions Region by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/600
- Allow hyperlight-host to build with x86_64-unknown-linux-musl target by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/601

## [v0.6.0] - 2025-06-06

### Fixed
- Prevent openat from trapping on seccomp thread, by making it return EACCES instead by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/573

### Changed
- Remove hypervisor_handler thread by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/533
- Make GuestBinary::Buffer variant take slice instead of owned vec by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/559

### Added
- Add component bindgen macros by @syntactically in https://github.com/hyperlight-dev/hyperlight/pull/376
- Adding ws2025 to the dep_rest matrix by @marosset in https://github.com/hyperlight-dev/hyperlight/pull/551

## [v0.5.1] - 2025-06-02
### Fixed
- Fixed an issue with the `hyperlight_host` not building on v0.5.0

## [v0.5.0] - 2025-05-28

### Changed
- Change base address from 0x200_000 to 0x0 by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/450
- Unify HostFunctionXX traits into a single HostFunction by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/
- Improve the ergonomics of registering host functions by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/468
- Remove generics from SupportedParameterType and SupportedReturnType traits by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/475
- Improve ergonomics of SupportedParameterType and SupportedReturnType by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/476

### Fixed
- Add error logging when MapViewOfFileNuma2 fails by @ludfjig in https://github.com/hyperlight-dev/hyperlight/pull/460
- Make common and guest libs portable by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/524
- Fix breaking changes for hyperlight js by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/531

### Added
- Gdb debug improvements by @dblnz in https://github.com/hyperlight-dev/hyperlight/pull/456

### Removed  
- Remove kernel stack and boot stack memory regions by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/451
- Removing HostFunctionDefinitions region by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/453
- Removed host error region by @danbugs in https://github.com/hyperlight-dev/hyperlight/pull/457
- Remove dependency on the paste crate by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/467
- Remove support from hyperlight_host for PE formatted guests by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/485
- Remove in process mode from hyperlight-host by @simongdavies in https://github.com/hyperlight-dev/hyperlight/pull/490
- Remove `host_print_writer` from the arguments to `UninitializedSandbox::new` by @jprendes in https://github.com/hyperlight-dev/hyperlight/pull/487


## [v0.4.0] - 2025-04-30

### Changed
- Metrics are now emitted using the [metrics](https://crates.io/crates/metrics) crate by @ludfjig in [#361](https://github.com/hyperlight-dev/hyperlight/pull/361)

### Fixed
- Fixed race condition causing thread to incorrectly believe it finished executing by @ludfjig in [#385](https://github.com/hyperlight-dev/hyperlight/pull/385)
- Fixed incorrect logging levels in guest by @simongdavies in [#410](https://github.com/hyperlight-dev/hyperlight/pull/410)
- Fixed missing compiler flags for building c guests by @prydt in [#421](https://github.com/hyperlight-dev/hyperlight/pull/421) 

## [v0.3.0] - 2025-03-27

### Added
- Gdb support for mshv guests #327 by @dblnz in [#327](https://github.com/hyperlight-dev/hyperlight/pull/327)
- Add fuzzing targets for fuzzing guest and host call parameters and return value by @ludfjig in [#259](https://github.com/hyperlight-dev/hyperlight/pull/259)

### Changed
- Make host-guest result API generic by @ludfjig in [#259](https://github.com/hyperlight-dev/hyperlight/pull/259)

### Removed  
- 

### Fixed  
- Fixed devcontainer permission issues by @myadav in [#326](https://github.com/hyperlight-dev/hyperlight/pull/326)

## [v0.2.0] - 2025-02-25

### Added  
- Adds support for Azure Linux 3 by @simongdavies in [#51](https://github.com/hyperlight-dev/hyperlight/pull/51)  
- Add GDB support by @dblnz in [#111](https://github.com/hyperlight-dev/hyperlight/pull/111)  
- Document DCO by @devigned in [#22](https://github.com/hyperlight-dev/hyperlight/pull/22)  
- Run CI on intel machines by @danbugs in [#32](https://github.com/hyperlight-dev/hyperlight/pull/32)  
- Run spell checks on repo by @andreiltd in [#58](https://github.com/hyperlight-dev/hyperlight/pull/58)  
- Add devcontainer config by @dblnz in [#54](https://github.com/hyperlight-dev/hyperlight/pull/54)  
- Add exception handling to Hyperlight guest by @danbugs in [#250](https://github.com/hyperlight-dev/hyperlight/pull/250)  
- Add community meeting info to our README.md by @marosset in [#231](https://github.com/hyperlight-dev/hyperlight/pull/231)  

### Changed  
- Avoid eagerly doing unnecessary string formatting by @ludfjig in [#73](https://github.com/hyperlight-dev/hyperlight/pull/73)  
- Use `CreateFileMapping\MapViewOfFile` and `UnmapViewOfFile\CloseHandle` instead of `VirtualAllocEx` and `VirtualFreeEx` on Windows by @simongdavies in [#135](https://github.com/hyperlight-dev/hyperlight/pull/135)  
- Avoid requiring specific environment variables during testing by @ludfjig in [#108](https://github.com/hyperlight-dev/hyperlight/pull/108)  

### Removed  
- Remove SingleUseSandbox by @ludfjig in [#125](https://github.com/hyperlight-dev/hyperlight/pull/125)  
- Remove custom alloca by @ludfjig in [#106](https://github.com/hyperlight-dev/hyperlight/pull/106)  

### Fixed  
- Fix issues with using `CreateMapViewOfFile` with `inprocess` feature by @simongdavies in [#2340](https://github.com/hyperlight-dev/hyperlight/pull/2340)  
- Reset guest memory when guest function fails by @ludfjig in [#208](https://github.com/hyperlight-dev/hyperlight/pull/208)  
- Improve error when guest binary not found by @ludfjig in [#55](https://github.com/hyperlight-dev/hyperlight/pull/55)  
- Ensure windows version is supported by @simongdavies in [#110](https://github.com/hyperlight-dev/hyperlight/pull/110)  



## [v0.1.0] - 2024-11-24

The Initial Hyperlight Release 🎉 


[Prerelease]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.20.0...HEAD>
[v0.20.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.19.0...v0.20.0>
[v0.19.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.18.0...v0.19.0>
[v0.18.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.17.0...v0.18.0>
[v0.17.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.16.0...v0.17.0>
[v0.16.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.15.0...v0.16.0>
[v0.15.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.14.0...v0.15.0>
[v0.14.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.13.1...v0.14.0>
[v0.13.1]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.13.0...v0.13.1>
[v0.13.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.12.0...v0.13.0>
[v0.12.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.11.0...v0.12.0>
[v0.11.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.10.0...v0.11.0>
[v0.10.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.9.0...v0.10.0>
[v0.9.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.8.0...v0.9.0>
[v0.8.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.7.0...v0.8.0>
[v0.7.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.6.1...v0.7.0>
[v0.6.1]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.6.0...v0.6.1>
[v0.6.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.5.1...v0.6.0>
[v0.5.1]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.5.0...v0.5.1>
[v0.5.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.4.0...v0.5.0>
[v0.4.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.3.0...v0.4.0>
[v0.3.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.2.0...v0.3.0>
[v0.2.0]: <https://github.com/hyperlight-dev/hyperlight/compare/v0.1.0...v0.2.0>
[v0.1.0]: <https://github.com/hyperlight-dev/hyperlight/releases/tag/v0.1.0>
