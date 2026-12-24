# HIP 0012 - Logging and tracing

<!-- toc -->
* [Summary](#summary)
* [Motivation](#motivation)
* [Proposal](#proposal)
* [Design Details](#design-details)
* [Drawbacks](#drawbacks)
* [Alternatives](#alternatives)
<!-- /toc -->

## Summary

This HIP proposes six changes to how the host forwards guest `log` and
`tracing` output to the embedder:

1. [Unify logging and tracing](#1-unify-logging-and-tracing) into one
   batched transport, so guest `log` and `tracing` output both reach the
   embedder's `tracing` subscriber.
2. [Remove the `trace_guest` features](#2-remove-the-trace_guest-features),
   making guest tracing a runtime setting.
3. [Keep output off by default](#3-keep-output-off-by-default) until the
   embedder sets a level on the sandbox, while respecting the subscriber
   filter.
4. [Add flexibility](#4-add-flexibility) in delivery, with settings for the
   buffer size and for what happens when it fills: flush, drop, or send
   each event at once.
5. [Fix guest timestamps](#5-fix-guest-timestamps) by reading the guest
   counter rate from the hypervisor on x86_64 and from the host's
   `CNTFRQ_EL0` on aarch64.
6. [Move OpenTelemetry to `hyperlight-otel`](#6-move-opentelemetry-to-hyperlight-otel),
   a separate crate.

## Motivation

Today's implementation has six problems:

1. Guest output reaches the host by two transports. Each guest `log` record
   is its own guest-to-host message, and the host emits it as a `tracing`
   event. With `trace_guest`, guest spans and their events are batched in
   guest memory. At a VM exit the guest passes the batch's address and
   length in registers, and the host reads it and writes the spans to
   OpenTelemetry. Without `trace_guest`, guest `tracing` output is dropped,
   unless the guest enables `tracing`'s `log` feature, which turns events
   into `log` records.
2. Guest spans need the `trace_guest` Cargo feature on the host and the
   guest. If only one side enables it, calls fail, see
   [#1863](https://github.com/hyperlight-dev/hyperlight/issues/1863).
   Adding or removing it means recompiling both and recreating any
   snapshots. Without a subscriber, `trace_guest` adds overhead to every
   guest call, even with no spans.
3. Guest logging is on by default. If the embedder sets no level on the
   sandbox, `hyperlight-host` reads `RUST_LOG` itself, or defaults to
   `ERROR`. That lets untrusted guests emit logs without opt-in, and the
   guest still sends records even when the embedder's subscriber filters
   them out.
4. Delivery and buffer size are fixed. Today `log` records always pay one
   VM exit each, and `trace_guest` uses one fixed batch size. Embedders
   cannot trade guest memory against flush frequency, or choose between
   avoiding extra VM exits by dropping on overflow, keeping all output, and
   flushing every event to debug a hang or failure.
5. With `trace_guest`, the guest stamps each span and event with the TSC.
   The host needs the TSC rate to turn a stamp into a Unix time.
   `trace_guest` estimates the rate on every call, from a host clock and
   TSC sample before guest entry and another at the first batch. A pause
   between a clock read and its TSC read skews the estimate, more so on
   short calls. It works only on x86_64.
6. With `trace_guest`, `hyperlight-host` depends on `opentelemetry` and
   exports guest spans through its global tracer. A mismatched
   `opentelemetry` version drops guest spans with no error.

Non-goals: metrics, memory profiling, and guest times more exact than one
host clock sample per call.

## Proposal

### 1. Unify logging and tracing

`hyperlight-guest-bin` installs one recorder as the guest's `log` logger and
`tracing` subscriber, on x86_64 and aarch64. It writes both into one buffer,
in program order, and sends the buffer as a guest-to-host message. By
default it sends at host function calls, at call end, and when the buffer
fills. Output still in the buffer is lost when a call hangs or is
cancelled.

The host emits guest output on the guest's behalf. Each guest event becomes
one `tracing` event. `tracing` cannot start a span in the past, so each guest
span becomes one `tracing` event, a span close event, emitted at call end
with its guest start and end times. Only `tracing` makes guest spans. `log`
records and the C API's `hl_log` become guest events.

For this guest function in module `simpleguest`, called as `handle(42)`
with the [sandbox level](#3-keep-output-off-by-default) at `DEBUG` and an
`info` subscriber filter:

```rust
#[tracing::instrument]
fn handle(user: u32) {
    tracing::info!("handling request");
}
```

`tracing_subscriber::fmt` prints, without its own timestamps:

```text
INFO hyperlight_guest: handling request call_id=7 guest_target="simpleguest" guest_file="src/main.rs" guest_line=12 guest_span_id=1 guest_span="handle" unix_ns=1795029435153100000
INFO hyperlight_guest::span: call_id=7 guest_span_id=1 name="handle" guest_target="simpleguest" start_unix_ns=1795029435153000000 end_unix_ns=1795029435153200000 guest_fields="{\"user\":\"42\"}" incomplete=false
```

Guest output uses three fixed targets:

* `hyperlight_guest`: guest events, at their guest level.
* `hyperlight_guest::span`: span close events, at the guest span's level.
* `hyperlight_guest::call_end`: a zero-length root span after each call with
  guest output. It tells exporters the call ended, so `hyperlight-otel` can
  release events still waiting for their span, see
  [section 6](#6-move-opentelemetry-to-hyperlight-otel).

Guest events are children of the call parent. That is `call-to-guest`, a
`TRACE` span around each guest call, or the span current at guest entry
when the filter drops `call-to-guest`.

#### Fields

Guest events carry `call_id`, `guest_target`, `guest_file`, `guest_line`,
`guest_span_id`, `guest_span`, `unix_ns` and `guest_fields`. Span close
events carry `call_id`, `guest_span_id`, `guest_parent_id`, `name`,
`guest_target`, `start_unix_ns`, `end_unix_ns`, `guest_fields` and
`incomplete`. `incomplete` marks a span still open at call end. Unknown
values are absent. `call_id` is unique per guest call within the process.

`tracing` fixes field names at compile time, so the host packs the guest's
own fields into one field, `guest_fields`, as a JSON object with string
values.

The targets, these field names and the `guest_fields` format are stable API.
`guest_span` lists the names of the enclosing guest spans. Its text format
is not stable.

### 2. Remove the `trace_guest` features

The recorder is compiled into every guest, and the `trace_guest` features
are removed. The sandbox level turns guest tracing output on at runtime.

### 3. Keep output off by default

Guest tracing output needs two things:

* A sandbox level, a `tracing::level_filters::LevelFilter` re-exported as
  `hyperlight_host::LevelFilter`, that the embedder sets per sandbox. Unset
  or `OFF` means no guest tracing output.
* An active `tracing` subscriber on the thread that calls the sandbox. Any
  filter on that subscriber, such as `EnvFilter`, applies on top of the
  sandbox level.

```rust
tracing_subscriber::fmt()
    .with_env_filter(EnvFilter::new("info"))
    .init();

let mut sandbox = SandboxBuilder::from_file(path)
    .guest_tracing_level(LevelFilter::DEBUG)
    .build()?;
```

With the sandbox level at `DEBUG`:

| Subscriber filter | Guest events | Guest spans |
|---|---|---|
| `info` | `ERROR` to `INFO` | `ERROR` to `INFO` |
| `info,hyperlight_guest::span=off` | `ERROR` to `INFO` | Off |
| `info,hyperlight_guest=off` | Off | Off |
| `trace` | `ERROR` to `DEBUG` | `ERROR` to `DEBUG` |

`Sandbox::set_guest_tracing_level` changes the level from the next call. The
level survives `restore`. A sandbox loaded from a snapshot uses the level
set on that sandbox, not one from the snapshot, so a snapshot cannot turn
guest output on.

### 4. Add flexibility

`GuestTracingDelivery` picks when the guest sends output.
`SandboxBuilder::guest_tracing_delivery` sets it, and
`Sandbox::set_guest_tracing_delivery` changes it from the next call.

* `FlushWhenFull`, the default. The guest sends at host function calls and
  call end. A full buffer is sent at once, with an extra VM exit.
* `DropWhenFull`. Like `FlushWhenFull`, but a record that does not fit the
  buffer is dropped and counted, so a full buffer never costs a VM exit.
  Use it when VM exits matter more than complete output.
* `FlushEachEvent`. Each event is sent at once, with one VM exit. Use it to
  see output before a failure or hang.

The default buffer is 4080 bytes, so a full buffer fits in one 4 KiB
guest-to-host message with its header.
`SandboxBuilder::guest_tracing_buffer_size` changes it. A larger buffer
flushes less often and uses more guest memory.

### 5. Fix guest timestamps

Today, `trace_guest` estimates the guest TSC frequency on every call from
two host clock samples. That estimate is noisy, breaks when the hypervisor
scales the guest TSC, and works only on x86_64.

With this HIP, the host queries the counter's frequency once per VM, from
the hypervisor on x86_64 or from the host's `CNTFRQ_EL0` on aarch64. While
output is enabled, the guest stamps call start, spans, and events, including
`log` records, with its hardware counter, the TSC on x86_64 or `CNTVCT_EL0`
on aarch64. If the host cannot read the rate, guest events and spans have no
timestamps, and the first failure in the process logs a warning.

### 6. Move OpenTelemetry to `hyperlight-otel`

Unlike `tracing`, OpenTelemetry can create spans with past times.
`hyperlight-otel` is a `tracing` layer that turns span close events into
OpenTelemetry spans with the guest times, and attaches each guest event to
its guest span. If your app does not use `tracing-opentelemetry`, add
`hyperlight_otel::layer(tracer)` directly to your subscriber. If you
already export host spans with `tracing-opentelemetry`, wrap that layer
with `hyperlight_otel::wrap` so guest output goes only to `hyperlight-otel`:

```rust
tracing_subscriber::registry()
    .with(hyperlight_otel::wrap(
        tracing_opentelemetry::layer().with_tracer(tracer.clone()),
        tracer,
    ))
    .with(EnvFilter::new("info"))
    .init();
```

* `wrap` keeps guest output from reaching `tracing-opentelemetry`. Without
  it, `tracing-opentelemetry` would export each guest event a second time
  on the host span, mark host spans failed on guest `ERROR` events, and
  export `call_end` as a stray trace.
* Top-level guest spans attach under the host's call parent span, or start
  a new trace when there is no host span.
* Because guest spans are emitted at call end, `hyperlight-otel` holds each
  guest event in memory until its span closes so it can attach the event to
  that span. Waiting events are capped at 8 MiB per layer, after which they
  attach to the call parent early. Keeping `hyperlight_guest::call_end`
  enabled lets the layer flush waiting events at call end if a filter drops
  their span close.
* Passing the `Tracer` directly avoids the global OpenTelemetry tracer and
  turns `opentelemetry` version mismatches into compile errors instead of
  silently dropped spans.
* Guest fields export as `hyperlight.guest.field.<name>` attributes. If
  guest timestamps are unavailable, exported spans and events fall back to
  host time and add `hyperlight.guest.timestamp_source = "host"`.

### Limits

Guest tracing output is untrusted, so the host enforces all security
limits:

* It caps batch size, fields per record, and spans and span memory per
  call. Events per call are not capped because the host dispatches them
  when decoded and does not store them until call end.
* It truncates long text and escapes control characters so guest strings
  cannot flood logs or inject fake log lines.
* A malformed record drops the rest of its batch and the call continues,
  since output is diagnostic. Broken message framing fails the call, since
  function calls share the transport.

The guest recorder also caps open spans, nesting depth, and record sizes to
protect guest memory. A malicious guest can ignore those caps, so the host
does not rely on them.

### What changes for users

* `hyperlight-host` never reads `RUST_LOG`. Set a level on each sandbox.
* `log` loggers such as `env_logger` no longer receive guest output through
  `tracing`'s `log` feature.
* Guest events replace `guest_module` with `guest_target`. Unknown
  `guest_file` and `guest_line` are absent, not `"Unknown"` and `0`.
* `hyperlight-otel` replaces the export through the global `guest-tracer`.
  Attribute `target` becomes `hyperlight.guest.target`. `mem_profile` no
  longer turns on guest span export.
* In guests, `tracing`'s `log` feature no longer turns events into `log`
  records. With `log-always`, `tracing` also passes each event to the
  recorder's `log` logger, so it arrives twice.
* `SandboxBuilder::guest_log_level`, `SandboxBuilder::get_guest_log_level`
  and `Sandbox::log_level` become `guest_tracing_level`,
  `get_guest_tracing_level` and `Sandbox::set_guest_tracing_level`.
  `set_guest_tracing_level` applies from the next call. Set the level on
  `SandboxBuilder` to trace initialization.
* Drop the `trace_guest` features from feature lists.
* The spans on `Sandbox::call` and the other guest call methods move from
  `INFO` to `TRACE`, and `call-to-host` is removed.

## Design Details

### Pipeline

* The host computes a `GuestTracingConfig` before every call. When it differs
  from the last one sent, the host writes it into a slot in the scratch top
  metadata, at `SCRATCH_TOP_GUEST_TRACING_CONFIG_OFFSET`, with an update
  pending bit. At call start the guest reads the slot, applies the config
  and clears the slot. Initialization gets the config as an entrypoint
  argument. After `restore` the host writes it again, since the snapshot
  holds the guest's old copy.
* The config holds an event level, a span level, the delivery mode and the
  buffer size. Each level is the most verbose that both the sandbox level
  and the subscriber allow on the guest targets, so the guest skips output
  nobody would see. When the levels change, the guest rebuilds its
  callsite interest cache and sets `log`'s max level.
* The guest is untrusted, so the host does not rely on its config. It
  checks every guest event and span against the sandbox level again, and
  bounds each batch itself.
* When the guest exits with a batch, the host decodes it before the guest
  continues. It emits each guest event at once. It holds guest spans until
  call end, then emits their span close events, parents first, and then
  the `call_end` span.

### Batching

* Buffered output normally shares the VM exit of a host function call or
  call end. It costs its own VM exit in three cases:
  * Before a host function call that returns a string or bytes. The reply
    takes all free queue space, so the host reads buffered output first.
  * When the guest-to-host queue is full.
  * At the end of initialization. The host reads no output between
    initialization and the first call.
* Guest events keep the guest's order, and all output arrives before the
  call returns. Two exceptions: span close events arrive at call end,
  after guest events that happened later, and host `tracing` output at a
  VM exit can come before guest output buffered earlier.
* If records are dropped, one host event at call end reports the count.
* With the `streams` feature, `Sandbox::block_on` enters the guest several
  times to run async guest tasks. Each entry is its own call. A guest span
  open when an entry ends closes as incomplete.

### Guest times

* The guest records the counter at call start.
* On x86_64, KVM reports the rate through `KVM_GET_TSC_KHZ`, and MSHV and
  WHP through the processor clock frequency partition property. On aarch64
  the guest virtual counter runs at the host's `CNTFRQ_EL0` rate.
* The host reads the rate on the first call or initialization that records
  guest tracing output. It keeps the result, or the failure, for the VM's
  life. `restore` keeps the VM. `recreate` builds a new one. The first
  failure in the process logs one `WARN`.
* A guest time is its offset from the call start reading, added to one host
  clock sample at call start. Only offsets within a call matter, so a
  counter rewound by `restore` is harmless.
* The guest is untrusted, so the host clamps its times. An event time lies
  between call start and decode. A span time lies between call start and
  call end.

### Untrusted input and failures

* The host treats guest tracing output as data. It never turns guest strings
  into `tracing` metadata.
* On a panic or abort in normal guest context, or an unhandled exception on
  aarch64, the guest sends its buffer first, unless its heap lock is held,
  since sending can allocate. On x86_64, unhandled exceptions run on the
  shared IST1 stack and do not flush.
* After a failed or cancelled call, the host emits the batches the guest
  already sent.

### Performance

* Guest calls with output off must not regress measurably.
* Guest logging and span recording should be faster than today's unbatched
  `log` path and `trace_guest`.
* Guest binaries are expected to grow slightly because the recorder is
  compiled into every guest, which adds a small hashing cost to
  hash-verified snapshot loads.

### Test plan

* End to end with real guests: levels, filters, delivery modes, snapshots,
  streams, output order, and failures such as panic, cancel and small
  queues.
* Untrusted input: malformed batches, limits and clamped times, plus fuzzing
  of the decoder.
* OpenTelemetry export with an in-memory tracer, and benchmarks against
  `main`.

## Drawbacks

* Guest tracing output, including `ERROR` events, is off until the embedder
  sets a level. Wrappers such as `hyperlight-wasm` must pass it through.
* With the text formatter `tracing_subscriber::fmt`, guest spans print at
  call end, one line each, and guest events are not nested in them.
  `hyperlight_guest::span=off` hides them.
* All guest events share one target, so a filter cannot select one guest
  module.
* Host function spans are not nested under the guest span that made the
  call.
* `hyperlight-otel` holds guest events in memory until their span closes,
  up to a cap.
* Each call with guest output adds a `call_end` span to every layer. A bare
  `tracing-opentelemetry` layer exports it as its own one-span trace, so
  embedders that export host spans need `hyperlight_otel::wrap`.
* The levels the host passes the guest cannot express span or field
  filters, so a guest can send output the subscriber then drops.
* In `DropWhenFull`, a burst can fill the buffer and lose later records,
  including errors.

## Alternatives

* Replaying guest spans as host `tracing` spans, instead of span close
  events. They would carry the host's decode times, not guest times.
  Emitting them as they open would still need a close record for
  exporters.
* Emitting each span close event when its batch arrives, instead of at
  call end. A child closes before its parent, but an exporter needs the
  parent's span to create the child's. Holding spans to call end lets the
  host emit parents first, and close spans still open as incomplete.
* An event that marks call end, instead of the `call_end` span. The text
  formatter would print a line for every marker.
* Guest module paths as targets, instead of fixed targets. `tracing`
  targets are static metadata, and the host never turns untrusted guest
  strings into metadata.
* Only the sandbox level, or only the subscriber filter, instead of both.
  The level alone ignores the embedder's filter, so the guest would record
  output the subscriber drops. The filter alone is process-wide, so a
  `debug` filter for host output would turn on every sandbox's guest
  output.
* Dropping records that do not fit the buffer by default, instead of
  flushing with an extra VM exit. A burst would lose later records,
  including errors, unless the embedder opts out.
* A host budget of events or bytes per call, to bound a guest that floods
  output. It can be added later without changing this design.
