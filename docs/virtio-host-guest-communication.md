# Virtqueue host and guest communication

Hyperlight transports typed function calls over two shared memory VIRTIO
packed virtqueues. It uses the packed ring layout and ownership rules, but it
is not a discoverable VIRTIO device. Queue configuration, arena placement, and
notification behavior are part of the Hyperlight ABI.

## Architecture

The guest is the driver (producer) for both queues. The host is the device
(consumer) for both queues.

A **descriptor** is a 16-byte queue entry that points to a shared-memory
buffer and records its length and flags. The payload lives in the buffer.

**Readable** means the host can read it. **Writable** means the host can
write it. Multiple descriptors can form a **descriptor chain** for one
transfer.

```text
 Guest                                                    Host

 G2H producer  === G2H packed ring and buffer pool ===>  G2H consumer

 H2G producer  === H2G packed ring and buffer pool ===>  H2G consumer
```

Producer ownership describes who publishes descriptors. It does not always
describe the direction in which payload bytes move.

* **G2H** carries guest requests, posts, guest function results, logs,
  stream records and guest activity. Readable descriptors carry bytes to
  the host. A synchronous host call also includes writable descriptors
  in the same chain for the reply.
* **H2G** carries host requests to guest functions, results of async host
  calls and internal control requests. The guest preposts writable buffers.
  The host fills and completes them before entering the VM.

Two queues keep directional validation and capacity independent. H2G always
contains uniform preposted receive buffers. G2H supports readable messages and
optional writable response capacity.

## Transport arena

Both rings, the transport mailbox, and both pools occupy one fixed range of
guest scratch memory, below the reserved scratch-top pages with one unmapped
guard page between them. Its address does not depend on the scratch size.
Guest page allocations stop at its base.

```text
                                                            reserved top pages
                                                                             |
 +----------+-----+----------+-----+-----+-----+----------+----------+-------+
 | G2H ring | pad | H2G ring | pad | mbx | pad | G2H pool | H2G pool | guard |
 +----------+-----+----------+-----+-----+-----+----------+----------+-------+
```

The host derives this layout from the sandbox configuration. Ring starts follow
packed ring alignment rules. The mailbox is `u64` aligned. Pools are page
aligned.

The default layout is:

| Region | Default size or capacity |
|---|---:|
| G2H ring | 64 descriptors |
| H2G ring | 32 descriptors |
| Mailbox | one `u64` |
| G2H pool | 12 pages |
| H2G pool | 8 pages |
| Arena | 21 pages total |

Offsets after the G2H ring depend on configured queue sizes and pool pages.
`TransportArena` addresses are GPAs. The guest converts them to scratch GVAs
when constructing rings and pools. Descriptor buffer addresses are GVAs.

### Buffer pools

* **H2G** provides equal-sized buffers for host requests. The guest makes
  them available before it knows the next message size. Retained buffers
  grow the pool below the arena, as [Extra H2G slots](#extra-h2g-slots)
  describes.
* **G2H** allocates buffers as the guest sends messages. Small control
  messages can use 256-byte buffers, leaving larger buffers free for data.

**Why do guest replies use G2H rather than H2G?** The guest publishes buffer
descriptors for both queues. H2G is prefilled with writable buffers for host
messages, consumed in queue order. A guest reply appended there would sit
behind those unused receive buffers. G2H lets the host receive guest replies
without first handling the pending H2G buffers.

```text
H2G pool
[ h2g_buffer_size ][ h2g_buffer_size ] ...

G2H pool
[ 16 x 256 B small buffers ][ g2h_buffer_size ][ g2h_buffer_size ] ...
  first 4 KiB page           remaining pages
```

Both configurable buffer sizes default to 4 KiB. G2H's small buffers stay
256 bytes even when the data buffers grow.

When a guest-sent G2H payload exactly fills one or more data buffers, its
metadata is allocated separately. Metadata of at most 256 bytes can use a
small buffer. Other messages keep metadata and payload together.

### Configuration

Configure queue sizes, buffer sizes, and pool page counts through
`SandboxBuilder`:

```rust
use hyperlight_host::SandboxBuilder;

let sandbox = SandboxBuilder::from_file("guest.bin")
    .scratch_size(512 * 1024)
    .guest_to_host_queue_size(128)
    .host_to_guest_queue_size(16)
    .guest_to_host_buffer_size(8192)
    .host_to_guest_buffer_size(2048)
    .guest_to_host_pool_pages(16)
    .host_to_guest_pool_pages(6)
    .build()?;
```

Both APIs use the same normalization. Larger queues or pools may need more
scratch memory. Snapshot restores use the saved transport layout.

### Capacity and latency

Pool size sets the transport budget. Buffer size determines how many buffers
share that budget.

The guest cannot know the size of a reply holding a `String`, `VecBytes`, or
`ByteChunks` in advance. It reserves as many reply buffers as the pool and
queue allow. Even a small reply can therefore require many buffers to be
managed. Other replies reserve only their maximum size.

Consider a 4 KiB request and a 4 KiB reply, each fitting in one buffer.
With enough queue entries, the same call can have these layouts:

```text
Space for message buffers   Buffer size   Buffers used or reserved
32 KiB                      16 KiB        [request][reply]
 4 MiB                      16 KiB        [request][reply][254 unused]
 4 MiB                     256 KiB        [request][reply][ 14 unused]
```

Unused reply buffers still need descriptors to be prepared, read, and
reclaimed. The second row adds that work without carrying more data.

**Tune pool size and buffer size together:**

* **Only small messages:** use a small pool.
* **Small and large messages:** allow space for the largest request and reply
  together. Use larger buffers to avoid managing hundreds of small ones.

Larger buffers reduce chunking, but each small message occupies more space.
Measure the mix of message sizes your application actually uses.

Retained buffers keep their whole slots, whatever the size of their values.
Retained G2H replies hold G2H slots, so size `g2h_pool_pages` for them plus
normal traffic. Retained H2G buffers hold H2G slots. The guest posts free slots
in their place, adds slots on scratch pages when none are free, and aborts when
scratch runs out. Leave room in `scratch_size` for the most H2G buffers
retained at once. See [Extra H2G slots](#extra-h2g-slots).

### Initialization

The host writes the normalized queue sizes, pool page counts, buffer sizes,
and arena GPA into fixed metadata at the top of scratch. It creates both
consumers at cursor zero without reading uninitialized ring contents.

On the first VM entry, the guest:

1. Reads the published configuration.
2. Reconstructs `TransportArena`.
3. Converts each transport GPA into its scratch GVA.
4. Constructs a `GuestContext` and installs it with `set_global_context`.
   Both rings are initialized empty. H2G receives one writable descriptor per
   available slot, bounded by queue size.

Dispatch starts with `transport::maybe_refresh`, before logging or tracing.
Runtime operations borrow the context through `transport::with_ctx`.

After user initialization and trace flushing, the guest calls
`transport::complete_initialization`, then halts. The host requires
`MailboxValue::InitComplete`. Both sides keep their queue cursors so traffic
during initialization remains valid. Initial snapshots include values
retained during initialization.

## Wire format

Every logical message has this byte layout:

```text
 +----------------+-----------------------------+---------------------+
 | MsgHeader      | control data                | external byte data  |
 | 16 bytes       | control_len bytes           | zero or more values |
 +----------------+-----------------------------+---------------------+
```

`MsgHeader` contains:

* `kind: u8`
* three reserved zero bytes
* `cid: u32`
* `payload_len: u32`
* `control_len: u32`

`payload_len` covers the control data and all external bytes. `control_len`
covers the control data and never exceeds `payload_len`. The host reads it
first so it can copy exactly the control data out of guest memory in one read
before parsing. Request IDs are nonzero. Each side numbers its own requests.
Responses echo the request ID.
Posts, logs, stream records and `Status` messages use ID zero.

The active message kinds are:

* `Request`
* `AsyncRequest`
* `Response`
* `Post`
* `Log`
* `Stream` (requires the `streams` feature)
* `Status`

Enable the `streams` Cargo feature on both `hyperlight-host` and
`hyperlight-guest-bin` to exchange stream or future readers. It is off by
default. Local pipes do not need it. Ordinary calls and logs work across
builds with different feature settings. A peer without streams rejects stream
records, reader values, and calls declaring a reader result. Both builds use
the same wire tags.

For calls and results, the control data holds the typed values and the lengths
of external byte values. It is one [postcard](https://docs.rs/postcard) value.
Decoding rejects trailing bytes. External bytes follow it in the same logical
message.
A logical message may span several descriptors or several H2G receive buffers.

A reader value carries its stream ID and consumed byte position inline.
Returning a reader to its origin resumes at that position.

The guest reads control data directly when it occupies one segment. It copies
fragmented control data into one contiguous buffer. Host decoding always copies
control data out of guest writable scratch.

### Guest activity

`Status` (`0x08`) is a G2H message with one control byte, no external
values and no writable buffers. It works without the `streams` feature.

* `READY` (`0x01`): a task can run or stream records need a flush.
* `ACTIVE` (`0x02`): a task or stream is live, even if it is waiting for input.

Both flags start clear. After flushing stream records, the guest sends
`Status` only if the flags changed. The host replaces both flags on receipt
and rejects unknown bits. Zero means idle.

`Status` uses one descriptor and one buffer from the G2H pool. The guest
reserves neither. Publishing `Status` does not notify the host.

### Choosing a value type

* `String`: UTF-8 text, encoded inside the control data.
* `VecBytes`: small binary values, or a receiver that needs a contiguous `Vec<u8>`.
* `ByteChunks`: large binary data or data already held in chunks.

For small `String` or `VecBytes` values, aim to fit the complete guest-sent G2H
message in 256 bytes. The payload budget is `256 - 16 - envelope_overhead`.
The 16-byte header is fixed. Control data overhead varies with the call. This is a sizing guideline, not a
limit on the value types.

### External byte values

`VecBytes` and `ByteChunks` payloads stay outside the control data. It contains
the total logical value length and whether the value is chunked.
`PendingMessage` owns the original call or result until publication settles.
Its `encode` method returns a complete `EncodedMessage` that borrows those bytes
for publication and retries. `ExternalValues` collects the borrowed slices
through `ExternalValueSink`.

The transports own publication and reusable control buffers. `Mux` prepares
outgoing work and applies incoming transfers and records. `PendingMessage::settle`
commits the prepared stream changes after publication succeeds.

Dropping an unpublished message closes transferred readers and leaves stream
records pending. An uncertain publication fails the session. A failed decode
closes the readers it received. A failed call decode also fails the session,
since its later transfers stay unreceived. A host-function
response settles after its reply chain is completed, which publishes the response.

A poisoned sandbox ends its stream session and wakes pending reads and writes.
Host writers see `ReaderClosed`. Host readers consume their buffered bytes,
then see `Aborted` unless the guest already sent END.

`ExternalValueSource` is implemented by `RecvChain` for host decoding and by
`Segments` for guest decoding.

Payload copying for `ByteChunks` follows the receiver's ownership model:

```text
 H2G request / G2H reply: host  --copy--> pool slots --borrow--> guest ByteChunks
 G2H request / result:   guest --copy--> pool slots --copy----> host ByteChunks
```

Guest views use `Bytes::from_owner` and keep each slot allocated until its
final owner drops. Host copies isolate host code from guest writable scratch.
`VecBytes` copies external data into one contiguous `Vec<u8>`.

C guest function parameters expose `ByteChunks` as a borrowed
`hl_ByteChunks` array. Each `hl_ByteChunk` contains a pointer and length. The
descriptor array is allocated, but its payload pointers reference the
underlying `Bytes` directly. The view is valid until the guest function
returns. `hl_get_host_return_value_as_ByteChunks` returns an owning view that
must be released with `hl_free_byte_chunks`. Chunk arrays produced by C are
copied by `hl_result_from_ByteChunks`.

The wire format does not preserve the sender's `Vec<Bytes>` boundaries. It
records one total length, not each source chunk length. The receiver sees the
logical byte sequence split where it intersects transport buffers.

Each payload letter represents 1 KiB. Metadata size varies with the call.
It combines the fixed 16-byte message header and the control data. This
example uses 1 KiB of metadata.

```text
Sender chunks:      [AB] [CDEFG] [HIJ]    2 + 5 + 3 KiB
H2G slots (4 KiB):  [metadata: 1 KiB | ABC] [DEFG] [HIJ | unused: 1 KiB]
Guest ByteChunks:                     [ABC] [DEFG] [HIJ]    3 + 4 + 3 KiB
```

Guest chunks exclude the metadata and unused space.

H2G chunking follows the preposted H2G slot size. G2H responses returned to
the guest follow the G2H writable slot size. The message header and control
data can consume part of the first slot. The final slot can also be partial.

#### Example: keeping a payload in one chunk

An application can keep a payload in one piece while using the guest's
zero-copy receive path through `ByteChunks`. For example, consider one
8 KiB payload with at most 256 bytes of metadata:

* **Host to guest:** allow space for both payload and metadata.
  Use `h2g_buffer_size(8 * 1024 + 256)` for host requests.
  For host replies on G2H, apply that size to `g2h_buffer_size`.
* **Guest to host:** `g2h_buffer_size(8 * 1024)` fits the payload exactly,
  so metadata travels separately. If host replies must also arrive in one
  piece, use the larger G2H size described above.

## Host calls a guest function

```text
 Host                      H2G                    Guest
  |                         |                       |
  | encode Request(cid)     |                       |
  | fill posted buffers ----+---------------------->|
  | complete buffers        |      poll and decode  |
  |                         |      run guest call   |
  |                         |                       |
  |<----------------------- G2H Response(cid) ------|
  | drain G2H at wait or halt                       |
```

The complete flow is:

1. The host encodes a `FunctionCall` and external values.
2. The host polls enough H2G receive buffers for the complete message.
3. The host writes the message and completes each buffer.
4. The host enters the VM.
5. The guest polls completed H2G buffers, reconstructs the message, and
   invokes the registered guest function.
6. The guest submits a G2H `Response` with the same correlation ID.
7. The guest flushes stream records and reports activity. It refills H2G
   and halts.
8. The host drains G2H at halt and returns the result.

The response needs no notification. If the guest waits for queue space
after publishing it, the host copies the result and completes its chain
at the wait. It resumes the guest and keeps the result until halt.
A synchronous `Request` must produce exactly one matching response by halt.

When other messages leave no G2H space for waiting stream records, the guest
waits once before the flush. A steady flow of results cannot starve streams.

### Async guest calls

`AsyncRequest` (`0x09`) carries the same payload as `Request`. It allows
the guest to send `Response(cid)` in a later turn. A synchronous function
replies in that turn. An async function runs as a guest task and publishes
its reply when it finishes.

Async calls wait in the host outbox with the results of async host calls.
Before each turn the host writes the outbox in order into posted H2G buffers.
The message that does not fit and those behind it wait for the next turn
with their readers open. A call that exceeds the H2G capacity fails only its
caller. A synchronous `Request` leads its batch. The guest reads the whole
batch, then runs its calls in order.

Stream records follow the outbox, so a reader's data can share the batch of
the message that transfers it. When the outbox leaves no buffer for waiting
records, they go before it in the next batch.

The host matches responses by ID at every wait and halt, including during
a synchronous call. Responses can arrive in any order. `Status` reports
whether the guest needs another turn, not which calls have finished.

A call takes its ID when it joins the outbox. The host skips a call whose
caller dropped its future before the write. After publication the host
reserves the ID until it receives the response, even if the caller drops
its future. It decodes the response and releases the chain in either case.

## Guest calls a host function

```text
 Guest                     G2H                     Host
  |                         |                       |
  | Request(cid)            |                       |
  | readable request -------+---------------------->|
  | writable reply buffers  |   copy and decode     |
  | OUT notification        |   run host function   |
  |                         |                       |
  |<---------------- same chain completed ----------|
  | poll and decode Response(cid)                   |
```

The complete flow is:

1. The guest encodes a `FunctionCall`. The G2H producer allocates its readable
   regions and reserves writable response capacity.
2. The guest submits one G2H chain. Its readable region contains the request.
   Its writable region reserves the response.
3. The guest writes to `VmAction::Wait` (port 109).
4. The sandbox handles earlier G2H messages in order, then copies the
   request out of guest writable scratch.
5. The host invokes the registered host function.
6. The host writes a `Response` into the writable region and completes the
   same chain.
7. The VM resumes at the instruction after the wait. The guest polls the
   completion and checks its correlation ID.

Variable-sized replies reserve one configured-size G2H buffer before taking
the remaining capacity within the descriptor budget. If reply capacity stays
unavailable after the backpressure retry, the call returns a guest error
without publishing the request.

A reply larger than the writable capacity the guest posted is not written.
The guest call fails with a `HostFunctionError` that starts with `Host response
exceeds virtqueue capacity` and gives the encoded reply size and the posted
capacity. For a variable-size return type such as `Vec<u8>` or `String`, the
guest posts the free upper-tier buffers of the guest-to-host pool, one
descriptor each. With the default queue settings that is about 44 KiB. A
fixed-size return type posts only room for its value, at least 256 bytes, so a
long error message from such a host function is what overflows. In that case
the error says to shorten the message. If the guest declared a fixed-size type
and the host function returns something larger, the error says so.

To return larger values, raise `SandboxBuilder::guest_to_host_pool_pages` for
more buffers, `guest_to_host_queue_size` for more descriptors, and
`scratch_size` to hold the larger pool. Or return a stream reader (`streams`
feature) that the guest reads in chunks. A sandbox loaded from a snapshot keeps
the snapshot's layout, so set these when creating the snapshot. With the
default 64 descriptors and 4 KiB buffers, a reply tops out near 252 KiB however
large the pool is. Raising `guest_to_host_buffer_size` alone can lower the
capacity: a 16 KiB buffer size in the default pool leaves two buffers, 32 KiB
in all. A guest function result that does not fit the free guest-to-host
buffers fails the same way with `Guest response exceeds virtqueue capacity`.

The host never retains references into guest scratch. It verifies framing,
copies control and external data into host owned values, then invokes host
code.

Logs use readable G2H chains without writable response capacity. Each log
triggers a wait. The host acknowledges it before resuming the guest.
A wait for queue space can find an empty queue and still resume the guest.
Only `VmAction::Halt` ends the dispatch.

### Async host calls

With `async-calls`, a guest task sends a G2H `AsyncRequest(cid)` and keeps
running. It takes the send path of a `Post`, so its chain has no writable
buffers and needs no VM exit. The host acknowledges it at the next wait or
halt and starts the host function. A synchronous function runs at once.
Only `Sandbox::block_on` polls the futures of host calls, between turns and in
call order, and collects their results.

The host writes results as H2G `Response(cid)` messages into posted buffers
before a turn. Results share the outbox with async guest calls, so a result
waits only for the messages queued before it. The guest reads results
anywhere in a batch and rejects unknown or repeated IDs.

The G2H queue size caps outstanding host calls. The guest counts a call until
its result arrives, even if its future drops first. A call over the cap waits
in the guest. Waiting calls go out in call order as results arrive, so an
outstanding call must not depend on a waiting one.

The guest never reuses the ID of an outstanding call. The host poisons the
sandbox on ID zero, a reused ID or a call over the cap. Error replies would let
a guest grow host memory without bound.

A result that cannot transfer its readers, fails to encode or exceeds the H2G
capacity becomes a host function error. An error that cannot be sent poisons
the sandbox. A synchronous `Request` to an async function returns a guest
error without running it. A `Post` to one fails like other posts.

Dropping the guest future cancels a call that waits in the guest. A sent call
has no cancel message, so its host function still runs. The guest discards the
result on arrival, which closes its readers. A host built without `async-calls`
rejects `AsyncRequest` and poisons the sandbox.

## Guest posts a host call

Use `hyperlight_guest_bin::host_comm::post_host("Record", 42_i32)` in Rust
or `hl_post_host_function(&call)` in C when the guest needs no reply.
A `Post` (`0x07`) carries a host `FunctionCall` with no declared return
types. Its chain has no writable buffers.

The guest queues the post without a VM exit. The sandbox runs posts in
order at the next wait or halt, including during initialization and stream
progress. If a post, result or `Status` cannot fit while messages are in
flight, the guest asks the host to drain the queue and retries once.

Success means the post was queued. An abort or cancellation before the
next drain can leave it unprocessed. The host discards return values.
A missing or failing callback stops the drain and fails initialization
or poisons the running sandbox.

## Buffer ownership

Guest `SlotPool` instances own all transport buffers. Pool clones share one
allocation bitmap with each producer.
Each producer pairs its backend with that pool. Completion leases carry the
original slot addresses and full capacities. Backing owns alias allocation and
paging. Each backend holds only memory bounds. They cover the transport arena,
and for H2G the extra slots below it.
Guest completion mapping checks those bounds. Allocation ownership and
initialized lengths follow the `BufferMap` safety contract.

```text
 Free -> allocated -> published -> completed -> owner-backed Bytes -> Free
```

Some stages are skipped by one-way messages.

* H2G `ByteChunks` can retain host written receive slots after a guest function
  returns. The guest posts other slots in their place.
* The guest copies each stream DATA record part of up to 128 bytes. A part is
  the record's bytes in one H2G slot. Larger parts keep their slots until the
  last chunk drops, even after the reader returns credit.
* G2H host responses can become owner-backed guest `Bytes`.
* `VecBytes` values copy into a contiguous `Vec<u8>`.
* Multiple `Bytes` clones or slices backed by one owner keep one slot live.
* The final owner unmaps its alias and returns the virtual range for reuse.
  Its lease releases the slot in its original pool.

### Extra H2G slots

Each guest entry ends with as many H2G buffers posted as at bootstrap.
Retained buffers keep their slots. When too few slots are free, the guest takes
pages from the scratch allocator and adds slots on them. The host keeps full
H2G capacity whatever the guest retains.

Freed extra slots return to the pool. Their pages stay allocated until capture
or restore resets the scratch allocator, so scratch growth follows the most
buffers retained at once. A guest that runs out of scratch aborts with
`MallocFailed`, which poisons the sandbox.

The scratch allocator hands out pages upward from its next free page and stops
at the arena. Extra slots therefore lie between the next free page at
generation start and the arena. The H2G backend's bounds start at that page.
Each generation rebuilds the pool from its layout, without extra slots, and
reads the next free page again. Retained aliases keep captured backing, so new
extra slots cannot overlap them.

### Retained virtual addresses

Both pools share one guest-global alias allocator. Its state is captured with
the mappings and keeps retained ranges reserved across transport generations.
Each completed `GuestMapping` owns a separate page-aligned range. Mapping occurs
when the guest receives the buffer. Capture, restore, and cloning preserve its
pointer and contents.

Capture installs independent backing for retained aliases in the source sandbox
and in restored sandboxes. The first transport entry in each generation
refreshes both producers in place. Private bookkeeping storage is reused with
fresh pools.
Retained leases keep their original pools, so their release cannot free slots
in the new pool.
Retained values keep their aliases until their final owner drops. Reusing
freed virtual ranges bounds page-table growth by the alias high-water mark.

### Trust boundary

The host treats guest rings, descriptors, headers, control data, and payload
lengths as untrusted.

* Rings and payloads use checked copies and atomics within mapped scratch.
  Runtime payloads may be outside the pools. Live guest-backed host slices
  are unsupported.
* H2G descriptors must be writable, single buffer chains of the configured
  size before the host writes to them.
* G2H control and external values are copied into host owned storage before
  host code receives them.
* Snapshot ring images are generated from validated transport geometry.

## Snapshot capture

The transport arena lives in scratch and is not captured as ordinary guest
memory. Guest producer and pool bookkeeping is normal guest state, while ring
and pool bytes live in scratch. Capture prepares deterministic bootstrap images
without reading the live rings. Retained aliases map live payload pages outside
the scratch map, so capture copies them as ordinary memory.

Capture fails with `HyperlightError::StreamsActive` while cross-boundary
streams or guest tasks are live, including pending reader closes, guest
calls in the outbox or awaiting replies, and host calls that run or whose
results wait.
It checks the outstanding calls in both directions, the host Mux and the
guest's last `ACTIVE` bit.

Capture requires a stopped VM with no unfinished guest calls or live host
chain handles. It runs entirely on the host. An unchanged sandbox can reuse
its cached snapshot. Building a fresh snapshot follows this flow:

```text
 Host                                 Guest (stopped)
  |                                     |
  | prepare bootstrap images            |
  | capture memory and retained data    |
  | install captured memory             |
  | install bootstrap rings             |
  | attach fresh host consumers         |
```

Bootstrap images stay separate from live scratch until memory
capture succeeds. A failed memory capture leaves the source transport usable.

The bootstrap state is:

* G2H is empty at cursor zero.
* H2G starts at cursor zero with one writable descriptor per configured pool
  slot, bounded by queue size. Descriptor IDs and buffer addresses follow
  fresh allocation order. Unposted descriptors are zero.
* Driver and device notifications are enabled at offset zero.
* Host consumers start at cursor zero.

The snapshot caches normal guest memory and the two generated ring images.
The [OCI representation](./snapshot-oci-format.md) stores transport geometry
in the config. Loading regenerates ring images from the validated layout.
The layout and cached images remain immutable.
Retained payloads use ordinary memory layers through their aliases.
The mailbox and host consumer cursors are not stored.

### Restore

Layout validation and bootstrap generation precede changes to sandbox status,
the cached snapshot, and memory mappings.

Restore closes existing call handles and fails queued and outstanding calls.
It drops running host calls and unsent results. It starts a fresh host Mux
and ends the current cross-boundary streams.
Host writers fail with `ReaderClosed`. Host readers fail with `Aborted` after
their buffered bytes, unless their stream already ended.

Restore writes the arena GPA metadata, an `InitComplete` mailbox value,
and both ring images into fresh scratch. It attaches new host consumers at
cursor zero. Normal guest memory restores the captured producers, pools,
leases, and aliases. The first entry in the new generation refreshes producer
bookkeeping in place with fresh pools.
Initialized `restore` and `from_snapshot` are ready for the first H2G request
before guest entry. Pre-initialization snapshots use normal guest startup.

The first request can use the full configured H2G bootstrap capacity, regardless
of retained buffers. Framing, slot rounding, and ring size still apply.

Guest entry uses `VirtqProducer::refresh` for both queues before
logging or receiving. `BootstrapInfo` holds a `PoolLayout` and an initial posted count.
`SlotPool::layout()` supplies geometry independent of live allocations.
Host and guest share H2G slot geometry through `h2g_pool_layout`.
Reconstruction uses bootstrap capacities, not consumer-written lengths.
Each reserved slot must match its bootstrap address and capacity.
Host completions and payloads stay untouched. Producers prepare fresh pool
reservations and private table capacity before releasing old queue-owned records.
Old builders and unsubmitted chains must be gone before refresh.
Retained aliases keep their captured mappings and original leases.
Guest execution cannot resume if either producer refresh fails.

Successful capture installs the same bootstrap in the source sandbox, including
when scratch size stays the same. Source continuation uses the same generation
transition as restore and cloning. Ordinary entries within a generation keep
their active queues.

Full bootstrap capacity requires no preparatory guest entry or application
warmup after capture or restore. Each guest entry ends with that capacity
posted again, as [Extra H2G slots](#extra-h2g-slots) describes.

## Transport mailbox

The mailbox holds a `MailboxValue` encoded as one `u64` in the ring to pool
alignment gap. It is outside both rings and pools. Both sides derive its
address from trusted arena geometry. The host accesses it before VM entry and
after guest halt.

The mailbox reports initialization readiness without a G2H response.

Before initialization, the host writes `InitPending`. The guest writes
`InitComplete` after user initialization and trace flushing. The host checks
the value after a successful guest halt, then drains any queued posts.

* `InitPending` (`0`) is a fatal incomplete initialization.
* `InitComplete` (`1`) permits normal guest calls.
* Every other value is a fatal invalid status.

## Placement and relocation limitations

The fixed-pool runtime places both rings, the mailbox, and both pools in one
host-owned arena below the reserved scratch-top pages. The guest reconstructs
that layout from host metadata.

Descriptors, pool owners, and producer state contain absolute GVAs. Restore
adopts the snapshot's scratch size, queue geometry, and transport addresses,
even when the target sandbox was created with a different layout.

Transport capacity is fixed when the sandbox is created. Runtime queue resize
and VIRTIO feature negotiation are not supported.

## Source map

* Shared framing: [`src/hyperlight_common/src/transport.rs`](../src/hyperlight_common/src/transport.rs)
* Packed rings and pools: [`src/hyperlight_common/src/virtq`](../src/hyperlight_common/src/virtq)
* Arena layout: [`src/hyperlight_common/src/layout.rs`](../src/hyperlight_common/src/layout.rs)
* Guest transport: [`src/hyperlight_guest/src/transport`](../src/hyperlight_guest/src/transport)
* Guest initialization: [`src/hyperlight_guest_bin/src/transport.rs`](../src/hyperlight_guest_bin/src/transport.rs)
* Host session, G2H dispatch and H2G writes: [`src/hyperlight_host/src/sandbox/session`](../src/hyperlight_host/src/sandbox/session)
* Host runtime transport: [`src/hyperlight_host/src/mem/mgr.rs`](../src/hyperlight_host/src/mem/mgr.rs)
* Host validation and snapshots: [`src/hyperlight_host/src/mem/virtq`](../src/hyperlight_host/src/mem/virtq)
