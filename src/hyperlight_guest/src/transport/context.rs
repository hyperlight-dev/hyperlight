// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Guest virtqueue context.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::ops::Range;
use core::result;
use core::task::Waker;

use hyperlight_common::flatbuffer_wrappers::function_call::{
    FunctionCall, FunctionCallType, OutgoingCall,
};
use hyperlight_common::flatbuffer_wrappers::function_types::{
    FunctionCallResult, ValueType, Values, max_result_len,
};
use hyperlight_common::flatbuffer_wrappers::guest_error::{ErrorCode, GuestError};
use hyperlight_common::func::ParameterValueRef;
use hyperlight_common::layout::scratch_transport_end_gva;
use hyperlight_common::outb::VmAction;
use hyperlight_common::stream::{DEFAULT_WINDOW, Mux, Side};
use hyperlight_common::transport::{
    EncodedMessage, ExternalValues, MailboxValue, MsgHeader, MsgKind, PendingMessage, StatusFlags,
};
use hyperlight_common::virtq::{
    AllocError, BootstrapInfo, G2H_LOWER_SLOT_COUNT, G2H_LOWER_SLOT_SIZE, Layout, Notifier,
    QueueStats, Segments, SendChain, SlotLayout, SlotPool, Token, UsedChain, VirtqError,
    VirtqProducer, h2g_pool_layout,
};
use hyperlight_common::vmem::PAGE_SIZE;

#[cfg(feature = "async-calls")]
use super::host_calls::{HostCall, HostCalls};
use super::{GuestMemOps, codec};
use crate::error::{GuestErrorContext, Result};
use crate::exit::out32;
use crate::{bail, ensure, layout, paging, prim_alloc, task};

/// Exits to the host to process available virtqueue work.
#[derive(Clone, Copy)]
pub struct OutbNotifier;

impl Notifier for OutbNotifier {
    fn notify(&self, _stats: QueueStats) {
        // SAFETY: The guest uses the reserved wait port with no payload.
        unsafe {
            out32(VmAction::Wait as u16, 0);
        }
    }
}

#[derive(Clone, Copy)]
pub struct NoopNotifier;

impl Notifier for NoopNotifier {
    fn notify(&self, _stats: QueueStats) {}
}

/// Type alias for the guest-side G2H producer.
type G2hProducer = VirtqProducer<GuestMemOps, OutbNotifier>;

/// Type alias for the guest-side H2G producer.
type H2gProducer = VirtqProducer<GuestMemOps, NoopNotifier>;

/// One call from the host in an H2G batch.
pub enum DispatchAction {
    /// Invoke one guest function and return its correlation ID.
    Call(u32, FunctionCall),
    /// The guest may send this call's result from a task.
    AsyncCall(u32, FunctionCall),
}

/// Configuration for one queue passed to [`GuestContext::new`].
#[derive(Debug)]
pub struct QueueConfig {
    /// Ring descriptor layout in shared memory.
    pub layout: Layout,
    /// Base GVA of the buffer pool region.
    pub pool_gva: u64,
    /// Number of pages in the buffer pool.
    pub pool_pages: usize,
    /// Size of each upper-tier buffer.
    pub buffer_size: usize,
}

/// Writable capacity reserved on a G2H request chain.
#[derive(Clone, Copy, Debug)]
enum ReplyCapacity {
    /// The chain carries no reply.
    None,
    /// Reserve at least this many reply bytes.
    Bounded(usize),
    /// Reserve at least one preferred allocation, then all remaining capacity.
    Available,
}

impl ReplyCapacity {
    /// Select reply capacity for a host function returning values of `types` in order.
    fn for_return_types(types: &[ValueType]) -> Self {
        match max_result_len(types) {
            Some(len) => Self::Bounded((MsgHeader::SIZE + len).max(G2H_LOWER_SLOT_SIZE)),
            None => Self::Available,
        }
    }
}

/// Virtqueue runtime state for guest-host communication.
pub struct GuestContext {
    /// Guest-to-host driver.
    g2h_producer: G2hProducer,
    /// Host-to-guest driver.
    h2g_producer: H2gProducer,
    /// Snapshot lineage whose scratch slots belong to the current pools.
    generation: u64,
    /// Size of each prefilled H2G buffer.
    h2g_slot_size: usize,
    /// Transport mailbox GVA.
    mbx_gva: u64,
    /// Correlation ID assigned to the next host-function request.
    next_cid: u32,
    /// Async host calls whose results have not arrived.
    #[cfg(feature = "async-calls")]
    host_calls: HostCalls,
    /// Wakers of finished host calls. [`with_ctx`](super::with_ctx) wakes them after its borrow.
    pub(crate) wakes: Vec<Waker>,
    /// Last activity published on G2H.
    last_status: StatusFlags,
    /// Stream state of the session. Function calls and results move readers through it.
    mux: Mux,
    /// Reusable control storage for outgoing messages.
    encode_buffer: Vec<u8>,
}

impl GuestContext {
    /// Initialize G2H and H2G queues and post receive buffers.
    ///
    /// # Safety
    ///
    /// The caller must run in an initialized single-vCPU Hyperlight guest and
    /// exclusively own both queues, their pools, and the writable `u64` mailbox
    /// at `mbx_gva`. The mailbox must lie in scratch, disjoint from both queues
    /// and pools. Both rings and pools must lie in the transport arena, which
    /// starts at the G2H ring and ends below the reserved scratch-top pages,
    /// with the pools after the rings. Host consumers must be at their initial
    /// cursors. Scratch must remain mapped while the context or any returned
    /// buffer views exist.
    pub unsafe fn new(g2h: QueueConfig, h2g: QueueConfig, mbx_gva: u64) -> Result<Self> {
        // SAFETY: Generation has been initialized by host.
        let generation = unsafe { layout::snapshot_generation_gva().read_volatile() };

        let g2h_pool = g2h_pool(g2h.pool_gva, g2h.pool_pages, g2h.buffer_size)
            .with_context(|| "failed to create G2H pool")?;
        // The G2H ring starts the transport arena.
        let arena_gva = g2h.layout.desc_table_addr();
        let scratch_gva = layout::scratch_base_gva();
        // SAFETY: The caller owns the pool's scratch pages.
        let mem = unsafe { pool_mem(&g2h_pool, arena_gva, arena_gva, scratch_gva) }
            .with_context(|| "failed to initialize G2H pool access")?;
        g2h.layout
            .initialize(&mem)
            .with_context(|| "failed to initialize G2H ring")?;
        let g2h_producer = VirtqProducer::new(g2h.layout, mem, OutbNotifier, g2h_pool);

        let h2g_layout = h2g_pool_layout(h2g.pool_gva, h2g.pool_pages, h2g.buffer_size)
            .with_context(|| "invalid H2G pool geometry")?;
        let h2g_pool =
            SlotPool::from_layout(h2g_layout).with_context(|| "failed to create H2G slot pool")?;
        let floor_gva = scratch_floor_gva()?;
        // SAFETY: The caller owns this disjoint pool.
        let mem = unsafe { pool_mem(&h2g_pool, floor_gva, arena_gva, scratch_gva) }
            .with_context(|| "failed to initialize H2G pool access")?;
        h2g.layout
            .initialize(&mem)
            .with_context(|| "failed to initialize H2G ring")?;
        // H2G prefill supplies writable buffers for host-initiated messages.
        let h2g_producer = VirtqProducer::new(h2g.layout, mem, NoopNotifier, h2g_pool);

        let mut ctx = Self {
            g2h_producer,
            h2g_producer,
            generation,
            h2g_slot_size: h2g.buffer_size,
            mbx_gva,
            next_cid: 1,
            // The host poisons the sandbox above the same limit.
            #[cfg(feature = "async-calls")]
            host_calls: HostCalls::new(usize::from(g2h.layout.desc_table_len())),
            wakes: Vec::new(),
            last_status: StatusFlags::empty(),
            mux: Mux::new(Side::Guest, DEFAULT_WINDOW),
            encode_buffer: Vec::new(),
        };

        ctx.prefill_h2g()?;
        Ok(ctx)
    }

    /// Call a host function via the G2H virtqueue.
    ///
    /// `return_types` lists the type of each returned value in order, as
    /// [`ValueTuple::TYPES`] does. They declare the returned values and size
    /// the reply.
    ///
    /// Slot-aligned external values use a separate readable region. The same
    /// chain carries bounded writable buffers for the response.
    ///
    /// # Errors
    ///
    /// Returns an error when encoding, queue submission, host dispatch,
    /// or response validation fails.
    ///
    /// [`ValueTuple::TYPES`]: hyperlight_common::func::ValueTuple::TYPES
    pub fn call_host_function(
        &mut self,
        function_name: &str,
        mut parameters: Values,
        return_types: &[ValueType],
    ) -> Result<Values> {
        self.send_call(OutgoingCall::from_values(
            function_name,
            &mut parameters,
            FunctionCallType::Host,
            return_types,
        ))
    }

    /// Call a host function with borrowed arguments.
    pub fn call_host(
        &mut self,
        function_name: &str,
        parameters: Vec<ParameterValueRef<'_>>,
        return_types: &[ValueType],
    ) -> Result<Values> {
        self.send_call(OutgoingCall::new(
            function_name,
            parameters,
            FunctionCallType::Host,
            return_types,
        ))
    }

    fn send_call(&mut self, call: OutgoingCall<'_>) -> Result<Values> {
        let reply_cap = ReplyCapacity::for_return_types(call.return_types());
        let cid = self.allocate_cid();
        let pending = PendingMessage::new_call(call, cid, &mut self.mux)
            .with_context(|| "failed to prepare host function call")?;
        let message = pending
            .encode(&mut self.encode_buffer)
            .with_context(|| "failed to encode host function call")?;

        // Submit once more after forcing the host to drain on backpressure.
        let mut res = Self::try_send(&mut self.g2h_producer, &message, reply_cap);
        let retried = matches!(&res, Err(error) if error.is_transient());

        if retried {
            self.g2h_producer.notify_backpressure();

            if let Err(error) = self.g2h_producer.reclaim() {
                bail!("G2H reclaim: {error}");
            }

            res = Self::try_send(&mut self.g2h_producer, &message, reply_cap);
        }

        drop(message);

        let token = match pending.settle(res) {
            Ok(token) => token,
            Err(error) if retried => bail!("G2H call retry: {error}"),
            Err(error) => bail!("G2H call: {error}"),
        };

        // Poll completions, skipping earlier one-way acknowledgements until
        // the request reply is available.
        let reply = loop {
            let Some(reply) = self.g2h_producer.poll()? else {
                bail!("G2H: no reply received");
            };
            if reply.token() == token {
                break reply;
            }
            if matches!(&reply, UsedChain::Data(..)) {
                bail!("G2H: unexpected reply token {:?}", reply.token());
            }
        };

        let segments = match reply {
            UsedChain::Data(_, segments) => segments,
            UsedChain::Ack(_) => bail!("G2H: response was ack-only"),
        };

        // Decode external ByteChunks without flattening their transport-backed
        // segments.
        let fcr = codec::decode_response(segments, cid, &mut self.mux)?;
        Ok(fcr.into_inner()?)
    }

    /// Queue a host call without reserving a reply or notifying the host.
    /// A full queue forces one drain before retrying.
    pub fn post_host_function(&mut self, function_name: &str, mut parameters: Values) -> Result<()> {
        self.send_post(OutgoingCall::from_values(
            function_name,
            &mut parameters,
            FunctionCallType::Host,
            &[],
        ))
    }

    /// Queue a host call with borrowed arguments and no reply.
    pub fn post_host(
        &mut self,
        function_name: &str,
        parameters: Vec<ParameterValueRef<'_>>,
    ) -> Result<()> {
        self.send_post(OutgoingCall::new(
            function_name,
            parameters,
            FunctionCallType::Host,
            &[],
        ))
    }

    fn send_post(&mut self, call: OutgoingCall<'_>) -> Result<()> {
        let pending = PendingMessage::new_post(call, &mut self.mux)
            .with_context(|| "failed to prepare host function post")?;

        let message = pending
            .encode(&mut self.encode_buffer)
            .with_context(|| "failed to encode host function post")?;

        let res = Self::send_deferred(&mut self.g2h_producer, &message);
        drop(message);

        pending.settle(res).with_context(|| "G2H post")
    }

    /// Start a host function call that a guest task awaits, without a VM exit.
    ///
    /// The host runs the function while the guest continues, and the result arrives in a later
    /// turn. `return_types` declares the returned values, as for [`Self::call_host_function`].
    /// A full queue forces one drain before retrying.
    ///
    /// While as many calls are outstanding as G2H has descriptors, the call waits in the guest.
    /// Waiting calls go out in call order as results arrive. The returned future also reports
    /// encoding and queue submission errors.
    #[cfg(feature = "async-calls")]
    pub fn start_host_call(
        &mut self,
        function_name: &str,
        parameters: Values,
        return_types: &[ValueType],
    ) -> HostCall {
        let call = self.host_calls.queue(FunctionCall::new(
            function_name.into(),
            parameters,
            FunctionCallType::Host,
            return_types,
        ));

        self.send_host_calls();
        call
    }

    /// Send queued host calls in order while the limit admits them.
    #[cfg(feature = "async-calls")]
    fn send_host_calls(&mut self) {
        while let Some((call, state)) = self.host_calls.next_queued() {
            let cid = self.allocate_cid();

            match self.send_host_call(cid, call) {
                Ok(()) => self.host_calls.insert(cid, &state),
                Err(error) => self.wakes.extend(state.0.finish(Err(error))),
            }
        }
    }

    /// Send one async host call as `cid`.
    #[cfg(feature = "async-calls")]
    fn send_host_call(&mut self, cid: u32, call: FunctionCall) -> Result<()> {
        let pending = PendingMessage::new_async_call(call, cid, &mut self.mux)
            .with_context(|| "failed to prepare async host function call")?;

        let message = pending
            .encode(&mut self.encode_buffer)
            .with_context(|| "failed to encode async host function call")?;

        let res = Self::send_deferred(&mut self.g2h_producer, &message);
        drop(message);

        pending.settle(res).with_context(|| "G2H async call")
    }

    /// Receive every message of the H2G batch and return its calls in order. A batch without
    /// calls is a progress turn.
    ///
    /// Stream records and results apply before any handler runs. External `ByteChunks` retain
    /// their owner-backed H2G slots. Contiguous `VecBytes` values copy directly into their final
    /// `Vec<u8>`. Results of async host calls wake their tasks once
    /// [`with_ctx`](super::with_ctx) ends its borrow, and make room for queued host calls.
    pub fn recv_h2g_dispatch(&mut self) -> Result<Vec<DispatchAction>> {
        self.g2h_producer
            .reclaim()
            .with_context(|| "G2H completion reclaim failed")?;

        let mut calls = Vec::new();

        while let Some((header, payload)) = self.recv_h2g_message()? {
            match header.kind {
                MsgKind::Request => {
                    ensure!(header.cid != 0, "Invalid request framing");
                    let call = codec::decode_request(header.control_len, payload, &mut self.mux)?;
                    calls.push(DispatchAction::Call(header.cid, call));
                }
                MsgKind::AsyncRequest => {
                    ensure!(header.cid != 0, "Invalid async request framing");
                    let call = codec::decode_request(header.control_len, payload, &mut self.mux)?;
                    calls.push(DispatchAction::AsyncCall(header.cid, call));
                }
                #[cfg(feature = "async-calls")]
                MsgKind::Response => self.recv_host_result(header, payload)?,
                _ => self.recv_stream(header, payload)?,
            }
        }

        #[cfg(feature = "async-calls")]
        self.send_host_calls();

        Ok(calls)
    }

    /// Apply one H2G `Stream` message.
    fn recv_stream(&mut self, header: MsgHeader, payload: Segments) -> Result<()> {
        ensure!(
            header.kind == MsgKind::Stream && header.cid == 0,
            "Invalid stream record"
        );
        codec::recv_stream(header.control_len, payload, &mut self.mux)
    }

    /// Complete the async host call that one H2G `Response` answers.
    ///
    /// Check the ID before decoding can transfer stream readers to the guest.
    #[cfg(feature = "async-calls")]
    fn recv_host_result(&mut self, header: MsgHeader, payload: Segments) -> Result<()> {
        self.host_calls.check_result(header.cid)?;

        let result = codec::decode_result(header.control_len, payload, &mut self.mux)?;
        let waker = self.host_calls.complete(header.cid, result);
        self.wakes.extend(waker);

        Ok(())
    }

    /// Receive the next H2G message header and payload, or `None` when no buffer is used.
    ///
    /// A message fills its first buffer and the continuation buffers its payload length needs.
    fn recv_h2g_message(&mut self) -> Result<Option<(MsgHeader, Segments)>> {
        let Some(used) = self.h2g_producer.poll()? else {
            return Ok(None);
        };

        let mut payload = match used {
            UsedChain::Data(_, segments) => segments,
            UsedChain::Ack(_) => bail!("H2G buffer was ack-only"),
        };

        let header = payload
            .split_to(MsgHeader::SIZE)
            .context("H2G buffer is missing its message header")?
            .into_bytes();

        let Some(header) = MsgHeader::from_bytes(&header) else {
            bail!("H2G buffer has an invalid message header");
        };

        let payload_len =
            usize::try_from(header.payload_len).context("H2G payload length overflow")?;

        let mut received = payload.len();
        if received > payload_len {
            bail!("H2G first buffer exceeds the declared payload length");
        }

        while received < payload_len {
            let Some(used) = self.h2g_producer.poll()? else {
                bail!("H2G: expected a continuation buffer");
            };

            let segments = match used {
                UsedChain::Data(_, segments) => segments,
                UsedChain::Ack(_) => bail!("H2G continuation buffer was ack-only"),
            };

            if segments.is_empty() {
                bail!("H2G continuation buffer is empty");
            }

            received = received
                .checked_add(segments.len())
                .context("H2G payload length overflow")?;

            if received > payload_len {
                bail!("H2G buffers exceed the declared payload length");
            }
            payload.append(segments);
        }

        Ok(Some((header, payload)))
    }

    /// Publish a result before any records for the readers it transfers.
    pub fn publish_h2g_result(&mut self, cid: u32, result: FunctionCallResult) -> Result<()> {
        // Reuse acknowledged log buffers without forcing a wait.
        self.g2h_producer.reclaim()?;

        if let Some(message) = self.send_result(cid, result)? {
            let error =
                FunctionCallResult::new(Err(GuestError::new(ErrorCode::GuestError, message)));

            if let Some(reason) = self.send_result(cid, error)? {
                bail!("G2H error response submission failed: {reason}");
            }
        }

        Ok(())
    }

    /// Publish a result, or return the admission error to send to the host.
    fn send_result(&mut self, cid: u32, result: FunctionCallResult) -> Result<Option<String>> {
        let pending = match PendingMessage::new_result(result, cid, &mut self.mux) {
            Ok(pending) => pending,
            Err(error) => return Ok(Some(error.to_string())),
        };

        let message = pending
            .encode(&mut self.encode_buffer)
            .with_context(|| "failed to encode guest function result")?;

        let res = Self::send_deferred(&mut self.g2h_producer, &message);
        drop(message);

        match pending.settle(res) {
            Ok(()) => Ok(None),
            Err(error) if error.is_transient() => Ok(Some(
                "Guest response exceeds virtqueue capacity".to_string(),
            )),
            Err(error) => bail!("G2H response submission failed: {error}"),
        }
    }

    /// Publish successful guest initialization at the startup halt.
    ///
    /// Fails while guest tasks or streams are live, since initialization publishes no STATUS for
    /// the host's snapshot gate.
    pub fn complete_initialization(&mut self) -> Result<()> {
        ensure!(
            task::status().is_empty() && !self.mux.has_live_streams(),
            "Initialization left live tasks or streams"
        );

        let status = MailboxValue::InitComplete.raw();
        // SAFETY: Construction requires an exclusively owned, mapped mailbox.
        unsafe { (self.mbx_gva as *mut u64).write_volatile(status) };

        Ok(())
    }

    /// Flush streams, report activity and refill H2G once per turn.
    /// Call after polling ready tasks and publishing any results.
    pub fn finish_turn(&mut self) -> Result<()> {
        self.g2h_producer.reclaim()?;
        self.flush_streams()?;
        self.publish_status()?;
        self.prefill_h2g()
    }

    /// Leave records that do not fit pending for the next turn. Force a wait when the turn's other
    /// messages left no room, so they cannot starve records.
    fn flush_streams(&mut self) -> Result<()> {
        let prod = &mut self.g2h_producer;
        let mut max_len = stream_message_len(prod.pool(), prod.num_free());

        if max_len.is_none() && prod.num_inflight() != 0 && self.mux.needs_progress() {
            prod.notify_backpressure();
            prod.reclaim()?;
            max_len = stream_message_len(prod.pool(), prod.num_free());
        }

        // Once per flush, so DATA splits into lower-slot messages only when no upper slot is free.
        let Some(max_len) = max_len else {
            return Ok(());
        };

        while prod.num_free() != 0
            && let Some(pending) = PendingMessage::next_stream(&mut self.mux, max_len)
        {
            let message = pending
                .encode(&mut self.encode_buffer)
                .with_context(|| "failed to encode G2H stream message")?;

            let res = Self::try_send_deferred(prod, &message);
            drop(message);

            match pending.settle(res) {
                Ok(()) => {}
                Err(error) if error.is_transient() => break,
                Err(error) => bail!("G2H stream message: {error}"),
            }
        }

        Ok(())
    }

    /// Publish a single flags byte when task or stream activity changes.
    fn publish_status(&mut self) -> Result<()> {
        let mut status = task::status();

        if self.mux.needs_progress() {
            status |= StatusFlags::READY;
        }

        if self.mux.has_live_streams() {
            status |= StatusFlags::ACTIVE;
        }

        if status == self.last_status {
            return Ok(());
        }

        let flags = [status.bits()];
        let message = EncodedMessage::new(MsgKind::Status, 0, &flags, ExternalValues::new())
            .context("failed to encode G2H status")?;

        if let Err(error) = Self::send_deferred(&mut self.g2h_producer, &message) {
            if !error.is_transient() {
                self.mux.fail();
            }

            bail!("G2H status: {error}");
        }

        self.last_status = status;
        Ok(())
    }

    /// Reconstruct transport ownership for the host's current generation.
    ///
    /// Retained owners keep captured aliases and old pool leases. Private storage
    /// is reused without touching requests written by the host before guest entry.
    pub fn maybe_refresh(&mut self) {
        // SAFETY: Construction requires initialized guest scratch metadata.
        let generation = unsafe { layout::snapshot_generation_gva().read_volatile() };

        if self.generation == generation {
            return;
        }

        let g2h = &self.g2h_producer;
        let g2h_info =
            BootstrapInfo::empty(g2h.layout(), g2h.pool().layout()).expect("invalid G2H bootstrap");

        let h2g = &self.h2g_producer;
        let h2g_info = BootstrapInfo::prefilled(h2g.layout(), h2g.pool().layout())
            .expect("invalid H2G bootstrap");

        // New extra slots lie above the reset scratch allocator's floor.
        let floor_gva = scratch_floor_gva().expect("invalid scratch allocator");
        let arena_gva = g2h.layout().desc_table_addr();
        let scratch_gva = layout::scratch_base_gva();

        // SAFETY: The context owns the pool's scratch pages.
        let h2g_mem = unsafe { pool_mem(h2g.pool(), floor_gva, arena_gva, scratch_gva) }
            .expect("invalid H2G pool placement");

        // SAFETY: The host replaced the queues with the matching bootstrap and no live chain
        // handles or builders. No producer has run. Retained views have captured backing and
        // old pools only release leases. h2g_mem covers the new H2G ring and pool.
        unsafe {
            self.g2h_producer
                .refresh(g2h_info)
                .expect("G2H ownership reconstruction failed");
            self.h2g_producer
                .refresh_with_memory(h2g_info, h2g_mem)
                .expect("H2G ownership reconstruction failed");
        }

        self.generation = generation;
    }

    /// Send a log message via the G2H queue.
    ///
    /// Current notification policy exits to the host for every log.
    ///
    /// # Errors
    ///
    /// Returns an error when the message cannot be framed or submitted.
    pub fn emit_log(&mut self, log_data: &[u8]) -> Result<()> {
        let message = EncodedMessage::new(MsgKind::Log, 0, log_data, ExternalValues::new())
            .context("G2H message length overflow")?;
        self.send_g2h_oneshot(&message)
    }

    /// Keep the bootstrap count of writable H2G buffers posted.
    ///
    /// Guest code can retain H2G buffers past its turn, such as `ByteChunks` arguments. Their
    /// slots stay allocated until the last view drops, so the pool grows on fresh scratch pages
    /// and the host keeps its receive capacity.
    fn prefill_h2g(&mut self) -> Result<()> {
        let producer = &self.h2g_producer;

        let target = BootstrapInfo::prefill_count(producer.layout(), producer.pool().layout());
        let refill = usize::from(target).saturating_sub(producer.num_inflight());
        let free = producer.pool().num_free();

        if free < refill {
            self.add_h2g_slots(refill - free)?;
        }

        let mut batch = self.h2g_producer.batch();

        for _ in 0..refill {
            let chain = match batch.chain().writable(self.h2g_slot_size).build() {
                Ok(chain) => chain,
                Err(error) => bail!("H2G prefill build: {error}"),
            };

            if let Err(error) = batch.submit(chain) {
                bail!("H2G prefill submit: {error}");
            }
        }

        batch.finish_without_notify();
        Ok(())
    }

    /// Add at least `count` H2G slots on fresh scratch pages.
    ///
    /// The slots stay in the pool until the next generation resets the scratch allocator. Running
    /// out of scratch aborts the guest.
    fn add_h2g_slots(&self, count: usize) -> Result<()> {
        let size = self.h2g_slot_size;

        let pages = count
            .checked_mul(size)
            .context("H2G slot growth overflow")?
            .div_ceil(PAGE_SIZE);

        // SAFETY: Construction requires initialized guest scratch metadata.
        let gpa = unsafe { prim_alloc::alloc_phys_pages(pages as u64) };
        let gva = paging::phys_to_virt(gpa).context("scratch page lies below scratch")?;

        let pool = self.h2g_producer.pool();
        // SAFETY: The allocator hands these pages out once per generation, which the producer
        // does not outlive. Its backend binds them from the generation's scratch floor.
        unsafe { pool.add_slots(gva as u64, pages * PAGE_SIZE / size) }
            .context("failed to add H2G slots")
    }

    /// Submit a one-way G2H message without polling its acknowledgement.
    ///
    /// Completed acknowledgements remain available for normal polling or
    /// reclamation when later submissions encounter backpressure.
    fn send_g2h_oneshot(&mut self, message: &EncodedMessage<'_>) -> Result<()> {
        match Self::try_send(&mut self.g2h_producer, message, ReplyCapacity::None) {
            Ok(_) => Ok(()),
            Err(error) if error.is_transient() => {
                // VM exit so host drains and completes G2H entries.
                self.g2h_producer.notify_backpressure();

                if let Err(error) = self.g2h_producer.reclaim() {
                    bail!("G2H one-way reclaim: {error}");
                }

                match Self::try_send(&mut self.g2h_producer, message, ReplyCapacity::None) {
                    Ok(_) => Ok(()),
                    Err(error) => bail!("G2H one-way retry: {error}"),
                }
            }
            Err(error) => bail!("G2H one-way message: {error}"),
        }
    }

    /// Build and submit one G2H descriptor chain.
    ///
    /// `reply_cap` defines optional host-function reply space. The helpers
    /// borrow only the producer, so they run while an outgoing call borrows
    /// the Mux.
    fn try_send(
        producer: &mut G2hProducer,
        message: &EncodedMessage<'_>,
        reply_cap: ReplyCapacity,
    ) -> result::Result<Token, VirtqError> {
        let chain = Self::build_g2h_chain(producer, message, reply_cap)?;
        producer.submit(chain)
    }

    /// Retry once if a wait can reclaim space, even after publishing a result.
    fn send_deferred(
        producer: &mut G2hProducer,
        message: &EncodedMessage<'_>,
    ) -> result::Result<(), VirtqError> {
        let res = Self::try_send_deferred(producer, message);

        if matches!(&res, Err(error) if error.is_transient()) && producer.num_inflight() != 0 {
            producer.notify_backpressure();
            producer.reclaim()?;
            return Self::try_send_deferred(producer, message);
        }

        res
    }

    /// Publish the chain for the next host drain without a dedicated VM exit.
    fn try_send_deferred(
        producer: &mut G2hProducer,
        message: &EncodedMessage<'_>,
    ) -> result::Result<(), VirtqError> {
        let chain = Self::build_g2h_chain(producer, message, ReplyCapacity::None)?;
        let mut batch = producer.batch();
        batch.submit(chain)?;
        batch.finish_without_notify();
        Ok(())
    }

    /// Build and initialize one G2H message chain.
    fn build_g2h_chain(
        producer: &G2hProducer,
        message: &EncodedMessage<'_>,
        reply_cap: ReplyCapacity,
    ) -> result::Result<SendChain<GuestMemOps>, VirtqError> {
        let segment_len = producer.preferred_segment_len();
        let mut builder = producer.chain();

        for len in message_region_lengths(message, segment_len) {
            builder = builder.readable(len);
        }

        let builder = match reply_cap {
            ReplyCapacity::None => builder,
            ReplyCapacity::Bounded(cap) => builder.writable(cap),
            ReplyCapacity::Available => builder.writable(segment_len).writable_avail(),
        };

        let mut chain = builder.build()?;
        for chunk in message.chunks() {
            chain.write_all(chunk)?;
        }

        Ok(chain)
    }

    /// Allocate a new correlation ID for a host function request. Skip the IDs
    /// of outstanding async host calls.
    fn allocate_cid(&mut self) -> u32 {
        let cid = self.next_cid;

        #[cfg(feature = "async-calls")]
        let cid = self.host_calls.next_free(cid);

        self.next_cid = cid.wrapping_add(1);

        if self.next_cid == 0 {
            self.next_cid = 1;
        }
        cid
    }
}

/// Longest G2H stream message for one flush, or `None` when the pool or ring is full.
///
/// TODO: consider using fair budget split per stream
fn stream_message_len(pool: &SlotPool, free_descs: usize) -> Option<usize> {
    if free_descs == 0 {
        return None;
    }

    let slots = pool.num_free_upper().min(free_descs);

    if slots == 0 {
        return pool.max_free_slot_size();
    }

    Some(slots * pool.upper_slot_size())
}

/// Group message bytes into logical readable region lengths.
fn message_region_lengths(
    message: &EncodedMessage<'_>,
    segment_len: usize,
) -> impl Iterator<Item = usize> {
    let external_len = message.external_len();
    let split_external = external_len != 0 && external_len.is_multiple_of(segment_len);

    let first_len = if split_external {
        message.prefix_len()
    } else {
        message.total_len()
    };

    core::iter::once(first_len).chain(split_external.then_some(external_len))
}

fn pool_len(pages: usize) -> result::Result<usize, AllocError> {
    pages
        .checked_mul(hyperlight_common::vmem::PAGE_SIZE)
        .ok_or(AllocError::Overflow)
}

/// GVA of the scratch allocator's next free page.
///
/// The bump allocator never frees within a generation, so pages it hands out later lie between
/// this floor and the transport arena.
fn scratch_floor_gva() -> Result<u64> {
    // SAFETY: Construction requires initialized guest scratch metadata.
    let gpa = unsafe { layout::allocator_gva().read_volatile() };
    let gva = paging::phys_to_virt(gpa).context("scratch allocator lies below scratch")?;
    Ok(gva as u64)
}

/// Validate pool placement and return the range its backend binds.
///
/// The arena's address does not depend on the scratch size. The pools follow
/// the rings, so a producer's rings and pool lie in [arena, end of its pool).
/// The range runs from `start_gva` to the pool's end. It must start in scratch
/// above `scratch_gva`, where the copied page tables sit, at or below the arena.
/// It ends below the guard page under the reserved scratch-top pages.
///
/// G2H starts at the arena. H2G starts at the scratch allocator's floor, so it
/// also covers the slots `add_h2g_slots` adds from later pages. That range
/// holds pages the producer does not own, and the producer touches only its
/// rings and slots.
fn pool_range(
    pool: &SlotPool,
    start_gva: u64,
    arena_gva: u64,
    scratch_gva: u64,
) -> result::Result<Range<u64>, AllocError> {
    let limit = scratch_transport_end_gva();
    let page = PAGE_SIZE as u64;

    let base = pool.base_addr();
    let end = base + pool.byte_len() as u64;

    if !start_gva.is_multiple_of(page)
        || !arena_gva.is_multiple_of(page)
        || !base.is_multiple_of(page)
        || start_gva <= scratch_gva
        || start_gva > arena_gva
        || base < arena_gva
        || end > limit
    {
        return Err(AllocError::InvalidArg);
    }

    Ok(start_gva..end)
}

/// Bind access to the range [`pool_range`] validates.
///
/// # Safety
///
/// Run on the initialized guest vCPU and own the pool's scratch.
unsafe fn pool_mem(
    pool: &SlotPool,
    start_gva: u64,
    arena_gva: u64,
    scratch_gva: u64,
) -> result::Result<GuestMemOps, AllocError> {
    let range = pool_range(pool, start_gva, arena_gva, scratch_gva)?;

    // SAFETY: The validated range lies in live scratch on the serialized guest vCPU.
    unsafe { Ok(GuestMemOps::new(range.start, range.end)) }
}

/// Build the tiered G2H pool.
///
/// One page of 256-byte slots serves small control and log messages without
/// consuming configured-size slots. Complete slots in the remaining pages form
/// the upper tier.
fn g2h_pool(base: u64, pages: usize, upper_size: usize) -> result::Result<SlotPool, AllocError> {
    if upper_size == 0 {
        return Err(AllocError::InvalidArg);
    }
    let pool_len = pool_len(pages)?;
    let lower_len = G2H_LOWER_SLOT_COUNT
        .checked_mul(G2H_LOWER_SLOT_SIZE)
        .ok_or(AllocError::Overflow)?;

    let upper_len = pool_len
        .checked_sub(lower_len)
        .ok_or(AllocError::EmptyRegion)?;

    let upper_count = upper_len / upper_size;

    let lower = SlotLayout::new(base, G2H_LOWER_SLOT_SIZE, G2H_LOWER_SLOT_COUNT)?;
    let upper = SlotLayout::new(lower.end_addr(), upper_size, upper_count)?;
    SlotPool::new_tiered(lower, upper)
}

#[cfg(test)]
mod tests {
    use core::assert_matches;

    use hyperlight_common::flatbuffer_wrappers::ExternalValueSink;

    use super::*;

    #[test]
    fn pool_range_binds_the_arena_below_the_reserved_top() {
        let limit = scratch_transport_end_gva();
        let page = PAGE_SIZE as u64;
        let arena = limit - 8 * page;
        let scratch = arena - 16 * page;
        let pool = |base, pages| {
            SlotPool::from_layout(h2g_pool_layout(base, pages, 256).unwrap()).unwrap()
        };

        let range = pool_range(&pool(arena + 4 * page, 4), arena, arena, scratch);
        assert_eq!(range.unwrap(), arena..limit);
        // Into the guard page or the reserved pages.
        assert!(pool_range(&pool(arena + 4 * page, 5), arena, arena, scratch).is_err());
        // Below the arena.
        assert!(pool_range(&pool(arena - page, 1), arena, arena, scratch).is_err());
        // An arena below scratch, at its base, or not page aligned.
        assert!(pool_range(&pool(arena + 4 * page, 4), 0, 0, scratch).is_err());
        assert!(pool_range(&pool(arena + 4 * page, 4), scratch, scratch, scratch).is_err());
        assert!(pool_range(&pool(arena + 4 * page, 4), arena, arena + 8, scratch).is_err());
    }

    #[test]
    fn pool_range_starts_between_scratch_and_the_arena() {
        let limit = scratch_transport_end_gva();
        let page = PAGE_SIZE as u64;
        let arena = limit - 8 * page;
        let scratch = arena - 16 * page;
        // The pool ends a page below the limit, so the range ends with it.
        let layout = h2g_pool_layout(arena + 4 * page, 3, 256).unwrap();
        let pool = SlotPool::from_layout(layout).unwrap();
        let start = scratch + page;

        let range = pool_range(&pool, start, arena, scratch);
        assert_eq!(range.unwrap(), start..limit - page);
        // At the scratch base, above the arena, or not page aligned.
        assert!(pool_range(&pool, scratch, arena, scratch).is_err());
        assert!(pool_range(&pool, arena + page, arena, scratch).is_err());
        assert!(pool_range(&pool, start + 8, arena, scratch).is_err());
    }

    fn encoded_message(external: &[u8]) -> EncodedMessage<'_> {
        let mut values = ExternalValues::new();
        values.push_bytes(external).unwrap();
        EncodedMessage::new(MsgKind::Request, 1, b"control", values).unwrap()
    }

    #[test]
    fn message_regions_split_only_aligned_external_values() {
        let aligned = [0; 4096];
        let message = encoded_message(&aligned);
        let regions = message_region_lengths(&message, 4096).collect::<Vec<_>>();
        assert_eq!(regions, [message.prefix_len(), aligned.len()]);

        let unaligned = [0; 4095];
        let message = encoded_message(&unaligned);
        let regions = message_region_lengths(&message, 4096).collect::<Vec<_>>();
        assert_eq!(regions, [message.total_len()]);
    }

    #[test]
    fn small_scalar_tuple_reply_fits_a_lower_slot() {
        let cap = ReplyCapacity::for_return_types(&[ValueType::UInt, ValueType::Bool]);
        assert_matches!(cap, ReplyCapacity::Bounded(G2H_LOWER_SLOT_SIZE));
    }

    #[test]
    fn large_scalar_tuple_reply_reserves_its_largest_encoding() {
        // The header, the result tag, the count, then 32 tags and 10-byte varints.
        let cap = ReplyCapacity::for_return_types(&[ValueType::ULong; 32]);
        assert_matches!(cap, ReplyCapacity::Bounded(370));
    }

    #[test]
    fn tuple_reply_with_bytes_takes_available_capacity() {
        let cap = ReplyCapacity::for_return_types(&[ValueType::VecBytes, ValueType::UInt]);
        assert_matches!(cap, ReplyCapacity::Available);
    }

    /// The default G2H pool: 16 lower slots of 256 B and 11 upper slots of 4 KiB.
    fn default_g2h_pool() -> SlotPool {
        g2h_pool(PAGE_SIZE as u64, 12, 4096).unwrap()
    }

    #[test]
    fn stream_messages_span_every_free_upper_slot() {
        let pool = default_g2h_pool();
        assert_eq!(stream_message_len(&pool, 64), Some(11 * 4096));
    }

    #[test]
    fn stream_messages_can_fill_the_ring() {
        let pool = default_g2h_pool();
        assert_eq!(stream_message_len(&pool, 3), Some(3 * 4096));
    }

    #[test]
    fn full_ring_defers_streams_despite_free_slots() {
        let pool = default_g2h_pool();
        assert_eq!(stream_message_len(&pool, 0), None);
    }

    #[test]
    fn stream_messages_fit_a_lower_slot_without_upper_slots() {
        let pool = default_g2h_pool();

        for _ in 0..11 {
            pool.alloc(4096).unwrap();
        }

        assert_eq!(stream_message_len(&pool, 64), Some(G2H_LOWER_SLOT_SIZE));
    }
}
