// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! The host's side of a session with the guest.

#[cfg(feature = "async-calls")]
mod guest_calls;
#[cfg(feature = "async-calls")]
mod host_calls;
mod recv;

use std::collections::VecDeque;
use std::fmt::Display;
use std::sync::Mutex;

use anyhow::{Context, anyhow};
#[cfg(feature = "async-calls")]
pub use guest_calls::CallHandle;
#[cfg(feature = "async-calls")]
use guest_calls::GuestCalls;
#[cfg(feature = "async-calls")]
use host_calls::HostCalls;
use hyperlight_common::flatbuffer_wrappers::function_call::OutgoingCall;
use hyperlight_common::flatbuffer_wrappers::function_types::FunctionCallResult;
use hyperlight_common::flatbuffer_wrappers::guest_error::{ErrorCode, GuestError};
use hyperlight_common::stream::{DEFAULT_WINDOW, Mux, Side};
use hyperlight_common::transport::{
    Buf, EncodedMessage, Message, MsgKind, PendingMessage, StatusFlags,
};
use hyperlight_common::virtq::ReplyChain;
#[cfg(feature = "async-calls")]
use recv::recv_async_request;
pub(crate) use recv::{DispatchError, check_guest_result};
use recv::{recv_log, recv_post, recv_request, recv_result, recv_status, recv_stream};
use tracing::{Span, instrument};

use crate::hypervisor::hyperlight_vm::DispatchExit;
use crate::mem::mgr::HostMem;
use crate::mem::virtq::{self, H2gConsumer, RecvMessage};
use crate::sandbox::host_funcs::FunctionRegistry;
use crate::sandbox::outb::emit_guest_log;
use crate::{HyperlightError, Result, new_error};

/// The outcome of an H2G flush.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlushOutcome {
    /// Messages were written. Others may still wait.
    Written,
    /// Nothing was written, though messages or records wait.
    Stalled,
    /// Nothing was written and nothing waits.
    Empty,
}

/// A synchronous call must receive exactly one result by halt.
pub(crate) struct SyncReply {
    /// Nonzero correlation ID of the published request.
    cid: u32,
    /// A wait can deliver the result before the final drain.
    result: Option<FunctionCallResult>,
}

impl SyncReply {
    /// Expect one result for the published call.
    pub(crate) fn new(cid: u32) -> Self {
        Self { cid, result: None }
    }

    /// Take the result after the final drain. A missing one is a transport error.
    pub(crate) fn into_result(self) -> Result<FunctionCallResult> {
        self.result.ok_or_else(|| {
            HyperlightError::TransportError("G2H has no guest function result after halt".into())
        })
    }
}

/// Calls, streams and unsent messages of one session with the guest.
///
/// A session starts with a new or restored guest and ends when the sandbox is restored, poisoned
/// or dropped. A capture does not end it. The host numbers guest calls and the guest numbers host
/// calls, so each direction has its own correlation IDs.
pub(crate) struct Session {
    /// Calls from the host to guest functions.
    #[cfg(feature = "async-calls")]
    pub(crate) guest_calls: GuestCalls,
    /// Calls from guest tasks to host functions.
    #[cfg(feature = "async-calls")]
    pub(crate) host_calls: HostCalls,
    /// Async guest calls and results of finished host calls, oldest first. They wait here for
    /// posted H2G buffers with their readers open.
    pub(crate) outbox: VecDeque<Message>,
    /// The host side of the streams. Calls and results move readers through it.
    pub(crate) mux: Mux,
    /// Last activity reported by the guest on G2H.
    pub(crate) guest_status: StatusFlags,
    /// A prepared progress turn must run before the next request is posted.
    pub(crate) progress_pending: bool,
    /// Whether stream records go ahead of the outbox in the next flush.
    records_first: bool,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            #[cfg(feature = "async-calls")]
            guest_calls: GuestCalls::default(),
            #[cfg(feature = "async-calls")]
            host_calls: HostCalls::default(),
            outbox: VecDeque::new(),
            mux: Mux::new(Side::Host, DEFAULT_WINDOW),
            guest_status: StatusFlags::empty(),
            progress_pending: false,
            records_first: false,
        }
    }
}

impl Session {
    /// Whether no call, message or stream is outstanding and the guest last reported no activity.
    /// The guest runs nothing between turns, so that report is current.
    pub(crate) fn is_idle(&self) -> bool {
        #[cfg(feature = "async-calls")]
        if !self.guest_calls.is_empty() || !self.host_calls.is_empty() {
            return false;
        }

        !self.progress_pending
            && self.outbox.is_empty()
            && !self.mux.has_live_streams()
            && !self.guest_status.contains(StatusFlags::ACTIVE)
    }

    /// Process G2H messages in order until we reply to a request or the queue is empty.
    ///
    /// Only a waiting guest can receive a reply, so a request at halt is an error. Responses to
    /// async calls are matched by ID before this turn's synchronous call. Async host calls start
    /// here, and the sandbox drive polls them.
    #[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
    pub(crate) fn dispatch(
        &mut self,
        mem: &mut HostMem,
        host_fns: &Mutex<FunctionRegistry>,
        exit: DispatchExit,
        sync_reply: Option<&mut SyncReply>,
    ) -> std::result::Result<(), DispatchError> {
        let max_recv_len = mem.layout.get_g2h_queue_dims().pool_len();
        let consumer = mem.g2h_consumer.as_mut().ok_or(DispatchError::Detached)?;

        let scratch = &mut mem.encode_buffer;
        let mut maybe_sync_reply = sync_reply;

        loop {
            let maybe_next = consumer.poll(max_recv_len).context("G2H poll failed")?;
            let Some((recv, reply)) = maybe_next else {
                break;
            };

            let mut message =
                RecvMessage::new(recv).context("Failed to read G2H message header")?;

            match message.kind() {
                MsgKind::Stream => {
                    let control = recv_stream(&mut message, &reply)?;
                    let mut chain = message.into_chain();

                    self.mux
                        .recv_records(&control, &mut chain)
                        .map_err(anyhow::Error::from)?;

                    consumer
                        .complete(chain, reply)
                        .context("Failed to complete G2H message")?;
                }
                MsgKind::Log => {
                    let log = recv_log(consumer, message, reply)?;
                    emit_guest_log(&log);
                }
                MsgKind::Status => {
                    let status = recv_status(consumer, message, reply)?;
                    self.guest_status = status;
                }
                MsgKind::Post => {
                    let call = recv_post(consumer, &mut self.mux, message, reply)?;
                    let name = call.function_name;

                    let fns = host_fns.try_lock().map_err(|err| {
                        DispatchError::LockFailed(file!(), line!(), err.to_string())
                    })?;

                    let result = fns.call_host_function(&name, call.parameters);
                    drop(fns);

                    result.map_err(|err| DispatchError::PostFailed(name, err.to_string()))?;
                }
                MsgKind::Request if exit == DispatchExit::Halt => {
                    return Err(anyhow!("Unexpected G2H Request message").into());
                }
                MsgKind::Request => {
                    recv_request(consumer, &mut self.mux, message, reply, scratch, host_fns)?;
                    break;
                }
                #[cfg(feature = "async-calls")]
                MsgKind::AsyncRequest => {
                    let cid = message.cid();
                    self.check_host_call(cid, mem.layout.get_g2h_queue_size())?;
                    let call = recv_async_request(consumer, &mut self.mux, message, reply)?;

                    let fns = host_fns.try_lock().map_err(|err| {
                        DispatchError::LockFailed(file!(), line!(), err.to_string())
                    })?;

                    let future = fns.start_host_function(&call.function_name, call.parameters);
                    drop(fns);

                    self.host_calls.insert(cid, future);
                }
                #[cfg(not(feature = "async-calls"))]
                MsgKind::AsyncRequest => {
                    return Err(anyhow!("Unexpected G2H AsyncRequest message").into());
                }
                MsgKind::Response => {
                    let cid = message.cid();

                    #[cfg(feature = "async-calls")]
                    if let Some((sender, _timer)) = self.guest_calls.remove(cid) {
                        // A dropped caller still needs its transfers decoded and chain released.
                        let result = recv_result(consumer, &mut self.mux, message, reply)?;
                        let _ = sender.send(check_guest_result(result));
                        continue;
                    }

                    // Reborrow the slot so we can recognize a second response in this drain.
                    let sync_reply = maybe_sync_reply
                        .as_deref_mut()
                        .context("Unexpected G2H Response message")?;

                    // An earlier wait may already have delivered this call's result.
                    if sync_reply.result.is_some() {
                        return Err(anyhow!("G2H has more than one guest function result").into());
                    }

                    // Check the ID before decoding can transfer stream readers to the host.
                    if cid != sync_reply.cid {
                        return Err(
                            anyhow!("G2H guest function result correlation ID mismatch").into()
                        );
                    }

                    sync_reply.result = Some(recv_result(consumer, &mut self.mux, message, reply)?);
                }
            }
        }

        Ok(())
    }

    /// Write the messages and stream records that fit into the posted H2G buffers.
    ///
    /// Messages go first, so records for the readers they transfer can follow in the same batch.
    /// When messages leave no buffer for waiting records, the records go first in the next batch,
    /// so a steady flow of messages cannot starve them.
    pub(crate) fn flush(&mut self, mem: &mut HostMem) -> Result<FlushOutcome> {
        let mut wrote_records = self.records_first && self.write_records(mem)?;
        let wrote_messages = self.write_outbox(mem)?;
        wrote_records |= self.write_records(mem)?;

        if wrote_messages || wrote_records {
            self.records_first = !wrote_records && self.mux.needs_progress();
            Ok(FlushOutcome::Written)
        } else if self.outbox.is_empty() && !self.mux.has_outgoing_records() {
            Ok(FlushOutcome::Empty)
        } else {
            Ok(FlushOutcome::Stalled)
        }
    }

    /// Write the outbox in order until a message does not fit, and return whether any was written.
    ///
    /// A message that fails without poisoning was not written. A call then fails only its caller,
    /// and the guest gets an error in place of a result.
    fn write_outbox(&mut self, mem: &mut HostMem) -> Result<bool> {
        let mut written = false;

        while let Some(message) = self.outbox.pop_front() {
            let unsent = match message {
                #[cfg(feature = "async-calls")]
                Message::AsyncRequest(cid, _) => {
                    let entry = self.guest_calls.remove(cid);

                    // Dropping a call that nobody waits for closes its readers.
                    let Some((reply, timer)) = entry.filter(|(reply, _)| !reply.is_canceled())
                    else {
                        continue;
                    };

                    match self.write_message(mem, message) {
                        Err(err) if !err.is_poison_error() => {
                            let _ = reply.send(Err(err));
                            continue;
                        }
                        res => {
                            self.guest_calls.insert(cid, reply, timer);
                            res?
                        }
                    }
                }
                Message::Response(cid, _) => match self.write_message(mem, message) {
                    Err(err) if !err.is_poison_error() => {
                        let err = GuestError::new(ErrorCode::HostFunctionError, err.to_string());
                        let result = FunctionCallResult::new(Err(err));

                        // The guest waits until a response arrives, so an unsent error poisons.
                        self.write_message(mem, Message::Response(cid, result))
                            .map_err(transport_err("Failed to send a host function error"))?
                    }
                    res => res?,
                },
                message => self.write_message(mem, message)?,
            };

            if let Some(message) = unsent {
                self.outbox.push_front(message);
                break;
            }

            written = true;
        }

        Ok(written)
    }

    /// Write `message` into the posted H2G buffers and settle it. Gives the message back with its
    /// readers open when too few buffers are posted.
    ///
    /// A message that cannot transfer its readers, fails to encode or needs more buffers than the
    /// guest ever posts is dropped, which closes its readers, and fails without poisoning. A
    /// failed write poisons and ends every stream, since the guest may see part of the message.
    #[instrument(name = "publish_h2g", err(Debug), skip_all, parent = Span::current(), level = "Trace")]
    pub(crate) fn write_message(
        &mut self,
        mem: &mut HostMem,
        message: Message,
    ) -> Result<Option<Message>> {
        let pending = PendingMessage::new(message, &mut self.mux)?;
        Ok(Self::write_pending(mem, pending)?.and_then(PendingMessage::into_message))
    }

    pub(crate) fn write_call(
        &mut self,
        mem: &mut HostMem,
        call: OutgoingCall<'_>,
        cid: u32,
    ) -> Result<bool> {
        let pending = PendingMessage::new_call(call, cid, &mut self.mux)?;
        Ok(Self::write_pending(mem, pending)?.is_none())
    }

    fn write_pending<'a>(
        mem: &mut HostMem,
        pending: PendingMessage<'a>,
    ) -> Result<Option<PendingMessage<'a>>> {
        let buffer_size = mem.layout.get_h2g_buffer_size();
        let consumer = attached(&mut mem.h2g_consumer)?;

        let encoded = pending.encode(&mut mem.encode_buffer)?;
        let needed = encoded.total_len().div_ceil(buffer_size);

        let res = Self::fill_buffers(consumer, buffer_size, &encoded);
        drop(encoded);

        match res {
            Ok(true) => {
                pending.settle(Ok(()))?;
                Ok(None)
            }
            Ok(false) => {
                if needed > virtq::h2g_capacity(&mem.layout)? {
                    return Err(new_error!("H2G capacity cannot provide {needed} buffers"));
                }

                Ok(Some(pending))
            }
            Err(err) => {
                pending.fail();
                Err(err)
            }
        }
    }

    /// Write pending stream records into the posted H2G buffers, and return whether any were
    /// written. Each message can fill every posted buffer.
    fn write_records(&mut self, mem: &mut HostMem) -> Result<bool> {
        // Counting buffers scans the ring, so skip it when no record waits.
        if !self.mux.has_outgoing_records() {
            return Ok(false);
        }

        let bufsz = mem.layout.get_h2g_buffer_size();
        let consumer = attached(&mut mem.h2g_consumer)?;

        // The guest only adds posted buffers, so one count is a lower bound for the whole flush.
        let mut posted = consumer
            .avail_count()
            .map_err(transport_err("H2G count failed"))?;

        let mut written = false;
        loop {
            let max_len = posted.saturating_mul(bufsz);
            let Some(pending) = PendingMessage::next_stream(&mut self.mux, max_len) else {
                break;
            };

            let encoded = pending
                .encode(&mut mem.encode_buffer)
                .map_err(transport_err("Failed to encode H2G stream message"))?;

            let used = encoded.total_len().div_ceil(bufsz);
            let res = Self::fill_buffers(consumer, bufsz, &encoded);

            drop(encoded);

            match res {
                // Commit outgoing stream changes.
                Ok(true) => {
                    posted = posted.saturating_sub(used);
                    pending.settle(Ok(()))?;
                    written = true;
                }
                // Dropping the message leaves its records pending.
                Ok(false) => break,
                Err(err) => {
                    pending.fail();
                    return Err(err);
                }
            }
        }

        Ok(written)
    }

    /// Write `message` into posted H2G buffers of `buffer_size` bytes.
    ///
    /// Returns `false` and writes nothing when too few buffers are posted.
    fn fill_buffers(
        consumer: &mut H2gConsumer,
        buffer_size: usize,
        message: &EncodedMessage<'_>,
    ) -> Result<bool> {
        let buffer_count = message.total_len().div_ceil(buffer_size);

        // H2G receive buffers are writable-only, so any readable payload is malformed.
        let maybe_buffers = consumer
            .poll_batch(buffer_count, 0)
            .map_err(transport_err("H2G poll failed"))?;

        let Some(buffers) = maybe_buffers else {
            return Ok(false);
        };

        // The message is a contiguous sequence of bytes, but the buffers are a chain of possibly
        // non contiguous slices. Write the message into the buffers in order, advancing the message
        // cursor as we go.
        let mut message = message.as_buf();

        for (recv, reply) in buffers {
            let ReplyChain::Writable(mut buffer) = reply else {
                return Err(HyperlightError::TransportError(
                    "H2G receive buffer is not writable".into(),
                ));
            };

            if buffer.desc_count() != 1 || buffer.capacity() != buffer_size {
                return Err(HyperlightError::TransportError(
                    "H2G receive buffer has an invalid shape".into(),
                ));
            }

            while message.has_remaining() && buffer.remaining() != 0 {
                let written = buffer
                    .write(message.chunk())
                    .map_err(transport_err("H2G write failed"))?;

                message.advance(written);
            }

            consumer
                .complete(recv, buffer)
                .map_err(transport_err("H2G completion failed"))?;
        }

        debug_assert!(!message.has_remaining());
        Ok(true)
    }
}

#[cfg(feature = "async-calls")]
impl Session {
    /// Reject an async host call before decoding can transfer stream readers to the host.
    ///
    /// The guest caps its outstanding calls at `max_calls` before sending. A guest that exceeds the
    /// cap or reuses an outstanding ID fails the session, so a flood cannot grow host memory.
    fn check_host_call(
        &self,
        cid: u32,
        max_calls: usize,
    ) -> std::result::Result<(), DispatchError> {
        if cid == 0 {
            return Err(anyhow!("G2H async request has correlation ID zero").into());
        }

        if self.has_host_call(cid) {
            return Err(anyhow!("G2H async request reuses an outstanding correlation ID").into());
        }

        if self.host_call_count() >= max_calls {
            return Err(anyhow!("G2H async request exceeds the outstanding call limit").into());
        }

        Ok(())
    }

    /// Whether host call `cid` runs or its result waits in the outbox.
    fn has_host_call(&self, cid: u32) -> bool {
        self.host_calls.contains(cid)
            || self
                .outbox
                .iter()
                .any(|m| matches!(m, Message::Response(id, _) if *id == cid))
    }

    /// Host calls that run or whose results wait in the outbox.
    fn host_call_count(&self) -> usize {
        self.host_calls.len()
            + self
                .outbox
                .iter()
                .filter(|m| matches!(m, Message::Response(..)))
                .count()
    }
}

/// Borrow `consumer`, or fail without poisoning when it is not attached.
fn attached<C>(consumer: &mut Option<C>) -> Result<&mut C> {
    consumer
        .as_mut()
        .ok_or_else(|| new_error!("virtqueue consumer is not attached"))
}

/// Turn an error into a transport error that starts with `what`. Transport errors poison.
fn transport_err<E: Display>(what: &'static str) -> impl FnOnce(E) -> HyperlightError {
    move |err| HyperlightError::TransportError(format!("{what}: {err}"))
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "streams")]
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };

    use hyperlight_common::flatbuffer_wrappers::function_call::{FunctionCall, FunctionCallType};
    #[cfg(feature = "streams")]
    use hyperlight_common::flatbuffer_wrappers::function_types::Value;
    use hyperlight_common::flatbuffer_wrappers::function_types::Values;
    use hyperlight_common::flatbuffer_wrappers::util::byte_chunks_from_vec;
    #[cfg(feature = "streams")]
    use hyperlight_common::stream::{self, StreamWriter};
    use hyperlight_common::transport::MsgHeader;
    use hyperlight_common::virtq::DescFlags;

    use super::*;
    use crate::func::{Arguments, ValueTuple};
    use crate::mem::mgr::tests::manager;
    use crate::mem::virtq::tests::{H2G_BUFFER_SIZE, SCRATCH_SIZE, TestCase};

    /// A guest call with an optional external byte payload.
    fn h2g_call(bytes: usize) -> FunctionCall {
        let params = if bytes == 0 {
            Values::new()
        } else {
            byte_chunks_from_vec(vec![0xa5u8; bytes]).into_value()
        };

        FunctionCall::new("call".to_string(), params, FunctionCallType::Guest, &[])
    }

    /// A call passing `params` and then a reader whose stream holds `data`, with its open writer.
    #[cfg(feature = "streams")]
    fn h2g_stream_call(mut params: Values, data: &[u8]) -> (FunctionCall, StreamWriter<u8>) {
        let (reader, mut writer) = stream::new::<u8>();
        let mut cx = Context::from_waker(Waker::noop());

        let written = pin!(writer.write(data)).poll(&mut cx);
        assert!(matches!(written, Poll::Ready(Ok(len)) if len == data.len()));

        params.push(Value::StreamReader(reader));
        let call = FunctionCall::new("call".to_string(), params, FunctionCallType::Guest, &[]);

        (call, writer)
    }

    #[test]
    fn rejects_invalid_h2g_descriptors() {
        for (len, expected) in [
            (H2G_BUFFER_SIZE as u32, "Payload data too large"),
            (0, "not writable"),
        ] {
            let case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let mut desc = case.h2g_desc(0);

            desc.flags &= !DescFlags::WRITE.bits();
            desc.len = len;
            case.set_h2g_desc(0, desc);

            let error = session
                .write_message(&mut mgr, Message::Request(1, h2g_call(0)))
                .err()
                .unwrap();

            assert!(error.to_string().contains(expected), "{error:#}");
            assert!(error.is_poison_error());
            assert!(matches!(error, HyperlightError::TransportError(_)));
        }
    }

    #[test]
    fn partial_h2g_write_is_fatal() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let mut desc = case.h2g_desc(1);

        desc.addr = hyperlight_common::layout::scratch_base_gva(SCRATCH_SIZE) + SCRATCH_SIZE as u64;
        case.set_h2g_desc(1, desc);

        let error = session
            .write_message(
                &mut mgr,
                Message::Request(1, h2g_call(H2G_BUFFER_SIZE + 1024)),
            )
            .err()
            .unwrap();

        assert!(error.to_string().contains("Memory write"), "{error:#}");
        assert!(error.is_poison_error());
        assert!(matches!(error, HyperlightError::TransportError(_)));
        assert_eq!(mgr.h2g_consumer.as_ref().unwrap().used_cursor().head(), 1);
    }

    #[test]
    fn insufficient_h2g_capacity_rolls_back() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let cursor = mgr.h2g_consumer.as_ref().unwrap().avail_cursor();

        let error = session
            .write_message(&mut mgr, Message::Request(1, h2g_call(H2G_BUFFER_SIZE * 4)))
            .err()
            .unwrap();

        assert!(error.to_string().contains("H2G capacity"), "{error:#}");
        assert!(!error.is_poison_error());
        assert_eq!(mgr.h2g_consumer.as_ref().unwrap().avail_cursor(), cursor);
        assert!(
            session
                .write_message(&mut mgr, Message::Request(1, h2g_call(0)))
                .unwrap()
                .is_none()
        );
    }

    /// Admission fails before the transfer commits, so dropping the call closes its reader.
    #[cfg(feature = "streams")]
    #[test]
    fn insufficient_h2g_capacity_closes_readers() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let cursor = mgr.h2g_consumer.as_ref().unwrap().avail_cursor();
        let params = byte_chunks_from_vec(vec![0xa5u8; H2G_BUFFER_SIZE * 4]).into_value();
        let (call, mut writer) = h2g_stream_call(params, b"hello");

        let error = session
            .write_message(&mut mgr, Message::Request(1, call))
            .err()
            .unwrap();

        assert!(error.to_string().contains("H2G capacity"), "{error:#}");
        assert!(!error.is_poison_error());
        assert_eq!(mgr.h2g_consumer.as_ref().unwrap().avail_cursor(), cursor);
        assert!(!session.mux.has_live_streams());

        let mut cx = Context::from_waker(Waker::noop());
        let written = pin!(writer.write(b"!")).poll(&mut cx);

        assert_eq!(written, Poll::Ready(Err(stream::StreamError::ReaderClosed)));
        assert!(
            session
                .write_message(&mut mgr, Message::Request(1, h2g_call(0)))
                .unwrap()
                .is_none()
        );
    }

    /// A request carrying external bytes can use every posted buffer.
    #[test]
    fn writes_dense_h2g_request_into_every_posted_buffer() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let external_len = H2G_BUFFER_SIZE * 3;
        let buffers: Vec<_> = (0..4).map(|index| case.h2g_desc(index).addr).collect();

        let cid = 42;
        assert!(
            session
                .write_message(&mut mgr, Message::Request(cid, h2g_call(external_len)))
                .unwrap()
                .is_none()
        );

        let used = mgr.h2g_consumer.as_ref().unwrap().avail_cursor().head();
        assert_eq!(used, 4);

        let wire: Vec<u8> = (0..used)
            .flat_map(|index| case.h2g_buffer(index, buffers[index as usize]))
            .collect();

        let header = MsgHeader::from_bytes(&wire[..MsgHeader::SIZE]).unwrap();
        assert_eq!(header.kind, MsgKind::Request);
        assert_eq!(header.cid, cid);
        assert_eq!(header.payload_len as usize, wire.len() - MsgHeader::SIZE);

        let external = &wire[MsgHeader::SIZE + header.control_len as usize..];
        assert_eq!(external, vec![0xa5; external_len]);
    }

    #[test]
    fn writes_borrowed_call_into_all_posted_buffers() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let data = vec![0x5a; H2G_BUFFER_SIZE * 3];
        let buffers: Vec<_> = (0..4).map(|index| case.h2g_desc(index).addr).collect();
        let call = OutgoingCall::new(
            "call",
            data.as_slice().into_parameters(),
            FunctionCallType::Guest,
            &[],
        );

        assert!(session.write_call(&mut mgr, call, 42).unwrap());
        assert_eq!(mgr.h2g_consumer.as_ref().unwrap().avail_cursor().head(), 4);

        let wire: Vec<u8> = (0..4)
            .flat_map(|index| case.h2g_buffer(index, buffers[index as usize]))
            .collect();
        let header = MsgHeader::from_bytes(&wire[..MsgHeader::SIZE]).unwrap();
        assert_eq!((header.kind, header.cid), (MsgKind::Request, 42));
        assert_eq!(&wire[MsgHeader::SIZE + header.control_len as usize..], data);
    }

    #[cfg(feature = "streams")]
    #[test]
    fn borrowed_call_admission_closes_reader() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let cursor = mgr.h2g_consumer.as_ref().unwrap().avail_cursor();
        let data = vec![0x5a; H2G_BUFFER_SIZE * 4];
        let (reader, mut writer) = stream::new::<u8>();
        let call = OutgoingCall::new(
            "call",
            (data.as_slice(), reader).into_parameters(),
            FunctionCallType::Guest,
            &[],
        );

        let error = session.write_call(&mut mgr, call, 42).unwrap_err();
        assert!(error.to_string().contains("H2G capacity"), "{error:#}");
        assert!(!error.is_poison_error());
        assert_eq!(mgr.h2g_consumer.as_ref().unwrap().avail_cursor(), cursor);
        assert!(!session.mux.has_live_streams());

        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(
            pin!(writer.write(b"!")).poll(&mut cx),
            Poll::Ready(Err(stream::StreamError::ReaderClosed))
        );
    }

    /// Stream messages follow the Request in the buffers it leaves posted.
    #[cfg(feature = "streams")]
    #[test]
    fn flushes_h2g_stream_message_after_request() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let buffers: Vec<_> = (0..4).map(|index| case.h2g_desc(index).addr).collect();
        let params = byte_chunks_from_vec(vec![0xa5u8; H2G_BUFFER_SIZE * 2]).into_value();
        let (call, _writer) = h2g_stream_call(params, b"hello");

        let cid = 42;
        assert!(
            session
                .write_message(&mut mgr, Message::Request(cid, call))
                .unwrap()
                .is_none()
        );
        session.write_records(&mut mgr).unwrap();
        assert_eq!(mgr.h2g_consumer.as_ref().unwrap().avail_cursor().head(), 4);

        let wire = case.h2g_buffer(0, buffers[0]);
        let header = MsgHeader::from_bytes(&wire[..MsgHeader::SIZE]).unwrap();
        assert_eq!(header.kind, MsgKind::Request);
        assert_eq!(header.cid, cid);

        let wire = case.h2g_buffer(3, buffers[3]);
        let header = MsgHeader::from_bytes(&wire[..MsgHeader::SIZE]).unwrap();
        assert_eq!(header.kind, MsgKind::Stream);
        assert_eq!(header.cid, 0);

        let data = &wire[MsgHeader::SIZE + header.control_len as usize..];
        assert_eq!(data, b"hello");
    }

    /// A Stream message fills every posted buffer, and the records left over stay pending.
    #[cfg(feature = "streams")]
    #[test]
    fn flushes_h2g_stream_message_across_buffers() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let buffers: Vec<_> = (0..4).map(|index| case.h2g_desc(index).addr).collect();
        let data = vec![0x5a; H2G_BUFFER_SIZE * 3];
        let (call, _writer) = h2g_stream_call(Values::new(), &data);

        assert!(
            session
                .write_message(&mut mgr, Message::Request(1, call))
                .unwrap()
                .is_none()
        );
        session.write_records(&mut mgr).unwrap();
        assert_eq!(mgr.h2g_consumer.as_ref().unwrap().avail_cursor().head(), 4);

        let wire: Vec<u8> = (1..4)
            .flat_map(|index| case.h2g_buffer(index, buffers[index as usize]))
            .collect();

        let header = MsgHeader::from_bytes(&wire[..MsgHeader::SIZE]).unwrap();
        assert_eq!(header.kind, MsgKind::Stream);
        assert_eq!(header.payload_len as usize, wire.len() - MsgHeader::SIZE);

        let sent = &wire[MsgHeader::SIZE + header.control_len as usize..];
        assert_eq!(sent, &data[..sent.len()]);
        assert!(PendingMessage::next_stream(&mut session.mux, H2G_BUFFER_SIZE).is_some());
    }

    /// Records that find no posted buffer stall a flush.
    #[cfg(feature = "streams")]
    #[test]
    fn records_without_posted_buffers_stall_the_flush() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let data = vec![0x5a; H2G_BUFFER_SIZE * 3];
        let (call, _writer) = h2g_stream_call(Values::new(), &data);

        assert!(
            session
                .write_message(&mut mgr, Message::Request(1, call))
                .unwrap()
                .is_none()
        );

        assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
        assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Stalled);
    }

    /// The Request is already published, so a failed stream write poisons and fails the Mux.
    #[cfg(feature = "streams")]
    #[test]
    fn failed_h2g_stream_flush_is_fatal() {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        let mut session = Session::default();
        let mut desc = case.h2g_desc(1);

        desc.flags &= !DescFlags::WRITE.bits();
        desc.len = 0;
        case.set_h2g_desc(1, desc);

        let (call, _writer) = h2g_stream_call(Values::new(), b"hello");
        assert!(
            session
                .write_message(&mut mgr, Message::Request(1, call))
                .unwrap()
                .is_none()
        );
        let error = session.write_records(&mut mgr).unwrap_err();

        assert!(error.to_string().contains("not writable"), "{error:#}");
        assert!(error.is_poison_error());
        assert!(matches!(error, HyperlightError::TransportError(_)));
        assert!(PendingMessage::next_stream(&mut session.mux, H2G_BUFFER_SIZE).is_none());
    }

    #[cfg(feature = "async-calls")]
    mod outbox {
        use hyperlight_common::flatbuffer_wrappers::function_types::{Bytes, Value};
        use hyperlight_common::virtq::Segments;

        use super::*;

        fn value_result(value: u32) -> FunctionCallResult {
            FunctionCallResult::new(Ok(value.into_value()))
        }

        /// A result holding `len` external bytes.
        fn bytes_result(len: usize) -> FunctionCallResult {
            FunctionCallResult::new(Ok(byte_chunks_from_vec(vec![0xa5u8; len]).into_value()))
        }

        /// A result returning a reader whose stream holds `data`, with its open writer.
        #[cfg(feature = "streams")]
        fn stream_result(data: &[u8]) -> (FunctionCallResult, StreamWriter<u8>) {
            let (reader, mut writer) = stream::new::<u8>();
            let mut cx = Context::from_waker(Waker::noop());

            let written = pin!(writer.write(data)).poll(&mut cx);
            assert!(matches!(written, Poll::Ready(Ok(len)) if len == data.len()));

            let mut values = Values::new();
            values.push(Value::StreamReader(reader));

            (FunctionCallResult::new(Ok(values)), writer)
        }

        fn queue(session: &mut Session, result: FunctionCallResult, cid: u32) {
            session.outbox.push_back(Message::Response(cid, result));
        }

        fn queued_cids(session: &Session) -> Vec<u32> {
            let cid = |message: &Message| match message {
                Message::Response(cid, _) => *cid,
                _ => panic!("expected only results in the outbox"),
            };

            session.outbox.iter().map(cid).collect()
        }

        /// Decode the Response in the used H2G entries `buffers`, given as index and address.
        fn response(case: &TestCase, buffers: &[(u16, u64)]) -> (u32, FunctionCallResult) {
            let wire: Vec<u8> = buffers
                .iter()
                .flat_map(|&(index, addr)| case.h2g_buffer(index, addr))
                .collect();

            let header = MsgHeader::from_bytes(&wire[..MsgHeader::SIZE]).unwrap();
            assert_eq!(header.kind, MsgKind::Response);
            assert_eq!(header.payload_len as usize, wire.len() - MsgHeader::SIZE);

            let external = MsgHeader::SIZE + header.control_len as usize;
            let mut values = Segments::single(Bytes::copy_from_slice(&wire[external..]));
            let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
            let control = &wire[MsgHeader::SIZE..external];

            let result = FunctionCallResult::decode(control, &mut values, &mut guest).unwrap();
            (header.cid, result)
        }

        /// The data of the Stream message in one used H2G entry.
        #[cfg(feature = "streams")]
        fn stream_data(case: &TestCase, index: u16, addr: u64) -> Vec<u8> {
            let wire = case.h2g_buffer(index, addr);
            let header = MsgHeader::from_bytes(&wire[..MsgHeader::SIZE]).unwrap();
            assert_eq!(header.kind, MsgKind::Stream);

            wire[MsgHeader::SIZE + header.control_len as usize..].to_vec()
        }

        fn value(result: FunctionCallResult) -> u32 {
            u32::from_value(result.into_inner().unwrap()).unwrap()
        }

        fn error_message(result: FunctionCallResult) -> String {
            let error = result.into_inner().unwrap_err();
            assert_eq!(error.code, ErrorCode::HostFunctionError);
            error.message
        }

        #[test]
        fn flush_writes_results_in_order() {
            let case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let buffers: Vec<_> = (0..2).map(|index| case.h2g_desc(index).addr).collect();

            queue(&mut session, value_result(10), 1);
            queue(&mut session, value_result(20), 2);

            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert!(session.outbox.is_empty());

            let (cid, result) = response(&case, &[(0, buffers[0])]);
            assert_eq!((cid, value(result)), (1, 10));

            let (cid, result) = response(&case, &[(1, buffers[1])]);
            assert_eq!((cid, value(result)), (2, 20));
        }

        /// A guest can answer a call before the flush, which releases its reply sender.
        #[test]
        fn flush_skips_a_call_without_a_caller() {
            let case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let call = Message::AsyncRequest(1, h2g_call(0));

            session.outbox.push_back(call);

            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Empty);
            assert!(session.outbox.is_empty());
            assert_eq!(mgr.h2g_consumer.as_ref().unwrap().used_cursor().head(), 0);
        }

        /// A result that does not fit waits until the guest reposts buffers. Later results wait
        /// behind it, even when they fit.
        #[test]
        fn results_wait_for_reposted_buffers() {
            let mut case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let buffers: Vec<_> = (0..4).map(|index| case.h2g_desc(index).addr).collect();

            queue(&mut session, bytes_result(H2G_BUFFER_SIZE * 2), 1);
            queue(&mut session, bytes_result(H2G_BUFFER_SIZE), 2);
            queue(&mut session, value_result(30), 3);

            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert_eq!(queued_cids(&session), [2, 3]);

            // One buffer is posted and the oldest result needs two.
            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Stalled);
            assert_eq!(queued_cids(&session), [2, 3]);

            case.repost_h2g(buffers[0]);
            case.repost_h2g(buffers[1]);

            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert!(session.outbox.is_empty());

            let (cid, result) = response(&case, &[(3, buffers[3]), (4, buffers[0])]);
            let bytes = Vec::<Bytes>::from_value(result.into_inner().unwrap())
                .unwrap()
                .concat();
            assert_eq!((cid, bytes), (2, vec![0xa5; H2G_BUFFER_SIZE]));

            let (cid, result) = response(&case, &[(5, buffers[1])]);
            assert_eq!((cid, value(result)), (3, 30));
        }

        #[test]
        fn oversized_result_becomes_an_error() {
            let case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let buffer = case.h2g_desc(0).addr;

            queue(&mut session, bytes_result(H2G_BUFFER_SIZE * 4), 1);

            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert!(session.outbox.is_empty());

            let (cid, result) = response(&case, &[(0, buffer)]);
            let message = error_message(result);
            assert_eq!(cid, 1);
            assert!(message.contains("H2G capacity cannot provide"), "{message}");
        }

        /// The error that replaces an oversized result waits for buffers like any result.
        #[test]
        fn oversized_result_waits_as_an_error() {
            let case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();

            queue(&mut session, bytes_result(H2G_BUFFER_SIZE * 3), 1);
            queue(&mut session, bytes_result(H2G_BUFFER_SIZE * 4), 2);

            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);

            let Some(Message::Response(2, result)) = session.outbox.pop_front() else {
                panic!("expected the result of call 2 to wait");
            };
            let message = error_message(result);
            assert!(session.outbox.is_empty());
            assert!(message.contains("H2G capacity cannot provide"), "{message}");
        }

        #[test]
        fn unencodable_result_becomes_an_error() {
            let case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let buffer = case.h2g_desc(0).addr;
            let values = (0..33).map(Value::UInt).collect();

            queue(&mut session, FunctionCallResult::new(Ok(values)), 1);

            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);

            let (cid, result) = response(&case, &[(0, buffer)]);
            let message = error_message(result);
            assert_eq!(cid, 1);
            assert!(message.contains("at most 32 values"), "{message}");
        }

        /// A result whose readers cannot transfer becomes an error, and dropping it closes them.
        #[cfg(feature = "streams")]
        #[test]
        fn untransferable_result_becomes_an_error() {
            let case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let buffer = case.h2g_desc(0).addr;

            // One message transfers at most `MAX_TRANSFERS` readers.
            let (readers, mut writers): (Vec<_>, Vec<_>) = (0..=stream::MAX_TRANSFERS)
                .map(|_| stream::new::<u8>())
                .unzip();
            let values = readers.into_iter().map(Value::StreamReader).collect();

            queue(&mut session, FunctionCallResult::new(Ok(values)), 1);

            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert!(session.outbox.is_empty());

            let (cid, result) = response(&case, &[(0, buffer)]);
            let message = error_message(result);
            assert_eq!(cid, 1);
            assert!(message.contains("too many streams"), "{message}");

            let mut cx = Context::from_waker(Waker::noop());
            let written = pin!(writers[0].write(b"x")).poll(&mut cx);
            assert_eq!(written, Poll::Ready(Err(stream::StreamError::ReaderClosed)));
        }

        /// Records for the readers a result transfers follow it in the same flush.
        #[cfg(feature = "streams")]
        #[test]
        fn flush_writes_a_result_before_its_stream_records() {
            let case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let buffers: Vec<_> = (0..2).map(|index| case.h2g_desc(index).addr).collect();
            let (result, _writer) = stream_result(b"hello");

            queue(&mut session, result, 1);
            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);

            let wire = case.h2g_buffer(0, buffers[0]);
            let header = MsgHeader::from_bytes(&wire[..MsgHeader::SIZE]).unwrap();
            assert_eq!((header.kind, header.cid), (MsgKind::Response, 1));
            assert_eq!(stream_data(&case, 1, buffers[1]), b"hello");
        }

        /// A waiting result keeps its readers open, so its stream sends what they hold when
        /// the result is written.
        #[cfg(feature = "streams")]
        #[test]
        fn waiting_result_keeps_its_readers_open() {
            let mut case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let buffers: Vec<_> = (0..4).map(|index| case.h2g_desc(index).addr).collect();
            let (result, mut writer) = stream_result(b"hello");

            queue(&mut session, bytes_result(H2G_BUFFER_SIZE * 3), 1);
            queue(&mut session, result, 2);

            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert_eq!(queued_cids(&session), [2]);
            assert!(!session.mux.has_outgoing_records());

            let mut cx = Context::from_waker(Waker::noop());
            let written = pin!(writer.write(b"!")).poll(&mut cx);
            assert_eq!(written, Poll::Ready(Ok(1)));

            case.repost_h2g(buffers[0]);
            case.repost_h2g(buffers[1]);
            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);

            let wire = case.h2g_buffer(4, buffers[0]);
            let header = MsgHeader::from_bytes(&wire[..MsgHeader::SIZE]).unwrap();
            assert_eq!((header.kind, header.cid), (MsgKind::Response, 2));
            assert_eq!(stream_data(&case, 5, buffers[1]), b"hello!");
        }

        /// Records left without a buffer go first in the next flush. The message left behind them
        /// goes first in the one after, though more records wait.
        #[cfg(feature = "streams")]
        #[test]
        fn waiting_records_and_messages_take_turns() {
            let mut case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let buffers: Vec<_> = (0..4).map(|index| case.h2g_desc(index).addr).collect();
            let (result, _writer) = stream_result(&[0x5a; H2G_BUFFER_SIZE * 3]);

            // The results take all four buffers.
            queue(&mut session, result, 1);
            queue(&mut session, bytes_result(H2G_BUFFER_SIZE * 2), 2);
            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert!(session.outbox.is_empty());

            // The records take both buffers, which leaves none for the next result.
            queue(&mut session, bytes_result(H2G_BUFFER_SIZE), 3);
            case.repost_h2g(buffers[0]);
            case.repost_h2g(buffers[1]);
            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert_eq!(queued_cids(&session), [3]);
            assert!(session.mux.has_outgoing_records());

            // The waiting result needs both buffers.
            case.repost_h2g(buffers[2]);
            case.repost_h2g(buffers[3]);
            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert!(session.outbox.is_empty());
        }

        /// A replay can flush without posted buffers. That does not give records the next turn.
        #[cfg(feature = "streams")]
        #[test]
        fn a_flush_that_writes_nothing_keeps_the_order() {
            let mut case = TestCase::new();
            let mut mgr = manager(&case);
            let mut session = Session::default();
            let buffers: Vec<_> = (0..2).map(|index| case.h2g_desc(index).addr).collect();
            let (result, _writer) = stream_result(&[0x5a; H2G_BUFFER_SIZE * 3]);

            // The result and most of its data take all four buffers.
            queue(&mut session, result, 1);
            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);

            queue(&mut session, bytes_result(H2G_BUFFER_SIZE), 2);
            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Stalled);

            // The waiting result needs both buffers.
            case.repost_h2g(buffers[0]);
            case.repost_h2g(buffers[1]);
            assert_eq!(session.flush(&mut mgr).unwrap(), FlushOutcome::Written);
            assert!(session.outbox.is_empty());
            assert!(session.mux.has_outgoing_records());
        }
    }
}
