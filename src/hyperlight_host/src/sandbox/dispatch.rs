// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! FIFO dispatch of guest-to-host messages.

#[cfg(feature = "async-calls")]
use std::collections::VecDeque;
use std::fmt::Display;
use std::sync::Mutex;

use anyhow::{Context, anyhow};
use hyperlight_common::flatbuffer_wrappers::function_call::{FunctionCall, FunctionCallType};
use hyperlight_common::flatbuffer_wrappers::function_types::{FunctionCallResult, Values};
use hyperlight_common::flatbuffer_wrappers::guest_error::{ErrorCode, GuestError};
use hyperlight_common::flatbuffer_wrappers::guest_log_data::GuestLogData;
use hyperlight_common::stream::Mux;
#[cfg(feature = "async-calls")]
use hyperlight_common::transport::Message;
use hyperlight_common::transport::{MsgKind, PendingMessage, StatusFlags};

#[cfg(feature = "async-calls")]
use super::guest_calls::GuestCalls;
#[cfg(feature = "async-calls")]
use super::host_calls::HostCalls;
use super::host_funcs::FunctionRegistry;
use super::outb::emit_guest_log;
use crate::HyperlightError;
use crate::mem::mgr::HostMem;
use crate::mem::virtq::{G2hConsumer, G2hReply, RecvMessage, try_write_response};
use crate::metrics::{METRIC_GUEST_ERROR, METRIC_GUEST_ERROR_LABEL_CODE};

/// Async calls of one session in both directions. The host numbers guest calls and the guest
/// numbers host calls, so each direction has its own correlation IDs.
#[cfg(feature = "async-calls")]
#[derive(Default)]
pub(crate) struct Calls {
    /// Calls from the host to guest functions.
    pub(crate) guest: GuestCalls,
    /// Calls from guest tasks to host functions.
    pub(crate) host: HostCalls,
    /// Async guest calls and results of finished host calls, oldest first. They wait here for
    /// posted H2G buffers with their readers open.
    pub(crate) outbox: VecDeque<Message>,
    /// Whether stream records go ahead of the outbox in the next flush.
    pub(crate) records_first: bool,
}

#[cfg(feature = "async-calls")]
impl Calls {
    /// Whether no guest call, host call or unsent message remains.
    pub(crate) fn is_empty(&self) -> bool {
        self.guest.is_empty() && self.host.is_empty() && self.outbox.is_empty()
    }

    /// Whether host call `cid` runs or its result waits in the outbox.
    pub(crate) fn has_host_call(&self, cid: u32) -> bool {
        self.host.contains(cid)
            || self
                .outbox
                .iter()
                .any(|m| matches!(m, Message::Response(id, _) if *id == cid))
    }

    /// Host calls that run or whose results wait in the outbox.
    pub(crate) fn host_call_count(&self) -> usize {
        self.host.len()
            + self
                .outbox
                .iter()
                .filter(|m| matches!(m, Message::Response(..)))
                .count()
    }

    /// End every call in both directions.
    pub(crate) fn clear(&mut self) {
        self.guest.clear();
        self.host.clear();
        self.outbox.clear();
        self.records_first = false;
    }
}

/// Synchronous calls need no state across turns.
#[cfg(not(feature = "async-calls"))]
pub(crate) type Calls = ();

/// Errors while receiving a G2H message or sending its reply.
#[derive(Debug, thiserror::Error)]
pub enum DispatchError {
    /// The host has no G2H consumer to poll.
    #[error("G2H consumer is not attached")]
    Detached,
    /// A queue operation failed or a message violated the protocol.
    #[error("{0:#}")]
    Transport(#[from] anyhow::Error),
    /// The host could not validate or decode a synchronous host call.
    #[error("Failed to read host function call: {0}")]
    ReadHostFunctionCall(String),
    /// The host could not encode or publish a reply on the request's buffer chain.
    #[error("Failed to write host function response: {0}")]
    WriteHostFunctionResponse(String),
    /// The registry was busy or poisoned. Includes the file, line and lock error.
    #[error("Failed to acquire lock at {0}:{1} - {2}")]
    LockFailed(&'static str, u32, String),
    /// The posted function's name and error. Posts have no reply channel.
    #[error("Posted host function {0} failed: {1}")]
    PostFailed(String, String),
}

impl DispatchError {
    /// Request validation and decoding both count as read failures.
    fn read(err: impl Display) -> Self {
        Self::ReadHostFunctionCall(err.to_string())
    }

    /// Encoding and publishing a reply can fail with different error types.
    fn write(err: impl Display) -> Self {
        Self::WriteHostFunctionResponse(err.to_string())
    }
}

/// Whether the guest can receive a reply to a synchronous host call.
pub(crate) enum ReplyPolicy {
    /// Reply to at most one request before resuming the guest.
    Allow,
    /// Reject requests at halt. Posts and responses can still be processed.
    Forbid,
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

    /// A missing result is an error only after the final drain.
    pub(crate) fn into_result(self) -> Option<FunctionCallResult> {
        self.result
    }
}

/// Process messages in order until we reply to a request or the queue is empty.
/// Match responses to async calls by ID before checking this turn's synchronous call.
/// Async host calls start here, and the sandbox drive polls them.
pub(crate) fn dispatch_guest_messages(
    mem: &mut HostMem,
    host_fns: &Mutex<FunctionRegistry>,
    reply_policy: ReplyPolicy,
    sync_reply: Option<&mut SyncReply>,
    _calls: &mut Calls,
) -> Result<(), DispatchError> {
    let max_recv_len = mem.layout.get_g2h_queue_dims().pool_len();
    #[cfg(feature = "async-calls")]
    let max_host_calls = mem.layout.get_g2h_queue_size();
    let consumer = mem.g2h_consumer.as_mut().ok_or(DispatchError::Detached)?;

    let mux = &mut mem.mux;
    let scratch = &mut mem.encode_buffer;
    let mut maybe_sync_reply = sync_reply;

    loop {
        let maybe_next = consumer.poll(max_recv_len).context("G2H poll failed")?;
        let Some((recv, reply)) = maybe_next else {
            break;
        };

        let mut message = RecvMessage::new(recv).context("Failed to read G2H message header")?;

        match message.kind() {
            MsgKind::Stream => {
                let control = recv_stream(&mut message, &reply)?;
                let mut chain = message.into_chain();

                mux.recv_records(&control, &mut chain)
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
                mem.guest_status = status;
            }
            MsgKind::Post => {
                let call = recv_post(consumer, mux, message, reply)?;
                let name = call.function_name;

                let fns = host_fns
                    .try_lock()
                    .map_err(|err| DispatchError::LockFailed(file!(), line!(), err.to_string()))?;

                let result = fns.call_host_function(&name, call.parameters);
                drop(fns);

                result.map_err(|err| DispatchError::PostFailed(name, err.to_string()))?;
            }
            MsgKind::Request if matches!(reply_policy, ReplyPolicy::Forbid) => {
                // Wait resumes the guest to collect its reply. Halt ends the turn.
                return Err(anyhow!("Unexpected G2H Request message").into());
            }
            MsgKind::Request => {
                recv_request(consumer, mux, message, reply, scratch, host_fns)?;
                break;
            }
            #[cfg(feature = "async-calls")]
            MsgKind::AsyncRequest => {
                let cid = message.cid();
                check_host_call(cid, _calls, max_host_calls)?;
                let call = recv_async_request(consumer, mux, message, reply)?;

                let fns = host_fns
                    .try_lock()
                    .map_err(|err| DispatchError::LockFailed(file!(), line!(), err.to_string()))?;

                let future = fns.start_host_function(&call.function_name, call.parameters);
                drop(fns);

                _calls.host.insert(cid, future);
            }
            #[cfg(not(feature = "async-calls"))]
            MsgKind::AsyncRequest => {
                return Err(anyhow!("Unexpected G2H AsyncRequest message").into());
            }
            MsgKind::Response => {
                let cid = message.cid();

                #[cfg(feature = "async-calls")]
                if let Some((sender, _timer)) = _calls.guest.remove(cid) {
                    // A dropped caller still needs its transfers decoded and its chain released.
                    let result = recv_result(consumer, mux, message, reply)?;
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
                    return Err(anyhow!("G2H guest function result correlation ID mismatch").into());
                }

                sync_reply.result = Some(recv_result(consumer, mux, message, reply)?);
            }
        }
    }

    Ok(())
}

/// Release the guest buffers before returning the log to the dispatcher.
fn recv_log(
    consumer: &mut G2hConsumer,
    mut message: RecvMessage,
    reply: G2hReply,
) -> Result<GuestLogData, DispatchError> {
    check_one_way(&message, &reply)?;
    let log = message.decode_log().context("Invalid G2H log")?;

    consumer
        .complete(message.into_chain(), reply)
        .context("Failed to complete G2H message")?;

    Ok(log)
}

/// Copy the control data and leave DATA payloads on the chain for the mux.
fn recv_stream(message: &mut RecvMessage, reply: &G2hReply) -> Result<Vec<u8>, DispatchError> {
    check_one_way(message, reply)?;
    Ok(message.read_control()?)
}

/// Return the activity flags only after the chain completes.
fn recv_status(
    consumer: &mut G2hConsumer,
    mut message: RecvMessage,
    reply: G2hReply,
) -> Result<StatusFlags, DispatchError> {
    check_one_way(&message, &reply)?;
    let status = message.decode_status()?;

    consumer
        .complete(message.into_chain(), reply)
        .context("Failed to complete G2H message")?;

    Ok(status)
}

/// Acknowledge the copied arguments before the dispatcher runs the post.
fn recv_post(
    consumer: &mut G2hConsumer,
    mux: &mut Mux,
    mut message: RecvMessage,
    reply: G2hReply,
) -> Result<FunctionCall, DispatchError> {
    check_one_way(&message, &reply)?;

    let call = message.decode_call(mux).context("Invalid G2H post")?;
    if call.function_call_type() != FunctionCallType::Host {
        return Err(anyhow!("G2H post does not target a host function").into());
    }

    if !call.return_types.is_empty() {
        return Err(anyhow!("G2H post declares return types").into());
    }

    consumer
        .complete(message.into_chain(), reply)
        .context("Failed to complete G2H post")?;

    Ok(call)
}

/// Acknowledge the copied arguments before the dispatcher starts the call. Its result goes to H2G
/// in a later turn.
#[cfg(feature = "async-calls")]
fn recv_async_request(
    consumer: &mut G2hConsumer,
    mux: &mut Mux,
    mut message: RecvMessage,
    reply: G2hReply,
) -> Result<FunctionCall, DispatchError> {
    if !matches!(reply, G2hReply::Ack(_)) {
        return Err(anyhow!("G2H async request has writable buffers").into());
    }

    let call = message
        .decode_call(mux)
        .context("Invalid G2H async request")?;

    if call.function_call_type() != FunctionCallType::Host {
        return Err(anyhow!("G2H async request does not target a host function").into());
    }

    consumer
        .complete(message.into_chain(), reply)
        .context("Failed to complete G2H async request")?;

    Ok(call)
}

/// Validate the request, call the host and reply on the same chain.
/// Stream transfers commit only when the guest can see the reply.
fn recv_request(
    consumer: &mut G2hConsumer,
    mux: &mut Mux,
    mut message: RecvMessage,
    reply: G2hReply,
    encode_buffer: &mut Vec<u8>,
    host_fns: &Mutex<FunctionRegistry>,
) -> Result<(), DispatchError> {
    let cid = message.cid();

    if cid == 0 {
        return Err(DispatchError::read("G2H request has correlation ID zero"));
    }

    let Ok(mut resp) = reply.into_writable() else {
        return Err(DispatchError::write(
            "G2H request has no writable response buffers",
        ));
    };

    let call = message.decode_call(mux).map_err(DispatchError::read)?;

    if call.function_call_type() != FunctionCallType::Host {
        return Err(DispatchError::read(
            "G2H request does not target a host function",
        ));
    }

    let fns = host_fns
        .try_lock()
        .map_err(|err| DispatchError::LockFailed(file!(), line!(), err.to_string()))?;

    let result = fns
        .call_host_function(&call.function_name, call.parameters)
        .map_err(|err| GuestError::new(ErrorCode::HostFunctionError, err.to_string()));

    drop(fns);

    let result = FunctionCallResult::new(result);
    let resp_capacity = resp.capacity();

    // A reader that cannot transfer fails the call. Dropping the result closes it.
    let mut pending = match PendingMessage::new_result(result, cid, mux) {
        Ok(pending) => pending,
        Err(err) => {
            let inner = GuestError::new(ErrorCode::HostFunctionError, err.to_string());
            let error = FunctionCallResult::new(Err(inner));

            PendingMessage::new_result(error, cid, mux).map_err(DispatchError::write)?
        }
    };

    // Capacity is checked before writing, so an oversized result leaves the chain untouched.
    let published = {
        let encoded = pending
            .encode(encode_buffer)
            .map_err(DispatchError::write)?;

        try_write_response(&mut resp, &encoded).map_err(DispatchError::write)?
    };

    if !published {
        drop(pending);

        let fallback = FunctionCallResult::new(Err(GuestError::new(
            ErrorCode::HostFunctionError,
            "Host response exceeds virtqueue capacity".into(),
        )));

        pending = PendingMessage::new_result(fallback, cid, mux).map_err(DispatchError::write)?;

        let encoded = pending
            .encode(encode_buffer)
            .map_err(DispatchError::write)?;

        if !try_write_response(&mut resp, &encoded).map_err(DispatchError::write)? {
            return Err(DispatchError::write(format_args!(
                "Writable response capacity {resp_capacity} cannot hold a transport error"
            )));
        }
    }

    pending
        .settle(consumer.complete(message.into_chain(), resp))
        .map_err(DispatchError::write)
}

/// Complete the response chain even if decoding fails.
fn recv_result(
    consumer: &mut G2hConsumer,
    mux: &mut Mux,
    mut message: RecvMessage,
    reply: G2hReply,
) -> Result<FunctionCallResult, DispatchError> {
    if !matches!(reply, G2hReply::Ack(_)) {
        return Err(anyhow!("G2H result entry has writable buffers").into());
    }

    let decoded = message.decode_result(mux);

    consumer
        .complete(message.into_chain(), reply)
        .context("Failed to complete G2H guest function result")?;

    Ok(decoded.context("Failed to decode G2H guest function result")?)
}

/// Return the values of a guest call. Count a guest error, whether or not the caller sees it.
pub(crate) fn check_guest_result(result: FunctionCallResult) -> crate::Result<Values> {
    result.into_inner().map_err(|err| {
        let code = (err.code as u64).to_string();
        metrics::counter!(METRIC_GUEST_ERROR, METRIC_GUEST_ERROR_LABEL_CODE => code).increment(1);
        HyperlightError::GuestError(err.code, err.message)
    })
}

/// One-way messages have no correlation ID or reply storage.
fn check_one_way(message: &RecvMessage, reply: &G2hReply) -> Result<(), DispatchError> {
    let kind = message.kind();

    if message.cid() != 0 {
        return Err(anyhow!("G2H {kind:?} message has a correlation ID").into());
    }

    if !matches!(reply, G2hReply::Ack(_)) {
        return Err(anyhow!("G2H {kind:?} message has writable buffers").into());
    }

    Ok(())
}

/// Reject an async host call before decoding can transfer stream readers to the host.
///
/// The guest caps its outstanding calls at `max_calls` before sending. A guest that exceeds the
/// cap or reuses an outstanding ID fails the session, so a flood cannot grow host memory.
#[cfg(feature = "async-calls")]
fn check_host_call(cid: u32, calls: &Calls, max_calls: usize) -> Result<(), DispatchError> {
    if cid == 0 {
        return Err(anyhow!("G2H async request has correlation ID zero").into());
    }

    if calls.has_host_call(cid) {
        return Err(anyhow!("G2H async request reuses an outstanding correlation ID").into());
    }

    if calls.host_call_count() >= max_calls {
        return Err(anyhow!("G2H async request exceeds the outstanding call limit").into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use hyperlight_common::flatbuffer_wrappers::guest_log_level::LogLevel;
    use hyperlight_common::stream::{DEFAULT_WINDOW, Side};
    use hyperlight_common::transport::MsgHeader;
    use hyperlight_common::virtq::{BufferChainBuilder, MemOps, RingProducer};

    use super::*;
    use crate::func::{Registerable, ValueTuple};
    use crate::mem::mgr::tests::manager;
    use crate::mem::virtq::tests::TestCase;
    use crate::sandbox::initialized::{drain_after_halt, on_call_halt, on_wait};
    use crate::{HostFunctions, HyperlightError};

    /// Publish each message with the given writable capacity. Zero means ack only.
    fn queued(messages: &[(Vec<u8>, u32)]) -> HostMem {
        let case = TestCase::new();
        let mut mgr = manager(&case);
        mgr.g2h_consumer = Some(case.g2h_consumer());

        let mut producer = RingProducer::new(case.g2h_layout, case.mem.clone());
        let mut addr = case.g2h_pool_base;

        for (bytes, capacity) in messages {
            case.mem.write(addr, bytes).unwrap();
            let readable = BufferChainBuilder::new().readable(addr, bytes.len() as u32);
            addr += bytes.len() as u64;

            let chain = if *capacity == 0 {
                readable.build()
            } else {
                readable.writable(addr, *capacity).build()
            };

            producer.submit_available(&chain.unwrap()).unwrap();
            addr += u64::from(*capacity);
        }

        mgr
    }

    /// Pack a guest message into one readable buffer.
    fn encode(pending: PendingMessage<'_>) -> Vec<u8> {
        pending
            .encode(&mut Vec::new())
            .unwrap()
            .chunks()
            .flatten()
            .copied()
            .collect()
    }

    /// Pass the correlation ID to the callback so it can record call order.
    fn request(cid: u32) -> Vec<u8> {
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let call = FunctionCall::new(
            "record".into(),
            cid.into_value(),
            FunctionCallType::Host,
            &[],
        );
        encode(PendingMessage::new_call(call, cid, &mut guest).unwrap())
    }

    /// A successful guest function result.
    fn response(cid: u32) -> Vec<u8> {
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let result = FunctionCallResult::new(Ok(7i32.into_value()));
        encode(PendingMessage::new_result(result, cid, &mut guest).unwrap())
    }

    /// A complete activity report, including an explicit idle state.
    fn status(flags: StatusFlags) -> Vec<u8> {
        let header = MsgHeader::new(MsgKind::Status, 0, 1, 1);
        [header.as_bytes(), &[flags.bits()]].concat()
    }

    /// Check both the protocol violation and its effect on the sandbox.
    fn assert_transport_error<T>(result: crate::Result<T>, expected: &str) {
        let Err(error) = result else {
            panic!("expected {expected}");
        };

        assert!(matches!(error, HyperlightError::TransportError(_)));
        assert!(error.is_poison_error());
        assert!(error.to_string().contains(expected), "{error:#}");
    }

    /// A malformed one-way header or chain must fail before payload decoding.
    fn one_way_error(kind: MsgKind, cid: u32, capacity: u32) -> DispatchError {
        let header = MsgHeader::new(kind, cid, 0, 0);
        let mut mgr = queued(&[(header.as_bytes().to_vec(), capacity)]);

        dispatch_guest_messages(
            &mut mgr,
            &Mutex::default(),
            ReplyPolicy::Forbid,
            None,
            &mut Calls::default(),
        )
        .unwrap_err()
    }

    /// Serve a wait with no outstanding async calls.
    fn wait(
        mem: &mut HostMem,
        host_fns: &Mutex<FunctionRegistry>,
        sync_reply: Option<&mut SyncReply>,
    ) -> Result<(), DispatchError> {
        on_wait(mem, host_fns, sync_reply, &mut Calls::default())
    }

    /// Drain a halt with no outstanding calls.
    fn halt_without_call(mem: &mut HostMem) -> crate::Result<()> {
        drain_after_halt(mem, &Mutex::default(), None, &mut Calls::default())
    }

    /// The only outstanding call must finish at this halt.
    fn halt_with_call(
        mem: &mut HostMem,
        sync_reply: SyncReply,
    ) -> crate::Result<FunctionCallResult> {
        on_call_halt(mem, &Mutex::default(), sync_reply, &mut Calls::default())
    }

    #[test]
    fn halt_rejects_an_ack_only_request() {
        let error = one_way_error(MsgKind::Request, 0, 0);
        assert!(error.to_string().contains("Unexpected G2H Request"));
    }

    #[test]
    fn stream_rejects_a_correlation_id() {
        let error = one_way_error(MsgKind::Stream, 1, 0);
        assert!(error.to_string().contains("correlation ID"));
    }

    #[test]
    fn log_rejects_writable_buffers() {
        let error = one_way_error(MsgKind::Log, 0, MsgHeader::SIZE as u32);
        assert!(error.to_string().contains("writable buffers"));
    }

    #[test]
    fn status_rejects_a_correlation_id() {
        let error = one_way_error(MsgKind::Status, 1, 0);
        assert!(error.to_string().contains("correlation ID"));
    }

    #[test]
    fn status_rejects_writable_buffers() {
        let error = one_way_error(MsgKind::Status, 0, 1);
        assert!(error.to_string().contains("writable buffers"));
    }

    #[test]
    fn status_requires_a_flags_byte() {
        let header = MsgHeader::new(MsgKind::Status, 0, 0, 0);
        let mut mgr = queued(&[(header.as_bytes().to_vec(), 0)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "one control byte");
    }

    #[test]
    fn status_rejects_flags_outside_control_data() {
        let header = MsgHeader::new(MsgKind::Status, 0, 1, 0);
        let mut mgr = queued(&[([header.as_bytes(), &[1]].concat(), 0)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "one control byte");
    }

    #[test]
    fn status_rejects_trailing_bytes() {
        let header = MsgHeader::new(MsgKind::Status, 0, 2, 1);
        let mut mgr = queued(&[([header.as_bytes(), &[1, 0]].concat(), 0)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "no external values");
    }

    #[test]
    fn status_rejects_unknown_flags() {
        let header = MsgHeader::new(MsgKind::Status, 0, 1, 1);
        let mut mgr = queued(&[([header.as_bytes(), &[0x80]].concat(), 0)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "Unknown G2H status flags");
    }

    #[test]
    fn post_rejects_a_correlation_id() {
        let header = MsgHeader::new(MsgKind::Post, 1, 0, 0);
        let mut mgr = queued(&[(header.as_bytes().to_vec(), 0)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "correlation ID");
    }

    #[test]
    fn post_rejects_writable_buffers() {
        let header = MsgHeader::new(MsgKind::Post, 0, 0, 0);
        let mut mgr = queued(&[(header.as_bytes().to_vec(), 512)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "writable buffers");
    }

    #[test]
    fn post_rejects_a_guest_target() {
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let call = FunctionCall::new(
            "record".into(),
            ().into_value(),
            FunctionCallType::Guest,
            &[],
        );
        let post = encode(PendingMessage::new_post(call, &mut guest).unwrap());
        let mut mgr = queued(&[(post, 0)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "does not target a host function");
    }

    #[test]
    fn post_rejects_declared_return_types() {
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let call = FunctionCall::new(
            "record".into(),
            ().into_value(),
            FunctionCallType::Host,
            i32::TYPES,
        );
        let post = encode(PendingMessage::new_post(call, &mut guest).unwrap());
        let mut mgr = queued(&[(post, 0)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "declares return types");
    }

    #[test]
    fn empty_queue_leaves_a_call_pending() {
        let mut mgr = queued(&[]);
        let mut sync_reply = SyncReply::new(1);

        dispatch_guest_messages(
            &mut mgr,
            &Mutex::default(),
            ReplyPolicy::Forbid,
            Some(&mut sync_reply),
            &mut Calls::default(),
        )
        .unwrap();

        assert!(sync_reply.into_result().is_none());
    }

    #[test]
    fn status_leaves_a_call_pending() {
        let mut mgr = queued(&[(status(StatusFlags::ACTIVE), 0)]);
        let mut sync_reply = SyncReply::new(1);
        let funcs = Mutex::default();

        wait(&mut mgr, &funcs, Some(&mut sync_reply)).unwrap();

        assert!(sync_reply.into_result().is_none());
        assert_eq!(mgr.guest_status, StatusFlags::ACTIVE);
        assert_eq!(mgr.g2h_consumer.as_ref().unwrap().used_cursor().head(), 1);
    }

    #[test]
    fn dispatcher_matches_a_result_and_serves_a_host_request() {
        let mut mgr = queued(&[(response(1), 0), (request(2), 512)]);
        let mut sync_reply = SyncReply::new(1);
        let (sent, calls) = std::sync::mpsc::channel();
        let mut funcs = HostFunctions::empty();
        funcs
            .register_host_function("record", move |cid: u32| {
                sent.send(cid).unwrap();
                Ok(())
            })
            .unwrap();
        let funcs = Mutex::new(funcs.into_inner());

        wait(&mut mgr, &funcs, Some(&mut sync_reply)).unwrap();

        let values = sync_reply.into_result().unwrap().into_inner().unwrap();
        assert_eq!(i32::from_value(values).unwrap(), 7);
        assert_eq!(calls.try_recv().unwrap(), 2);
        assert_eq!(mgr.g2h_consumer.as_ref().unwrap().used_cursor().head(), 3);
    }

    #[test]
    fn empty_wait_succeeds() {
        wait(&mut queued(&[]), &Mutex::default(), None).unwrap();
    }

    #[test]
    fn wait_processes_logs_and_stops_after_one_request() {
        let log = GuestLogData::new(
            "before call".into(),
            "guest".into(),
            LogLevel::Debug,
            "record".into(),
            "guest.rs".into(),
            1,
        );
        let payload = Vec::try_from(log).unwrap();
        let len = payload.len() as u32;
        let header = MsgHeader::new(MsgKind::Log, 0, len, len);
        let log = [header.as_bytes(), &payload].concat();
        let mut mgr = queued(&[(log, 0), (request(1), 512), (request(2), 512)]);

        let (sent, calls) = std::sync::mpsc::channel();
        let mut funcs = HostFunctions::empty();
        funcs
            .register_host_function("record", move |cid: u32| {
                sent.send(cid).unwrap();
                Ok(())
            })
            .unwrap();
        let funcs = Mutex::new(funcs.into_inner());

        wait(&mut mgr, &funcs, None).unwrap();
        assert_eq!(calls.try_iter().collect::<Vec<_>>(), [1]);
        assert_eq!(mgr.g2h_consumer.as_ref().unwrap().used_cursor().head(), 3);

        wait(&mut mgr, &funcs, None).unwrap();
        assert_eq!(calls.try_iter().collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn wait_without_a_pending_call_rejects_a_response() {
        let mut mgr = queued(&[(response(1), 0)]);
        let error = wait(&mut mgr, &Mutex::default(), None).unwrap_err();

        assert!(matches!(error, DispatchError::Transport(_)));
        assert!(error.to_string().contains("Unexpected G2H Response"));
    }

    /// A wait for room to publish status can deliver the result before halt.
    #[test]
    fn call_halt_keeps_the_result_collected_at_wait() {
        let mut mgr = queued(&[(response(1), 0)]);
        let mut sync_reply = SyncReply::new(1);
        let funcs = Mutex::default();

        wait(&mut mgr, &funcs, Some(&mut sync_reply)).unwrap();
        assert!(sync_reply.result.is_some());

        let result = halt_with_call(&mut mgr, sync_reply)
            .unwrap()
            .into_inner()
            .unwrap();
        assert_eq!(i32::from_value(result).unwrap(), 7);
    }

    #[test]
    fn call_halt_rejects_a_second_result_after_wait() {
        let mut mgr = queued(&[(response(1), 0), (request(2), 512), (response(1), 0)]);
        let mut sync_reply = SyncReply::new(1);
        let funcs = Mutex::default();

        wait(&mut mgr, &funcs, Some(&mut sync_reply)).unwrap();
        let result = halt_with_call(&mut mgr, sync_reply);
        assert_transport_error(result, "more than one guest function result");
    }

    #[test]
    fn wait_rejects_a_request_with_correlation_id_zero() {
        let mut mgr = queued(&[(request(0), 512)]);
        let error = wait(&mut mgr, &Mutex::default(), None).unwrap_err();

        assert!(matches!(error, DispatchError::ReadHostFunctionCall(_)));
    }

    #[test]
    fn wait_requires_a_writable_reply() {
        let mut mgr = queued(&[(request(1), 0)]);
        let error = wait(&mut mgr, &Mutex::default(), None).unwrap_err();

        assert!(matches!(error, DispatchError::WriteHostFunctionResponse(_)));
    }

    #[test]
    fn detached_consumer_fails_a_wait() {
        let mut mgr = manager(&TestCase::new());
        let error = wait(&mut mgr, &Mutex::default(), None).unwrap_err();

        assert!(matches!(error, DispatchError::Detached));
    }

    #[test]
    fn detached_consumer_at_halt_does_not_poison() {
        let mut mgr = manager(&TestCase::new());
        let Err(error) = halt_with_call(&mut mgr, SyncReply::new(1)) else {
            panic!("expected a detached consumer");
        };

        assert!(matches!(error, HyperlightError::Error(_)));
        assert!(!error.is_poison_error());
    }

    #[test]
    fn call_halt_rejects_a_request() {
        let mut mgr = queued(&[(request(1), 512)]);
        let result = halt_with_call(&mut mgr, SyncReply::new(1));

        assert_transport_error(result, "Unexpected G2H Request");
    }

    #[test]
    fn missing_g2h_result_is_fatal() {
        let mut mgr = queued(&[]);
        let result = halt_with_call(&mut mgr, SyncReply::new(1));

        assert_transport_error(result, "G2H has no guest function result");
    }

    #[test]
    fn call_halt_rejects_duplicate_results() {
        let mut mgr = queued(&[(response(1), 0), (response(1), 0)]);
        let result = halt_with_call(&mut mgr, SyncReply::new(1));

        assert_transport_error(result, "more than one guest function result");
    }

    #[cfg(feature = "async-calls")]
    #[test]
    fn a_dropped_async_call_accepts_only_one_result() {
        let mut mgr = queued(&[(response(1), 0), (response(1), 0)]);
        let (reply, receiver) = futures_channel::oneshot::channel();
        let timer = crate::metrics::GuestCallTimer::start("NoOp");
        let mut calls = Calls::default();
        calls.guest.insert(1, reply, timer);
        drop(receiver);

        let result = drain_after_halt(&mut mgr, &Mutex::default(), None, &mut calls);

        assert_transport_error(result, "Unexpected G2H Response");
        assert_eq!(mgr.g2h_consumer.as_ref().unwrap().used_cursor().head(), 1);
    }

    #[test]
    fn call_halt_rejects_a_mismatched_result() {
        let mut mgr = queued(&[(response(2), 0)]);
        let result = halt_with_call(&mut mgr, SyncReply::new(1));

        assert_transport_error(result, "correlation ID mismatch");
    }

    #[test]
    fn call_halt_rejects_a_writable_result() {
        let mut mgr = queued(&[(response(1), 512)]);
        let result = halt_with_call(&mut mgr, SyncReply::new(1));

        assert_transport_error(result, "result entry has writable buffers");
    }

    #[test]
    fn malformed_g2h_stream_message_is_fatal() {
        let mut records = MsgHeader::new(MsgKind::Stream, 0, 1, 1).as_bytes().to_vec();
        records.push(5); // Unknown record tag.
        let mut mgr = queued(&[(response(1), 0), (records, 0)]);
        let result = halt_with_call(&mut mgr, SyncReply::new(1));

        #[cfg(feature = "streams")]
        assert_transport_error(result, "serde error");
        #[cfg(not(feature = "streams"))]
        assert_transport_error(result, "streams are disabled");
    }

    #[test]
    fn call_halt_applies_status_after_the_result() {
        let mut mgr = queued(&[(response(1), 0), (status(StatusFlags::READY), 0)]);

        let result = halt_with_call(&mut mgr, SyncReply::new(1))
            .unwrap()
            .into_inner()
            .unwrap();

        assert_eq!(i32::from_value(result).unwrap(), 7);
        assert_eq!(mgr.guest_status, StatusFlags::READY);
    }

    #[cfg(feature = "streams")]
    #[test]
    fn progress_halt_rejects_a_request() {
        let mut mgr = queued(&[(request(1), 512)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "Unexpected G2H Request");
    }

    #[cfg(feature = "streams")]
    #[test]
    fn progress_halt_rejects_a_response() {
        let mut mgr = queued(&[(response(1), 0)]);
        let result = halt_without_call(&mut mgr);

        assert_transport_error(result, "Unexpected G2H Response");
    }

    #[cfg(feature = "async-calls")]
    mod async_requests {
        use std::future::pending;
        use std::task::{Context, Waker};

        use super::*;

        /// An async call of the host function `name`, passing `cid`.
        fn async_request(name: &str, cid: u32) -> Vec<u8> {
            let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
            let call =
                FunctionCall::new(name.into(), cid.into_value(), FunctionCallType::Host, &[]);

            encode(PendingMessage::new_async_call(call, cid, &mut guest).unwrap())
        }

        /// Registers `echo` and `echo_async`, which both return their argument.
        fn echo_functions() -> Mutex<FunctionRegistry> {
            let mut funcs = HostFunctions::empty();

            funcs
                .register_host_function("echo", |cid: u32| cid)
                .unwrap();
            funcs
                .register_host_function_async("echo_async", |cid: u32| async move { cid })
                .unwrap();

            Mutex::new(funcs.into_inner())
        }

        /// Drain a halt that starts async host calls in `calls`.
        fn halt(
            mem: &mut HostMem,
            host_fns: &Mutex<FunctionRegistry>,
            calls: &mut Calls,
        ) -> crate::Result<()> {
            drain_after_halt(mem, host_fns, None, calls)
        }

        /// Poll every running call once and take the finished results.
        fn poll(host_calls: &mut HostCalls) -> Vec<(u32, FunctionCallResult)> {
            let mut finished = Vec::new();
            let mut cx = Context::from_waker(Waker::noop());

            host_calls.poll(&mut cx, |cid, result| finished.push((cid, result)));
            finished
        }

        fn value(result: FunctionCallResult) -> u32 {
            u32::from_value(result.into_inner().unwrap()).unwrap()
        }

        #[test]
        fn sync_function_result_waits_for_a_poll() {
            let mut mgr = queued(&[(async_request("echo", 1), 0)]);
            let mut calls = Calls::default();

            halt(&mut mgr, &echo_functions(), &mut calls).unwrap();

            assert!(calls.outbox.is_empty());
            assert_eq!(mgr.g2h_consumer.as_ref().unwrap().used_cursor().head(), 1);

            let mut results = poll(&mut calls.host);
            let (cid, result) = results.pop().unwrap();
            assert!(results.is_empty());
            assert_eq!((cid, value(result)), (1, 1));
        }

        #[test]
        fn async_function_runs_as_a_host_call() {
            let mut mgr = queued(&[(async_request("echo_async", 1), 0)]);
            let mut calls = Calls::default();

            halt(&mut mgr, &echo_functions(), &mut calls).unwrap();

            assert!(calls.outbox.is_empty());
            assert!(calls.host.contains(1));

            let mut results = poll(&mut calls.host);
            let (cid, result) = results.pop().unwrap();
            assert!(results.is_empty());
            assert_eq!((cid, value(result)), (1, 1));
        }

        #[test]
        fn missing_function_result_is_an_error() {
            let mut mgr = queued(&[(async_request("missing", 1), 0)]);
            let mut calls = Calls::default();

            halt(&mut mgr, &echo_functions(), &mut calls).unwrap();

            let (cid, result) = poll(&mut calls.host).pop().unwrap();
            let error = result.into_inner().unwrap_err();
            assert_eq!(cid, 1);
            assert_eq!(error.code, ErrorCode::HostFunctionError);
            assert!(
                error.message.contains("missing was not found"),
                "{}",
                error.message
            );
        }

        #[test]
        fn rejects_correlation_id_zero() {
            let mut mgr = queued(&[(async_request("echo", 0), 0)]);
            let result = halt(&mut mgr, &echo_functions(), &mut Calls::default());

            assert_transport_error(result, "correlation ID zero");
        }

        #[test]
        fn rejects_writable_buffers() {
            let mut mgr = queued(&[(async_request("echo", 1), 512)]);
            let result = halt(&mut mgr, &echo_functions(), &mut Calls::default());

            assert_transport_error(result, "writable buffers");
        }

        #[test]
        fn rejects_the_id_of_a_running_call() {
            let mut mgr = queued(&[(async_request("echo", 1), 0)]);
            let mut calls = Calls::default();
            calls.host.insert(1, Box::pin(pending()));

            let result = halt(&mut mgr, &echo_functions(), &mut calls);

            assert_transport_error(result, "reuses an outstanding correlation ID");
            assert!(calls.outbox.is_empty());
        }

        #[test]
        fn rejects_the_id_of_a_waiting_result() {
            let mut mgr = queued(&[(async_request("echo", 1), 0)]);
            let mut calls = Calls::default();
            let waiting = FunctionCallResult::new(Ok(().into_value()));
            calls.outbox.push_back(Message::Response(1, waiting));

            let result = halt(&mut mgr, &echo_functions(), &mut calls);

            assert_transport_error(result, "reuses an outstanding correlation ID");
            assert_eq!(calls.outbox.len(), 1);
        }

        #[test]
        fn rejects_a_guest_target() {
            let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
            let call = FunctionCall::new(
                "echo".into(),
                1u32.into_value(),
                FunctionCallType::Guest,
                &[],
            );
            let request = encode(PendingMessage::new_async_call(call, 1, &mut guest).unwrap());
            let mut mgr = queued(&[(request, 0)]);
            let result = halt(&mut mgr, &echo_functions(), &mut Calls::default());

            assert_transport_error(result, "does not target a host function");
        }

        /// Running calls and waiting results share one limit, the G2H queue size.
        #[test]
        fn rejects_calls_beyond_the_outstanding_limit() {
            let mut mgr = queued(&[(async_request("echo", 1), 0), (async_request("echo", 2), 0)]);
            let max_calls = mgr.layout.get_g2h_queue_size();
            let mut calls = Calls::default();
            calls.host.insert(100, Box::pin(pending()));

            // The running call and the waiting results leave room for one more call.
            for cid in 101..(101 + max_calls as u32 - 2) {
                let result = FunctionCallResult::new(Ok(().into_value()));
                calls.outbox.push_back(Message::Response(cid, result));
            }

            let result = halt(&mut mgr, &echo_functions(), &mut calls);

            assert_transport_error(result, "exceeds the outstanding call limit");
            assert_eq!(calls.outbox.len(), max_calls - 2);
            assert!(calls.host.contains(1));
            assert_eq!(calls.host.len(), 2);
        }

        /// Guest calls take IDs from the host's allocator, so waiting ones neither count toward
        /// the limit nor collide with host call IDs.
        #[test]
        fn waiting_guest_calls_do_not_count_toward_the_limit() {
            let mut mgr = queued(&[(async_request("echo", 1), 0)]);
            let max_calls = mgr.layout.get_g2h_queue_size();
            let mut calls = Calls::default();

            for cid in 1..=max_calls as u32 {
                let call = FunctionCall::new(
                    "echo".into(),
                    cid.into_value(),
                    FunctionCallType::Guest,
                    &[],
                );
                calls.outbox.push_back(Message::AsyncRequest(cid, call));
            }

            halt(&mut mgr, &echo_functions(), &mut calls).unwrap();

            assert!(calls.host.contains(1));
            assert_eq!(calls.outbox.len(), max_calls);
        }
    }
}
