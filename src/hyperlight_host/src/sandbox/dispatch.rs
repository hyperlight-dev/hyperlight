// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! FIFO dispatch of guest-to-host messages.

use std::fmt::Display;
use std::sync::Mutex;

use anyhow::{Context, anyhow};
use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCallType;
use hyperlight_common::flatbuffer_wrappers::function_types::FunctionCallResult;
use hyperlight_common::flatbuffer_wrappers::guest_error::{ErrorCode, GuestError};
use hyperlight_common::flatbuffer_wrappers::guest_log_data::GuestLogData;
use hyperlight_common::stream::Mux;
use hyperlight_common::transport::{MsgKind, PendingMessage, StatusFlags};

use super::host_funcs::FunctionRegistry;
use super::outb::emit_guest_log;
use crate::mem::mgr::SandboxMemoryManager;
use crate::mem::shared_mem::HostSharedMemory;
use crate::mem::virtq::{G2hConsumer, G2hReply, RecvMessage, try_write_response};

/// Whether the guest can receive a reply to a synchronous request.
pub(crate) enum ReplyPolicy {
    Allow,
    Forbid,
}

/// Tracks one outstanding guest call across queue polls.
pub(crate) struct PendingCall {
    cid: u32,
    pub(crate) result: Option<FunctionCallResult>,
}

impl PendingCall {
    /// Expect one result for the published call.
    pub(crate) fn new(cid: u32) -> Self {
        Self { cid, result: None }
    }
}

/// Failures while serving a guest request.
#[derive(Debug, thiserror::Error)]
pub enum GuestRequestError {
    #[error("Failed to read host function call: {0}")]
    ReadHostFunctionCall(String),
    #[error("Failed to acquire lock at {0}:{1} - {2}")]
    LockFailed(&'static str, u32, String),
    #[error("Posted host function {0} failed: {1}")]
    PostFailed(String, String),
    #[error("Failed to write host function response: {0}")]
    WriteHostFunctionResponse(String),
}

impl GuestRequestError {
    /// Request validation and decoding both count as read failures.
    fn read(err: impl Display) -> Self {
        Self::ReadHostFunctionCall(err.to_string())
    }

    /// Encoding and publishing a reply can fail with different error types.
    fn write(err: impl Display) -> Self {
        Self::WriteHostFunctionResponse(err.to_string())
    }
}

/// Errors while receiving a G2H message or sending its reply.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DispatchError {
    #[error("G2H consumer is not attached")]
    Detached,
    #[error("{0:#}")]
    Transport(#[from] anyhow::Error),
    #[error(transparent)]
    Request(#[from] GuestRequestError),
}

/// Process messages in order until we reply to a request or the queue is empty.
/// Posts need no reply. `pending` accepts one matching response.
pub(crate) fn dispatch_guest_requests(
    mem_mgr: &mut SandboxMemoryManager<HostSharedMemory>,
    host_funcs: &Mutex<FunctionRegistry>,
    reply_policy: ReplyPolicy,
    mut pending: Option<&mut PendingCall>,
) -> Result<(), DispatchError> {
    let max_recv_len = mem_mgr.layout.get_g2h_queue_dims().pool_len();
    let consumer = mem_mgr
        .g2h_consumer
        .as_mut()
        .ok_or(DispatchError::Detached)?;

    let mux = &mut mem_mgr.mux;
    let scratch = &mut mem_mgr.encode_buffer;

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
                mem_mgr.guest_status = status;
            }
            MsgKind::Post => {
                recv_post(consumer, mux, message, reply, host_funcs)?;
            }
            MsgKind::Request if matches!(reply_policy, ReplyPolicy::Forbid) => {
                return Err(anyhow!("Unexpected G2H Request message").into());
            }
            MsgKind::Request => {
                recv_request(consumer, mux, message, reply, scratch, host_funcs)?;
                break;
            }
            MsgKind::Response => {
                recv_result(consumer, mux, message, reply, pending.as_deref_mut())?;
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

/// Acknowledge the copied arguments before running the post. Discard the return values.
fn recv_post(
    consumer: &mut G2hConsumer,
    mux: &mut Mux,
    mut message: RecvMessage,
    reply: G2hReply,
    host_funcs: &Mutex<FunctionRegistry>,
) -> Result<(), DispatchError> {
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

    let name = call.function_name;
    let fns = host_funcs
        .try_lock()
        .map_err(|err| GuestRequestError::LockFailed(file!(), line!(), err.to_string()))?;

    let result = fns.call_host_function(&name, call.parameters);
    drop(fns);

    result.map_err(|err| GuestRequestError::PostFailed(name, err.to_string()))?;

    Ok(())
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
        return Err(GuestRequestError::read("G2H request has correlation ID zero").into());
    }

    let Ok(mut resp) = reply.into_writable() else {
        return Err(
            GuestRequestError::write("G2H request has no writable response buffers").into(),
        );
    };

    let call = message.decode_call(mux).map_err(GuestRequestError::read)?;

    if call.function_call_type() != FunctionCallType::Host {
        return Err(GuestRequestError::read("G2H request does not target a host function").into());
    }

    let fns = host_fns
        .try_lock()
        .map_err(|err| GuestRequestError::LockFailed(file!(), line!(), err.to_string()))?;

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

            PendingMessage::new_result(error, cid, mux).map_err(GuestRequestError::write)?
        }
    };

    // Capacity is checked before writing, so an oversized result leaves the chain untouched.
    let published = {
        let encoded = pending
            .encode(encode_buffer)
            .map_err(GuestRequestError::write)?;

        try_write_response(&mut resp, &encoded).map_err(GuestRequestError::write)?
    };

    if !published {
        drop(pending);

        let fallback = FunctionCallResult::new(Err(GuestError::new(
            ErrorCode::HostFunctionError,
            "Host response exceeds virtqueue capacity".into(),
        )));

        pending =
            PendingMessage::new_result(fallback, cid, mux).map_err(GuestRequestError::write)?;

        let encoded = pending
            .encode(encode_buffer)
            .map_err(GuestRequestError::write)?;

        if !try_write_response(&mut resp, &encoded).map_err(GuestRequestError::write)? {
            return Err(GuestRequestError::write(format_args!(
                "Writable response capacity {resp_capacity} cannot hold a transport error"
            ))
            .into());
        }
    }

    pending
        .settle(consumer.complete(message.into_chain(), resp))
        .map_err(GuestRequestError::write)?;

    Ok(())
}

/// Record one matching result. Complete its chain even if decoding fails.
fn recv_result(
    consumer: &mut G2hConsumer,
    mux: &mut Mux,
    mut message: RecvMessage,
    reply: G2hReply,
    pending: Option<&mut PendingCall>,
) -> Result<(), DispatchError> {
    let call = pending.context("Unexpected G2H Response message")?;

    if call.result.is_some() {
        return Err(anyhow!("G2H has more than one guest function result").into());
    }

    if !matches!(reply, G2hReply::Ack(_)) {
        return Err(anyhow!("G2H result entry has writable buffers").into());
    }

    if message.cid() != call.cid {
        return Err(anyhow!("G2H guest function result correlation ID mismatch").into());
    }

    let decoded = message.decode_result(mux);

    consumer
        .complete(message.into_chain(), reply)
        .context("Failed to complete G2H guest function result")?;

    let result = decoded.context("Failed to decode G2H guest function result")?;

    call.result = Some(result);

    Ok(())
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

#[cfg(test)]
mod tests {
    use hyperlight_common::flatbuffer_wrappers::function_call::OutgoingCall;
    use hyperlight_common::flatbuffer_wrappers::guest_log_data::GuestLogData;
    use hyperlight_common::flatbuffer_wrappers::guest_log_level::LogLevel;
    use hyperlight_common::stream::{DEFAULT_WINDOW, Side};
    use hyperlight_common::transport::MsgHeader;
    use hyperlight_common::virtq::{BufferChainBuilder, MemOps, RingProducer};

    use super::*;
    use crate::func::{Arguments, Registerable, ValueTuple};
    use crate::mem::mgr::tests::manager;
    use crate::mem::virtq::tests::TestCase;
    use crate::sandbox::initialized::{drain_after_halt, on_call_halt, on_wait};
    use crate::{HostFunctions, HyperlightError};

    /// Publish each message with the given writable capacity. Zero means ack only.
    fn queued(messages: &[(Vec<u8>, u32)]) -> SandboxMemoryManager<HostSharedMemory> {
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
        let call = OutgoingCall::new("record", cid.into_parameters(), FunctionCallType::Host, &[]);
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

        dispatch_guest_requests(&mut mgr, &Mutex::default(), ReplyPolicy::Forbid, None).unwrap_err()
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
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "one control byte");
    }

    #[test]
    fn status_rejects_flags_outside_control_data() {
        let header = MsgHeader::new(MsgKind::Status, 0, 1, 0);
        let mut mgr = queued(&[([header.as_bytes(), &[1]].concat(), 0)]);
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "one control byte");
    }

    #[test]
    fn status_rejects_trailing_bytes() {
        let header = MsgHeader::new(MsgKind::Status, 0, 2, 1);
        let mut mgr = queued(&[([header.as_bytes(), &[1, 0]].concat(), 0)]);
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "no external values");
    }

    #[test]
    fn status_rejects_unknown_flags() {
        let header = MsgHeader::new(MsgKind::Status, 0, 1, 1);
        let mut mgr = queued(&[([header.as_bytes(), &[0x80]].concat(), 0)]);
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "Unknown G2H status flags");
    }

    #[test]
    fn post_rejects_a_correlation_id() {
        let header = MsgHeader::new(MsgKind::Post, 1, 0, 0);
        let mut mgr = queued(&[(header.as_bytes().to_vec(), 0)]);
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "correlation ID");
    }

    #[test]
    fn post_rejects_writable_buffers() {
        let header = MsgHeader::new(MsgKind::Post, 0, 0, 0);
        let mut mgr = queued(&[(header.as_bytes().to_vec(), 512)]);
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "writable buffers");
    }

    #[test]
    fn post_rejects_a_guest_target() {
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let call = OutgoingCall::new(
            "record",
            ().into_parameters(),
            FunctionCallType::Guest,
            &[],
        );
        let post = encode(PendingMessage::new_post(call, &mut guest).unwrap());
        let mut mgr = queued(&[(post, 0)]);
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "does not target a host function");
    }

    #[test]
    fn post_rejects_declared_return_types() {
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let call = OutgoingCall::new(
            "record",
            ().into_parameters(),
            FunctionCallType::Host,
            i32::TYPES,
        );
        let post = encode(PendingMessage::new_post(call, &mut guest).unwrap());
        let mut mgr = queued(&[(post, 0)]);
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "declares return types");
    }

    #[test]
    fn empty_queue_leaves_a_call_pending() {
        let mut mgr = queued(&[]);
        let mut call = PendingCall::new(1);

        dispatch_guest_requests(
            &mut mgr,
            &Mutex::default(),
            ReplyPolicy::Forbid,
            Some(&mut call),
        )
        .unwrap();

        assert!(call.result.is_none());
    }

    #[test]
    fn status_leaves_a_call_pending() {
        let mut mgr = queued(&[(status(StatusFlags::ACTIVE), 0)]);
        let mut call = PendingCall::new(1);
        let funcs = Mutex::default();

        dispatch_guest_requests(&mut mgr, &funcs, ReplyPolicy::Allow, Some(&mut call)).unwrap();

        assert!(call.result.is_none());
        assert_eq!(mgr.guest_status, StatusFlags::ACTIVE);
        assert_eq!(mgr.g2h_consumer.as_ref().unwrap().used_cursor().head(), 1);
    }

    #[test]
    fn dispatcher_matches_a_result_and_serves_a_host_request() {
        let mut mgr = queued(&[(response(1), 0), (request(2), 512)]);
        let mut call = PendingCall::new(1);
        let (sent, calls) = std::sync::mpsc::channel();
        let mut funcs = HostFunctions::empty();
        funcs
            .register_host_function("record", move |cid: u32| {
                sent.send(cid).unwrap();
                Ok(())
            })
            .unwrap();
        let funcs = Mutex::new(funcs.into_inner());

        dispatch_guest_requests(&mut mgr, &funcs, ReplyPolicy::Allow, Some(&mut call)).unwrap();

        let values = call.result.unwrap().into_inner().unwrap();
        assert_eq!(i32::from_value(values).unwrap(), 7);
        assert_eq!(calls.try_recv().unwrap(), 2);
        assert_eq!(mgr.g2h_consumer.as_ref().unwrap().used_cursor().head(), 3);
    }

    #[test]
    fn empty_wait_succeeds() {
        on_wait(&mut queued(&[]), &Mutex::default(), None).unwrap();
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

        on_wait(&mut mgr, &funcs, None).unwrap();
        assert_eq!(calls.try_iter().collect::<Vec<_>>(), [1]);
        assert_eq!(mgr.g2h_consumer.as_ref().unwrap().used_cursor().head(), 3);

        on_wait(&mut mgr, &funcs, None).unwrap();
        assert_eq!(calls.try_iter().collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn wait_without_a_pending_call_rejects_a_response() {
        let mut mgr = queued(&[(response(1), 0)]);
        let error = on_wait(&mut mgr, &Mutex::default(), None).unwrap_err();

        assert!(matches!(error, GuestRequestError::ReadHostFunctionCall(_)));
        assert!(error.to_string().contains("Unexpected G2H Response"));
    }

    /// A wait for room to publish status can deliver the result before halt.
    #[test]
    fn call_halt_keeps_the_result_collected_at_wait() {
        let mut mgr = queued(&[(response(1), 0)]);
        let mut call = PendingCall::new(1);
        let funcs = Mutex::default();

        on_wait(&mut mgr, &funcs, Some(&mut call)).unwrap();
        assert!(call.result.is_some());

        let result = on_call_halt(&mut mgr, &funcs, call)
            .unwrap()
            .into_inner()
            .unwrap();
        assert_eq!(i32::from_value(result).unwrap(), 7);
    }

    #[test]
    fn call_halt_rejects_a_second_result_after_wait() {
        let mut mgr = queued(&[(response(1), 0), (request(2), 512), (response(1), 0)]);
        let mut call = PendingCall::new(1);
        let funcs = Mutex::default();

        on_wait(&mut mgr, &funcs, Some(&mut call)).unwrap();
        let result = on_call_halt(&mut mgr, &funcs, call);
        assert_transport_error(result, "more than one guest function result");
    }

    #[test]
    fn wait_requires_a_writable_reply() {
        let mut mgr = queued(&[(request(1), 0)]);
        let error = on_wait(&mut mgr, &Mutex::default(), None).unwrap_err();

        assert!(matches!(
            error,
            GuestRequestError::WriteHostFunctionResponse(_)
        ));
    }

    #[test]
    fn detached_consumer_fails_a_wait() {
        let mut mgr = manager(&TestCase::new());
        let error = on_wait(&mut mgr, &Mutex::default(), None).unwrap_err();

        assert!(matches!(error, GuestRequestError::ReadHostFunctionCall(_)));
    }

    #[test]
    fn detached_consumer_at_halt_does_not_poison() {
        let mut mgr = manager(&TestCase::new());
        let Err(error) = on_call_halt(&mut mgr, &Mutex::default(), PendingCall::new(1)) else {
            panic!("expected a detached consumer");
        };

        assert!(matches!(error, HyperlightError::Error(_)));
        assert!(!error.is_poison_error());
    }

    #[test]
    fn call_halt_rejects_a_request() {
        let mut mgr = queued(&[(request(1), 512)]);
        let result = on_call_halt(&mut mgr, &Mutex::default(), PendingCall::new(1));

        assert_transport_error(result, "Unexpected G2H Request");
    }

    #[test]
    fn missing_g2h_result_is_fatal() {
        let mut mgr = queued(&[]);
        let result = on_call_halt(&mut mgr, &Mutex::default(), PendingCall::new(1));

        assert_transport_error(result, "G2H has no guest function result");
    }

    #[test]
    fn call_halt_rejects_duplicate_results() {
        let mut mgr = queued(&[(response(1), 0), (response(1), 0)]);
        let result = on_call_halt(&mut mgr, &Mutex::default(), PendingCall::new(1));

        assert_transport_error(result, "more than one guest function result");
    }

    #[test]
    fn call_halt_rejects_a_mismatched_result() {
        let mut mgr = queued(&[(response(2), 0)]);
        let result = on_call_halt(&mut mgr, &Mutex::default(), PendingCall::new(1));

        assert_transport_error(result, "correlation ID mismatch");
    }

    #[test]
    fn call_halt_rejects_a_writable_result() {
        let mut mgr = queued(&[(response(1), 512)]);
        let result = on_call_halt(&mut mgr, &Mutex::default(), PendingCall::new(1));

        assert_transport_error(result, "result entry has writable buffers");
    }

    #[test]
    fn malformed_g2h_stream_message_is_fatal() {
        let mut records = MsgHeader::new(MsgKind::Stream, 0, 1, 1).as_bytes().to_vec();
        records.push(5); // Unknown record tag.
        let mut mgr = queued(&[(response(1), 0), (records, 0)]);
        let result = on_call_halt(&mut mgr, &Mutex::default(), PendingCall::new(1));

        #[cfg(feature = "streams")]
        assert_transport_error(result, "serde error");
        #[cfg(not(feature = "streams"))]
        assert_transport_error(result, "streams are disabled");
    }

    #[test]
    fn call_halt_applies_status_after_the_result() {
        let mut mgr = queued(&[(response(1), 0), (status(StatusFlags::READY), 0)]);

        let result = on_call_halt(&mut mgr, &Mutex::default(), PendingCall::new(1))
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
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "Unexpected G2H Request");
    }

    #[cfg(feature = "streams")]
    #[test]
    fn progress_halt_rejects_a_response() {
        let mut mgr = queued(&[(response(1), 0)]);
        let result = drain_after_halt(&mut mgr, &Mutex::default(), None);

        assert_transport_error(result, "Unexpected G2H Response");
    }
}
