// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Shared guest and host transport protocol.
//!
//! Every logical message starts with this fixed header. It enables message type
//! discrimination, request/response correlation, and payload length validation.

use alloc::vec::Vec;

use anyhow::{Context, Result};
use bitflags::bitflags;
pub use bytes::Buf;
use bytes::Bytes;
use smallvec::SmallVec;

use crate::flatbuffer_wrappers::function_call::{FunctionCall, OutgoingCall};
use crate::flatbuffer_wrappers::function_types::FunctionCallResult;
use crate::flatbuffer_wrappers::{ExternalValueSink, ExternalValueSource};
use crate::stream::{BatchEncoder, Mux, Record, Transfers};
use crate::virtq::{MemOps, RecvChain, Segments, VirtqError, zeroed_vec};

/// Message types for the virtqueue wire protocol. Codes 0x04 and 0x05 are reserved.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, bytemuck::CheckedBitPattern, bytemuck::NoUninit)]
pub enum MsgKind {
    /// A function call request (FunctionCall payload follows).
    Request = 0x01,
    /// A function call response (FunctionCallResult payload follows).
    Response = 0x02,
    /// A batch of stream records.
    Stream = 0x03,
    /// A guest log message (GuestLogData payload follows).
    Log = 0x06,
    /// A host function call with no reply (FunctionCall payload follows).
    Post = 0x07,
    /// Guest activity, encoded as one byte of [`StatusFlags`].
    Status = 0x08,
    /// A function call whose response may arrive in a later turn.
    AsyncRequest = 0x09,
}

impl TryFrom<u8> for MsgKind {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Request),
            0x02 => Ok(Self::Response),
            0x03 => Ok(Self::Stream),
            0x06 => Ok(Self::Log),
            0x07 => Ok(Self::Post),
            0x08 => Ok(Self::Status),
            0x09 => Ok(Self::AsyncRequest),
            other => Err(other),
        }
    }
}

bitflags! {
    /// Guest activity reported by [`MsgKind::Status`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct StatusFlags: u8 {
        /// The guest can make progress without more input.
        const READY = 1 << 0;
        /// The guest has outstanding work, even if it is waiting for input.
        const ACTIVE = 1 << 1;
    }
}

/// Allowed values in the transport mailbox.
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, bytemuck::CheckedBitPattern, bytemuck::NoUninit)]
pub enum MailboxValue {
    /// Guest initialization is outstanding.
    InitPending = 0,
    /// Guest initialization has completed.
    InitComplete = 1,
}

impl MailboxValue {
    /// Return the mailbox wire representation.
    pub fn as_bytes(&self) -> &[u8] {
        bytemuck::bytes_of(self)
    }

    /// Return wire representation as a raw integer.
    pub fn raw(self) -> u64 {
        self as u64
    }
}

impl TryFrom<u64> for MailboxValue {
    type Error = u64;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::InitPending),
            1 => Ok(Self::InitComplete),
            other => Err(other),
        }
    }
}

/// Wire header for all virtqueue messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, bytemuck::CheckedBitPattern, bytemuck::NoUninit)]
#[repr(C)]
pub struct MsgHeader {
    /// Discriminates the message type.
    pub kind: MsgKind,
    /// Keep the header aligned to four bytes.
    reserved: [u8; 3],
    /// Caller-assigned correlation ID. Responses echo the request's ID.
    pub cid: u32,
    /// Total number of payload bytes in this logical message.
    pub payload_len: u32,
    /// Number of payload bytes holding control data. External byte values
    /// follow it. The host copies exactly this many bytes before decoding.
    pub control_len: u32,
}

impl MsgHeader {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Create a message header.
    pub const fn new(kind: MsgKind, cid: u32, payload_len: u32, control_len: u32) -> Self {
        Self {
            kind,
            reserved: [0; 3],
            cid,
            payload_len,
            control_len,
        }
    }

    /// Return the wire representation.
    pub fn as_bytes(&self) -> &[u8] {
        bytemuck::bytes_of(self)
    }

    /// Parse and validate a wire header.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let header: Self = bytemuck::checked::try_pod_read_unaligned(bytes).ok()?;
        (header.reserved == [0; 3] && header.control_len <= header.payload_len).then_some(header)
    }
}

/// Borrowed wire message split into transport-ready chunks.
#[derive(Debug)]
pub struct EncodedMessage<'a> {
    header: MsgHeader,
    control: &'a [u8],
    externals: ExternalValues<'a>,
    total_len: usize,
}

impl<'a> EncodedMessage<'a> {
    /// Build a message, returning `None` if its payload exceeds the wire field.
    pub fn new(
        kind: MsgKind,
        cid: u32,
        control: &'a [u8],
        externals: ExternalValues<'a>,
    ) -> Option<Self> {
        let payload_len = control.len().checked_add(externals.total_len())?;
        let payload_len = u32::try_from(payload_len).ok()?;
        let control_len = u32::try_from(control.len()).ok()?;
        let total_len = MsgHeader::SIZE.checked_add(payload_len as usize)?;

        Some(Self {
            header: MsgHeader::new(kind, cid, payload_len, control_len),
            control,
            externals,
            total_len,
        })
    }

    /// Borrow the complete wire message as a zero-copy byte cursor.
    pub fn as_buf(&self) -> impl Buf + '_ {
        EncodedMessageBuf::new(
            self.header.as_bytes(),
            self.control,
            &self.externals.chunks,
            self.total_len,
        )
    }

    /// Iterate over the complete wire message in transmission order.
    pub fn chunks(&self) -> impl Iterator<Item = &[u8]> + '_ {
        core::iter::once(self.header.as_bytes())
            .chain(core::iter::once(self.control))
            .chain(self.externals.chunks())
    }

    /// Iterate over external transport chunks in wire order.
    pub fn external_chunks(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.externals.chunks()
    }

    /// Message header.
    pub const fn header(&self) -> &MsgHeader {
        &self.header
    }

    /// Control data.
    pub const fn control(&self) -> &[u8] {
        self.control
    }

    /// Total external byte-stream length.
    pub const fn external_len(&self) -> usize {
        self.payload_len() - self.control.len()
    }

    /// Length of the header and control prefix before external bytes.
    pub const fn prefix_len(&self) -> usize {
        MsgHeader::SIZE + self.control.len()
    }

    /// Logical payload length after the header.
    pub const fn payload_len(&self) -> usize {
        self.header.payload_len as usize
    }

    /// Total wire length of all chunks.
    pub const fn total_len(&self) -> usize {
        self.total_len
    }
}

/// Borrowed [`Buf`] cursor over an [`EncodedMessage`].
///
/// Advancing the cursor does not mutate the message or copy its chunks.
struct EncodedMessageBuf<'a> {
    header: &'a [u8],
    control: &'a [u8],
    externals: &'a [&'a [u8]],
    index: usize,
    offset: usize,
    remaining: usize,
}

impl<'a> EncodedMessageBuf<'a> {
    fn new(
        header: &'a [u8],
        control: &'a [u8],
        externals: &'a [&'a [u8]],
        remaining: usize,
    ) -> Self {
        let mut this = Self {
            header,
            control,
            externals,
            index: 0,
            offset: 0,
            remaining,
        };

        this.skip_empty_chunks();
        this
    }

    fn current(&self) -> Option<&[u8]> {
        match self.index {
            0 => Some(self.header),
            1 => Some(self.control),
            index => self.externals.get(index - 2).copied(),
        }
    }

    fn skip_empty_chunks(&mut self) {
        while self
            .current()
            .is_some_and(|chunk| self.offset >= chunk.len())
        {
            self.index += 1;
            self.offset = 0;
        }
    }
}

impl Buf for EncodedMessageBuf<'_> {
    fn remaining(&self) -> usize {
        self.remaining
    }

    fn chunk(&self) -> &[u8] {
        if self.remaining == 0 {
            return &[];
        }

        #[allow(clippy::expect_used)] // `remaining` is derived from the chunks.
        let chunk = self.current().expect("message length mismatch");
        &chunk[self.offset..]
    }

    fn advance(&mut self, cnt: usize) {
        assert!(cnt <= self.remaining, "cannot advance past remaining bytes");

        self.remaining -= cnt;
        let mut cnt = cnt;

        while cnt != 0 {
            #[allow(clippy::expect_used)] // `remaining` advances with `index`.
            let chunk = self.current().expect("message length mismatch");
            let advanced = cnt.min(chunk.len() - self.offset);

            self.offset += advanced;
            cnt -= advanced;
            self.skip_empty_chunks();
        }
    }
}

/// Borrowed external values collected while encoding control data.
#[derive(Debug, Default)]
pub struct ExternalValues<'a> {
    chunks: Vec<&'a [u8]>,
    total_len: usize,
}

impl<'a> ExternalValues<'a> {
    /// Create an empty collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Iterate over transport chunks in wire order.
    fn chunks(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.chunks.iter().copied()
    }

    /// Total byte length of all collected values.
    pub const fn total_len(&self) -> usize {
        self.total_len
    }
}

impl<'a> ExternalValueSink<'a> for ExternalValues<'a> {
    fn push_bytes(&mut self, value: &'a [u8]) -> Result<()> {
        if value.is_empty() {
            return Ok(());
        }

        self.total_len = self
            .total_len
            .checked_add(value.len())
            .ok_or_else(|| anyhow::anyhow!("external value length overflow"))?;

        self.chunks.push(value);
        Ok(())
    }

    fn push_chunks(&mut self, value: &'a [Bytes]) -> Result<()> {
        let total_len = value
            .iter()
            .try_fold(self.total_len, |len, chunk| len.checked_add(chunk.len()))
            .ok_or_else(|| anyhow::anyhow!("external value length overflow"))?;

        let chunks = value
            .iter()
            .map(Bytes::as_ref)
            .filter(|chunk| !chunk.is_empty());

        self.chunks.extend(chunks);
        self.total_len = total_len;
        Ok(())
    }
}

/// A function call or result to publish. Calls that expect a reply carry a correlation ID, and
/// their result echoes it.
pub enum Message {
    /// A host call with no reply. The call declares no return types.
    Post(FunctionCall),
    /// A call that the callee answers in the same turn.
    Request(u32, FunctionCall),
    /// A call that the callee may answer in a later turn.
    AsyncRequest(u32, FunctionCall),
    /// The result of the call with the same correlation ID.
    Response(u32, FunctionCallResult),
}

impl Message {
    /// The kind and correlation ID for the message header. Posts carry ID zero.
    fn header(&self) -> (MsgKind, u32) {
        match self {
            Self::Post(_) => (MsgKind::Post, 0),
            Self::Request(cid, _) => (MsgKind::Request, *cid),
            Self::AsyncRequest(cid, _) => (MsgKind::AsyncRequest, *cid),
            Self::Response(cid, _) => (MsgKind::Response, *cid),
        }
    }
}

/// Owned values and prepared stream changes held until publication settles.
///
/// Publish [`Self::encode`], retrying on backpressure, then pass the publication result to
/// [`Self::settle`]. Dropping an unpublished message closes transferred readers and leaves stream
/// records pending. The Mux stays exclusively borrowed until settlement.
#[must_use = "settle it with the publication result"]
pub struct PendingMessage<'a> {
    body: PendingBody<'a>,
    streams: &'a mut Mux,
}

/// Message contents and the stream changes their publication commits.
enum PendingBody<'a> {
    Message {
        message: Message,
        xfers: Transfers,
    },
    Call {
        kind: MsgKind,
        cid: u32,
        call: OutgoingCall<'a>,
        xfers: Transfers,
    },
    Stream {
        records: SmallVec<[Record; 8]>,
        payloads: SmallVec<[Bytes; 4]>,
    },
}

impl<'a> PendingMessage<'a> {
    /// Own `message` and prepare its reader transfers for publication.
    ///
    /// Fails when a call declares unsupported return types or a reader cannot transfer.
    pub fn new(message: Message, streams: &'a mut Mux) -> Result<Self> {
        let xfers = match &message {
            Message::Post(call) | Message::Request(_, call) | Message::AsyncRequest(_, call) => {
                FunctionCall::check_return_types(&call.return_types)?;
                streams.prepare_transfers(call.readers())?
            }
            Message::Response(_, result) => streams.prepare_transfers(result.readers())?,
        };

        let body = PendingBody::Message { message, xfers };
        Ok(Self { streams, body })
    }

    /// Own `call` and prepare its reader transfers for publication as `cid`.
    pub fn new_call<'p: 'a>(
        call: OutgoingCall<'p>,
        cid: u32,
        streams: &'a mut Mux,
    ) -> Result<Self> {
        let call = call.shorten();
        FunctionCall::check_return_types(call.return_types())?;
        let xfers = streams.prepare_transfers(call.readers())?;
        let body = PendingBody::Call {
            kind: MsgKind::Request,
            cid,
            call,
            xfers,
        };
        Ok(Self { streams, body })
    }

    /// Allow the callee to complete `cid` after the request's turn.
    pub fn new_async_call(call: FunctionCall, cid: u32, streams: &'a mut Mux) -> Result<Self> {
        Self::new(Message::AsyncRequest(cid, call), streams)
    }

    /// Prepare a host call with no reply. `call` must declare no return types.
    pub fn new_post<'p: 'a>(call: OutgoingCall<'p>, streams: &'a mut Mux) -> Result<Self> {
        let call = call.shorten();
        let xfers = streams.prepare_transfers(call.readers())?;

        let body = PendingBody::Call {
            kind: MsgKind::Post,
            cid: 0,
            call,
            xfers,
        };
        Ok(Self { streams, body })
    }

    /// Own `result` and prepare its reader transfers for publication as `cid`.
    pub fn new_result(result: FunctionCallResult, cid: u32, streams: &'a mut Mux) -> Result<Self> {
        Self::new_result_or_else(result, cid, streams, Err)
    }

    /// Replace a result through `fallback` when its readers cannot transfer.
    pub fn new_result_or_else(
        mut result: FunctionCallResult,
        cid: u32,
        streams: &'a mut Mux,
        fallback: impl FnOnce(anyhow::Error) -> Result<FunctionCallResult>,
    ) -> Result<Self> {
        let xfers = match streams.prepare_transfers(result.readers()) {
            Ok(xfers) => xfers,
            Err(error) => {
                result = fallback(error.into())?;
                streams.prepare_transfers(result.readers())?
            }
        };

        let body = PendingBody::Message {
            message: Message::Response(cid, result),
            xfers,
        };
        Ok(Self { streams, body })
    }

    /// Prepare the next `Stream` message, at most `max_len` bytes with its header.
    ///
    /// Control records go first, then DATA and END round robin across send streams. Preparing
    /// leaves the Mux unchanged. A successful [`Self::settle`] commits the records, so the next
    /// call returns the records after them. Transports call it until it returns `None` or
    /// publication reports backpressure.
    ///
    /// Returns `None` when no record is pending, the first record does not fit, or the Mux
    /// failed.
    pub fn next_stream(streams: &'a mut Mux, max_len: usize) -> Option<Self> {
        let avail = max_len.checked_sub(MsgHeader::SIZE)?.min(u32::MAX as usize);
        let mut records = SmallVec::new();
        let mut payloads = SmallVec::new();

        streams.prepare_records(avail, &mut records, &mut payloads);

        if records.is_empty() {
            return None;
        }

        let body = PendingBody::Stream { records, payloads };
        Some(Self { streams, body })
    }

    /// Encode a complete wire view, borrowing external bytes from this owner.
    ///
    /// Reuse the view for retries. Drop it before settling the publication.
    pub fn encode<'m>(&'m self, buffer: &'m mut Vec<u8>) -> Result<EncodedMessage<'m>> {
        let mut externals = ExternalValues::new();

        let (kind, cid, control) = match &self.body {
            PendingBody::Call {
                kind,
                cid,
                call,
                xfers,
            } => (*kind, *cid, call.encode(buffer, &mut externals, xfers)?),
            PendingBody::Message { message, xfers } => {
                let (kind, cid) = message.header();

                let control = match message {
                    Message::Post(call)
                    | Message::Request(_, call)
                    | Message::AsyncRequest(_, call) => {
                        // encoded control data for the call
                        call.encode(buffer, &mut externals, xfers)?
                    }
                    Message::Response(_, result) => {
                        // encoded control data for the result
                        result.encode(buffer, &mut externals, xfers)?
                    }
                };

                (kind, cid, control)
            }
            PendingBody::Stream { records, payloads } => {
                let mut batch = BatchEncoder::new(buffer);

                for &rec in records {
                    batch.push(rec);
                }

                externals.push_chunks(payloads)?;
                let control = batch.finish().context("Empty stream message")?;

                // Stream messages do not carry a correlation ID.
                (MsgKind::Stream, 0, control)
            }
        };

        EncodedMessage::new(kind, cid, control, externals)
            .context("Message exceeds the wire payload limit")
    }

    /// Commit outgoing stream changes after publication, or fail the session on uncertainty.
    ///
    /// A transient error guarantees nothing was published. Dropping this message then closes
    /// transferred readers or leaves stream records pending.
    pub fn settle<T>(self, res: Result<T, VirtqError>) -> Result<T, VirtqError> {
        match res {
            Ok(value) => {
                match self.body {
                    PendingBody::Call { call, xfers, .. } => {
                        self.streams
                            .commit_transfers(call.into_readers().zip(xfers));
                    }
                    PendingBody::Message { message, xfers } => match message {
                        Message::Post(call)
                        | Message::Request(_, call)
                        | Message::AsyncRequest(_, call) => {
                            let readers = call.into_readers();
                            self.streams.commit_transfers(readers.zip(xfers));
                        }
                        Message::Response(_, result) => {
                            let readers = result.into_readers();
                            self.streams.commit_transfers(readers.zip(xfers));
                        }
                    },
                    PendingBody::Stream { records, .. } => {
                        self.streams.commit_records(records);
                    }
                }

                Ok(value)
            }
            Err(error) => {
                if !error.is_transient() {
                    self.fail();
                }

                Err(error)
            }
        }
    }

    /// Fail the session when a transport cannot determine whether publication succeeded.
    pub fn fail(self) {
        self.streams.fail();
    }

    /// Take back the call or result of an unpublished message with its readers open, so a later
    /// message can publish it. Returns `None` for borrowed calls and stream records.
    ///
    /// Stream IDs reserved for the readers stay unused. Returning readers recompute their
    /// positions when prepared again.
    pub fn into_message(self) -> Option<Message> {
        match self.body {
            PendingBody::Message { message, .. } => Some(message),
            PendingBody::Call { .. } | PendingBody::Stream { .. } => None,
        }
    }
}

/// Copies values so later shared-memory writes cannot change decoded arguments.
impl<M: MemOps> ExternalValueSource for RecvChain<M> {
    fn take_chunks(&mut self, length: usize) -> Result<Vec<Bytes>> {
        if length == 0 {
            return Ok(Vec::new());
        }

        let mut value = external_buffer(length, self.remaining())?;
        let mut chunks = Vec::new();

        chunks
            .try_reserve_exact(1)
            .map_err(|_| VirtqError::Bookkeeping)?;

        self.read_exact(&mut value)?;

        chunks.push(Bytes::from(value));
        Ok(chunks)
    }

    fn finish(&mut self) -> Result<()> {
        finish_external_values(self.remaining())
    }
}

impl ExternalValueSource for Segments {
    fn take_chunks(&mut self, length: usize) -> Result<Vec<Bytes>> {
        Ok(take_external_segments(self, length)?.into_chunks())
    }

    fn finish(&mut self) -> Result<()> {
        finish_external_values(self.len())
    }
}

fn external_buffer(length: usize, remaining: usize) -> Result<Vec<u8>> {
    if length > remaining {
        return Err(VirtqError::ReceiveTooShort {
            requested: length,
            remaining,
        }
        .into());
    }
    Ok(zeroed_vec(length)?)
}

fn take_external_segments(segments: &mut Segments, length: usize) -> Result<Segments> {
    segments.split_to(length).ok_or_else(|| {
        VirtqError::ReceiveTooShort {
            requested: length,
            remaining: segments.len(),
        }
        .into()
    })
}

fn finish_external_values(remaining: usize) -> Result<()> {
    if remaining != 0 {
        anyhow::bail!("Virtqueue message has {remaining} trailing external bytes");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bytemuck::checked::try_pod_read_unaligned;

    use super::*;

    /// Mailbox words have fixed encodings and reject undefined values.
    #[test]
    fn mailbox_value_wire_contract() {
        for (value, raw) in [
            (MailboxValue::InitPending, 0u64),
            (MailboxValue::InitComplete, 1),
        ] {
            assert_eq!(value.raw(), raw);
            assert_eq!(value.as_bytes(), raw.to_ne_bytes());
            assert_eq!(MailboxValue::try_from(raw), Ok(value));

            let bits = try_pod_read_unaligned::<MailboxValue>(value.as_bytes()).unwrap();
            assert_eq!(bits, value);
        }

        for raw in [2u64, 3, 0xa000, u64::MAX] {
            assert_eq!(MailboxValue::try_from(raw), Err(raw));
            assert!(try_pod_read_unaligned::<MailboxValue>(&raw.to_ne_bytes()).is_err());
        }
    }

    #[test]
    fn header_contains_framing_fields() {
        let header = MsgHeader::new(MsgKind::Response, 0x1234_5678, 4096, 16);

        assert_eq!(MsgHeader::SIZE, 16);
        assert_eq!(header.kind, MsgKind::Response);
        assert_eq!(header.cid, 0x1234_5678);
        assert_eq!(header.payload_len, 4096);
        assert_eq!(header.control_len, 16);
        assert_eq!(header.reserved, [0; 3]);
        assert_eq!(MsgHeader::from_bytes(header.as_bytes()), Some(header));
    }

    #[test]
    fn header_decodes_unaligned_bytes() {
        let header = MsgHeader::new(MsgKind::Response, 7, 4096, 16);
        let mut storage = [0u32; 5];
        let bytes = &mut bytemuck::cast_slice_mut(&mut storage)[1..1 + MsgHeader::SIZE];
        bytes.copy_from_slice(header.as_bytes());

        assert_eq!(MsgHeader::from_bytes(bytes), Some(header));
    }

    #[test]
    fn rejects_invalid_wire_headers() {
        let header = MsgHeader::new(MsgKind::Request, 1, 4, 4);
        let mut bytes = [0; MsgHeader::SIZE];
        bytes.copy_from_slice(header.as_bytes());

        assert_eq!(
            MsgHeader::from_bytes(MsgHeader::new(MsgKind::Request, 1, 4, 5).as_bytes()),
            None,
            "control data longer than the payload"
        );

        for index in 1..4 {
            bytes[index] = 1;
            assert_eq!(MsgHeader::from_bytes(&bytes), None);
            bytes[index] = 0;
        }

        for kind in [0, 0x04, 0x05, u8::MAX] {
            bytes[0] = kind;
            assert_eq!(MsgHeader::from_bytes(&bytes), None);
            assert_eq!(MsgKind::try_from(kind), Err(kind));
        }

        bytes[0] = MsgKind::Request as u8;
        for len in 0..MsgHeader::SIZE {
            assert_eq!(MsgHeader::from_bytes(&bytes[..len]), None);
        }

        let mut oversized = [0; MsgHeader::SIZE + 1];
        oversized[..MsgHeader::SIZE].copy_from_slice(&bytes);
        assert_eq!(MsgHeader::from_bytes(&oversized), None);
    }

    #[test]
    fn encoded_message_yields_wire_chunks_in_order() {
        let chunks = [
            bytes::Bytes::from_static(b"ef"),
            bytes::Bytes::from_static(b"gh"),
        ];
        let mut external_values = ExternalValues::new();
        external_values.push_bytes(b"cd").unwrap();
        external_values.push_chunks(&chunks).unwrap();

        let message = EncodedMessage::new(MsgKind::Request, 7, b"ab", external_values).unwrap();
        let visited: Vec<_> = message.chunks().map(<[u8]>::to_vec).collect();

        assert_eq!(message.total_len(), MsgHeader::SIZE + 8);
        assert_eq!(message.prefix_len(), MsgHeader::SIZE + 2);
        assert_eq!(message.payload_len(), 8);
        assert_eq!(visited[1..], [b"ab", b"cd", b"ef", b"gh"]);
    }

    #[test]
    fn encoded_message_buf_skips_empty_chunks() {
        let mut external_values = ExternalValues::new();
        external_values.chunks.push(&[]);
        external_values.push_bytes(b"ab").unwrap();

        let message = EncodedMessage::new(MsgKind::Request, 7, &[], external_values).unwrap();
        let expected = message.chunks().flatten().copied().collect::<Vec<_>>();
        let mut cursor = message.as_buf();
        let mut actual = vec![0; cursor.remaining()];

        cursor.copy_to_slice(&mut actual);

        assert_eq!(actual, expected);
        assert!(!cursor.has_remaining());
    }

    #[test]
    fn encoded_message_rejects_length_overflow() {
        let external_values = ExternalValues {
            chunks: Vec::new(),
            total_len: usize::MAX,
        };

        assert!(EncodedMessage::new(MsgKind::Request, 7, b"x", external_values).is_none());

        let mut external_values = ExternalValues {
            chunks: Vec::new(),
            total_len: usize::MAX,
        };
        assert!(external_values.push_bytes(b"x").is_err());
        assert!(external_values.chunks.is_empty());

        let chunks = [Bytes::from_static(b"x")];
        assert!(external_values.push_chunks(&chunks).is_err());
        assert!(external_values.chunks.is_empty());
    }

    #[test]
    fn segments_source_borrows_chunks() {
        let first = Bytes::from_static(b"ab");
        let second = Bytes::from_static(b"cd");
        let second_ptr = second.as_ptr();
        let mut source = Segments::new([first, second]);

        assert!(source.take_chunks(usize::MAX).is_err());
        assert!(source.take_chunks(0).unwrap().is_empty());
        assert_eq!(source.len(), 4);
        assert!(source.finish().is_err());

        let first = source.take_chunks(3).unwrap();
        let last = source.take_chunks(1).unwrap();
        source.finish().unwrap();

        assert_eq!(first, [Bytes::from_static(b"ab"), Bytes::from_static(b"c")]);
        assert_eq!(first[1].as_ptr(), second_ptr);
        assert_eq!(last, [Bytes::from_static(b"d")]);
        assert_eq!(last[0].as_ptr(), second_ptr.wrapping_add(1));
    }

    #[test]
    fn segments_source_reads_fragmented_values_in_order() {
        #[cfg(miri)]
        let count = 64;
        #[cfg(not(miri))]
        let count = 1024;

        let mut source = Segments::new(
            (0..count).flat_map(|_| [Bytes::from_static(b"ab"), Bytes::from_static(b"cd")]),
        );

        for _ in 0..count {
            assert_eq!(source.take_chunks(1).unwrap(), [Bytes::from_static(b"a")]);
            assert_eq!(
                source.take_chunks(2).unwrap(),
                [Bytes::from_static(b"b"), Bytes::from_static(b"c")]
            );
            assert_eq!(source.take_chunks(1).unwrap(), [Bytes::from_static(b"d")]);
        }

        source.finish().unwrap();
    }
}
