// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Shared guest and host transport protocol.
//!
//! Every logical message starts with this fixed header. It enables message type
//! discrimination, request/response correlation, and payload length validation.

use alloc::vec::Vec;

use anyhow::{Context, Result};
pub use bytes::Buf;
use bytes::Bytes;
use smallvec::{SmallVec, smallvec};

use crate::flatbuffer_wrappers::function_call::OutgoingCall;
use crate::flatbuffer_wrappers::function_types::FunctionCallResult;
use crate::flatbuffer_wrappers::{ExternalValueSink, ExternalValueSource};
use crate::stream::{BatchEncoder, Mux, Record, StatusFlags, Transfer};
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
}

impl TryFrom<u8> for MsgKind {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Request),
            0x02 => Ok(Self::Response),
            0x03 => Ok(Self::Stream),
            0x06 => Ok(Self::Log),
            other => Err(other),
        }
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

/// Message contents and prepared stream changes held until publication settles.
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
    Call {
        cid: u32,
        call: OutgoingCall<'a>,
        xfers: SmallVec<[Transfer; 4]>,
    },
    Result {
        cid: u32,
        result: FunctionCallResult,
        xfers: SmallVec<[Transfer; 4]>,
    },
    Stream {
        records: SmallVec<[Record; 8]>,
        payloads: SmallVec<[Bytes; 4]>,
    },
}

impl<'a> PendingMessage<'a> {
    /// Hold `call` and prepare its reader transfers for publication as `cid`.
    ///
    /// A call whose reader slots do not match its readers fails before `streams` changes. A
    /// failure closes the call's readers.
    pub fn new_call(call: OutgoingCall<'a>, cid: u32, streams: &'a mut Mux) -> Result<Self> {
        call.check()?;
        let xfers = streams.prepare_transfers(call.readers())?;

        let body = PendingBody::Call { call, cid, xfers };
        Ok(Self { streams, body })
    }

    /// Own `result` and prepare its reader transfers for publication as `cid`.
    pub fn new_result(result: FunctionCallResult, cid: u32, streams: &'a mut Mux) -> Result<Self> {
        let xfers = streams.prepare_transfers(result.readers())?;

        let body = PendingBody::Result { result, cid, xfers };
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
    pub fn next_stream(mux: &'a mut Mux, max_len: usize) -> Option<Self> {
        let avail = max_len.checked_sub(MsgHeader::SIZE)?.min(u32::MAX as usize);
        let mut records = SmallVec::new();
        let mut payloads = SmallVec::new();

        mux.prepare_records(avail, &mut records, &mut payloads);
        Self::from_records(mux, records, payloads)
    }

    /// Prepare a STATUS message when the guest's activity flags changed.
    ///
    /// `status` has the task flags, and the Mux adds READY for pending records and ACTIVE for live
    /// streams. Returns `None` when STATUS is unchanged, on the host, or after the Mux failed.
    pub fn new_status(mux: &'a mut Mux, status: StatusFlags) -> Option<Self> {
        let record = mux.pending_status(status)?;
        Self::from_records(mux, smallvec![record], SmallVec::new())
    }

    /// Wrap records that [`Self::next_stream`] or [`Self::new_status`] picked, or return `None`
    /// for an empty batch.
    fn from_records(
        streams: &'a mut Mux,
        records: SmallVec<[Record; 8]>,
        payloads: SmallVec<[Bytes; 4]>,
    ) -> Option<Self> {
        if records.is_empty() {
            return None;
        }

        let body = PendingBody::Stream { records, payloads };
        Some(Self { streams, body })
    }

    /// Encode a complete wire view, borrowing external bytes from the message contents.
    ///
    /// Reuse the view for retries. Drop it before settling the publication.
    pub fn encode<'m>(&'m self, buffer: &'m mut Vec<u8>) -> Result<EncodedMessage<'m>> {
        let mut externals = ExternalValues::new();

        let (kind, cid, control) = match &self.body {
            PendingBody::Call { call, cid, xfers } => {
                let control = call.encode(buffer, &mut externals, xfers)?;
                (MsgKind::Request, *cid, control)
            }
            PendingBody::Result { result, cid, xfers } => {
                let control = result.encode(buffer, &mut externals, xfers)?;
                (MsgKind::Response, *cid, control)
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
                        let readers = call.into_readers();
                        self.streams
                            .commit_transfers(readers.into_iter().zip(xfers));
                    }
                    PendingBody::Result { result, xfers, .. } => {
                        let readers = result.into_readers();
                        self.streams.commit_transfers(readers.zip(xfers));
                    }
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

    #[cfg(not(loom))]
    mod calls {
        use alloc::sync::Arc;

        use super::*;
        use crate::flatbuffer_wrappers::function_call::{
            FunctionCall, FunctionCallType, OutgoingCall,
        };
        use crate::flatbuffer_wrappers::function_types::{Value, ValueRef, smallvec};
        use crate::func::{Readers, with_value_args};
        use crate::stream::{self, DEFAULT_WINDOW, Mux, Side};

        #[test]
        fn external_chunks_point_at_caller_storage() {
            let bytes = [1, 2, 3];
            let chunks = [Bytes::from_static(b"de"), Bytes::from_static(b"f")];
            let slices: [&[u8]; 2] = [b"g", b"hi"];
            let args = [
                ValueRef::Bytes(&bytes),
                ValueRef::Chunks(&chunks),
                ValueRef::ByteSlices(&slices),
            ];
            let call = OutgoingCall::new("f", &args, Readers::new(), FunctionCallType::Guest, &[]);
            let mut mux = Mux::new(Side::Host, DEFAULT_WINDOW);
            let mut buffer = Vec::new();
            let pending = PendingMessage::new_call(call, 1, &mut mux).unwrap();
            let message = pending.encode(&mut buffer).unwrap();
            let ptrs: Vec<_> = message.external_chunks().map(<[u8]>::as_ptr).collect();

            assert_eq!(
                ptrs,
                [
                    bytes.as_ptr(),
                    chunks[0].as_ptr(),
                    chunks[1].as_ptr(),
                    slices[0].as_ptr(),
                    slices[1].as_ptr(),
                ]
            );

            let mut externals =
                Segments::new(message.external_chunks().map(Bytes::copy_from_slice));
            let mut peer = Mux::new(Side::Guest, DEFAULT_WINDOW);
            let call = FunctionCall::decode(message.control(), &mut externals, &mut peer).unwrap();

            assert_eq!(
                call.parameters[..],
                [
                    Value::ByteChunks(vec![Bytes::copy_from_slice(&bytes)]),
                    Value::ByteChunks(chunks.to_vec()),
                    Value::ByteChunks(vec![Bytes::from_static(b"g"), Bytes::from_static(b"hi")]),
                ]
            );
        }

        #[test]
        fn byte_forms_encode_identically() {
            fn encode(arg: ValueRef<'_>) -> (Vec<u8>, Vec<u8>) {
                let args = [arg];
                let call =
                    OutgoingCall::new("f", &args, Readers::new(), FunctionCallType::Guest, &[]);
                let mut mux = Mux::new(Side::Host, DEFAULT_WINDOW);
                let mut buffer = Vec::new();
                let pending = PendingMessage::new_call(call, 1, &mut mux).unwrap();
                let message = pending.encode(&mut buffer).unwrap();
                let external = message.external_chunks().flatten().copied().collect();

                (message.control().to_vec(), external)
            }

            let chunks = [Bytes::from_static(b"ab"), Bytes::from_static(b"c")];
            let slices: [&[u8]; 2] = [b"a", b"bc"];
            let expected = encode(ValueRef::Bytes(b"abc"));

            assert_eq!(encode(ValueRef::Chunks(&chunks)), expected);
            assert_eq!(encode(ValueRef::ByteSlices(&slices)), expected);
        }

        #[test]
        fn value_args_keep_reader_order() {
            let (a, _a) = stream::new();
            let (b, _b) = stream::new();
            let pipes = [Arc::clone(a.pipe()), Arc::clone(b.pipe())];
            let values = smallvec![
                Value::StreamReader(a),
                Value::String("s".into()),
                Value::StreamReader(b),
                Value::Int(1),
            ];

            with_value_args(values, |args, readers| {
                assert_eq!(
                    args,
                    [
                        ValueRef::StreamReader,
                        ValueRef::String("s"),
                        ValueRef::StreamReader,
                        ValueRef::Int(1),
                    ]
                );
                assert_eq!(readers.len(), 2);
                assert!(Arc::ptr_eq(readers[0].pipe(), &pipes[0]));
                assert!(Arc::ptr_eq(readers[1].pipe(), &pipes[1]));
            });
        }

        #[cfg(feature = "streams")]
        mod readers {
            use core::assert_matches;
            use core::pin::pin;
            use core::task::{Context, Poll, Waker};

            use super::*;
            use crate::flatbuffer_wrappers::function_types::Values;
            use crate::func::SupportedType;
            use crate::future::{self, FutureReader};
            use crate::stream::{MAX_TRANSFERS, StreamError, StreamReader, StreamWriter};

            fn pair() -> (Mux, Mux) {
                (
                    Mux::new(Side::Host, DEFAULT_WINDOW),
                    Mux::new(Side::Guest, DEFAULT_WINDOW),
                )
            }

            fn cx() -> Context<'static> {
                Context::from_waker(Waker::noop())
            }

            /// A local stream holding `data`, and its writer.
            fn holding(data: &[u8]) -> (StreamReader<u8>, StreamWriter<u8>) {
                let (reader, mut writer) = stream::new();
                let written = pin!(writer.write(data)).poll(&mut cx());
                assert_matches!(written, Poll::Ready(Ok(n)) if n == data.len());
                (reader, writer)
            }

            /// Poll one write to `writer`.
            fn write(writer: &mut StreamWriter<u8>) -> Poll<Result<usize, StreamError>> {
                pin!(writer.write(b"x")).poll(&mut cx())
            }

            /// Read up to `len` buffered bytes from `reader`.
            fn read(reader: &StreamReader<u8>, len: usize) -> Vec<u8> {
                let mut buf = vec![0; len];
                let Poll::Ready(Ok(n)) = reader.pipe().poll_read(&mut cx(), &mut buf) else {
                    panic!("expected buffered bytes");
                };
                buf.truncate(n);
                buf
            }

            /// Publish `out` and return its control data and external values.
            fn publish(out: PendingMessage<'_>) -> (Vec<u8>, Segments) {
                let mut buffer = Vec::new();
                let message = out.encode(&mut buffer).unwrap();
                let control = message.control().to_vec();
                let externals = message.external_chunks().map(Bytes::copy_from_slice);
                let externals = Segments::new(externals);

                drop(message);
                out.settle(Ok(())).unwrap();
                (control, externals)
            }

            /// Publish a call moving `readers` out of `from` and decode it on `to`.
            fn send(from: &mut Mux, to: &mut Mux, readers: Readers) -> Values {
                let pending = PendingMessage::new_call(OutgoingCall::moving(readers), 1, from);
                let (control, mut externals) = publish(pending.unwrap());
                FunctionCall::decode(&control, &mut externals, to)
                    .unwrap()
                    .parameters
            }

            /// Deliver the pending stream records of `from` to `to`.
            fn flush(from: &mut Mux, to: &mut Mux) {
                let out = PendingMessage::next_stream(from, 4096).unwrap();
                let (control, mut payloads) = publish(out);
                to.recv_records(&control, &mut payloads).unwrap();
            }

            /// Take the reader from `value`.
            fn reader(value: Value) -> StreamReader<u8> {
                StreamReader::from_value(value).unwrap()
            }

            /// Whether `mux` still accepts a call moving a reader.
            fn usable(mux: &mut Mux) -> bool {
                let call = OutgoingCall::moving(smallvec![stream::new().0]);
                PendingMessage::new_call(call, 2, mux).is_ok()
            }

            #[test]
            fn slots_take_readers_in_order() {
                let (mut host, mut guest) = pair();
                let (a, _a) = holding(b"a");
                let (b, _b) = holding(b"b");
                let chunks = [Bytes::from_static(b"cd")];
                let args = [
                    ValueRef::String("s"),
                    ValueRef::StreamReader,
                    ValueRef::Bytes(b"xy"),
                    ValueRef::StreamReader,
                    ValueRef::Chunks(&chunks),
                    ValueRef::Int(3),
                ];
                let call =
                    OutgoingCall::new("f", &args, smallvec![a, b], FunctionCallType::Guest, &[]);
                let (control, mut externals) =
                    publish(PendingMessage::new_call(call, 1, &mut host).unwrap());
                let mut params = FunctionCall::decode(&control, &mut externals, &mut guest)
                    .unwrap()
                    .parameters
                    .into_iter();

                flush(&mut host, &mut guest);

                assert_eq!(params.next(), Some(Value::String("s".into())));
                assert_eq!(read(&reader(params.next().unwrap()), 8), b"a");
                assert_eq!(
                    params.next(),
                    Some(Value::ByteChunks(vec![Bytes::from_static(b"xy")]))
                );
                assert_eq!(read(&reader(params.next().unwrap()), 8), b"b");
                assert_eq!(params.next(), Some(Value::ByteChunks(chunks.to_vec())));
                assert_eq!(params.next(), Some(Value::Int(3)));
                assert!(params.next().is_none());
            }

            #[test]
            fn rejected_calls_close_their_readers_and_keep_the_session() {
                let (mut host, _) = pair();

                // More slots than readers, and more readers than slots.
                for slots in [2, 0] {
                    let (a, mut a_writer) = stream::new();
                    let args = [ValueRef::StreamReader; 2];
                    let call = OutgoingCall::new(
                        "f",
                        &args[..slots],
                        smallvec![a],
                        FunctionCallType::Guest,
                        &[],
                    );

                    let err = PendingMessage::new_call(call, 1, &mut host).err().unwrap();
                    assert_eq!(
                        err.to_string(),
                        alloc::format!("Reader count mismatch: slots {slots}, readers 1")
                    );
                    assert_matches!(
                        write(&mut a_writer),
                        Poll::Ready(Err(StreamError::ReaderClosed))
                    );
                }

                let (readers, mut writers): (Readers, Vec<_>) =
                    (0..=MAX_TRANSFERS).map(|_| stream::new()).unzip();

                assert!(
                    PendingMessage::new_call(OutgoingCall::moving(readers), 1, &mut host).is_err()
                );
                for writer in &mut writers {
                    assert_matches!(write(writer), Poll::Ready(Err(StreamError::ReaderClosed)));
                }

                assert!(usable(&mut host));
            }

            #[test]
            fn encode_failure_closes_readers_and_keeps_the_session() {
                static MIB: [u8; 1 << 20] = [0; 1 << 20];

                let (mut host, _) = pair();
                let (a, mut a_writer) = stream::new();
                // More than 4 GiB of external bytes, borrowed from one buffer.
                let slices = vec![&MIB[..]; 4097];
                let args = [ValueRef::StreamReader, ValueRef::ByteSlices(&slices)];
                let call =
                    OutgoingCall::new("f", &args, smallvec![a], FunctionCallType::Guest, &[]);
                let pending = PendingMessage::new_call(call, 1, &mut host).unwrap();
                let mut buffer = Vec::new();

                assert!(pending.encode(&mut buffer).is_err());
                drop(pending);

                assert_matches!(
                    write(&mut a_writer),
                    Poll::Ready(Err(StreamError::ReaderClosed))
                );
                assert!(usable(&mut host));
            }

            #[test]
            fn retried_encoding_commits_each_reader_once() {
                let (mut host, mut guest) = pair();
                let (a, mut a_writer) = stream::new();
                let (b, mut b_writer) = stream::new();
                let call = OutgoingCall::moving(smallvec![a, b]);
                let pending = PendingMessage::new_call(call, 1, &mut host).unwrap();
                let mut buffer = Vec::new();

                let first = pending.encode(&mut buffer).unwrap().control().to_vec();
                let (control, mut externals) = publish(pending);
                assert_eq!(control, first);

                let mut params = FunctionCall::decode(&control, &mut externals, &mut guest)
                    .unwrap()
                    .parameters
                    .into_iter()
                    .map(reader);

                assert_matches!(write(&mut a_writer), Poll::Ready(Ok(1)));
                assert_matches!(write(&mut b_writer), Poll::Ready(Ok(1)));
                flush(&mut host, &mut guest);

                assert_eq!(read(&params.next().unwrap(), 8), b"x");
                assert_eq!(read(&params.next().unwrap(), 8), b"x");
            }

            #[test]
            fn failed_publication_closes_readers() {
                use crate::virtq::VirtqError;

                for (error, keeps_session) in [
                    (VirtqError::Backpressure, true),
                    (VirtqError::MemoryWriteError, false),
                ] {
                    let (mut host, _) = pair();
                    let (a, mut a_writer) = stream::new();
                    let call = OutgoingCall::moving(smallvec![a]);
                    let pending = PendingMessage::new_call(call, 1, &mut host).unwrap();

                    assert!(pending.settle(Err::<(), _>(error)).is_err());
                    assert_matches!(
                        write(&mut a_writer),
                        Poll::Ready(Err(StreamError::ReaderClosed))
                    );
                    assert_eq!(usable(&mut host), keeps_session);
                }
            }

            #[test]
            fn returning_reader_keeps_its_consumed_position() {
                let (mut host, mut guest) = pair();
                let (a, _a) = holding(b"abcdef");

                let a = reader(send(&mut host, &mut guest, smallvec![a]).remove(0));
                flush(&mut host, &mut guest);
                assert_eq!(read(&a, 2), b"ab");

                let call = OutgoingCall::moving(smallvec![a]);
                let (control, mut externals) =
                    publish(PendingMessage::new_call(call, 1, &mut guest).unwrap());

                // Guest call to `f`, no return types, StreamReader of host sid 1 at position 2.
                assert_eq!(control, [1, b'f', 0, 0, 1, 9, 2, 2]);

                let mut params = FunctionCall::decode(&control, &mut externals, &mut host)
                    .unwrap()
                    .parameters;
                assert_eq!(read(&reader(params.remove(0)), 8), b"cdef");
            }

            #[test]
            fn future_in_a_slot_resolves_on_the_peer() {
                let (mut host, mut guest) = pair();
                let (future, writer) = future::new::<String>();

                let mut params = send(&mut host, &mut guest, smallvec![future.into_stream()]);
                let future = FutureReader::<String>::from_value(params.remove(0)).unwrap();

                writer.write("done".into()).unwrap();
                flush(&mut host, &mut guest);

                let read = pin!(future.into_future()).poll(&mut cx());
                assert_matches!(read, Poll::Ready(Ok(value)) if value == "done");
            }
        }
    }
}
