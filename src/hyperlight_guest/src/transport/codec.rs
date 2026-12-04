// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Guest-side virtqueue message decoding.

use alloc::vec;
use alloc::vec::Vec;

use hyperlight_common::flatbuffer_wrappers::ExternalValueSource;
use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use hyperlight_common::flatbuffer_wrappers::function_types::{Bytes, FunctionCallResult};
use hyperlight_common::stream::Mux;
use hyperlight_common::transport::{MsgHeader, MsgKind};
use hyperlight_common::virtq::{Segments, VirtqError};

use crate::bail;
use crate::error::{GuestErrorContext, Result};

/// Decode one H2G guest-function request payload, accepting its readers
/// through `mux`.
///
/// Chunked external values retain their H2G slot owners until their final
/// [`Bytes`] clone drops.
pub(super) fn decode_request(
    control_len: u32,
    segments: Segments,
    mux: &mut Mux,
) -> Result<FunctionCall> {
    let (control, mut external_values) = decode_payload(control_len, segments)?;
    FunctionCall::decode(&control, &mut external_values, mux)
        .with_context(|| "failed to decode guest function request")
}

/// Decode one G2H host-function response, accepting a returned reader
/// through `mux`.
///
/// Chunked values retain their transport-backed [`Bytes`] owners.
pub(super) fn decode_response(
    segments: Segments,
    cid: u32,
    mux: &mut Mux,
) -> Result<FunctionCallResult> {
    let (header, payload) = split_header(segments)?;
    if header.kind != MsgKind::Response {
        bail!("Host function response has an invalid message kind");
    }

    if header.cid != cid {
        bail!("Host function response correlation ID mismatch");
    }

    let (control, mut external_values) = decode_payload(header.control_len, payload)?;
    FunctionCallResult::decode(&control, &mut external_values, mux)
        .with_context(|| "failed to decode host function response")
}

/// Apply one H2G `Stream` message payload to `mux`.
///
/// DATA is copied to the heap, so its H2G slots can be reposted while readers hold the bytes.
pub(super) fn recv_stream(control_len: u32, segments: Segments, mux: &mut Mux) -> Result<()> {
    let (control, payloads) = decode_payload(control_len, segments)?;

    mux.recv_records(&control, &mut CopyingSource(payloads))
        .with_context(|| "invalid H2G stream message")
}

/// Supplies external values as heap copies of transport-backed segments.
///
/// TODO: Remove this once the transport can support external values without copying.
struct CopyingSource(Segments);

impl ExternalValueSource for CopyingSource {
    fn take_chunks(&mut self, length: usize) -> anyhow::Result<Vec<Bytes>> {
        if length == 0 {
            return Ok(Vec::new());
        }

        let segments = self
            .0
            .split_to(length)
            .ok_or_else(|| VirtqError::ReceiveTooShort {
                requested: length,
                remaining: self.0.len(),
            })?;
        let mut value = Vec::new();
        value.try_reserve_exact(length)?;
        for segment in segments.iter() {
            value.extend_from_slice(segment);
        }
        Ok(vec![Bytes::from(value)])
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        self.0.finish()
    }
}

fn split_header(mut segments: Segments) -> Result<(MsgHeader, Segments)> {
    let header = segments
        .split_to(MsgHeader::SIZE)
        .context("virtqueue message is missing its header")?
        .into_bytes();

    let Some(header) = MsgHeader::from_bytes(&header) else {
        bail!("Virtqueue message has an invalid header");
    };

    if usize::try_from(header.payload_len).ok() != Some(segments.len()) {
        bail!("Virtqueue message payload length mismatch");
    }

    Ok((header, segments))
}

/// Split control data into a contiguous view while retaining external owners.
fn decode_payload(control_len: u32, mut segments: Segments) -> Result<(Bytes, Segments)> {
    let control = segments
        .split_to(control_len as usize)
        .context("virtqueue message control data is truncated")?
        .into_bytes();

    Ok((control, segments))
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use hyperlight_common::flatbuffer_wrappers::ExternalValueSource;
    use hyperlight_common::flatbuffer_wrappers::function_types::ReturnValue;
    use hyperlight_common::stream::{DEFAULT_WINDOW, Side};
    use hyperlight_common::transport::PendingMessage;

    use super::*;

    fn mux(side: Side) -> Mux {
        Mux::new(side, DEFAULT_WINDOW)
    }

    #[test]
    fn payload_contiguous_control_reuses_storage() {
        // Control and external data share one transport allocation.
        let bytes = Bytes::from_static(b"ctrldata");
        let ptr = bytes.as_ptr();
        let (control, mut source) = decode_payload(4, Segments::single(bytes)).unwrap();

        assert_eq!(&control[..], b"ctrl");
        assert_eq!(control.as_ptr(), ptr);

        // External data outlives the control view.
        let chunks = source.take_chunks(4).unwrap();
        source.finish().unwrap();
        drop(control);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].as_ptr(), ptr.wrapping_add(4));
        assert_eq!(chunks[0].as_ref(), b"data");
    }

    #[test]
    fn payload_fragmented_control_preserves_external_storage() {
        // The control data crosses segment boundaries.
        let boundary = Bytes::from_static(b"rldata");
        let ptr = boundary.as_ptr();
        let segments = Segments::new([
            Bytes::new(),
            Bytes::from_static(b"c"),
            Bytes::new(),
            Bytes::from_static(b"t"),
            boundary,
        ]);

        let (control, mut source) = decode_payload(4, segments).unwrap();
        assert_eq!(&control[..], b"ctrl");

        // Only the control bytes are collected into contiguous storage.
        let chunks = source.take_chunks(4).unwrap();
        source.finish().unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].as_ptr(), ptr.wrapping_add(2));
        assert_eq!(chunks[0].as_ref(), b"data");
    }

    #[test]
    fn payload_rejects_truncated_control() {
        let segments = Segments::single(Bytes::from_static(b"ctr"));
        assert!(decode_payload(4, segments).is_err());
    }

    #[test]
    fn response_byte_chunks_retain_transport_storage() {
        let external = Bytes::from(vec![1, 2, 3, 4]);
        let external_ptr = external.as_ptr();

        let result = FunctionCallResult::new(Ok(ReturnValue::ByteChunks(vec![external.clone()])));
        let mut host = mux(Side::Host);
        let mut buffer = Vec::new();
        let pending = PendingMessage::new_result(result, 7, &mut host).unwrap();
        let msg = pending.encode(&mut buffer).unwrap();

        let segments = Segments::new([
            Bytes::copy_from_slice(msg.header().as_bytes()),
            Bytes::copy_from_slice(msg.control()),
            external,
        ]);

        let decoded = decode_response(segments, 7, &mut mux(Side::Guest))
            .unwrap()
            .into_inner()
            .unwrap();
        let ReturnValue::ByteChunks(chunks) = decoded else {
            panic!("expected ByteChunks response");
        };

        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].as_ptr(), external_ptr);
        assert_eq!(chunks[0].as_ref(), &[1, 2, 3, 4]);
    }

    #[test]
    fn response_rejects_payload_length_mismatch() {
        let result = FunctionCallResult::new(Ok(ReturnValue::UInt(17)));
        let mut host = mux(Side::Host);
        let mut buffer = Vec::new();
        let pending = PendingMessage::new_result(result, 7, &mut host).unwrap();
        let message = pending.encode(&mut buffer).unwrap();
        let control = message.control();

        let len = u32::try_from(control.len()).unwrap();

        let segments = |payload_len, control_len| {
            let header = MsgHeader::new(MsgKind::Response, 7, payload_len, control_len);
            Segments::new([
                Bytes::copy_from_slice(header.as_bytes()),
                Bytes::copy_from_slice(control),
            ])
        };

        let decode = |payload_len, control_len| {
            decode_response(segments(payload_len, control_len), 7, &mut mux(Side::Guest))
        };

        let error = |payload_len, control_len| match decode(payload_len, control_len) {
            Ok(_) => panic!("expected a decode error"),
            Err(error) => error.message,
        };

        assert!(decode(len, len).is_ok());
        for payload_len in [len - 1, len + 1] {
            assert_eq!(
                error(payload_len, len - 1),
                "Virtqueue message payload length mismatch"
            );
        }
        assert_eq!(
            error(len, len + 1),
            "Virtqueue message has an invalid header"
        );
    }

    #[test]
    fn request_byte_chunks_retain_transport_storage() {
        use hyperlight_common::flatbuffer_wrappers::function_call::{
            FunctionCallType, OutgoingCall,
        };
        use hyperlight_common::flatbuffer_wrappers::function_types::{ParameterValue, ReturnType};
        use hyperlight_common::func::Arguments;

        let external = Bytes::from(vec![1, 2, 3, 4]);
        let external_ptr = external.as_ptr();
        let call = OutgoingCall::new(
            "echo",
            external.as_ref().into_parameters(),
            FunctionCallType::Guest,
            ReturnType::ByteChunks,
        );
        let mut host = mux(Side::Host);
        let mut buffer = Vec::new();
        let pending = PendingMessage::new_call(call, 1, &mut host).unwrap();
        let msg = pending.encode(&mut buffer).unwrap();
        let control_len = msg.header().control_len;
        let segments = Segments::new([Bytes::copy_from_slice(msg.control()), external.clone()]);

        let decoded = decode_request(control_len, segments, &mut mux(Side::Guest)).unwrap();
        assert_eq!(decoded.function_name, "echo");
        let ParameterValue::ByteChunks(chunks) =
            decoded.parameters.unwrap().into_iter().next().unwrap()
        else {
            panic!("expected ByteChunks parameter");
        };

        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].as_ptr(), external_ptr);
        assert_eq!(chunks[0].as_ref(), &[1, 2, 3, 4]);
    }

    #[cfg(feature = "streams")]
    #[test]
    fn stream_data_is_copied_out_of_transport_storage() {
        use core::pin::pin;
        use core::task::{Context, Poll, Waker};

        use hyperlight_common::flatbuffer_wrappers::function_call::{
            FunctionCallType, OutgoingCall,
        };
        use hyperlight_common::flatbuffer_wrappers::function_types::{ParameterValue, ReturnType};
        use hyperlight_common::func::Arguments;
        use hyperlight_common::stream;

        let mut host = mux(Side::Host);
        let mut guest = mux(Side::Guest);
        let mut buffer = Vec::new();
        let mut cx = Context::from_waker(Waker::noop());

        let (reader, mut writer) = stream::new::<u8>();
        let written = pin!(writer.write(b"data")).poll(&mut cx);
        assert!(matches!(written, Poll::Ready(Ok(4))));

        let call = OutgoingCall::new(
            "read",
            reader.into_parameters(),
            FunctionCallType::Guest,
            ReturnType::Void,
        );

        let pending = PendingMessage::new_call(call, 1, &mut host).unwrap();
        let msg = pending.encode(&mut buffer).unwrap();
        let segments = Segments::single(Bytes::copy_from_slice(msg.control()));
        let call = decode_request(msg.header().control_len, segments, &mut guest).unwrap();

        drop(msg);
        pending.settle(Ok(())).unwrap();

        let Some(ParameterValue::StreamReader(mut reader)) = call.parameters.unwrap().pop() else {
            panic!("expected a reader parameter");
        };

        let pending = PendingMessage::next_stream(&mut host, 4096).unwrap();
        let msg = pending.encode(&mut buffer).unwrap();
        let external: Vec<u8> = msg.external_chunks().flatten().copied().collect();
        let external = Bytes::from(external);
        let external_ptr = external.as_ptr();
        let segments = Segments::new([Bytes::copy_from_slice(msg.control()), external]);

        recv_stream(msg.header().control_len, segments, &mut guest).unwrap();

        let Poll::Ready(Ok(Some(chunk))) = pin!(reader.read_chunk()).poll(&mut cx) else {
            panic!("expected a DATA chunk");
        };

        assert_eq!(chunk.as_ref(), b"data");
        assert_ne!(chunk.as_ptr(), external_ptr);
    }
}
