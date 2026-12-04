// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use anyhow::{Error, Result, anyhow, bail};
pub use bytes::Bytes;
use serde::{Deserialize, Serialize};
#[cfg(feature = "tracing")]
use tracing::{Span, instrument};

use super::codec::{ExternalValueSink, ExternalValueSource, control_cap};
use super::guest_error::GuestError;
#[cfg(feature = "fuzzing")]
use super::util::arbitrary_byte_chunks;
use super::util::try_byte_chunks_len;
use super::wire::{WireResult, WireValue, decode_value, encode_capped};
use crate::stream::{Mux, StreamReader, Transfer};

pub struct FunctionCallResult(core::result::Result<ReturnValue, GuestError>);

impl FunctionCallResult {
    /// Encode control data and supply a borrowed byte value to `external_values`.
    ///
    /// `transfer` describes the result's reader, when present.
    pub(crate) fn encode<'a, 'b, S>(
        &'a self,
        buffer: &'b mut Vec<u8>,
        external_values: &mut S,
        transfer: Option<Transfer>,
    ) -> Result<&'b [u8]>
    where
        S: ExternalValueSink<'a> + ?Sized,
    {
        let external_len = match &self.0 {
            Ok(ReturnValue::ByteChunks(v)) => try_byte_chunks_len(v)
                .ok_or_else(|| anyhow!("External ByteChunks length overflow"))?,
            _ => 0,
        };

        let cap = control_cap(external_len)?;
        encode_capped(&self.wire(transfer)?, buffer, cap)?;

        if let Ok(ReturnValue::ByteChunks(value)) = &self.0 {
            external_values.push_chunks(value)?;
        }

        Ok(buffer.as_slice())
    }

    pub fn new(value: core::result::Result<ReturnValue, GuestError>) -> Self {
        FunctionCallResult(value)
    }

    pub fn into_inner(self) -> core::result::Result<ReturnValue, GuestError> {
        self.0
    }

    /// Decode control data, receiving a reader or taking a byte value from `external_values`.
    ///
    /// A failure closes the received reader. A result moves at most one reader, so `streams`
    /// stays usable.
    pub fn decode<S>(control: &[u8], external_values: &mut S, streams: &mut Mux) -> Result<Self>
    where
        S: ExternalValueSource + ?Sized,
    {
        let result = match decode_value(control)? {
            WireResult::Ok(value) => Ok(decode_return_value(value, external_values, streams)?),
            WireResult::Err { code, message } => {
                Err(GuestError::new(code.into(), message.to_string()))
            }
        };

        external_values.finish()?;
        Ok(FunctionCallResult(result))
    }

    /// Borrow the returned reader.
    pub fn reader(&self) -> Option<&StreamReader<u8>> {
        match &self.0 {
            Ok(ReturnValue::StreamReader(reader)) => Some(reader),
            _ => None,
        }
    }

    /// Take the returned reader to commit its transfer.
    pub(crate) fn into_reader(self) -> Option<StreamReader<u8>> {
        match self.0 {
            Ok(ReturnValue::StreamReader(reader)) => Some(reader),
            _ => None,
        }
    }

    /// The result's control data with its prepared reader transfer.
    fn wire(&self, transfer: Option<Transfer>) -> Result<WireResult<'_>> {
        Ok(match &self.0 {
            Ok(value) => WireResult::Ok(WireValue::from_return(value, transfer)?),
            Err(error) => WireResult::Err {
                code: error.code.into(),
                message: &error.message,
            },
        })
    }
}

/// Supported parameter types with values for function calling.
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq)]
pub enum ParameterValue {
    /// i32
    Int(i32),
    /// u32
    UInt(u32),
    /// i64
    Long(i64),
    /// i64
    ULong(u64),
    /// f32
    Float(f32),
    /// f64
    Double(f64),
    /// String
    String(String),
    /// bool
    Bool(bool),
    /// One logical byte sequence represented as chunks.
    ///
    /// Chunk boundaries are a storage detail and may change during transport.
    /// They do not delimit messages or values.
    ByteChunks(
        #[cfg_attr(feature = "fuzzing", arbitrary(with = arbitrary_byte_chunks))] Vec<Bytes>,
    ),
    /// A stream reader, which moves to the callee.
    #[cfg_attr(feature = "fuzzing", arbitrary(skip))]
    StreamReader(StreamReader<u8>),
}

/// Supported parameter types for function calling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(C)]
pub enum ParameterType {
    /// i32
    Int,
    /// u32
    UInt,
    /// i64
    Long,
    /// u64
    ULong,
    /// f32
    Float,
    /// f64
    Double,
    /// String
    String,
    /// bool
    Bool,
    /// One logical byte sequence represented as chunks.
    ByteChunks,
    /// A stream reader.
    StreamReader,
}

/// Supported return types with values from function calling.
#[derive(Debug, PartialEq)]
pub enum ReturnValue {
    /// i32
    Int(i32),
    /// u32
    UInt(u32),
    /// i64
    Long(i64),
    /// u64
    ULong(u64),
    /// f32
    Float(f32),
    /// f64
    Double(f64),
    /// String
    String(String),
    /// bool
    Bool(bool),
    /// ()
    Void(()),
    /// One logical byte sequence represented as chunks.
    ///
    /// Chunk boundaries are a storage detail and may change during transport.
    /// They do not delimit messages or values.
    ByteChunks(Vec<Bytes>),
    /// A stream reader, which moves to the caller.
    StreamReader(StreamReader<u8>),
}

/// Supported return types from function calling. Variant order is the wire tag.
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(C)]
pub enum ReturnType {
    /// i32
    #[default]
    Int,
    /// u32
    UInt,
    /// i64
    Long,
    /// u64
    ULong,
    /// f32
    Float,
    /// f64
    Double,
    /// String
    String,
    /// bool
    Bool,
    /// ()
    Void,
    /// One logical byte sequence represented as chunks.
    ByteChunks,
    /// A stream reader.
    StreamReader,
}

impl ReturnType {
    /// A reader result requires stream support even when the call takes no readers.
    pub(crate) fn check_supported(self) -> Result<()> {
        if !cfg!(feature = "streams") && self == Self::StreamReader {
            return Err(crate::stream::ProtocolError::Disabled.into());
        }

        Ok(())
    }
}

/// Convert a declared external byte length, which delimits the value in the ordered external
/// values.
fn external_length(length: u64) -> Result<usize> {
    usize::try_from(length)
        .map_err(|_| anyhow!("External byte length {length} does not fit in usize"))
}

/// Take a `ByteChunks` value of the declared `length`. Sources define chunk boundaries.
fn decode_byte_chunks<S>(length: u64, externals: &mut S) -> Result<Vec<Bytes>>
where
    S: ExternalValueSource + ?Sized,
{
    let length = external_length(length)?;
    let value = externals.take_chunks(length)?;
    let actual = try_byte_chunks_len(&value)
        .ok_or_else(|| anyhow!("External ByteChunks length overflow"))?;

    if actual != length {
        bail!("External ByteChunks length mismatch: declared {length}, received {actual}",);
    }
    Ok(value)
}

pub(super) fn decode_parameter_value<S>(
    value: WireValue<'_>,
    externals: &mut S,
    streams: &mut Mux,
) -> Result<ParameterValue>
where
    S: ExternalValueSource + ?Sized,
{
    Ok(match value {
        WireValue::Int(v) => ParameterValue::Int(v),
        WireValue::UInt(v) => ParameterValue::UInt(v),
        WireValue::Long(v) => ParameterValue::Long(v),
        WireValue::ULong(v) => ParameterValue::ULong(v),
        WireValue::Float(v) => ParameterValue::Float(v),
        WireValue::Double(v) => ParameterValue::Double(v),
        WireValue::String(v) => ParameterValue::String(v.to_string()),
        WireValue::Bool(v) => ParameterValue::Bool(v),
        WireValue::Void => bail!("Void is not a valid parameter value"),
        WireValue::ExternalBytes { length } => {
            ParameterValue::ByteChunks(decode_byte_chunks(length, externals)?)
        }
        WireValue::StreamReader(xfer) => ParameterValue::StreamReader(streams.recv_transfer(xfer)?),
    })
}

fn decode_return_value<S>(
    value: WireValue<'_>,
    externals: &mut S,
    streams: &mut Mux,
) -> Result<ReturnValue>
where
    S: ExternalValueSource + ?Sized,
{
    Ok(match value {
        WireValue::Int(v) => ReturnValue::Int(v),
        WireValue::UInt(v) => ReturnValue::UInt(v),
        WireValue::Long(v) => ReturnValue::Long(v),
        WireValue::ULong(v) => ReturnValue::ULong(v),
        WireValue::Float(v) => ReturnValue::Float(v),
        WireValue::Double(v) => ReturnValue::Double(v),
        WireValue::String(v) => ReturnValue::String(v.to_string()),
        WireValue::Bool(v) => ReturnValue::Bool(v),
        WireValue::Void => ReturnValue::Void(()),
        WireValue::ExternalBytes { length } => {
            ReturnValue::ByteChunks(decode_byte_chunks(length, externals)?)
        }
        WireValue::StreamReader(xfer) => ReturnValue::StreamReader(streams.recv_transfer(xfer)?),
    })
}

impl From<&ParameterValue> for ParameterType {
    #[cfg_attr(feature = "tracing", instrument(skip_all, parent = Span::current(), level= "Trace"))]
    fn from(value: &ParameterValue) -> Self {
        match *value {
            ParameterValue::Int(_) => ParameterType::Int,
            ParameterValue::UInt(_) => ParameterType::UInt,
            ParameterValue::Long(_) => ParameterType::Long,
            ParameterValue::ULong(_) => ParameterType::ULong,
            ParameterValue::Float(_) => ParameterType::Float,
            ParameterValue::Double(_) => ParameterType::Double,
            ParameterValue::String(_) => ParameterType::String,
            ParameterValue::Bool(_) => ParameterType::Bool,
            ParameterValue::ByteChunks(_) => ParameterType::ByteChunks,
            ParameterValue::StreamReader(_) => ParameterType::StreamReader,
        }
    }
}

impl TryFrom<ParameterValue> for i32 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::Int(v) => Ok(v),
            _ => {
                bail!("Unexpected parameter value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ParameterValue> for u32 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::UInt(v) => Ok(v),
            _ => {
                bail!("Unexpected parameter value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ParameterValue> for i64 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::Long(v) => Ok(v),
            _ => {
                bail!("Unexpected parameter value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ParameterValue> for u64 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::ULong(v) => Ok(v),
            _ => {
                bail!("Unexpected parameter value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ParameterValue> for f32 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::Float(v) => Ok(v),
            _ => {
                bail!("Unexpected parameter value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ParameterValue> for f64 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::Double(v) => Ok(v),
            _ => {
                bail!("Unexpected parameter value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ParameterValue> for String {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::String(v) => Ok(v),
            _ => {
                bail!("Unexpected parameter value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ParameterValue> for bool {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::Bool(v) => Ok(v),
            _ => {
                bail!("Unexpected parameter value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ParameterValue> for Vec<Bytes> {
    type Error = Error;

    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::ByteChunks(v) => Ok(v),
            _ => bail!("Unexpected parameter value type: {:?}", value),
        }
    }
}

impl TryFrom<ParameterValue> for StreamReader<u8> {
    type Error = Error;

    fn try_from(value: ParameterValue) -> Result<Self> {
        match value {
            ParameterValue::StreamReader(v) => Ok(v),
            _ => bail!("Unexpected parameter value type: {:?}", value),
        }
    }
}

impl TryFrom<ReturnValue> for i32 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::Int(v) => Ok(v),
            _ => {
                bail!("Unexpected return value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ReturnValue> for u32 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::UInt(v) => Ok(v),
            _ => {
                bail!("Unexpected return value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ReturnValue> for i64 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::Long(v) => Ok(v),
            _ => {
                bail!("Unexpected return value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ReturnValue> for u64 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::ULong(v) => Ok(v),
            _ => {
                bail!("Unexpected return value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ReturnValue> for f32 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::Float(v) => Ok(v),
            _ => {
                bail!("Unexpected return value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ReturnValue> for f64 {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::Double(v) => Ok(v),
            _ => {
                bail!("Unexpected return value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ReturnValue> for String {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::String(v) => Ok(v),
            _ => {
                bail!("Unexpected return value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ReturnValue> for bool {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::Bool(v) => Ok(v),
            _ => {
                bail!("Unexpected return value type: {:?}", value)
            }
        }
    }
}

impl TryFrom<ReturnValue> for Vec<Bytes> {
    type Error = Error;

    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::ByteChunks(v) => Ok(v),
            _ => bail!("Unexpected return value type: {:?}", value),
        }
    }
}

impl TryFrom<ReturnValue> for StreamReader<u8> {
    type Error = Error;

    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::StreamReader(v) => Ok(v),
            _ => bail!("Unexpected return value type: {:?}", value),
        }
    }
}

impl TryFrom<ReturnValue> for () {
    type Error = Error;
    #[cfg_attr(feature = "tracing", instrument(err(Debug), skip_all, parent = Span::current(), level= "Trace"))]
    fn try_from(value: ReturnValue) -> Result<Self> {
        match value {
            ReturnValue::Void(()) => Ok(()),
            _ => {
                bail!("Unexpected return value type: {:?}", value)
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use alloc::vec;

    use super::super::guest_error::ErrorCode;
    use super::*;
    use crate::stream::{DEFAULT_WINDOW, Side};
    use crate::transport::PendingMessage;
    use crate::virtq::Segments;

    /// Encode `result` and return its control data and external values.
    fn encode(result: FunctionCallResult) -> Result<(Vec<u8>, Segments)> {
        let mut mux = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let mut buffer = Vec::new();
        let pending = PendingMessage::new_result(result, 1, &mut mux)?;
        let message = pending.encode(&mut buffer)?;

        Ok((
            message.control().to_vec(),
            Segments::new(message.external_chunks().map(Bytes::copy_from_slice)),
        ))
    }

    /// Decode a result from `control` and `external_values`.
    fn decode(
        control: &[u8],
        external_values: &mut impl ExternalValueSource,
    ) -> Result<FunctionCallResult> {
        let mut mux = Mux::new(Side::Host, DEFAULT_WINDOW);
        FunctionCallResult::decode(control, external_values, &mut mux)
    }

    #[test]
    fn encode_success_result() {
        let (control, mut external_values) =
            encode(FunctionCallResult::new(Ok(ReturnValue::Int(42)))).unwrap();

        let function_call_result = decode(&control, &mut external_values).unwrap();

        let result = function_call_result.into_inner().unwrap();
        assert_eq!(result, ReturnValue::Int(42));
    }

    #[test]
    fn encode_error_result() {
        let test_error = GuestError::new(
            ErrorCode::GuestFunctionNotFound,
            "Function not found".to_string(),
        );

        let (control, mut external_values) =
            encode(FunctionCallResult::new(Err(test_error.clone()))).unwrap();

        let function_call_result = decode(&control, &mut external_values).unwrap();

        let error = function_call_result.into_inner().unwrap_err();
        assert_eq!(error.code, test_error.code);
        assert_eq!(error.message, test_error.message);
    }

    #[test]
    fn byte_returns_round_trip_as_external_values() {
        let values = [
            vec![Bytes::from(vec![0xa5; 4096])],
            vec![
                Bytes::from_static(b"chunk one"),
                Bytes::from_static(b" and two"),
            ],
            Vec::new(),
        ];

        for value in values {
            let length = try_byte_chunks_len(&value).unwrap() as u64;
            let (encoded, mut external_values) = encode(FunctionCallResult::new(Ok(
                ReturnValue::ByteChunks(value.clone()),
            )))
            .unwrap();

            assert!(encoded.len() < 4096);
            let wire = WireValue::ExternalBytes { length };
            let result: WireResult<'_> = decode_value(&encoded).unwrap();
            assert_eq!(result, WireResult::Ok(wire));

            let decoded = decode(&encoded, &mut external_values)
                .unwrap()
                .into_inner()
                .unwrap();

            assert_eq!(decoded, ReturnValue::ByteChunks(value));
            assert!(external_values.is_empty());
        }
    }

    #[test]
    fn external_return_decoder_rejects_invalid_values() {
        let (encoded, _) = encode(FunctionCallResult::new(Ok(ReturnValue::ByteChunks(vec![
            Bytes::from_static(b"123"),
        ]))))
        .unwrap();

        assert!(decode(&encoded, &mut Segments::default()).is_err());
        let mut short = Segments::single(Bytes::from_static(b"12"));
        assert!(decode(&encoded, &mut short).is_err());
    }

    #[test]
    fn external_result_decoder_rejects_unused_values() {
        let (encoded, mut external_values) =
            encode(FunctionCallResult::new(Ok(ReturnValue::Int(42)))).unwrap();
        assert!(external_values.is_empty());

        external_values.append(Segments::single(Bytes::from_static(b"x")));
        assert!(decode(&encoded, &mut external_values).is_err());
    }
}
