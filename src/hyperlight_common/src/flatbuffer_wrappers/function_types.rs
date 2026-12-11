// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use anyhow::{Result, anyhow, bail};
pub use bytes::Bytes;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
pub use smallvec::smallvec;
#[cfg(feature = "tracing")]
use tracing::{Span, instrument};

use super::codec::{ExternalValueSink, ExternalValueSource, control_cap};
use super::guest_error::GuestError;
#[cfg(feature = "fuzzing")]
use super::util::arbitrary_byte_chunks;
use super::util::try_byte_chunks_len;
#[doc(hidden)]
pub use super::wire::max_result_len;
use super::wire::{
    ValuesOut, WireResult, WireValue, check_return_count, decode_result, encode_capped,
};
use crate::stream::{Mux, StreamReader, Transfer};

pub struct FunctionCallResult(core::result::Result<Values, GuestError>);

impl FunctionCallResult {
    /// Encode control data and supply borrowed byte values to `external_values`.
    ///
    /// `transfers` describes the result's readers in their wire order.
    pub(crate) fn encode<'a, 'b, S>(
        &'a self,
        buffer: &'b mut Vec<u8>,
        external_values: &mut S,
        transfers: &[Transfer],
    ) -> Result<&'b [u8]>
    where
        S: ExternalValueSink<'a> + ?Sized,
    {
        check_return_count(self.values().len())?;

        let mut external_len = 0usize;

        for value in self.values() {
            let length = match value {
                Value::VecBytes(v) => v.len(),
                Value::ByteChunks(v) => try_byte_chunks_len(v)
                    .ok_or_else(|| anyhow!("External ByteChunks length overflow"))?,
                _ => continue,
            };

            external_len = external_len
                .checked_add(length)
                .ok_or_else(|| anyhow!("External values length overflow"))?;
        }

        let cap = control_cap(external_len)?;
        encode_capped(&self.wire(transfers), buffer, cap)?;

        for value in self.values() {
            match value {
                Value::VecBytes(value) => external_values.push_bytes(value)?,
                Value::ByteChunks(value) => external_values.push_chunks(value)?,
                _ => {}
            }
        }

        Ok(buffer.as_slice())
    }

    pub fn new(value: core::result::Result<Values, GuestError>) -> Self {
        FunctionCallResult(value)
    }

    pub fn into_inner(self) -> core::result::Result<Values, GuestError> {
        self.0
    }

    /// Decode control data, receiving readers and taking byte values from `external_values`.
    ///
    /// The result receives its readers before taking its byte values. A rejected transfer fails
    /// `streams`. A later failure closes the received readers and keeps `streams` usable. Only a
    /// malformed result leaves transfers unreceived.
    pub fn decode<S>(control: &[u8], external_values: &mut S, streams: &mut Mux) -> Result<Self>
    where
        S: ExternalValueSource + ?Sized,
    {
        let result = decode_result(control, external_values, streams)?;

        external_values.finish()?;
        Ok(FunctionCallResult(result))
    }

    /// Borrow the returned readers in their wire order.
    pub fn readers(&self) -> impl Iterator<Item = &StreamReader<u8>> {
        self.values().iter().filter_map(|value| match value {
            Value::StreamReader(reader) => Some(reader),
            _ => None,
        })
    }

    /// Take the returned readers to commit their transfers.
    pub(crate) fn into_readers(self) -> impl Iterator<Item = StreamReader<u8>> {
        self.0
            .into_iter()
            .flatten()
            .filter_map(|value| match value {
                Value::StreamReader(reader) => Some(reader),
                _ => None,
            })
    }

    /// Borrow the returned values in their wire order. An error has none.
    fn values(&self) -> &[Value] {
        match &self.0 {
            Ok(values) => values,
            Err(_) => &[],
        }
    }

    /// The result's control data with its prepared reader transfers.
    fn wire<'w>(&'w self, transfers: &'w [Transfer]) -> WireResult<'w, ValuesOut<'w>> {
        match &self.0 {
            Ok(values) => WireResult::Ok(ValuesOut {
                values,
                xfers: transfers,
            }),
            Err(error) => WireResult::Err {
                code: error.code.into(),
                message: &error.message,
            },
        }
    }
}

/// A value passed to or returned from a function.
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
#[derive(Debug, PartialEq)]
pub enum Value {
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
    /// `Vec<u8>`
    VecBytes(Vec<u8>),
    /// One logical byte sequence represented as chunks.
    ///
    /// Chunk boundaries are a storage detail and may change during transport.
    /// They do not delimit messages or values.
    ByteChunks(
        #[cfg_attr(feature = "fuzzing", arbitrary(with = arbitrary_byte_chunks))] Vec<Bytes>,
    ),
    /// A stream reader, which moves to the receiver.
    #[cfg_attr(feature = "fuzzing", arbitrary(skip))]
    StreamReader(StreamReader<u8>),
}

/// Function arguments or results in order. Up to two are stored without allocating.
pub type Values = SmallVec<[Value; 2]>;

/// A borrowed argument value. Encoding reads strings and bytes in place.
///
/// `Bytes` arrives as `Value::VecBytes`. `Chunks` arrives as `Value::ByteChunks`.
#[doc(hidden)]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ValueRef<'a> {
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
    String(&'a str),
    /// bool
    Bool(bool),
    /// Contiguous bytes.
    Bytes(&'a [u8]),
    /// Bytes held in `Bytes` chunks.
    Chunks(&'a [Bytes]),
    /// Bytes held in borrowed slices, as C callers provide them. Arrives as `Value::ByteChunks`.
    #[doc(hidden)]
    ByteSlices(&'a [&'a [u8]]),
    /// The slot of the call's next moved reader.
    StreamReader,
}

/// Borrow `value`. A reader becomes a `StreamReader` slot.
impl<'a> From<&'a Value> for ValueRef<'a> {
    fn from(value: &'a Value) -> Self {
        match value {
            Value::Int(v) => Self::Int(*v),
            Value::UInt(v) => Self::UInt(*v),
            Value::Long(v) => Self::Long(*v),
            Value::ULong(v) => Self::ULong(*v),
            Value::Float(v) => Self::Float(*v),
            Value::Double(v) => Self::Double(*v),
            Value::String(v) => Self::String(v),
            Value::Bool(v) => Self::Bool(*v),
            Value::VecBytes(v) => Self::Bytes(v),
            Value::ByteChunks(v) => Self::Chunks(v),
            Value::StreamReader(_) => Self::StreamReader,
        }
    }
}

/// The type of a [`Value`]. Variant order is the wire tag.
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueType {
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
    /// `Vec<u8>`
    VecBytes,
    /// One logical byte sequence represented as chunks.
    ByteChunks,
    /// A stream reader.
    StreamReader,
}

/// The type of each value in order. Up to two are stored without allocating.
pub type ValueTypes = SmallVec<[ValueType; 2]>;

impl ValueType {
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

/// Take a `VecBytes` value of the declared `length`.
fn decode_vec_bytes<S>(length: u64, externals: &mut S) -> Result<Vec<u8>>
where
    S: ExternalValueSource + ?Sized,
{
    let length = external_length(length)?;
    let value = externals.take_bytes(length)?;
    let value_len = value.len();

    if value_len != length {
        bail!("External VecBytes length mismatch: declared {length}, received {value_len}",);
    }
    Ok(value)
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

/// Convert a control value, taking its bytes from `externals` and receiving its reader through
/// `streams`.
pub(super) fn decode_wire_value<S>(
    value: WireValue<'_>,
    externals: &mut S,
    streams: &mut Mux,
) -> Result<Value>
where
    S: ExternalValueSource + ?Sized,
{
    Ok(match value {
        WireValue::Int(v) => Value::Int(v),
        WireValue::UInt(v) => Value::UInt(v),
        WireValue::Long(v) => Value::Long(v),
        WireValue::ULong(v) => Value::ULong(v),
        WireValue::Float(v) => Value::Float(v),
        WireValue::Double(v) => Value::Double(v),
        WireValue::String(v) => Value::String(v.to_string()),
        WireValue::Bool(v) => Value::Bool(v),
        WireValue::ExternalBytes {
            length,
            chunked: false,
        } => Value::VecBytes(decode_vec_bytes(length, externals)?),
        WireValue::ExternalBytes {
            length,
            chunked: true,
        } => Value::ByteChunks(decode_byte_chunks(length, externals)?),
        WireValue::StreamReader(xfer) => Value::StreamReader(streams.recv_transfer(xfer)?),
    })
}

impl From<&Value> for ValueType {
    #[cfg_attr(feature = "tracing", instrument(skip_all, parent = Span::current(), level= "Trace"))]
    fn from(value: &Value) -> Self {
        match *value {
            Value::Int(_) => ValueType::Int,
            Value::UInt(_) => ValueType::UInt,
            Value::Long(_) => ValueType::Long,
            Value::ULong(_) => ValueType::ULong,
            Value::Float(_) => ValueType::Float,
            Value::Double(_) => ValueType::Double,
            Value::String(_) => ValueType::String,
            Value::Bool(_) => ValueType::Bool,
            Value::VecBytes(_) => ValueType::VecBytes,
            Value::ByteChunks(_) => ValueType::ByteChunks,
            Value::StreamReader(_) => ValueType::StreamReader,
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use alloc::collections::VecDeque;
    use alloc::vec;

    use super::super::guest_error::ErrorCode;
    use super::super::wire::decode_value;
    use super::*;
    use crate::func::ValueTuple;
    use crate::stream::{DEFAULT_WINDOW, Side};
    use crate::transport::PendingMessage;
    use crate::virtq::Segments;

    #[derive(Debug, Clone, PartialEq)]
    enum TestExternalValue {
        VecBytes(Vec<u8>),
        ByteChunks(Vec<Bytes>),
    }

    #[derive(Default)]
    struct TestExternalValues {
        values: VecDeque<TestExternalValue>,
    }

    impl TestExternalValues {
        fn from_values(values: impl IntoIterator<Item = TestExternalValue>) -> Self {
            Self {
                values: values.into_iter().collect(),
            }
        }
    }

    impl ExternalValueSource for TestExternalValues {
        fn take_bytes(&mut self, _length: usize) -> Result<Vec<u8>> {
            match self.values.pop_front() {
                Some(TestExternalValue::VecBytes(value)) => Ok(value),
                Some(TestExternalValue::ByteChunks(_)) => {
                    anyhow::bail!("Expected external VecBytes value")
                }
                None => anyhow::bail!("Missing external VecBytes value"),
            }
        }

        fn take_chunks(&mut self, _length: usize) -> Result<Vec<Bytes>> {
            match self.values.pop_front() {
                Some(TestExternalValue::ByteChunks(value)) => Ok(value),
                Some(TestExternalValue::VecBytes(_)) => {
                    anyhow::bail!("Expected external ByteChunks value")
                }
                None => anyhow::bail!("Missing external ByteChunks value"),
            }
        }

        fn finish(&mut self) -> Result<()> {
            if self.values.is_empty() {
                Ok(())
            } else {
                anyhow::bail!("Unused external values")
            }
        }
    }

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
            encode(FunctionCallResult::new(Ok(42i32.into_value()))).unwrap();

        let function_call_result = decode(&control, &mut external_values).unwrap();

        let result = function_call_result.into_inner().unwrap();
        assert_eq!(result[..], [Value::Int(42)]);
    }

    #[test]
    fn encode_empty_result() {
        let (control, mut external_values) =
            encode(FunctionCallResult::new(Ok(Values::new()))).unwrap();

        // Ok, no values.
        assert_eq!(control, [0, 0]);

        let result = decode(&control, &mut external_values).unwrap();
        assert!(result.into_inner().unwrap().is_empty());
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
        let values: [fn() -> Value; 4] = [
            || Value::VecBytes(vec![0xa5; 4096]),
            || {
                Value::ByteChunks(vec![
                    Bytes::from_static(b"chunk one"),
                    Bytes::from_static(b" and two"),
                ])
            },
            || Value::VecBytes(Vec::new()),
            || Value::ByteChunks(Vec::new()),
        ];

        for value in values {
            let expected = value();
            let (encoded, mut external_values) =
                encode(FunctionCallResult::new(Ok(smallvec![value()]))).unwrap();

            assert!(encoded.len() < 4096);
            let wire = match &expected {
                Value::VecBytes(value) => WireValue::ExternalBytes {
                    length: value.len() as u64,
                    chunked: false,
                },
                Value::ByteChunks(value) => WireValue::ExternalBytes {
                    length: try_byte_chunks_len(value).unwrap() as u64,
                    chunked: true,
                },
                _ => unreachable!(),
            };
            let result: WireResult<'_, Vec<WireValue<'_>>> = decode_value(&encoded).unwrap();
            assert_eq!(result, WireResult::Ok(vec![wire]));

            let decoded = decode(&encoded, &mut external_values)
                .unwrap()
                .into_inner()
                .unwrap();

            assert_eq!(decoded[..], [expected]);
            assert!(external_values.is_empty());
        }
    }

    #[test]
    fn external_return_decoder_rejects_invalid_values() {
        let chunks = vec![Bytes::from_static(b"123")];
        let (encoded, _) = encode(FunctionCallResult::new(Ok(chunks.into_value()))).unwrap();

        let mut missing = TestExternalValues::default();
        assert!(decode(&encoded, &mut missing).is_err());

        let mut wrong_type =
            TestExternalValues::from_values([TestExternalValue::VecBytes(vec![1, 2, 3])]);

        assert!(decode(&encoded, &mut wrong_type).is_err());

        let mut wrong_length =
            TestExternalValues::from_values([TestExternalValue::ByteChunks(vec![
                Bytes::from_static(b"12"),
            ])]);

        assert!(decode(&encoded, &mut wrong_length).is_err());
    }

    #[test]
    fn external_result_decoder_rejects_unused_values() {
        let (encoded, mut external_values) =
            encode(FunctionCallResult::new(Ok(42i32.into_value()))).unwrap();
        assert!(external_values.is_empty());

        external_values.append(Segments::single(Bytes::from_static(b"x")));
        assert!(decode(&encoded, &mut external_values).is_err());
    }

    /// `len` `Int` values.
    fn ints(len: i32) -> Values {
        (0..len).map(Value::Int).collect()
    }

    /// Control data for a result of `len` `Int` values, bypassing the encoder.
    fn raw_ints(len: i32) -> Vec<u8> {
        let values: Vec<_> = (0..len).map(WireValue::Int).collect();
        postcard::to_extend(&WireResult::Ok(values.as_slice()), Vec::new()).unwrap()
    }

    #[test]
    fn result_encoder_rejects_more_than_32_values() {
        assert!(encode(FunctionCallResult::new(Ok(ints(32)))).is_ok());
        assert!(encode(FunctionCallResult::new(Ok(ints(33)))).is_err());
    }

    #[test]
    fn result_decoder_rejects_more_than_32_values() {
        let mut externals = Segments::default();

        assert!(decode(&raw_ints(32), &mut externals).is_ok());
        assert!(decode(&raw_ints(33), &mut externals).is_err());
    }
}
