// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Serde/postcard encoding of function calls and results.
//!
//! Control data is one postcard call or result. The message header records its
//! length. Byte values travel as external values, and control data carries their
//! length. A stream reader carries its stream ID and consumed position, and a
//! reader list carries a sequence of them. A successful result carries its values
//! as a sequence, like call parameters.

use alloc::string::ToString;
use alloc::vec::Vec;
use core::{fmt, slice};

use anyhow::{Result, anyhow, bail};
use postcard::ser_flavors::Size;
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::ser::{Error as _, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use smallvec::SmallVec;

use super::codec::ExternalValueSource;
use super::function_types::{Value, ValueType, ValueTypes, Values, decode_wire_value};
use super::guest_error::GuestError;
use super::util::byte_chunks_len;
use crate::stream::{MAX_TRANSFERS, Mux, ProtocolError, StreamReader, Transfer, Transfers};

/// One control value. Variant order is the wire tag.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(super) enum WireValue<'a> {
    Int(i32),
    UInt(u32),
    Long(i64),
    ULong(u64),
    Float(f32),
    Double(f64),
    String(&'a str),
    Bool(bool),
    ExternalBytes { length: u64, chunked: bool },
    StreamReader(Transfer),
    StreamReaders(TransferList<'a>),
}

impl<'a> WireValue<'a> {
    /// Encode `value`, taking the transfers of its readers from the front of `xfers`.
    ///
    /// Byte lengths must have been checked by the caller.
    pub(super) fn from_value(value: &'a Value, xfers: &mut &'a [Transfer]) -> Result<Self> {
        Ok(match value {
            Value::Int(v) => Self::Int(*v),
            Value::UInt(v) => Self::UInt(*v),
            Value::Long(v) => Self::Long(*v),
            Value::ULong(v) => Self::ULong(*v),
            Value::Float(v) => Self::Float(*v),
            Value::Double(v) => Self::Double(*v),
            Value::String(v) => Self::String(v),
            Value::Bool(v) => Self::Bool(*v),
            Value::VecBytes(v) => Self::ExternalBytes {
                length: v.len() as u64,
                chunked: false,
            },
            Value::ByteChunks(v) => Self::ExternalBytes {
                length: byte_chunks_len(v) as u64,
                chunked: true,
            },
            Value::StreamReader(_) => {
                let xfer = xfers
                    .split_off_first()
                    .ok_or_else(|| anyhow!("Missing transfer"))?;

                Self::StreamReader(*xfer)
            }
            Value::StreamReaders(readers) => {
                let list = xfers
                    .split_off(..readers.len())
                    .ok_or_else(|| anyhow!("Missing transfer"))?;

                Self::StreamReaders(TransferList::Borrowed(list))
            }
        })
    }

    /// The reader transfers this value carries, in order.
    fn transfers(&self) -> &[Transfer] {
        match self {
            Self::StreamReader(xfer) => slice::from_ref(xfer),
            Self::StreamReaders(list) => list.as_slice(),
            _ => &[],
        }
    }
}

/// The transfers of a reader list.
#[derive(Debug)]
pub(crate) enum TransferList<'a> {
    /// Prepared transfers to encode.
    Borrowed(&'a [Transfer]),
    /// Decoded transfers. Decoding rejects more than [`MAX_TRANSFERS`].
    Owned(Transfers),
}

impl TransferList<'_> {
    /// The transfers in order.
    fn as_slice(&self) -> &[Transfer] {
        match self {
            Self::Borrowed(xfers) => xfers,
            Self::Owned(xfers) => xfers,
        }
    }

    /// Receive the readers in order. A failure drops the readers received so far, which closes
    /// them.
    pub(crate) fn recv(&self, streams: &mut Mux) -> Result<Vec<StreamReader<u8>>, ProtocolError> {
        self.as_slice()
            .iter()
            .map(|&xfer| streams.recv_transfer(xfer))
            .collect()
    }
}

/// Lists are equal when their transfers are, whichever variant holds them.
impl PartialEq for TransferList<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Serialize for TransferList<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.as_slice())
    }
}

impl<'de> Deserialize<'de> for TransferList<'_> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        deserializer
            .deserialize_seq(TransferListVisitor)
            .map(Self::Owned)
    }
}

/// Reads the transfers of a [`TransferList`], failing at the transfer past [`MAX_TRANSFERS`].
struct TransferListVisitor;

impl<'de> Visitor<'de> for TransferListVisitor {
    type Value = Transfers;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(formatter, "at most {MAX_TRANSFERS} transfers")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> core::result::Result<Self::Value, A::Error> {
        let mut xfers = Transfers::new();

        while let Some(xfer) = seq.next_element()? {
            if xfers.len() == MAX_TRANSFERS {
                return Err(A::Error::invalid_length(MAX_TRANSFERS + 1, &self));
            }

            xfers.push(xfer);
        }

        Ok(xfers)
    }
}

/// Serializes values as a sequence without collecting them first.
pub(super) struct ValuesOut<'a> {
    pub(super) values: &'a [Value],
    pub(super) xfers: &'a [Transfer],
}

impl Serialize for ValuesOut<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.values.len()))?;
        let mut xfers = self.xfers;

        for val in self.values {
            let val = WireValue::from_value(val, &mut xfers).map_err(S::Error::custom)?;
            seq.serialize_element(&val)?;
        }

        seq.end()
    }
}

/// The most values a result holds, as the largest tuple implementing [`ValueTuple`] does.
///
/// [`ValueTuple`]: crate::func::ValueTuple
const MAX_RESULT_VALUES: usize = 32;

/// Check that a call returns at most [`MAX_RESULT_VALUES`] values.
pub(crate) fn check_return_count(count: usize) -> Result<()> {
    if count > MAX_RESULT_VALUES {
        bail!("A call returns at most {MAX_RESULT_VALUES} values, not {count}");
    }

    Ok(())
}

/// The most payload bytes a successful result holding values of `types` takes, or `None` when a
/// string or bytes make it unbounded.
///
/// `types` lists the values in order, as [`ValueTuple::TYPES`] does.
///
/// [`ValueTuple::TYPES`]: crate::func::ValueTuple::TYPES
pub fn max_result_len(types: &[ValueType]) -> Option<usize> {
    // The result tag and a count of at most 32 take one byte each.
    types
        .iter()
        .try_fold(2, |len, ty| Some(len + max_value_len(*ty)?))
}

/// The most payload bytes a returned value of `ty` takes, or `None` when it is unbounded.
fn max_value_len(ty: ValueType) -> Option<usize> {
    // Varints take up to 5 bytes for 32 bits and 10 for 64 bits.
    let payload = match ty {
        ValueType::Int | ValueType::UInt => 5,
        ValueType::Long | ValueType::ULong => 10,
        ValueType::Float => 4,
        ValueType::Double => 8,
        ValueType::Bool => 1,
        // A transfer's stream ID and position.
        ValueType::StreamReader => 20,
        // A count below 128 and at most `MAX_TRANSFERS` transfers.
        ValueType::StreamReaders => 1 + MAX_TRANSFERS * 20,
        ValueType::String | ValueType::VecBytes | ValueType::ByteChunks => return None,
    };

    // The tag takes one byte.
    Some(1 + payload)
}

/// Function call fields before its return types and parameters. Both follow as sequences so
/// decoding can check each return type and convert each parameter as it is read.
#[derive(Serialize, Deserialize)]
pub(super) struct CallHead<'a> {
    pub(super) name: &'a str,
    pub(super) host: bool,
}

/// Decode a call and convert each parameter as it is read.
///
/// The return type count is checked before any type is read. External byte values are taken
/// from `externals` in parameter order. Readers receive their transfers through `streams` in
/// parameter order. A message moves at most [`MAX_TRANSFERS`] readers, so the value that passes
/// it fails before any of its transfers is received.
pub(super) fn decode_call<'a, S>(
    value: &'a [u8],
    externals: &mut S,
    streams: &mut Mux,
) -> Result<(CallHead<'a>, ValueTypes, Values)>
where
    S: ExternalValueSource + ?Sized,
{
    let mut deserializer = postcard::Deserializer::from_bytes(value);
    let head = CallHead::deserialize(&mut deserializer)?;

    let count = usize::deserialize(&mut deserializer)?;
    check_return_count(count)?;
    let mut return_types = ValueTypes::new();

    for _ in 0..count {
        let ty = ValueType::deserialize(&mut deserializer)?;
        ty.check_supported()?;
        return_types.push(ty);
    }

    let count = usize::deserialize(&mut deserializer)?;

    // Each value takes at least one byte.
    let mut params = Values::with_capacity(count.min(value.len()));
    let mut reader_cnt = 0;

    for _ in 0..count {
        let value = WireValue::deserialize(&mut deserializer)?;
        reader_cnt += value.transfers().len();

        if reader_cnt > MAX_TRANSFERS {
            return Err(ProtocolError::Transfer.into());
        }

        params.push(decode_wire_value(value, externals, streams)?);
    }

    let rest = deserializer.finalize()?;
    if !rest.is_empty() {
        bail!("Control data has {} trailing bytes", rest.len());
    }
    Ok((head, return_types, params))
}

/// A function call result. Variant order is the wire tag.
///
/// Encoding writes the values through [`ValuesOut`]. Decoding reads only the value count as
/// `usize`, and the values follow it.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(super) enum WireResult<'a, T> {
    Ok(T),
    Err { code: u64, message: &'a str },
}

/// A returned value as read from control data, or the readers its transfers gave.
enum Element<'a> {
    Wire(WireValue<'a>),
    Reader(StreamReader<u8>),
    Readers(Vec<StreamReader<u8>>),
}

/// Decode a result and convert its values.
///
/// A count above 32 fails before any value is read. A message moves at most [`MAX_TRANSFERS`]
/// readers, so the value that passes it fails before any transfer is received.
pub(super) fn decode_result<S>(
    control: &[u8],
    externals: &mut S,
    streams: &mut Mux,
) -> Result<core::result::Result<Values, GuestError>>
where
    S: ExternalValueSource + ?Sized,
{
    let mut elems = SmallVec::<[Element<'_>; 2]>::new();
    let mut deserializer = postcard::Deserializer::from_bytes(control);
    let head = WireResult::<usize>::deserialize(&mut deserializer)?;

    if let WireResult::Ok(count) = head {
        check_return_count(count)?;
        elems.reserve_exact(count);
        let mut reader_cnt = 0;

        for _ in 0..count {
            let value = WireValue::deserialize(&mut deserializer)?;
            reader_cnt += value.transfers().len();

            if reader_cnt > MAX_TRANSFERS {
                return Err(ProtocolError::Transfer.into());
            }

            elems.push(Element::Wire(value));
        }
    }

    let rest = deserializer.finalize()?;

    if !rest.is_empty() {
        bail!("Control data has {} trailing bytes", rest.len());
    }

    Ok(match head {
        WireResult::Ok(_) => Ok(decode_values(elems, externals, streams)?),
        WireResult::Err { code, message } => Err(GuestError::new(code.into(), message.to_string())),
    })
}

/// Convert returned values in order.
///
/// Every transfer is received before any external value is taken. A short external value then
/// leaves no transfer unreceived, and the failure closes every received reader. A rejected
/// transfer fails `streams`, since the earlier transfers moved readers and the later ones stay
/// unreceived.
fn decode_values<S>(
    mut elems: SmallVec<[Element<'_>; 2]>,
    externals: &mut S,
    streams: &mut Mux,
) -> Result<Values>
where
    S: ExternalValueSource + ?Sized,
{
    for element in &mut elems {
        match element {
            Element::Wire(WireValue::StreamReader(xfer)) => {
                let reader = streams
                    .recv_transfer(*xfer)
                    .inspect_err(|_| streams.fail())?;

                *element = Element::Reader(reader);
            }
            Element::Wire(WireValue::StreamReaders(list)) => {
                let readers = list.recv(streams).inspect_err(|_| streams.fail())?;
                *element = Element::Readers(readers);
            }
            _ => {}
        }
    }

    elems
        .into_iter()
        .map(|element| match element {
            Element::Wire(value) => decode_wire_value(value, externals, streams),
            Element::Reader(reader) => Ok(Value::StreamReader(reader)),
            Element::Readers(readers) => Ok(Value::StreamReaders(readers)),
        })
        .collect()
}

/// Write `value` as control data into `buffer`.
pub(super) fn encode_value<'b, T: Serialize>(
    value: &T,
    buffer: &'b mut Vec<u8>,
) -> Result<&'b [u8]> {
    encode_capped(value, buffer, usize::MAX)?;
    Ok(buffer.as_slice())
}

/// Write `value` as control data of at most `cap` bytes into `buffer`.
///
/// Measures the encoded size first so `buffer` grows at most once. A reused buffer keeps its
/// capacity, so it stops allocating once it fits its messages.
pub(super) fn encode_capped<T: Serialize>(
    value: &T,
    buffer: &mut Vec<u8>,
    cap: usize,
) -> Result<()> {
    let size = postcard::serialize_with_flavor::<T, Size, usize>(value, Size::default())
        .map_err(|e| anyhow!("Encode failed: {e}"))?;

    if size > cap {
        bail!("Encode failed: {size} bytes exceed the {cap} byte limit");
    }

    let mut out = core::mem::take(buffer);
    out.clear();
    out.try_reserve_exact(size)?;
    *buffer = postcard::to_extend(value, out).map_err(|e| anyhow!("Encode failed: {e}"))?;
    Ok(())
}

/// Read one postcard value and reject trailing bytes.
pub(super) fn decode_value<'a, T: Deserialize<'a>>(value: &'a [u8]) -> Result<T> {
    let (decoded, rest) = postcard::take_from_bytes(value)?;
    if !rest.is_empty() {
        bail!("Control data has {} trailing bytes", rest.len());
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::stream::StreamId;

    #[test]
    fn decoding_rejects_truncated_and_trailing_bytes() {
        let mut buffer = Vec::new();
        let encoded = encode_value(&WireValue::String("text"), &mut buffer)
            .unwrap()
            .to_vec();
        assert_eq!(
            decode_value::<WireValue>(&encoded).unwrap(),
            WireValue::String("text")
        );

        assert!(decode_value::<WireValue>(&encoded[..encoded.len() - 1]).is_err());

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode_value::<WireValue>(&trailing).is_err());
    }

    #[test]
    fn encoding_stops_at_the_cap() {
        let mut buffer = vec![0xff; 8];
        let value = WireValue::String("text");

        encode_capped(&value, &mut buffer, 6).unwrap();
        assert_eq!(buffer, [6, 4, b't', b'e', b'x', b't']);
        assert!(encode_capped(&value, &mut buffer, 5).is_err());
    }

    #[test]
    fn max_result_len_is_the_longest_values_encoding() {
        let sid = StreamId::from_raw(u64::MAX).unwrap();
        let values = [
            WireValue::Int(i32::MIN),
            WireValue::UInt(u32::MAX),
            WireValue::Long(i64::MIN),
            WireValue::ULong(u64::MAX),
            WireValue::Float(f32::MAX),
            WireValue::Double(f64::MAX),
            WireValue::Bool(true),
            WireValue::StreamReader(Transfer {
                sid,
                position: u64::MAX,
            }),
            WireValue::StreamReaders(TransferList::Owned(
                (0..MAX_TRANSFERS)
                    .map(|_| Transfer {
                        sid,
                        position: u64::MAX,
                    })
                    .collect(),
            )),
        ];
        let types = [
            ValueType::Int,
            ValueType::UInt,
            ValueType::Long,
            ValueType::ULong,
            ValueType::Float,
            ValueType::Double,
            ValueType::Bool,
            ValueType::StreamReader,
            ValueType::StreamReaders,
        ];

        let mut buffer = Vec::new();
        let result = WireResult::Ok(values.as_slice());
        let encoded = encode_value(&result, &mut buffer).unwrap();

        assert_eq!(max_result_len(&types), Some(encoded.len()));
    }

    #[test]
    fn max_result_len_is_the_longest_value_encoding() {
        let mut buffer = Vec::new();
        let result = WireResult::Ok([WireValue::ULong(u64::MAX)].as_slice());
        let encoded = encode_value(&result, &mut buffer).unwrap();

        assert_eq!(max_result_len(&[ValueType::ULong]), Some(encoded.len()));
    }

    #[test]
    fn max_result_len_is_the_empty_encoding() {
        let mut buffer = Vec::new();
        let result = WireResult::Ok([].as_slice() as &[WireValue<'_>]);
        let encoded = encode_value(&result, &mut buffer).unwrap();

        assert_eq!(max_result_len(&[]), Some(encoded.len()));
    }
}
