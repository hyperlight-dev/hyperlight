// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use anyhow::{Result, anyhow, bail};

use super::codec::{ExternalValueSink, ExternalValueSource, control_cap};
use super::function_types::{ValueRef, ValueType, ValueTypes, Values};
use super::util::try_byte_chunks_len;
use super::wire::{ArgsOut, CallHead, check_return_count, decode_call, encode_capped};
use crate::func::Readers;
use crate::stream::{Mux, StreamReader, Transfer};

/// The type of function call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FunctionCallType {
    /// The function call is to a guest function.
    Guest,
    /// The function call is to a host function.
    Host,
}

/// A received call to a function in the guest or host.
pub struct FunctionCall {
    /// The function name
    pub function_name: String,
    /// The parameters for the function call.
    pub parameters: Values,
    /// The type of each returned value in order, as [`ValueTuple::TYPES`] lists them.
    pub return_types: ValueTypes,
    /// The type of function call, either to a guest or host function.
    function_call_type: FunctionCallType,
}

impl FunctionCall {
    /// The type of the function call.
    pub fn function_call_type(&self) -> FunctionCallType {
        self.function_call_type.clone()
    }

    /// Check that this build can receive values of `return_types`.
    ///
    /// A call returns at most 32 values, and a reader requires the `streams` feature.
    pub fn check_return_types(return_types: &[ValueType]) -> Result<()> {
        check_return_count(return_types.len())?;
        return_types.iter().try_for_each(|ty| ty.check_supported())
    }

    /// Decode control data and receive its readers through `streams`.
    ///
    /// Each parameter is built as it is parsed, taking byte values from `external_values` and
    /// receiving readers in order. A failure drops the parameters built so far, which closes
    /// their readers. It also fails `streams`, since later transfers stay unreceived.
    pub fn decode<S>(control: &[u8], external_values: &mut S, streams: &mut Mux) -> Result<Self>
    where
        S: ExternalValueSource + ?Sized,
    {
        let (head, return_types, parameters) = decode_call(control, external_values, streams)
            .and_then(|call| external_values.finish().map(|()| call))
            .inspect_err(|_| streams.fail())?;

        let function_call_type = if head.host {
            FunctionCallType::Host
        } else {
            FunctionCallType::Guest
        };

        Ok(Self {
            function_name: head.name.to_string(),
            parameters,
            function_call_type,
            return_types,
        })
    }
}

/// A call that borrows its name, values and return types until publication.
///
/// The k-th [`ValueRef::StreamReader`] slot in `args` takes the k-th of `readers`.
#[doc(hidden)]
pub struct OutgoingCall<'a> {
    function_name: &'a str,
    args: &'a [ValueRef<'a>],
    readers: Readers,
    call_type: FunctionCallType,
    return_types: &'a [ValueType],
}

impl<'a> OutgoingCall<'a> {
    pub fn new(
        function_name: &'a str,
        args: &'a [ValueRef<'a>],
        readers: Readers,
        call_type: FunctionCallType,
        return_types: &'a [ValueType],
    ) -> Self {
        Self {
            function_name,
            args,
            readers,
            call_type,
            return_types,
        }
    }

    /// The type of each returned value in order.
    pub fn return_types(&self) -> &'a [ValueType] {
        self.return_types
    }

    /// Check the return types, and that each reader slot has a reader.
    pub(crate) fn check(&self) -> Result<()> {
        FunctionCall::check_return_types(self.return_types)?;

        let slots = self
            .args
            .iter()
            .filter(|arg| matches!(arg, ValueRef::StreamReader))
            .count();

        if slots != self.readers.len() {
            bail!(
                "Reader count mismatch: slots {slots}, readers {}",
                self.readers.len()
            );
        }

        Ok(())
    }

    /// The readers in slot order.
    pub(crate) fn readers(&self) -> &[StreamReader<u8>] {
        &self.readers
    }

    /// Take the readers to commit their transfers.
    pub(crate) fn into_readers(self) -> Readers {
        self.readers
    }

    /// Encode control data and supply borrowed byte arguments to `external_values`.
    ///
    /// `transfers` describes the readers in slot order.
    pub(crate) fn encode<'b, S>(
        &self,
        buffer: &'b mut Vec<u8>,
        external_values: &mut S,
        transfers: &[Transfer],
    ) -> Result<&'b [u8]>
    where
        S: ExternalValueSink<'a> + ?Sized,
    {
        let mut external_len = 0usize;

        for arg in self.args {
            let length = match *arg {
                ValueRef::Bytes(value) => Some(value.len()),
                ValueRef::Chunks(value) => try_byte_chunks_len(value),
                ValueRef::ByteSlices(value) => value
                    .iter()
                    .try_fold(0usize, |length, slice| length.checked_add(slice.len())),
                _ => continue,
            };

            external_len = length
                .and_then(|length| external_len.checked_add(length))
                .ok_or_else(|| anyhow!("External arguments length overflow"))?;
        }

        let cap = control_cap(external_len)?;
        let head = CallHead {
            name: self.function_name,
            host: self.call_type == FunctionCallType::Host,
        };
        let args = ArgsOut {
            args: self.args,
            xfers: transfers,
        };
        encode_capped(&(head, self.return_types, args), buffer, cap)?;

        for arg in self.args {
            match *arg {
                ValueRef::Bytes(value) => external_values.push_bytes(value)?,
                ValueRef::Chunks(value) => external_values.push_chunks(value)?,
                ValueRef::ByteSlices(value) => {
                    for slice in value {
                        external_values.push_bytes(slice)?;
                    }
                }
                _ => {}
            }
        }

        Ok(buffer.as_slice())
    }
}

#[cfg(all(test, not(loom)))]
impl OutgoingCall<'static> {
    /// A guest call to `f` moving `readers`, one slot each.
    pub(crate) fn moving(readers: Readers) -> Self {
        const SLOTS: &[ValueRef<'_>] = &[ValueRef::StreamReader; crate::stream::MAX_TRANSFERS + 1];
        Self::new(
            "f",
            &SLOTS[..readers.len()],
            readers,
            FunctionCallType::Guest,
            &[],
        )
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use alloc::collections::VecDeque;
    use alloc::vec;

    use super::*;
    use crate::flatbuffer_wrappers::function_types::{Bytes, Value, ValueType};
    use crate::flatbuffer_wrappers::wire::{WireValue, decode_value};
    use crate::stream::{DEFAULT_WINDOW, Side};
    use crate::transport::{EncodedMessage, ExternalValues, MsgKind, PendingMessage};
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

    /// A call to `name` passing `args` without readers.
    fn call<'a>(
        name: &'a str,
        args: &'a [ValueRef<'a>],
        call_type: FunctionCallType,
        return_types: &'a [ValueType],
    ) -> OutgoingCall<'a> {
        OutgoingCall::new(name, args, Readers::new(), call_type, return_types)
    }

    /// Encode a call without stream readers and copy its external bytes.
    fn encode(call: &OutgoingCall<'_>) -> Result<(Vec<u8>, Segments)> {
        let mut buffer = Vec::new();
        let mut externals = ExternalValues::new();
        let control = call.encode(&mut buffer, &mut externals, &[])?;
        let message = EncodedMessage::new(MsgKind::Request, 1, control, externals).unwrap();

        Ok((
            message.control().to_vec(),
            Segments::new(message.external_chunks().map(Bytes::copy_from_slice)),
        ))
    }

    /// Decode a call from `control` and `external_values`.
    fn decode(
        control: &[u8],
        external_values: &mut impl ExternalValueSource,
    ) -> Result<FunctionCall> {
        let mut mux = Mux::new(Side::Guest, DEFAULT_WINDOW);
        FunctionCall::decode(control, external_values, &mut mux)
    }

    #[test]
    fn twelve_parameters_round_trip() -> Result<()> {
        let (control, mut external_values) = encode(&call(
            "PrintTwelveArgs",
            &[
                ValueRef::String("1"),
                ValueRef::Int(2),
                ValueRef::Long(3),
                ValueRef::String("4"),
                ValueRef::String("5"),
                ValueRef::Bool(true),
                ValueRef::Bool(false),
                ValueRef::UInt(8),
                ValueRef::ULong(9),
                ValueRef::Int(10),
                ValueRef::Float(3.123),
                ValueRef::Double(0.01),
            ],
            FunctionCallType::Guest,
            &[ValueType::Int],
        ))?;

        let function_call = decode(&control, &mut external_values)?;
        assert_eq!(function_call.function_name, "PrintTwelveArgs");
        let parameters = function_call.parameters;
        assert_eq!(parameters.len(), 12);
        let expected_parameters = vec![
            Value::String("1".to_string()),
            Value::Int(2),
            Value::Long(3),
            Value::String("4".to_string()),
            Value::String("5".to_string()),
            Value::Bool(true),
            Value::Bool(false),
            Value::UInt(8),
            Value::ULong(9),
            Value::Int(10),
            Value::Float(3.123),
            Value::Double(0.01),
        ];
        assert!(expected_parameters == parameters[..]);
        assert_eq!(function_call.function_call_type, FunctionCallType::Guest);

        Ok(())
    }

    #[test]
    fn byte_parameters_round_trip_in_external_value_order() {
        let bytes = vec![0xa5; 4096];
        let chunks = [
            Bytes::from_static(b"chunk one"),
            Bytes::from_static(b" and two"),
        ];
        let args = [
            ValueRef::Int(7),
            ValueRef::UInt(8),
            ValueRef::Long(-9),
            ValueRef::ULong(10),
            ValueRef::Float(1.25),
            ValueRef::Double(2.5),
            ValueRef::Bool(true),
            ValueRef::Bytes(&bytes),
            ValueRef::String("middle"),
            ValueRef::Chunks(&chunks),
            ValueRef::Bytes(&[]),
            ValueRef::Chunks(&[]),
        ];
        let call = call(
            "external_bytes",
            &args,
            FunctionCallType::Host,
            &[ValueType::ByteChunks],
        );

        let (encoded, mut external_values) = encode(&call).unwrap();

        assert!(encoded.len() < 4096);
        assert_eq!(external_values.len(), 4096 + 17);

        let (_, _, params): (CallHead, Vec<ValueType>, Vec<WireValue>) =
            decode_value(&encoded).unwrap();

        for (index, length, chunked) in [
            (7, 4096, false),
            (9, 17, true),
            (10, 0, false),
            (11, 0, true),
        ] {
            assert_eq!(params[index], WireValue::ExternalBytes { length, chunked });
        }

        let decoded = decode(&encoded, &mut external_values).unwrap();
        let expected = [
            Value::Int(7),
            Value::UInt(8),
            Value::Long(-9),
            Value::ULong(10),
            Value::Float(1.25),
            Value::Double(2.5),
            Value::Bool(true),
            Value::VecBytes(bytes.clone()),
            Value::String("middle".to_string()),
            Value::ByteChunks(chunks.to_vec()),
            Value::VecBytes(Vec::new()),
            Value::ByteChunks(Vec::new()),
        ];
        assert_eq!(decoded.function_name, "external_bytes");
        assert_eq!(decoded.parameters[..], expected);
        assert_eq!(decoded.function_call_type(), FunctionCallType::Host);
        assert_eq!(decoded.return_types[..], [ValueType::ByteChunks]);
        assert!(external_values.is_empty());
    }

    #[test]
    fn scalar_call_uses_no_external_values() {
        let args = [ValueRef::Int(42), ValueRef::String("value")];
        let call = call(
            "scalars",
            &args,
            FunctionCallType::Guest,
            &[ValueType::Bool],
        );
        let (encoded, mut external_values) = encode(&call).unwrap();

        assert!(external_values.is_empty());
        let decoded = decode(&encoded, &mut external_values).unwrap();
        assert_eq!(decoded.function_name, "scalars");
    }

    #[test]
    fn external_parameter_decoder_rejects_invalid_value_sequences() {
        let args = [ValueRef::Bytes(&[1, 2, 3])];
        let call = call("external_bytes", &args, FunctionCallType::Guest, &[]);
        let (encoded, _) = encode(&call).unwrap();

        let mut missing = TestExternalValues::default();
        assert!(decode(&encoded, &mut missing).is_err());

        let mut wrong_type =
            TestExternalValues::from_values([TestExternalValue::ByteChunks(vec![
                Bytes::from_static(b"123"),
            ])]);
        assert!(decode(&encoded, &mut wrong_type).is_err());

        let mut wrong_length =
            TestExternalValues::from_values([TestExternalValue::VecBytes(vec![1, 2])]);
        assert!(decode(&encoded, &mut wrong_length).is_err());

        let mut extra = TestExternalValues::from_values([
            TestExternalValue::VecBytes(vec![1, 2, 3]),
            TestExternalValue::VecBytes(Vec::new()),
        ]);
        assert!(decode(&encoded, &mut extra).is_err());
    }

    #[test]
    fn return_types_round_trip_in_order() {
        let call = call(
            "pair",
            &[],
            FunctionCallType::Guest,
            &[ValueType::UInt, ValueType::Bool],
        );
        let (encoded, mut external_values) = encode(&call).unwrap();

        let decoded = decode(&encoded, &mut external_values).unwrap();
        assert_eq!(decoded.return_types[..], [ValueType::UInt, ValueType::Bool]);
    }

    #[test]
    fn new_call_rejects_more_than_32_return_types() {
        let mut mux = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let call = call("f", &[], FunctionCallType::Host, &[ValueType::Int; 33]);

        let err = PendingMessage::new_call(call, 1, &mut mux).err().unwrap();
        assert_eq!(err.to_string(), "A call returns at most 32 values, not 33");
    }

    #[test]
    fn decode_rejects_more_than_32_return_types() {
        // A guest call to `f` returning 33 `Int` values, with no parameters.
        let mut control = vec![1, b'f', 0, 33];
        control.extend([0; 33]);
        control.push(0);

        let err = decode(&control, &mut TestExternalValues::default())
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "A call returns at most 32 values, not 33");
    }
}
