// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use anyhow::{Result, anyhow};

use super::codec::{ExternalValueSink, ExternalValueSource, control_cap};
use super::function_types::{Value, ValueType, ValueTypes, Values};
use super::util::try_byte_chunks_len;
use super::wire::{CallHead, ParamsOut, ValuesOut, check_return_count, decode_call, encode_capped};
use crate::func::{ParameterValueRef, Parameters};
use crate::stream::{Mux, StreamReader, Transfer};

/// The type of function call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FunctionCallType {
    /// The function call is to a guest function.
    Guest,
    /// The function call is to a host function.
    Host,
}

/// `Functioncall` represents a call to a function in the guest or host.
pub struct FunctionCall {
    /// The function name
    pub function_name: String,
    /// The parameters for the function call.
    pub parameters: Values,
    /// The type of each returned value in order, as
    /// [`ValueTuple::TYPES`](crate::func::ValueTuple::TYPES) lists them.
    pub return_types: ValueTypes,
    /// The type of function call, either to a guest or host function.
    function_call_type: FunctionCallType,
}

impl FunctionCall {
    /// Build an owned call for queued publication.
    pub fn new(
        function_name: String,
        parameters: Values,
        function_call_type: FunctionCallType,
        return_types: &[ValueType],
    ) -> Self {
        Self {
            function_name,
            parameters,
            function_call_type,
            return_types: ValueTypes::from_slice(return_types),
        }
    }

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

    pub(crate) fn encode<'a, 'b, S>(
        &'a self,
        buffer: &'b mut Vec<u8>,
        external_values: &mut S,
        transfers: &[Transfer],
    ) -> Result<&'b [u8]>
    where
        S: ExternalValueSink<'a> + ?Sized,
    {
        let parameters = self.parameters.as_slice();
        let external_len = parameters.iter().try_fold(0usize, |len, parameter| {
            let Value::ByteChunks(chunks) = parameter else {
                return Ok(len);
            };
            let length = try_byte_chunks_len(chunks)
                .ok_or_else(|| anyhow!("External ByteChunks parameter length overflow"))?;
            len.checked_add(length)
                .ok_or_else(|| anyhow!("External parameters length overflow"))
        })?;
        let cap = control_cap(external_len)?;
        let head = CallHead {
            name: &self.function_name,
            host: self.function_call_type == FunctionCallType::Host,
        };
        let params = ValuesOut {
            values: parameters,
            xfers: transfers,
        };
        encode_capped(&(head, self.return_types.as_slice(), params), buffer, cap)?;

        for parameter in parameters {
            if let Value::ByteChunks(chunks) = parameter {
                external_values.push_chunks(chunks)?;
            }
        }

        Ok(buffer.as_slice())
    }

    /// Decode control data and receive its readers through `streams`.
    ///
    /// Each parameter is built as it is parsed. A failure closes readers already
    /// received and fails `streams`, since later transfers stay unreceived.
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

    pub(crate) fn readers(&self) -> impl Iterator<Item = &StreamReader<u8>> {
        self.parameters.iter().filter_map(|value| match value {
            Value::StreamReader(reader) => Some(reader),
            _ => None,
        })
    }

    pub(crate) fn into_readers(self) -> impl Iterator<Item = StreamReader<u8>> {
        self.parameters.into_iter().filter_map(|value| match value {
            Value::StreamReader(reader) => Some(reader),
            _ => None,
        })
    }
}

/// A call that borrows its name, strings, and byte arguments until publication.
pub struct OutgoingCall<'a> {
    function_name: &'a str,
    parameters: Parameters<'a>,
    function_call_type: FunctionCallType,
    return_types: &'a [ValueType],
}

impl<'a> OutgoingCall<'a> {
    pub fn new<'p: 'a>(
        function_name: &'a str,
        parameters: impl Into<Parameters<'p>>,
        function_call_type: FunctionCallType,
        return_types: &'a [ValueType],
    ) -> Self {
        let parameters = parameters.into();
        // SmallVec is invariant. Shorten borrows without reallocating spilled storage.
        let parameters = if parameters.spilled() {
            let parameters: Vec<ParameterValueRef<'a>> = parameters.into_vec();
            Parameters::from_vec(parameters)
        } else {
            let mut shortened: Parameters<'a> = Parameters::new();
            for parameter in parameters {
                shortened.push(parameter);
            }
            shortened
        };
        Self {
            function_name,
            parameters,
            function_call_type,
            return_types,
        }
    }

    pub fn return_types(&self) -> &[ValueType] {
        self.return_types
    }

    pub(crate) fn shorten<'b>(self) -> OutgoingCall<'b>
    where
        'a: 'b,
    {
        OutgoingCall::new(
            self.function_name,
            self.parameters,
            self.function_call_type,
            self.return_types,
        )
    }

    /// Borrow prebuilt values. Readers move into the call and leave a `Bool(false)` placeholder.
    #[doc(hidden)]
    pub fn from_values(
        function_name: &'a str,
        parameters: &'a mut [Value],
        function_call_type: FunctionCallType,
        return_types: &'a [ValueType],
    ) -> Self {
        let parameters: Parameters<'a> = parameters
            .iter_mut()
            .map(|value| match value {
                Value::Int(v) => ParameterValueRef::Int(*v),
                Value::UInt(v) => ParameterValueRef::UInt(*v),
                Value::Long(v) => ParameterValueRef::Long(*v),
                Value::ULong(v) => ParameterValueRef::ULong(*v),
                Value::Float(v) => ParameterValueRef::Float(*v),
                Value::Double(v) => ParameterValueRef::Double(*v),
                Value::String(v) => ParameterValueRef::String(v),
                Value::Bool(v) => ParameterValueRef::Bool(*v),
                Value::ByteChunks(v) => ParameterValueRef::ByteChunks(v),
                Value::StreamReader(_) => {
                    let Value::StreamReader(reader) = core::mem::replace(value, Value::Bool(false))
                    else {
                        unreachable!()
                    };
                    ParameterValueRef::StreamReader(reader)
                }
            })
            .collect();
        Self::new(function_name, parameters, function_call_type, return_types)
    }

    /// Encode control data and supply borrowed byte parameters to `external_values`.
    ///
    /// `transfers` describes the reader parameters in their value order.
    pub(crate) fn encode<'b, 'c, S>(
        &'b self,
        buffer: &'c mut Vec<u8>,
        external_values: &mut S,
        transfers: &[Transfer],
    ) -> Result<&'c [u8]>
    where
        S: ExternalValueSink<'b> + ?Sized,
    {
        let parameters = self.parameters.as_slice();
        let mut external_len = 0usize;

        for parameter in parameters {
            let length = match parameter {
                ParameterValueRef::Bytes(value) => value.len(),
                ParameterValueRef::ByteChunks(value) => try_byte_chunks_len(value)
                    .ok_or_else(|| anyhow!("External ByteChunks parameter length overflow"))?,
                ParameterValueRef::ByteSlices(value) => try_byte_chunks_len(value)
                    .ok_or_else(|| anyhow!("External ByteSlices parameter length overflow"))?,
                _ => continue,
            };

            external_len = external_len
                .checked_add(length)
                .ok_or_else(|| anyhow!("External parameters length overflow"))?;
        }

        let cap = control_cap(external_len)?;
        let head = CallHead {
            name: self.function_name,
            host: self.function_call_type == FunctionCallType::Host,
        };
        let params = ParamsOut {
            values: parameters,
            xfers: transfers,
        };
        encode_capped(&(head, self.return_types, params), buffer, cap)?;

        for parameter in parameters {
            match parameter {
                ParameterValueRef::Bytes(value) => external_values.push_bytes(value)?,
                ParameterValueRef::ByteChunks(value) => external_values.push_chunks(value)?,
                ParameterValueRef::ByteSlices(value) => {
                    for slice in *value {
                        external_values.push_bytes(slice)?;
                    }
                }
                _ => {}
            }
        }

        Ok(buffer.as_slice())
    }

    /// Borrow reader parameters in their wire order.
    pub(crate) fn readers(&self) -> impl Iterator<Item = &StreamReader<u8>> {
        self.parameters.iter().filter_map(|value| match value {
            ParameterValueRef::StreamReader(reader) => Some(reader),
            _ => None,
        })
    }

    /// Take reader parameters to commit their transfers.
    pub(crate) fn into_readers(self) -> impl Iterator<Item = StreamReader<u8>> {
        self.parameters.into_iter().filter_map(|value| match value {
            ParameterValueRef::StreamReader(reader) => Some(reader),
            _ => None,
        })
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use alloc::collections::VecDeque;
    use alloc::vec;

    use super::*;
    use crate::flatbuffer_wrappers::function_types::{Bytes, ValueType, smallvec};
    use crate::flatbuffer_wrappers::wire::{WireValue, decode_value};
    use crate::func::Arguments;
    use crate::stream::{DEFAULT_WINDOW, Side};
    use crate::transport::{EncodedMessage, ExternalValues, MsgKind, PendingMessage};
    use crate::virtq::Segments;

    #[derive(Debug, Clone, PartialEq)]
    enum TestExternalValue {
        Invalid,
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
        fn take_chunks(&mut self, _length: usize) -> Result<Vec<Bytes>> {
            match self.values.pop_front() {
                Some(TestExternalValue::ByteChunks(value)) => Ok(value),
                Some(TestExternalValue::Invalid) => {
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
        let (control, mut external_values) = encode(&OutgoingCall::new(
            "PrintTwelveArgs",
            (
                "1", 2i32, 3i64, "4", "5", true, false, 8u32, 9u64, 10i32, 3.123f32, 0.01f64,
            )
                .into_parameters(),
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
        let mut parameters: Values = smallvec![
            Value::Int(7),
            Value::UInt(8),
            Value::Long(-9),
            Value::ULong(10),
            Value::Float(1.25),
            Value::Double(2.5),
            Value::Bool(true),
            Value::ByteChunks(vec![Bytes::from(vec![0xa5; 4096])]),
            Value::String("middle".to_string()),
            Value::ByteChunks(vec![
                Bytes::from_static(b"chunk one"),
                Bytes::from_static(b" and two"),
            ]),
            Value::ByteChunks(Vec::new()),
            Value::ByteChunks(Vec::new()),
        ];
        let call = OutgoingCall::from_values(
            "external_bytes",
            &mut parameters,
            FunctionCallType::Host,
            &[ValueType::ByteChunks],
        );

        let (encoded, mut external_values) = encode(&call).unwrap();
        drop(call);

        assert!(encoded.len() < 4096);
        assert_eq!(external_values.len(), 4096 + 17);

        let (_, _, params): (CallHead, Vec<ValueType>, Vec<WireValue>) =
            decode_value(&encoded).unwrap();

        for (index, length) in [(7, 4096), (9, 17), (10, 0), (11, 0)] {
            assert_eq!(params[index], WireValue::ExternalBytes { length });
        }

        let decoded = decode(&encoded, &mut external_values).unwrap();
        assert_eq!(decoded.function_name, "external_bytes");
        assert_eq!(decoded.parameters, parameters);
        assert_eq!(decoded.function_call_type(), FunctionCallType::Host);
        assert_eq!(decoded.return_types[..], [ValueType::ByteChunks]);
        assert!(external_values.is_empty());
    }

    #[test]
    fn scalar_call_uses_no_external_values() {
        let call = OutgoingCall::new(
            "scalars",
            (42i32, "value").into_parameters(),
            FunctionCallType::Guest,
            &[ValueType::Bool],
        );
        let (encoded, mut external_values) = encode(&call).unwrap();

        assert!(external_values.is_empty());
        let decoded = decode(&encoded, &mut external_values).unwrap();
        assert_eq!(decoded.function_name, "scalars");
    }

    #[test]
    fn small_typed_calls_keep_parameters_inline() {
        for parameters in [
            ().into_parameters(),
            42i32.into_parameters(),
            (42i32, true).into_parameters(),
            ("text", b"bytes").into_parameters(),
        ] {
            assert!(!parameters.spilled());
            let call = OutgoingCall::new("inline", parameters, FunctionCallType::Guest, &[]);
            assert!(!call.parameters.spilled());
        }
    }

    #[test]
    fn large_typed_calls_reuse_parameter_allocation() {
        let parameters: Parameters<'static> = (1i32, 2i32, 3i32).into_parameters();
        assert!(parameters.spilled());
        let storage = parameters.as_ptr();
        let name = "call".to_string();
        let call = OutgoingCall::new(&name, parameters, FunctionCallType::Guest, &[]);
        assert_eq!(call.parameters.as_ptr(), storage);
    }

    #[test]
    fn borrowing_small_owned_calls_keeps_parameters_inline() {
        let mut parameters: Values = smallvec![Value::Int(42), Value::Bool(true)];
        let call =
            OutgoingCall::from_values("inline", &mut parameters, FunctionCallType::Guest, &[]);
        assert!(!call.parameters.spilled());

        let (encoded, mut external_values) = encode(&call).unwrap();
        drop(call);
        let decoded = decode(&encoded, &mut external_values).unwrap();
        assert_eq!(decoded.parameters, parameters);
    }

    #[test]
    fn external_parameter_decoder_rejects_invalid_value_sequences() {
        let call = OutgoingCall::new(
            "external_bytes",
            (&[1u8, 2, 3]).into_parameters(),
            FunctionCallType::Guest,
            &[],
        );
        let (encoded, _) = encode(&call).unwrap();

        let mut missing = TestExternalValues::default();
        assert!(decode(&encoded, &mut missing).is_err());

        let mut wrong_type = TestExternalValues::from_values([TestExternalValue::Invalid]);
        assert!(decode(&encoded, &mut wrong_type).is_err());

        let mut wrong_length =
            TestExternalValues::from_values([TestExternalValue::ByteChunks(vec![
                Bytes::from_static(&[1, 2]),
            ])]);
        assert!(decode(&encoded, &mut wrong_length).is_err());

        let mut extra = TestExternalValues::from_values([
            TestExternalValue::ByteChunks(vec![Bytes::from_static(&[1, 2, 3])]),
            TestExternalValue::ByteChunks(Vec::new()),
        ]);
        assert!(decode(&encoded, &mut extra).is_err());
    }

    #[test]
    fn return_types_round_trip_in_order() {
        let call = OutgoingCall::new(
            "pair",
            Vec::new(),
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
        let call = OutgoingCall::new(
            "f",
            Vec::new(),
            FunctionCallType::Host,
            &[ValueType::Int; 33],
        );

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
