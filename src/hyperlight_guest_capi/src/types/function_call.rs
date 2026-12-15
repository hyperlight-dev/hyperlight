// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::boxed::Box;
use alloc::ffi::CString;
use alloc::slice;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char};

use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall;
use hyperlight_common::flatbuffer_wrappers::function_types::Values;
use hyperlight_guest::bail;
use hyperlight_guest::error::Result;

use crate::types::{FfiParameter, FfiValueType, OwnedFfiParameter};

/// An FFI version of `FunctionCall`
#[repr(C)]
pub struct FfiFunctionCall {
    function_name: *const c_char,
    parameters: *const FfiParameter,
    parameters_len: usize,
    return_type: FfiValueType,
}

pub(crate) struct OwnedFfiFunctionCall {
    ffi: FfiFunctionCall,
    _function_name: CString,
    _parameters: Box<[FfiParameter]>,
    _parameter_owners: Vec<OwnedFfiParameter>,
}

impl OwnedFfiFunctionCall {
    pub(crate) fn from_function_call(value: FunctionCall) -> Result<Self> {
        let function_name = CString::new(value.function_name.as_str())
            .expect("Failed to convert function name to CString");
        let parameter_owners = value
            .parameters
            .into_iter()
            .map(OwnedFfiParameter::from_parameter_value)
            .collect::<Result<Vec<_>>>()?;
        let parameters = parameter_owners
            .iter()
            .map(OwnedFfiParameter::ffi)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let parameters_len = parameters.len();
        let parameters_ptr = if parameters.is_empty() {
            core::ptr::null()
        } else {
            parameters.as_ptr()
        };

        let return_type = match value.return_types[..] {
            [] => FfiValueType::Void,
            [ty] => FfiValueType::from(ty),
            _ => bail!("C guest functions return at most one value"),
        };

        let ffi = FfiFunctionCall {
            function_name: function_name.as_ptr(),
            parameters: parameters_ptr,
            parameters_len,
            return_type,
        };

        Ok(Self {
            ffi,
            _function_name: function_name,
            _parameters: parameters,
            _parameter_owners: parameter_owners,
        })
    }

    pub(crate) fn as_ffi(&self) -> &FfiFunctionCall {
        &self.ffi
    }
}

impl FfiFunctionCall {
    /// Build arguments for one synchronous host call.
    ///
    /// # Safety
    ///
    /// `parameters` must reference `parameters_len` live entries when nonempty.
    /// Each entry must satisfy [`FfiParameter::to_host_argument`]. No chunk
    /// handle or clone may outlive the call.
    pub(crate) unsafe fn host_parameters(&self) -> Values {
        let slice = if self.parameters_len == 0 {
            &[]
        } else {
            // SAFETY: The caller keeps the parameter array live for the borrow.
            unsafe { slice::from_raw_parts(self.parameters, self.parameters_len) }
        };

        slice
            .iter()
            .map(|param| {
                // SAFETY: The caller guarantees each parameter's tag and storage.
                unsafe { param.to_host_argument() }
            })
            .collect()
    }

    /// Copies the function name of `self` into a new `String`.
    /// # Safety
    /// `function_name` must point to a live NUL-terminated string.
    pub unsafe fn copy_function_name(&self) -> String {
        // SAFETY: The caller keeps the name live and NUL-terminated.
        unsafe { CStr::from_ptr(self.function_name) }
            .to_string_lossy()
            .into_owned()
    }

    /// Copies the return type of `self` into a new `FfiValueType`.
    /// # Safety
    /// `return_type` must contain a valid [`FfiValueType`] discriminant.
    pub unsafe fn copy_return_type(&self) -> FfiValueType {
        self.return_type
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use hyperlight_common::flatbuffer_wrappers::function_call::FunctionCallType;
    use hyperlight_common::flatbuffer_wrappers::function_types::{
        Bytes, Value, ValueType, smallvec,
    };
    use hyperlight_common::stream::{DEFAULT_WINDOW, Mux, Side};
    use hyperlight_common::transport::PendingMessage;

    use super::*;

    #[test]
    fn forwarded_chunks_reach_the_encoder_without_copying() {
        let first = Bytes::from(vec![1, 2]);
        let second = Bytes::from(vec![3, 4, 5]);
        let addresses = [first.as_ptr(), second.as_ptr()];
        let call = FunctionCall::new(
            "forward".into(),
            smallvec![Value::ByteChunks(vec![first, Bytes::new(), second])],
            FunctionCallType::Guest,
            &[ValueType::ByteChunks],
        );
        let owner = OwnedFfiFunctionCall::from_function_call(call).unwrap();
        let ffi = owner.as_ffi();

        // SAFETY: The owner supplies a valid call and outlives all request handles.
        let call = unsafe {
            FunctionCall::new(
                ffi.copy_function_name(),
                ffi.host_parameters(),
                FunctionCallType::Host,
                ffi.copy_return_type().value_type().as_slice(),
            )
        };
        let mut mux = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let pending = PendingMessage::new_call(call, 1, &mut mux).unwrap();
        let mut buffer = Vec::new();
        let message = pending.encode(&mut buffer).unwrap();

        let spans = message
            .external_chunks()
            .map(<[u8]>::as_ptr)
            .collect::<Vec<_>>();
        assert_eq!(spans, addresses);
        drop(message);
        pending.settle(Ok(())).unwrap();
    }
}
