// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::ffi::CString;
use alloc::slice;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char};

use hyperlight_common::flatbuffer_wrappers::function_call::{
    FunctionCall, FunctionCallType, OutgoingCall,
};
use hyperlight_common::flatbuffer_wrappers::function_types::Values;
use hyperlight_common::func::Readers;
use hyperlight_guest::error::Result;
use hyperlight_guest::{bail, transport};

use crate::types::{FfiArgument, FfiParameter, FfiValueType, OwnedFfiParameter};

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
    /// Call the host function `self` names, borrowing its name and parameters in place.
    /// # Safety
    /// `function_name` must point to a NUL-terminated string, and `return_type` must be a valid
    /// [`FfiValueType`]. `parameters` must reference `parameters_len` parameters whose tags
    /// select initialized fields. Every string pointer they select must be NUL-terminated and
    /// readable through the terminator within one allocation. Every other pointer must
    /// reference a value of the declared length. All must stay live and unchanged until this
    /// call returns.
    pub(crate) unsafe fn call_host(&self) -> Result<Values> {
        // SAFETY: required by the caller.
        let function_name = unsafe { self.function_name() };
        // SAFETY: required by the caller.
        let parameters = unsafe { self.parameters() };
        let arguments = parameters
            .iter()
            .map(|parameter| {
                // SAFETY: required by the caller.
                unsafe { parameter.to_argument() }
            })
            .collect::<Vec<_>>();
        let args = arguments
            .iter()
            .map(FfiArgument::as_value_ref)
            .collect::<Vec<_>>();
        let return_type = self.return_type.value_type();

        // C guests cannot pass readers.
        let call = OutgoingCall::new(
            &function_name,
            &args,
            Readers::new(),
            FunctionCallType::Host,
            return_type.as_slice(),
        );

        transport::with_ctx(|ctx| ctx.call_host(call))
    }

    /// Borrow the parameters of `self`.
    /// # Safety
    /// `parameters` must reference `parameters_len` live values when `parameters_len` is
    /// nonzero. They must stay live and unchanged while the result is borrowed.
    unsafe fn parameters(&self) -> &[FfiParameter] {
        if self.parameters_len == 0 {
            &[]
        } else {
            // SAFETY: required by the caller.
            unsafe { slice::from_raw_parts(self.parameters, self.parameters_len) }
        }
    }

    /// Borrow the function name of `self`, replacing invalid UTF-8.
    /// # Safety
    /// `function_name` must point to a NUL-terminated string that stays live and unchanged
    /// while the result is borrowed.
    pub(crate) unsafe fn function_name(&self) -> Cow<'_, str> {
        // SAFETY: required by the caller.
        unsafe { CStr::from_ptr(self.function_name) }.to_string_lossy()
    }
}
