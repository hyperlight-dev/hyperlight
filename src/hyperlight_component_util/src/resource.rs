// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use proc_macro2::{Ident, TokenStream};
use quote::{format_ident, quote};

use crate::emit::State;
use crate::etypes::{TypeBound, Tyvar};
use crate::rtypes::emit_var_ref;

/// Emit a structure definition for the table that keeps track of the
/// host resources that the guest has handles to. It has a field for
/// each resource that the component imports.
/// - `rtsid`: The name of the struct to create
/// - `bound`: a bound to be used for a phantom type variable that
///   records the fact that these resource tables are only valid for a
///   component that has been instantiated with a particular
///   implementation of its imports
pub(crate) fn emit_tables(s: &mut State, rtsid: Ident, bound: TokenStream) {
    let vs = s.bound_vars.clone();
    let (ids, tys) = vs
        .iter()
        .enumerate()
        .filter(|(_, v)| v.origin.is_imported() && matches!(v.bound, TypeBound::SubResource))
        .map(|(i, _)| {
            let id = format_ident!("resource{}", i);
            (id, emit_var_ref(s, &Tyvar::Bound(i as u32)))
        })
        .unzip::<_, _, Vec<_>, Vec<_>>();

    s.root_mod.items.extend(quote! {
        pub(crate) struct #rtsid<I: #bound> {
            #(#ids: ::std::collections::VecDeque<::hyperlight_common::resource::ResourceEntry<#tys>>,)*
            _phantomI: ::core::marker::PhantomData<fn() -> I>,
        }
        impl<I: #bound> #rtsid<I> {
            fn new() -> Self {
                #rtsid {
                    #(#ids: ::std::collections::VecDeque::new(),)*
                    _phantomI: ::core::marker::PhantomData,
                }
            }
        }
    });
}
