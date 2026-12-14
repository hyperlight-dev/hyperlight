// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use proc_macro2::TokenStream;
use quote::{format_ident, quote};

use crate::emit::{
    FnName, ResourceItemName, State, WitName, find_colliding_import_names, import_member_names,
    kebab_to_exports_name, kebab_to_fn, kebab_to_getter, kebab_to_imports_name, kebab_to_namespace,
    kebab_to_type, kebab_to_var, split_wit_name,
};
use crate::etypes::{Component, Defined, ExternDecl, ExternDesc, Handleable, Instance, Tyvar};
use crate::hl::{
    emit_fn_hl_name, emit_hl_marshal_lowered_result, emit_hl_marshal_param,
    emit_hl_marshal_readers, emit_hl_unmarshal_lowered_result, emit_hl_unmarshal_param,
    emit_hl_unmarshal_readers, emit_resource_drop_hl_name, has_stream, lowered_result,
};
use crate::{resource, rtypes};

/// Emit (mostly via returning) code to be added to an `impl <instance
/// trait> for Host {}` declaration that implements this extern
/// declaration in terms of Hyperlight host calls.
///
/// For functions associated with a resource, this will instead mutate
/// `s` to directly add them to the resource trait implementation and
/// return an empty token stream.
fn emit_import_extern_decl<'a, 'b, 'c>(
    s: &'c mut State<'a, 'b>,
    ed: &'c ExternDecl<'b>,
) -> TokenStream {
    match &ed.desc {
        ExternDesc::CoreModule(_) => panic!("core module (im/ex)ports are not supported"),
        ExternDesc::Func(ft) => {
            let param_decls = ft
                .params
                .iter()
                .map(|p| rtypes::emit_func_param(s, p))
                .collect::<Vec<_>>();
            let result_decl = rtypes::emit_func_result(s, &ft.result);
            let hln = emit_fn_hl_name(s, ed.kebab_name);
            let ret = format_ident!("__ret");
            let result = lowered_result(ft);
            let mut marshal = ft
                .params
                .iter()
                .map(|p| {
                    let me = emit_hl_marshal_param(s, kebab_to_var(p.name.name), &p.ty);
                    quote! { __args.push(::hyperlight_common::flatbuffer_wrappers::function_types::Value::VecBytes(#me)); }
                })
                .collect::<Vec<_>>();
            let unmarshal = emit_hl_unmarshal_lowered_result(s, ret.clone(), ft);

            let marshal_readers = if ft.params.iter().any(|p| has_stream(&p.ty)) {
                marshal.push(quote! {
                    __args.push(::hyperlight_common::flatbuffer_wrappers::function_types::Value::StreamReaders(__hl_readers));
                });
                emit_hl_marshal_readers()
            } else {
                TokenStream::new()
            };

            let (ret_type, unmarshal_readers) = if result.as_ref().is_some_and(has_stream) {
                let unmarshal_readers = emit_hl_unmarshal_readers();

                (
                    quote! { (::alloc::vec::Vec<u8>, ::alloc::vec::Vec<::hyperlight_common::stream::StreamReader<u8>>) },
                    quote! {
                        let (#ret, __hl_readers) = #ret;
                        #unmarshal_readers
                    },
                )
            } else {
                (quote! { ::alloc::vec::Vec<u8> }, TokenStream::new())
            };

            let fnname = kebab_to_fn(ed.kebab_name);
            let n = match &fnname {
                FnName::Plain(n) => quote! { #n },
                FnName::Associated(_, m) => match m {
                    ResourceItemName::Constructor => quote! { new },
                    ResourceItemName::Method(mn) => quote! { #mn },
                    ResourceItemName::Static(mn) => quote! { #mn },
                },
            };
            let call = quote! {
                let mut __args = ::hyperlight_common::flatbuffer_wrappers::function_types::Values::new();
                #marshal_readers
                #(#marshal)*
                let #ret = ::hyperlight_guest_bin::host_comm::call_host_function(
                    #hln,
                    __args,
                    <#ret_type as ::hyperlight_common::func::ValueTuple>::TYPES,
                )
                .and_then(|__values| ::core::result::Result::Ok(<#ret_type as ::hyperlight_common::func::ValueTuple>::from_value(__values)?));
                let ::core::result::Result::Ok(#ret) = #ret else { panic!("bad return from guest {:?}", #ret) };
                #unmarshal_readers
            };
            let decl = if ft.async_ {
                // The host call starts the host task at once, and the future awaits its result.
                quote! {
                    fn #n(__slf: ::hyperlight_common::access::SyncHandle<Self>, #(#param_decls),*) -> impl ::core::future::Future<Output = #result_decl> {
                        #call
                        let #ret = #unmarshal;
                        async move {
                            match #ret.await {
                                ::core::result::Result::Ok(__hl_value) => __hl_value,
                                ::core::result::Result::Err(__hl_error) => panic!("bad result from host {}: {:?}", #hln, __hl_error),
                            }
                        }
                    }
                }
            } else {
                quote! {
                    fn #n(&mut self, #(#param_decls),*) -> #result_decl {
                        #call
                        #[allow(clippy::unused_unit)]
                        #unmarshal
                    }
                }
            };
            match fnname {
                FnName::Plain(_) => decl,
                FnName::Associated(r, _) => {
                    // The resource's type export sets the impl's trait arguments.
                    let path = s.resource_trait_path(r);
                    s.root_mod
                        .r#impl(path, format_ident!("Host"))
                        .1
                        .extend(decl);
                    TokenStream::new()
                }
            }
        }
        ExternDesc::Type(t) => match t {
            Defined::Handleable(Handleable::Var(Tyvar::Bound(b))) => {
                // only resources need something emitted
                let noff = (s.var_offset as u32 + b) as usize;
                let crate::etypes::TypeBound::SubResource = &s.bound_vars[noff].bound else {
                    return quote! {};
                };
                let rtid = format_ident!("HostResource{}", noff);
                let path = s.resource_trait_path(kebab_to_type(ed.kebab_name));
                let tvs = s.resolve_trait_immut(true, &path).tv_idxs();
                let tvis = rtypes::emit_tvis(s, rtypes::EmitPositivity::Opposite, tvs);
                let r#impl = s.root_mod.r#impl(path, format_ident!("Host"));
                r#impl.0 = tvis;
                r#impl.1.extend(quote! {
                    type T = #rtid;
                });
                TokenStream::new()
            }
            _ => quote! {},
        },
        ExternDesc::Instance(it) => {
            let wn = split_wit_name(ed.kebab_name);
            emit_import_instance(s, wn.clone(), it);

            let (tn, getter) = import_member_names(&wn, &s.colliding_import_names);
            quote! {
                type #tn = Self;
                #[allow(refining_impl_trait)]
                fn #getter<'a>(&'a mut self) -> &'a mut Self {
                    self
                }
            }
        }
        ExternDesc::Component(_) => {
            panic!("nested components not yet supported in rust bindings");
        }
    }
}

/// Emit (via mutating `s`) an `impl <instance trait> for Host {}`
/// declaration that implements this imported instance in terms of
/// hyperlight host calls
fn emit_import_instance<'a, 'b, 'c>(s: &'c mut State<'a, 'b>, wn: WitName, it: &'c Instance<'b>) {
    let mut s = s.with_instance(&wn);
    s.cur_helper_mod = Some(kebab_to_namespace(wn.name));

    let imports = it
        .exports
        .iter()
        .map(|ed| emit_import_extern_decl(&mut s, ed))
        .collect::<Vec<_>>();

    let trait_path = wn
        .namespace_idents()
        .iter()
        .chain(&[kebab_to_type(wn.name)])
        .cloned()
        .collect::<Vec<_>>();
    let trait_ref = rtypes::trait_ref(&mut s, rtypes::EmitPositivity::Opposite, true, &trait_path);
    s.root_mod.items.extend(quote! {
        impl #trait_ref for Host {
            #(#imports)*
        }
    });
}

/// Emit (via returning) code to register this particular extern
/// definition with Hyperlight as a callable function.
fn emit_export_extern_decl<'a, 'b, 'c>(
    s: &'c mut State<'a, 'b>,
    path: Vec<WitName>,
    ed: &'c ExternDecl<'b>,
) -> TokenStream {
    match &ed.desc {
        ExternDesc::CoreModule(_) => panic!("core module (im/ex)ports are not supported"),
        ExternDesc::Func(ft) => {
            let fname = emit_fn_hl_name(s, ed.kebab_name);
            let n = match kebab_to_fn(ed.kebab_name) {
                FnName::Plain(n) => n,
                FnName::Associated(_, _) => {
                    panic!("resources exported from wasm not yet supported")
                }
            };
            let mut pts = ft.params.iter().map(|_| quote! { ::hyperlight_common::flatbuffer_wrappers::function_types::ValueType::VecBytes }).collect::<Vec<_>>();
            let (pds, pus) = ft.params.iter().enumerate()
                .map(|(i, p)| {
                    let id = kebab_to_var(p.name.name);
                    let pd = quote! { let ::hyperlight_common::flatbuffer_wrappers::function_types::Value::VecBytes(#id) = &__fc.parameters[#i] else { panic!("invariant violation: host passed non-VecBytes core hyperlight argument"); }; };
                    let pu = emit_hl_unmarshal_param(s, id, &p.ty);
                    (pd, pu)
                })
                .unzip::<_, _, Vec<_>, Vec<_>>();

            let (fc, unmarshal_readers) = if ft.params.iter().any(|p| has_stream(&p.ty)) {
                let unmarshal_readers = emit_hl_unmarshal_readers();
                pts.push(quote! { ::hyperlight_common::flatbuffer_wrappers::function_types::ValueType::StreamReaders });

                (
                    quote! { mut __fc },
                    quote! {
                        let ::core::option::Option::Some(::hyperlight_common::flatbuffer_wrappers::function_types::Value::StreamReaders(__hl_readers)) = __fc.parameters.pop() else {
                            panic!("invariant violation: host passed no StreamReaders core hyperlight argument");
                        };
                        #unmarshal_readers
                    },
                )
            } else {
                (quote! { __fc }, TokenStream::new())
            };

            let get_instance = path
                .iter()
                .skip(1)
                .map(|export| {
                    let n = kebab_to_getter(export.name);
                    // TODO: Check that name resolution here works
                    // properly with nested instances (not yet supported
                    // in WIT, so we need to use a raw component type to
                    // check)
                    quote! {
                        let mut __state = __state.#n();
                        let __state = ::core::borrow::BorrowMut::borrow_mut(&mut __state);
                    }
                })
                .collect::<Vec<_>>();
            let result = lowered_result(ft);
            let ret = format_ident!("__ret");
            let marshal_result = emit_hl_marshal_lowered_result(s, ret.clone(), ft);

            let (ret_value, ret_types) = if result.as_ref().is_some_and(has_stream) {
                let marshal_readers = emit_hl_marshal_readers();

                (
                    quote! {
                        {
                            #marshal_readers
                            ::hyperlight_common::flatbuffer_wrappers::function_types::smallvec![
                                ::hyperlight_common::flatbuffer_wrappers::function_types::Value::VecBytes(#marshal_result),
                                ::hyperlight_common::flatbuffer_wrappers::function_types::Value::StreamReaders(__hl_readers),
                            ]
                        }
                    },
                    quote! {
                        ::hyperlight_common::flatbuffer_wrappers::function_types::ValueType::VecBytes,
                        ::hyperlight_common::flatbuffer_wrappers::function_types::ValueType::StreamReaders
                    },
                )
            } else {
                (
                    quote! { ::hyperlight_common::flatbuffer_wrappers::function_types::smallvec![::hyperlight_common::flatbuffer_wrappers::function_types::Value::VecBytes(#marshal_result)] },
                    quote! { ::hyperlight_common::flatbuffer_wrappers::function_types::ValueType::VecBytes },
                )
            };

            let trait_path = s.cur_trait_path();
            let body = if ft.async_ {
                let args = ft
                    .params
                    .iter()
                    .map(|p| kebab_to_var(p.name.name))
                    .collect::<Vec<_>>();

                // The call returns the future of the result at once. A guest task runs the
                // function and writes its result to the future. The function gets the guest
                // state around the call and each poll.
                quote! {
                    #(#pds)*
                    #(let #args = #pus;)*
                    let #ret = ::hyperlight_guest::future::produce(async move {
                        let __sh = ::hyperlight_common::access::SyncHandle::new();
                        let __fut = <T as Guest>::with_guest_state(|__state| {
                            #(#get_instance)*
                            __sh.with(__state, || #trait_path::#n(__sh.clone(), #(#args,)*))
                        });
                        let mut __fut = ::core::pin::pin!(__fut);
                        let __hl_value = ::core::future::poll_fn(|__cx| {
                            <T as Guest>::with_guest_state(|__state| {
                                #(#get_instance)*
                                __sh.with(__state, || ::core::future::Future::poll(__fut.as_mut(), __cx))
                            })
                        })
                        .await;
                        ::core::result::Result::Ok::<_, ::core::convert::Infallible>(__hl_value)
                    });
                    ::core::result::Result::Ok(#ret_value)
                }
            } else {
                quote! {
                    <T as Guest>::with_guest_state(|__state| {
                        #(#pds)*
                        #(#get_instance)*
                        let #ret = #trait_path::#n(__state, #(#pus,)*);
                        ::core::result::Result::Ok(#ret_value)
                    })
                }
            };

            quote! {
                fn #n<T: Guest>(#fc: ::hyperlight_common::flatbuffer_wrappers::function_call::FunctionCall) -> ::hyperlight_guest::error::Result<::hyperlight_common::flatbuffer_wrappers::function_types::Values> {
                    #unmarshal_readers
                    #body
                }
                ::hyperlight_guest_bin::guest_function::register::register_function(
                    ::hyperlight_guest_bin::guest_function::definition::GuestFunctionDefinition::new(
                        ::alloc::string::ToString::to_string(#fname),
                        ::alloc::vec![#(#pts),*],
                        ::alloc::vec![#ret_types],
                        #n::<T>
                    )
                );
            }
        }
        ExternDesc::Type(_) => {
            // no runtime representation is needed for types
            quote! {}
        }
        ExternDesc::Instance(it) => {
            let wn = split_wit_name(ed.kebab_name);
            let mut path = path.clone();
            path.push(wn.clone());
            emit_export_instance(s, wn.clone(), path, it)
        }
        ExternDesc::Component(_) => {
            panic!("nested components not yet supported in rust bindings");
        }
    }
}

/// Emit (via returning) code to register each export of the given
/// instance with Hyperlight as a callable function.
///
/// - `path`: the instance path (from the root component) where this
///   definition may be found, used to locate the correct component of
///   the guest state. This should already have been updated for this
///   instance by the caller!
fn emit_export_instance<'a, 'b, 'c>(
    s: &'c mut State<'a, 'b>,
    wn: WitName,
    path: Vec<WitName>,
    it: &'c Instance<'b>,
) -> TokenStream {
    let mut s = s.with_instance(&wn);
    s.cur_helper_mod = Some(kebab_to_namespace(wn.name));
    s.cur_trait = Some(kebab_to_type(wn.name));
    let exports = it
        .exports
        .iter()
        .map(|ed| emit_export_extern_decl(&mut s, path.clone(), ed))
        .collect::<Vec<_>>();
    quote! { #(#exports)* }
}

/// Emit (via mutating `s`):
/// - a resource table for each resource exported by this component
/// - a handle type for each resource. Dropping a handle to a host
///   resource calls the host to drop the resource.
/// - impl T for Host for each relevant trait T
///
/// Emit (via returning):
/// - Hyperlight guest function ABI wrapper for each guest function
/// - Hyperlight guest function register calls for each guest function
fn emit_component<'a, 'b, 'c>(
    s: &'c mut State<'a, 'b>,
    wn: WitName,
    ct: &'c Component<'b>,
) -> TokenStream {
    let mut s = s.with_cursor(wn.namespace_idents());
    let ns = wn.namespace_path();
    let r#trait = kebab_to_type(wn.name);
    let import_trait = kebab_to_imports_name(wn.name);
    let export_trait = kebab_to_exports_name(wn.name);
    // rtypes emits world-level types into this helper module.
    s.cur_helper_mod = Some(kebab_to_namespace(wn.name));
    s.positivity_param = Some(quote! { ::hyperlight_common::component::Positive });
    // We don't set s.self_param_var or s.import_param_var at all
    // here, because they are currently obviated by the (s.is_guest &&
    // s.is_impl) hack in rtypes::emit_resource_ref. For when we
    // eventually do:
    //
    // See Note [Origin paths and self parameters in impl codegen for higher-order components]
    // in emit.rs
    s.colliding_import_names = find_colliding_import_names(&ct.imports);

    let rtsid = format_ident!("{}Resources", r#trait);
    resource::emit_tables(
        &mut s,
        rtsid.clone(),
        quote! { #ns::#import_trait<::hyperlight_common::component::Negative> + ::core::marker::Send + 'static },
        Some(quote! { #ns::#export_trait<::hyperlight_common::component::Positive, I> }),
        true,
    );
    s.root_mod
        .items
        .extend(s.bound_vars.iter().enumerate().map(|(i, v)| {
            let id = format_ident!("HostResource{}", i);
            let drop = emit_resource_drop_hl_name(v).map(|hln| {
                quote! {
                    impl ::core::ops::Drop for #id {
                        fn drop(&mut self) {
                            let ret = ::hyperlight_guest_bin::host_comm::call_host::<::alloc::vec::Vec<u8>>(
                                #hln,
                                (::alloc::vec::Vec::from(u32::to_le_bytes(self.rep)),),
                            );

                            if let ::core::result::Result::Err(e) = ret {
                                panic!("{} failed: {:?}", #hln, e);
                            }
                        }
                    }
                }
            });
            quote! {
                pub struct #id { rep: u32 }
                #drop
            }
        }));

    s.var_offset = ct.instance.evars.len();
    s.cur_trait = Some(import_trait.clone());
    let imports = ct
        .imports
        .iter()
        .map(|ed| emit_import_extern_decl(&mut s, ed))
        .collect::<Vec<_>>();
    s.var_offset = 0;
    s.positivity_param = Some(quote! { ::hyperlight_common::component::Positive });
    // We don't set s.self_param_var or s.import_param_var at all
    // here, because it is currently obviated by the (s.is_guest &&
    // s.is_impl) hack in rtypes::emit_resource_ref. For when we
    // eventually do:
    //
    // See Note [Origin paths and self parameters in impl codegen for higher-order components]
    // in emit.rs
    s.cur_trait = Some(export_trait.clone());
    let exports = ct
        .instance
        .unqualified
        .exports
        .iter()
        .map(|ed| emit_export_extern_decl(&mut s, vec![wn.clone()], ed))
        .collect::<Vec<_>>();

    s.root_mod.items.extend(quote! {
        impl #ns::#import_trait<::hyperlight_common::component::Negative> for Host {
            #(#imports)*
        }
    });
    quote! {
        #(#exports)*
    }
}

/// In addition to the items emitted by [`emit_component`], mutate `s`
/// to emit:
/// - a dummy `Host` type to reflect host functions
/// - a toplevel `Guest` trait that can be implemented to provide access to
///   any guest state
/// - a `hyperlight_guest_init` function that registers all guest
/// - functions when given a type that implements the `Guest` trait
pub fn emit_toplevel<'a, 'b, 'c>(s: &'c mut State<'a, 'b>, n: &str, ct: &'c Component<'b>) {
    s.is_impl = true;
    tracing::debug!("\n\n=== starting guest emit ===\n");
    let wn = split_wit_name(n);

    let ns = wn.namespace_path();
    let export_trait = kebab_to_exports_name(wn.name);

    let tokens = emit_component(s, wn, ct);

    s.root_mod.items.extend(quote! {
        pub struct Host {}

        /// Because Hyperlight guest functions can't close over any
        /// state, this function is used on each guest call to acquire
        /// any state that the guest functions might need.
        pub trait Guest: #ns::#export_trait<::hyperlight_common::component::Positive, Host> {
            fn with_guest_state<R, F: FnOnce(&mut Self) -> R>(f: F) -> R;
        }
        /// Register all guest functions.
        pub fn hyperlight_guest_init<T: Guest>() {
            #tokens
        }
    });
}
