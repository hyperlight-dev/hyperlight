// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use proc_macro2::{Ident, TokenStream};
use quote::{ToTokens, format_ident, quote};

use crate::emit::{
    FnName, ResourceItemName, State, WitName, find_colliding_import_names, import_member_names,
    kebab_to_exports_name, kebab_to_fn, kebab_to_getter, kebab_to_imports_name, kebab_to_namespace,
    kebab_to_type, kebab_to_var, split_wit_name,
};
use crate::etypes::{BoundedTyvar, Component, ExternDecl, ExternDesc, Instance, Tyvar};
use crate::hl::{
    any_func, emit_fn_hl_name, emit_hl_marshal_param, emit_hl_marshal_readers,
    emit_hl_marshal_result, emit_hl_unmarshal_param, emit_hl_unmarshal_readers,
    emit_hl_unmarshal_result, emit_resource_drop_hl_name, emit_wrapper_imports_bound, has_borrow,
    has_stream,
};
use crate::{resource, rtypes};

/// Emit (via returning) code to be added to an `impl <instance trait>
/// for Guest {}` declaration that implements this extern declaration
/// in terms of Hyperlight guest calls
fn emit_export_extern_decl<'a, 'b, 'c>(
    s: &'c mut State<'a, 'b>,
    ed: &'c ExternDecl<'b>,
) -> TokenStream {
    match &ed.desc {
        ExternDesc::CoreModule(_) => panic!("core module (im/ex)ports are not supported"),
        ExternDesc::Func(ft) => {
            match kebab_to_fn(ed.kebab_name) {
                FnName::Plain(n) => {
                    // An async function's glue runs without the wrapper, so it clones the table.
                    let rts_arc = if ft.async_ {
                        quote! { __hl_rt }
                    } else {
                        quote! { self.rt }
                    };
                    let mut s = s.clone();
                    s.rts_arc = Some(rts_arc.clone());
                    let s = &mut s;

                    let param_decls = ft
                        .params
                        .iter()
                        .map(|p| rtypes::emit_func_param(s, p))
                        .collect::<Vec<_>>();
                    let result_decl = rtypes::emit_func_result(s, &ft.result);
                    let hln = emit_fn_hl_name(s, ed.kebab_name);
                    let ret = format_ident!("__ret");
                    let mut marshal = ft
                        .params
                        .iter()
                        .map(|p| emit_hl_marshal_param(s, kebab_to_var(p.name.name), &p.ty))
                        .collect::<Vec<_>>();
                    let unmarshal = emit_hl_unmarshal_result(s, ret.clone(), &ft.result);

                    let marshal_readers = if ft.params.iter().any(|p| has_stream(&p.ty)) {
                        marshal.push(quote! { __hl_readers });
                        emit_hl_marshal_readers()
                    } else {
                        TokenStream::new()
                    };

                    let (ret_type, unmarshal_readers) = if ft
                        .result
                        .as_ref()
                        .is_some_and(has_stream)
                    {
                        let unmarshal_readers = emit_hl_unmarshal_readers();

                        (
                            quote! { (::std::vec::Vec<u8>, ::std::vec::Vec<::hyperlight_common::stream::StreamReader<u8>>) },
                            quote! {
                                let (#ret, __hl_readers) = #ret;
                                #unmarshal_readers
                            },
                        )
                    } else {
                        (quote! { ::std::vec::Vec<u8> }, TokenStream::new())
                    };

                    let marshal_args = quote! {
                        let __marshalled = {
                            let mut __rts = #rts_arc
                                .lock()
                                .map_err(<::hyperlight_host::error::HyperlightError as From<_>>::from)?;
                            #marshal_readers
                            #[allow(clippy::unused_unit)]
                            (#(#marshal,)*)
                        };
                    };
                    let unmarshal_result = quote! {
                        #unmarshal_readers
                        #[allow(clippy::unused_unit)]
                        let mut __rts = #rts_arc
                            .lock()
                            .map_err(<::hyperlight_host::error::HyperlightError as From<_>>::from)?;
                        #[allow(clippy::unused_unit)]
                        ::std::result::Result::Ok(#unmarshal)
                    };

                    if ft.async_ {
                        // The sandbox unmarshals the result when the guest replies, so the table
                        // gives up what the result owns even if the caller dropped its future.
                        quote! {
                            async fn #n(__slf: ::hyperlight_common::access::SyncHandle<Self>, #(#param_decls),*) -> #result_decl {
                                let (__hl_calls, __hl_rt) = __slf.get(|__slf| -> ::std::result::Result<_, ::hyperlight_host::error::HyperlightError> {
                                    let __hl_calls = __slf.sb.with_sync(|__sb| ::hyperlight_host::sandbox::AsyncCallable::call_handle(__sb))?;
                                    ::std::result::Result::Ok((__hl_calls, ::std::sync::Arc::clone(&__slf.rt)))
                                })?;
                                #marshal_args
                                let __hl_value = __hl_calls
                                    .call_with(#hln, __marshalled, move |#ret: #ret_type| { #unmarshal_result })
                                    .await?;
                                ::std::result::Result::Ok(__hl_value)
                            }
                        }
                    } else {
                        quote! {
                            fn #n(&mut self, #(#param_decls),*) -> #result_decl {
                                let mut __to_cleanup = Vec::<Box<dyn Drop>>::new();
                                #marshal_args
                                let #ret = self.sb.with_sync(|__sb| ::hyperlight_host::sandbox::Callable::call::<#ret_type>(__sb,
                                    #hln,
                                    __marshalled,
                                ))?;
                                #unmarshal_result
                            }
                        }
                    }
                }
                FnName::Associated(_, _) =>
                // this can be fixed when the guest wasm and
                // general macros are split
                {
                    panic!("guest resources are not currently supported")
                }
            }
        }
        ExternDesc::Type(_) => {
            // no runtime representation is needed for types
            quote! {}
        }
        ExternDesc::Instance(it) => {
            let wn = split_wit_name(ed.kebab_name);
            emit_export_instance(s, wn.clone(), it);

            let getter = kebab_to_getter(wn.name);
            let tn = kebab_to_type(wn.name);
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
/// declaration that implements this exported instance in terms of
/// hyperlight guest calls
fn emit_export_instance<'a, 'b, 'c>(s: &'c mut State<'a, 'b>, wn: WitName, it: &'c Instance<'b>) {
    let mut s = s.with_instance(&wn);
    s.cur_helper_mod = Some(kebab_to_namespace(wn.name));

    let exports = it
        .exports
        .iter()
        .map(|ed| emit_export_extern_decl(&mut s, ed))
        .collect::<Vec<_>>();

    let ns = wn.namespace_path();
    let nsi = wn.namespace_idents();
    let trait_name = kebab_to_type(wn.name);
    let r#trait = s.r#trait(&nsi, trait_name.clone());
    let tvs = r#trait
        .tvs
        .iter()
        .map(|(_, (tv, _))| tv.unwrap())
        .collect::<Vec<_>>();
    let tvs = tvs
        .iter()
        .map(|tv| rtypes::emit_var_ref(&mut s, &Tyvar::Bound(*tv)))
        .collect::<Vec<_>>();
    let (root_ns, root_base_name) = s.root_component_name.unwrap();
    let wrapper_name = kebab_to_wrapper_name(root_base_name);
    let imports_name = kebab_to_imports_name(root_base_name);
    let trait_path = if ns.is_empty() {
        quote! { #trait_name }
    } else {
        quote! { #ns::#trait_name }
    };
    let callable = callable_bound(&it.exports);
    let bound = emit_wrapper_imports_bound(&it.exports);
    s.root_mod.items.extend(quote! {
        impl<I: #root_ns::#imports_name<::hyperlight_common::component::Negative> #bound, S: #callable> #trait_path <::hyperlight_common::component::Positive #(,#tvs)*> for #wrapper_name<I, S> {
            #(#exports)*
        }
    });
}

/// The trait that a sandbox implements to call each function of
/// `exports` and of the instances in it.
fn callable_bound(exports: &[ExternDecl]) -> TokenStream {
    if any_func(exports, |ft| ft.async_) {
        quote! { ::hyperlight_host::sandbox::AsyncCallable }
    } else {
        quote! { ::hyperlight_host::sandbox::Callable }
    }
}

/// Keep track of how to get the portion of the state that corresponds
/// to the instance that we are presently emitting
#[derive(Clone)]
struct SelfInfo {
    orig_id: Ident,
    /// identifier + trait bound
    type_id: Vec<(Ident, TokenStream)>,
    outer_id: Ident,
    inner_preamble: TokenStream,
    inner_id: Ident,
}
impl SelfInfo {
    fn new(orig_id: Ident, imports_trait_bound: TokenStream) -> Self {
        let outer_id = format_ident!("__captured_{}", orig_id);
        let inner_id = format_ident!("__slf");
        SelfInfo {
            orig_id,
            type_id: vec![(format_ident!("I"), imports_trait_bound)],
            inner_preamble: quote! {
                let mut #inner_id = #outer_id.lock()
                .map_err(<::hyperlight_host::error::HyperlightError as From<_>>::from)?;
                let mut #inner_id = ::std::ops::DerefMut::deref_mut(&mut #inner_id);
            },
            outer_id,
            inner_id,
        }
    }
    fn type_inst(&self) -> TokenStream {
        self.type_id[1..]
            .iter()
            .fold(
                (
                    self.type_id[0].0.to_token_stream() as TokenStream,
                    &self.type_id[0].1,
                ),
                |(toks, last_bound), (tid, next_bound)| {
                    (quote! { <#toks as #last_bound>::#tid }, next_bound)
                },
            )
            .0
    }
    /// Adjust a [`SelfInfo`] to get the portion of the state for the
    /// current instance via calling the given getter
    fn with_getter(
        &self,
        tp: TokenStream,
        type_name: Ident,
        type_bound: TokenStream,
        getter: Ident,
    ) -> Self {
        let mut toks = self.inner_preamble.clone();
        let id = self.inner_id.clone();
        let type_inst = self.type_inst();
        toks.extend(quote! {
            let mut #id = #tp::#getter(::std::borrow::BorrowMut::<#type_inst>::borrow_mut(&mut #id));
        });
        let mut type_id = self.type_id.clone();
        type_id.push((type_name, type_bound));
        SelfInfo {
            orig_id: self.orig_id.clone(),
            type_id,
            outer_id: self.outer_id.clone(),
            inner_preamble: toks,
            inner_id: id,
        }
    }
}

/// Emit (via returning) code to register this particular extern definition with
/// Hyperlight as a host function
///
/// - `get_self`: a [`SelfInfo`] that details how to get from the root
///   component implementation's state to the state for the
///   implementation of this instance.
fn emit_import_extern_decl<'a, 'b, 'c>(
    s: &'c mut State<'a, 'b>,
    get_self: SelfInfo,
    ed: &'c ExternDecl<'b>,
) -> TokenStream {
    match &ed.desc {
        ExternDesc::CoreModule(_) => panic!("core module (im/ex)ports are not supported"),
        ExternDesc::Func(ft) => {
            let hln = emit_fn_hl_name(s, ed.kebab_name);
            tracing::debug!("providing host function {}", hln);
            let (mut pds, pus) = ft
                .params
                .iter()
                .map(|p| {
                    let id = kebab_to_var(p.name.name);
                    (
                        quote! { #id: ::std::vec::Vec<u8> },
                        emit_hl_unmarshal_param(s, id, &p.ty),
                    )
                })
                .unzip::<_, _, Vec<_>, Vec<_>>();

            let unmarshal_readers = if ft.params.iter().any(|p| has_stream(&p.ty)) {
                pds.push(quote! {
                    __hl_readers: ::std::vec::Vec<::hyperlight_common::stream::StreamReader<u8>>
                });
                emit_hl_unmarshal_readers()
            } else {
                TokenStream::new()
            };

            let tp = s.cur_trait_path();
            let callname = match kebab_to_fn(ed.kebab_name) {
                FnName::Plain(n) => quote! { #tp::#n },
                FnName::Associated(r, m) => {
                    let hp = s.helper_path();
                    match m {
                        ResourceItemName::Constructor => quote! { #hp #r::new },
                        ResourceItemName::Method(mn) => quote! { #hp #r::#mn },
                        ResourceItemName::Static(mn) => quote! { #hp #r::#mn },
                    }
                }
            };
            let type_inst = get_self.type_inst();
            let SelfInfo {
                orig_id,
                outer_id,
                inner_preamble,
                inner_id,
                ..
            } = get_self;
            let ret = format_ident!("__ret");
            let mut marshal_result = emit_hl_marshal_result(s, ret.clone(), &ft.result);

            if ft.result.as_ref().is_some_and(has_stream) {
                let marshal_readers = emit_hl_marshal_readers();

                marshal_result = quote! {
                    {
                        #marshal_readers
                        (#marshal_result, __hl_readers)
                    }
                };
            }

            // Glue without borrowed parameters unmarshals them into these locals, then unlocks the
            // resource table for the call, so the future codecs that the function runs can lock it.
            let ids = ft
                .params
                .iter()
                .map(|p| kebab_to_var(p.name.name))
                .collect::<Vec<_>>();

            if ft.async_ {
                // The closure unmarshals as the call arrives, so calls take their resources in
                // order. The function runs from the first poll, with the imports lent around each
                // one.
                return quote! {
                    let #outer_id = #orig_id.clone();
                    let __captured_rts = rts.clone();
                    sb.register_host_function_async(#hln, move |#(#pds),*| {
                        let __hl_args = (|| -> ::std::result::Result<_, ::hyperlight_host::error::HyperlightError> {
                            let mut __rts = __captured_rts.lock()
                                .map_err(<::hyperlight_host::error::HyperlightError as From<_>>::from)?;
                            #unmarshal_readers
                            #(let #ids = #pus;)*
                            Ok((#(#ids,)*))
                        })();
                        let #outer_id = #outer_id.clone();
                        let __captured_rts = __captured_rts.clone();

                        async move {
                            let (#(#ids,)*) = __hl_args?;
                            let __hl_handle = ::hyperlight_common::access::SyncHandle::<#type_inst>::new();
                            let __hl_slf = __hl_handle.clone();
                            let mut __hl_call = ::core::pin::pin!(async move {
                                #callname(__hl_slf, #(#ids),*).await
                            });
                            let #ret = ::std::future::poll_fn(|__cx| -> ::std::task::Poll<::std::result::Result<_, ::hyperlight_host::error::HyperlightError>> {
                                #inner_preamble
                                __hl_handle
                                    .with(
                                        ::std::borrow::BorrowMut::<#type_inst>::borrow_mut(&mut #inner_id),
                                        || ::core::future::Future::poll(__hl_call.as_mut(), __cx),
                                    )
                                    .map(::std::result::Result::Ok)
                            })
                            .await?;
                            let mut __rts = __captured_rts.lock()
                                .map_err(<::hyperlight_host::error::HyperlightError as From<_>>::from)?;
                            Ok::<_, ::hyperlight_host::error::HyperlightError>(#marshal_result)
                        }
                    })?;
                };
            }

            let call = if ft.params.iter().any(|p| has_borrow(&p.ty)) {
                // Borrows point into the resource table, so it stays locked for the call. The
                // guard makes the future codecs that the function runs fail instead of deadlocking.
                quote! {
                    let __hl_reentry = ::hyperlight_host::sandbox::ReentryGuard::new(&__captured_rts);
                    #inner_preamble
                    let #ret = #callname(
                        ::std::borrow::BorrowMut::<#type_inst>::borrow_mut(
                            &mut #inner_id
                        ),
                        #(#pus),*
                    );
                }
            } else {
                quote! {
                    #(let #ids = #pus;)*
                    ::core::mem::drop(__rts);
                    let #ret = {
                        #inner_preamble
                        #callname(
                            ::std::borrow::BorrowMut::<#type_inst>::borrow_mut(
                                &mut #inner_id
                            ),
                            #(#ids),*
                        )
                    };
                    let mut __rts = __captured_rts.lock()
                        .map_err(<::hyperlight_host::error::HyperlightError as From<_>>::from)?;
                }
            };

            quote! {
                let #outer_id = #orig_id.clone();
                let __captured_rts = rts.clone();
                sb.register_host_function(#hln, move |#(#pds),*| {
                    let mut __rts = __captured_rts.lock()
                        .map_err(<::hyperlight_host::error::HyperlightError as From<_>>::from)?;
                    #unmarshal_readers
                    #call
                    Ok(#marshal_result)
                })?;
            }
        }
        ExternDesc::Type(_) => {
            // no runtime representation is needed for types
            quote! {}
        }
        ExternDesc::Instance(it) => {
            let mut s = s.clone();
            let wn = split_wit_name(ed.kebab_name);
            let (type_name, getter) = import_member_names(&wn, &s.colliding_import_names);
            let tp = s.cur_trait_path();
            let trait_path = wn
                .namespace_idents()
                .iter()
                .chain(&[kebab_to_type(wn.name)])
                .cloned()
                .collect::<Vec<_>>();
            let trait_ref =
                rtypes::trait_ref(&mut s, rtypes::EmitPositivity::Opposite, true, &trait_path);
            let get_self = get_self.with_getter(tp, type_name, trait_ref, getter);
            emit_import_instance(&mut s, get_self, wn.clone(), it)
        }
        ExternDesc::Component(_) => {
            panic!("nested components not yet supported in rust bindings");
        }
    }
}

/// Emit (via returning) code to register each export of the given
/// instance with Hyperlight as a host function.
///
/// - `get_self`: a [`SelfInfo`] that details how to get from the root
///   component implementation's state to the state for the
///   implementation of this instance. This should already have been
///   updated for this instance by the caller!
fn emit_import_instance<'a, 'b, 'c>(
    s: &'c mut State<'a, 'b>,
    get_self: SelfInfo,
    wn: WitName,
    it: &'c Instance<'b>,
) -> TokenStream {
    let mut s = s.with_instance(&wn);
    s.cur_helper_mod = Some(kebab_to_namespace(wn.name));
    s.cur_trait = Some(kebab_to_type(wn.name));

    let imports = it
        .exports
        .iter()
        .map(|ed| emit_import_extern_decl(&mut s, get_self.clone(), ed))
        .collect::<Vec<_>>();

    quote! { #(#imports)* }
}

/// From a kebab name for a Component, derive something suitable for
/// use as the name of the wrapper struct that will implement its
/// exports in terms of guest function calls.
fn kebab_to_wrapper_name(trait_name: &str) -> Ident {
    format_ident!("{}Sandbox", kebab_to_type(trait_name))
}

/// Emit (via returning) code to register a host function that drops
/// the resource behind a handle the guest owns, or `None` if `v` is
/// not a host resource. `i` is the index of `v`, which names its
/// resource table.
///
/// The host function takes the value out of an owned table entry,
/// unlocks the table, then drops the value. It fails on any other
/// handle, so the guest cannot clear an entry the host lent it. The
/// guest posts its drops, so a failure poisons the sandbox.
fn emit_resource_drop(i: usize, v: &BoundedTyvar) -> Option<TokenStream> {
    let hln = emit_resource_drop_hl_name(v)?;
    let rid = format_ident!("resource{}", i);

    Some(quote! {
        let captured_rts = rts.clone();
        sb.register_host_function(#hln, move |handle: ::std::vec::Vec<u8>| {
            let rts = captured_rts.lock()
                .map_err(<::hyperlight_host::error::HyperlightError as From<_>>::from)?;

            // A handle is a 4-byte little-endian `u32` on the wire.
            let value = handle
                .first_chunk::<4>()
                .and_then(|i| rts.#rid.get(u32::from_le_bytes(*i) as usize))
                .and_then(::hyperlight_common::resource::ResourceEntry::take);

            // Unlock first, so the value's destructor cannot poison the table.
            ::std::mem::drop(rts);

            value
                .map(::std::mem::drop)
                .ok_or_else(|| ::hyperlight_host::new_error!("invalid resource handle"))
        })?;
    })
}

/// Emit (via mutating `s`):
/// - a resource table for each resource exported by this component
/// - a function that registers each import, and a function for each
///   host resource that drops a handle the guest owns, as host functions
/// - a wrapper type encapsulating a sandbox and a wrapper table that
///   implements the relevant export trait
/// - an implementation of the component trait itself for Hyperlight's
///   `UninitializedSandbox` that makes it easy to instantiate
fn emit_component<'a, 'b, 'c>(s: &'c mut State<'a, 'b>, wn: WitName, ct: &'c Component<'b>) {
    let mut s = s.with_cursor(wn.namespace_idents());
    let ns = wn.namespace_path();
    let r#trait = kebab_to_type(wn.name);
    let import_trait = kebab_to_imports_name(wn.name);
    let export_trait = kebab_to_exports_name(wn.name);
    let wrapper_name = kebab_to_wrapper_name(wn.name);
    let import_id = format_ident!("imports");

    let rtsid = format_ident!("{}Resources", r#trait);
    // rtypes emits world-level types into this helper module.
    s.cur_helper_mod = Some(kebab_to_namespace(wn.name));
    s.import_param_var = Some(format_ident!("I"));
    s.positivity_param = Some(quote! { ::hyperlight_common::component::Positive });
    s.colliding_import_names = find_colliding_import_names(&ct.imports);
    resource::emit_tables(
        &mut s,
        rtsid.clone(),
        quote! { #ns::#import_trait<::hyperlight_common::component::Negative> },
        None,
        false,
    );

    let drops = s
        .bound_vars
        .iter()
        .enumerate()
        .filter_map(|(i, v)| emit_resource_drop(i, v))
        .collect::<Vec<_>>();

    s.var_offset = ct.instance.evars.len();
    s.cur_trait = Some(import_trait.clone());
    s.rts_arc = Some(quote! { __captured_rts });
    let imports = ct
        .imports
        .iter()
        .map(|ed| {
            emit_import_extern_decl(
                &mut s,
                SelfInfo::new(
                    import_id.clone(),
                    quote! { #ns::#import_trait<::hyperlight_common::component::Negative> },
                ),
                ed,
            )
        })
        .collect::<Vec<_>>();
    s.var_offset = 0;

    s.root_component_name = Some((ns.clone(), wn.name));
    s.cur_trait = Some(export_trait.clone());
    s.import_param_var = Some(format_ident!("I"));
    s.positivity_param = Some(quote! { ::hyperlight_common::component::Positive });
    // See Note [Origin paths and self parameters in impl codegen for higher-order components]
    // in emit.rs
    s.self_param_var =
        Some(quote! { <Self as #ns::#export_trait<I, ::hyperlight_common::component::Negative>> });

    let exports = ct
        .instance
        .unqualified
        .exports
        .iter()
        .map(|ed| emit_export_extern_decl(&mut s, ed))
        .collect::<Vec<_>>();
    let callable = callable_bound(&ct.instance.unqualified.exports);
    let bound = emit_wrapper_imports_bound(&ct.instance.unqualified.exports);

    s.root_mod.items.extend(quote! {
        pub enum SyncOrAsync<S> {
            Sync(S),
            Async(::hyperlight_common::access::SyncHandle<S>),
        }
        impl<S> SyncOrAsync<S> {
            pub fn with_sync<R>(&mut self, f: impl FnOnce(&mut S) -> R) -> R {
                match self {
                    SyncOrAsync::Sync(s) => f(s),
                    SyncOrAsync::Async(sh) => sh.get(|s| f(s)),
                }
            }
        }
        pub struct #wrapper_name<T: #ns::#import_trait<::hyperlight_common::component::Negative>, S: ::hyperlight_host::sandbox::Callable> {
            pub(crate) sb: SyncOrAsync<S>,
            pub(crate) rt: ::std::sync::Arc<::std::sync::Mutex<#rtsid<T>>>,
        }
        impl<I: #ns::#import_trait<::hyperlight_common::component::Negative>, S: ::hyperlight_host::sandbox::Callable> #wrapper_name<I, S> {
            /// Wrap `sb`, a sandbox whose host functions `register_host_functions`
            /// registered, with the resource table `rt` that it returned.
            /// `instantiate` wraps the sandbox it creates this way.
            pub fn new(sb: S, rt: ::std::sync::Arc<::std::sync::Mutex<#rtsid<I>>>) -> Self {
                Self {
                    sb: SyncOrAsync::Sync(sb),
                    rt,
                }
            }

            /// Take the wrapper apart into its sandbox and resource table, for
            /// example to call a method that consumes the sandbox. `new` puts
            /// them back together.
            ///
            /// # Panics
            ///
            /// Panics on the wrapper that `block_on` or `run_until` lends to its
            /// `work`, which does not own its sandbox.
            pub fn into_parts(self) -> (S, ::std::sync::Arc<::std::sync::Mutex<#rtsid<I>>>) {
                let SyncOrAsync::Sync(sb) = self.sb else {
                    panic!("into_parts cannot take apart the wrapper that a drive lends to its work");
                };

                (sb, self.rt)
            }
        }
        pub(crate) fn register_host_functions<I: #ns::#import_trait<::hyperlight_common::component::Negative> + ::std::marker::Send + 'static, S: ::hyperlight_host::func::Registerable>(sb: &mut S, i: I) -> <::hyperlight_common::component::Positive as ::hyperlight_common::component::Positivity>::CallResult<::std::sync::Arc<::std::sync::Mutex<#rtsid<I>>>> {
            let rts = ::std::sync::Arc::new(::std::sync::Mutex::new(#rtsid::new()));
            let #import_id = ::std::sync::Arc::new(::std::sync::Mutex::new(i));
            #(#imports)*
            #(#drops)*
            Ok(rts)
        }
        impl<I: #ns::#import_trait<::hyperlight_common::component::Negative> #bound, S: #callable> #ns::#export_trait<::hyperlight_common::component::Positive, I> for #wrapper_name<I, S> {
            #(#exports)*
        }
        impl<I: #ns::#import_trait<::hyperlight_common::component::Negative>, S: ::hyperlight_host::sandbox::BlockOn> #wrapper_name<I, S> {
            /// Run `work` on this thread until it completes. `work` gets a handle that
            /// lends this wrapper while it is polled, so it can call async exports.
            pub fn block_on<T, E, F>(&mut self, work: impl FnOnce(::hyperlight_common::access::SyncHandle<Self>) -> F) -> ::std::result::Result<T, E>
            where
                F: ::core::future::Future<Output = ::std::result::Result<T, E>>,
                E: From<::hyperlight_host::error::HyperlightError>
            {
                let rt = self.rt.clone();
                self.sb.with_sync(|sb| ::hyperlight_host::sandbox::BlockOn::block_on(sb, |ch| Self::__lend(ch, rt, work)))
            }

            /// Like `block_on`, but returns a future for an async executor. It fails on
            /// the wrapper that a drive lends to its `work`. Use `block_on` there.
            pub async fn run_until<T, E, F>(&mut self, work: impl FnOnce(::hyperlight_common::access::SyncHandle<Self>) -> F) -> ::std::result::Result<T, E>
            where
                F: ::core::future::Future<Output = ::std::result::Result<T, E>>,
                E: From<::hyperlight_host::error::HyperlightError>
            {
                let SyncOrAsync::Sync(sb) = &mut self.sb else {
                    return ::std::result::Result::Err(E::from(::hyperlight_host::error::HyperlightError::Error(
                        ::std::string::String::from("run_until cannot nest in another drive, use block_on"),
                    )));
                };
                let rt = self.rt.clone();
                ::hyperlight_host::sandbox::BlockOn::run_until(sb, |ch| Self::__lend(ch, rt, work)).await
            }

            /// Poll the future that `work` returns. Each poll lends `work` a wrapper
            /// around the sandbox that `ch` lends.
            async fn __lend<F: ::core::future::Future>(
                ch: ::hyperlight_common::access::SyncHandle<S>,
                rt: ::std::sync::Arc<::std::sync::Mutex<#rtsid<I>>>,
                work: impl FnOnce(::hyperlight_common::access::SyncHandle<Self>) -> F,
            ) -> F::Output {
                let sh = ::hyperlight_common::access::SyncHandle::new();
                let mut fut = ::core::pin::pin!(work(sh.clone()));
                ::std::future::poll_fn(|cx|
                    sh.with(&mut Self {
                        sb: SyncOrAsync::Async(ch.clone()),
                        rt: rt.clone(),
                    }, || fut.as_mut().poll(cx))
                ).await
            }
        }
        // The allow is emitted into the caller's crate so that users of the
        // bindgen macros are not warned about generated code they did not write.
        #[allow(deprecated)]
        impl #ns::#r#trait<::hyperlight_common::component::Positive> for ::hyperlight_host::sandbox::UninitializedSandbox {
            type Exports<I: #ns::#import_trait<::hyperlight_common::component::Negative> + ::std::marker::Send #bound> = #wrapper_name<I, ::hyperlight_host::sandbox::Sandbox>;
            fn instantiate<I: #ns::#import_trait<::hyperlight_common::component::Negative> + ::std::marker::Send + 'static>(mut self, i: I) -> <::hyperlight_common::component::Positive as ::hyperlight_common::component::Positivity>::CallResult<Self::Exports<I>> {
                let rts = register_host_functions(&mut self, i)?;
                let sb = self.evolve()?;
                Ok(#wrapper_name::new(sb, rts))
            }
        }
    });
}

/// See [`emit_component`]
pub fn emit_toplevel<'a, 'b, 'c>(s: &'c mut State<'a, 'b>, n: &str, ct: &'c Component<'b>) {
    s.is_impl = true;
    tracing::debug!("\n\n=== starting host emit ===\n");
    let wn = split_wit_name(n);
    emit_component(s, wn, ct);
}
