// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use proc_macro2::{Ident, TokenStream};
use quote::{format_ident, quote};

use crate::emit::{ResolvedBoundVar, State, kebab_to_cons, kebab_to_flags_const, kebab_to_var};
use crate::etypes::{
    self, Defined, ExternDecl, ExternDesc, Func, Handleable, IntWidth, Tyvar, Value,
};
use crate::rtypes;

/// Construct the string that identifies a function on the wire
/// between the guest and host: `<instance>#<function>` for instance
/// members, e.g. `wasi:http/types@0.2.0#[method]fields.get`, and the
/// plain function name for functions imported or exported directly
/// by the world.
pub fn emit_fn_hl_name<M>(s: &State<'_, '_, M>, kebab: &str) -> String {
    match &s.cur_instance {
        Some(instance) => format!("{instance}#{kebab}"),
        None => kebab.to_string(),
    }
}

/// Construct the wire name of the host function that drops a handle
/// the guest owns to the resource that `v` introduces.
pub fn emit_resource_drop_hl_name(v: &etypes::BoundedTyvar) -> Option<String> {
    let etypes::TypeBound::SubResource = v.bound else {
        return None;
    };

    if !v.origin.is_imported() {
        return None;
    }

    // The path starts with the resource's name, followed by the
    // instance that exports it, if any.
    let path = v.origin.path.as_ref()?;
    let name = format!("[resource-drop]{}", path.first()?.name());

    match path.get(1) {
        Some(instance) => Some(format!("{}#{name}", instance.name())),
        None => Some(name),
    }
}

/// Emit code that unwraps `opt`, an `Option` expression ending in a
/// call, or fails with `msg` like [`emit_fail`] when it is `None`.
fn emit_check(s: &State, opt: TokenStream, msg: &str) -> TokenStream {
    if s.is_guest {
        quote! { #opt.expect(#msg) }
    } else {
        quote! { #opt.ok_or_else(|| ::hyperlight_host::new_error!(#msg))? }
    }
}

/// Emit code that fails to unmarshal a malformed value. Host code
/// returns an error with `msg` from the enclosing fn or closure. Guest
/// code panics with `msg`, since the host is trusted.
fn emit_fail(s: &State, msg: &str) -> TokenStream {
    if s.is_guest {
        quote! { panic!(#msg) }
    } else {
        quote! {
            return ::core::result::Result::Err(::core::convert::From::from(
                ::hyperlight_host::new_error!(#msg),
            ))
        }
    }
}

/// Emit code to unmarshal a value into a toplevel type (i.e. types
/// that cannot be represented inline in a valtype).
/// - `id`: an ident of a slice that the code will unmarshal from; also
///   used as the beginning of any other identifiers that this code
///   declares (if only we had hygiene in stable rust...)
/// - `tv`: the tyvar that we followed to get to this type
/// - `vt`: the value type that we are unmarshalling
///
/// The token stream produced will be an expression which typechecks
/// as a tuple whose first component is the Rust type (as defined by
/// the [`crate::rtypes`] module) of the given value type and whose
/// second component is an integer. The second component represents
/// the number of bytes consumed from the `id` slice while
/// unmarshalling.
///
/// On malformed input, host code returns an error from the enclosing
/// fn or closure, whose error type must implement
/// `From<HyperlightError>`. Guest code panics.
pub fn emit_hl_unmarshal_toplevel_value(
    s: &mut State,
    id: Ident,
    tv: Tyvar,
    vt: &Value,
) -> TokenStream {
    let tname = rtypes::emit_var_ref_value(s, &tv);
    let mut s = s.clone();
    let Tyvar::Bound(n) = tv else {
        panic!("impossible tyvar")
    };
    s.var_offset += n as usize + 1;
    let s = &mut s;
    match vt {
        Value::Record(rfs) => {
            let cursor = format_ident!("{}_cursor", id);
            let inid = format_ident!("{}_field", id);
            let used = format_ident!("{}_used", id);
            let (decls, uses) = rfs
                .iter()
                .map(|rf| {
                    let field_name = kebab_to_var(rf.name.name);
                    let field_name_var = format_ident!("{}_field_{}", id, field_name);
                    let vtun = emit_hl_unmarshal_value(s, inid.clone(), &rf.ty);
                    (
                        quote! {
                            let #inid = &#id[#cursor..];
                            let (#field_name_var, #used) = { #vtun };
                            #cursor += #used;
                        },
                        quote! {
                            #field_name: #field_name_var,
                        },
                    )
                })
                .unzip::<_, _, Vec<_>, Vec<_>>();
            quote! {
                let mut #cursor = 0;
                #(#decls)*
                (#tname { #(#uses)* }, #cursor)
            }
        }
        Value::Flags(ns) => {
            let bytes = usize::div_ceil(ns.len(), 8);
            let bytes_var = format_ident!("{}_bytes", id);
            let read = emit_check(s, quote! { #id.first_chunk::<#bytes>() }, "truncated value");
            let result_var = format_ident!("{}_flags", id);
            let fields = ns.iter().enumerate().map(|(i, n)| {
                let byte_offset = i / 8;
                let bit_offset = i % 8;
                let is_set = quote! { (#bytes_var[#byte_offset] >> #bit_offset) & 0x1 == 1 };
                if s.is_wasmtime_guest {
                    let const_name = kebab_to_flags_const(n.name);
                    quote! {
                        if #is_set {
                            #result_var |= #tname::#const_name;
                        }
                    }
                } else {
                    let fieldid = kebab_to_var(n.name);
                    quote! {
                        #fieldid: #is_set,
                    }
                }
            });
            if s.is_wasmtime_guest {
                quote! {
                    {
                        let #bytes_var = #read;
                        let mut #result_var = #tname::empty();
                        #(#fields)*
                        (#result_var, #bytes)
                    }
                }
            } else {
                quote! {
                    let #bytes_var = #read;
                    (#tname { #(#fields)* }, #bytes)
                }
            }
        }
        Value::Variant(vcs) => {
            let inid = format_ident!("{}_body", id);
            let tag = format_ident!("{}_tag", id);
            let used = format_ident!("{}_used", id);
            let tag_bytes = emit_check(s, quote! { #id.first_chunk::<4>() }, "truncated value");
            let fail = emit_fail(s, "invalid value for variant");
            let vcs = vcs.iter().enumerate().map(|(i, vc)| {
                let case_name = kebab_to_cons(vc.name.name);
                let i = i as u32;
                let case_name_var = format_ident!("{}_case_{}", id, case_name);
                match &vc.ty {
                    Some(ty) => {
                        let vtun = emit_hl_unmarshal_value(s, inid.clone(), ty);
                        quote! {
                            #i => {
                                let (#case_name_var, #used) = { #vtun };
                                (#tname::#case_name(#case_name_var), #used + 4)
                            }
                        }
                    }
                    None => quote! {
                        #i => (#tname::#case_name, 4)
                    },
                }
            });
            quote! {
                let #tag = u32::from_le_bytes(*#tag_bytes);
                let #inid = &#id[4..];
                match #tag {
                    #(#vcs,)*
                    _ => #fail,
                }
            }
        }
        Value::Enum(ns) => {
            let tag = format_ident!("{}_tag", id);
            let tag_bytes = emit_check(s, quote! { #id.first_chunk::<4>() }, "truncated value");
            let fail = emit_fail(s, "invalid value for enum");
            let vcs = ns.iter().enumerate().map(|(i, n)| {
                let case_name = kebab_to_cons(n.name);
                let i = i as u32;
                quote! { #i => ( #tname::#case_name, 4) }
            });
            quote! {
                let #tag = u32::from_le_bytes(*#tag_bytes);
                match #tag {
                    #(#vcs,)*
                    _ => #fail,
                }
            }
        }
        _ => emit_hl_unmarshal_value(s, id, vt),
    }
}

/// Find the resource index that the given Handleable refers to.
///
/// Precondition: this type variable does refer to a resource type
pub fn resolve_handleable_to_resource(s: &mut State, ht: &Handleable) -> u32 {
    match ht {
        Handleable::Var(Tyvar::Bound(vi)) => {
            let ResolvedBoundVar::Resource { rtidx } = s.resolve_bound_var(*vi) else {
                panic!("impossible: resource var is not resource");
            };
            rtidx
        }
        _ => panic!("impossible handleable in type"),
    }
}

/// Emit code to unmarshal a value into an inline-able value type
/// - `id`: an ident of a slice that the code will unmarshal from; also
///   used as the beginning of any other identifiers that this code
///   declares (if only we had hygiene in stable rust...)
/// - `vt`: the value type that we are unmarshalling
///
/// The token stream produced will be an expression which typechecks
/// as a tuple whose first component is the Rust type (as defined by
/// the [`crate::rtypes`] module) of the given value type and whose
/// second component is an integer. The second component represents
/// the number of bytes consumed from the `id` slice while
/// unmarshalling.
///
/// On malformed input, host code returns an error from the enclosing
/// fn or closure, whose error type must implement
/// `From<HyperlightError>`. Guest code panics.
pub fn emit_hl_unmarshal_value(s: &mut State, id: Ident, vt: &Value) -> TokenStream {
    match vt {
        Value::Bool => {
            let byte = emit_check(s, quote! { #id.first() }, "truncated value");
            quote! { (*#byte != 0, 1) }
        }
        Value::S(_) | Value::U(_) | Value::F(_) => {
            let (tid, width) = rtypes::numeric_rtype(vt);
            let blen = width as usize / 8;
            let bytes = emit_check(s, quote! { #id.first_chunk::<#blen>() }, "truncated value");
            quote! {
                (#tid::from_le_bytes(*#bytes), #blen)
            }
        }
        Value::Char => {
            let bytes = emit_check(s, quote! { #id.first_chunk::<4>() }, "truncated value");
            let c = emit_check(
                s,
                quote! { char::from_u32(u32::from_le_bytes(*#bytes)) },
                "invalid char",
            );
            quote! { (#c, 4) }
        }
        Value::String => {
            let len = format_ident!("{}_len", id);
            let string = format_ident!("{}_string", id);
            let len_bytes = emit_check(s, quote! { #id.first_chunk::<4>() }, "truncated value");
            let bytes = emit_check(s, quote! { #id[4..].get(..#len) }, "truncated value");
            let str = emit_check(
                s,
                quote! { ::core::str::from_utf8(#bytes).ok() },
                "invalid utf-8 string",
            );
            quote! {
                let #len = u32::from_le_bytes(*#len_bytes) as usize;
                let #string = ::alloc::string::ToString::to_string(#str);
                (#string, #len + 4)
            }
        }
        Value::List(vt) => {
            let retid = format_ident!("{}_list", id);
            let inid = format_ident!("{}_elem", id);
            let len = format_ident!("{}_len", id);
            let cursor = format_ident!("{}_cursor", id);
            let value = format_ident!("{}_value", id);
            let used = format_ident!("{}_used", id);
            let len_bytes = emit_check(s, quote! { #id.first_chunk::<4>() }, "truncated value");
            let vtun = emit_hl_unmarshal_value(s, inid.clone(), vt);
            quote! {
                let #len = u32::from_le_bytes(*#len_bytes) as usize;
                let mut #retid = alloc::vec::Vec::new();
                let mut #cursor = 4;
                for _ in 0..#len {
                    let #inid = &#id[#cursor..];
                    let (#value, #used) = { #vtun };
                    #cursor += #used;
                    #retid.push(#value);
                }
                (#retid, #cursor)
            }
        }
        Value::FixList(vt, n) => {
            let inid = format_ident!("{}_elem", id);
            let cursor = format_ident!("{}_cursor", id);
            let arr = format_ident!("{}_array", id);
            let slot = format_ident!("{}_slot", id);
            let value = format_ident!("{}_value", id);
            let used = format_ident!("{}_used", id);
            let vtun = emit_hl_unmarshal_value(s, inid.clone(), vt);
            let element = quote! {
                let #inid = &#id[#cursor..];
                let (#value, #used) = { #vtun };
                #cursor += #used;
                #value
            };
            let array = if s.is_guest {
                quote! {
                    let #arr = ::core::array::from_fn(|_| { #element });
                }
            } else {
                let n = *n as usize;
                quote! {
                    let mut #arr = [const { ::core::option::Option::None }; #n];
                    for #slot in &mut #arr {
                        *#slot = ::core::option::Option::Some({ #element });
                    }
                    let #arr = #arr.map(::core::option::Option::unwrap);
                }
            };
            quote! {
                let mut #cursor = 0;
                #array
                (#arr, #cursor)
            }
        }
        Value::Record(_) => panic!("record not at top level of valtype"),
        Value::Tuple(vts) => {
            let inid = format_ident!("{}_elem", id);
            let len = format_ident!("{}_len", id);
            let used = format_ident!("{}_used", id);
            let (ns, vtuns) = vts
                .iter()
                .enumerate()
                .map(|(i, vt)| {
                    let vtun = emit_hl_unmarshal_value(s, inid.clone(), vt);
                    let retid = format_ident!("{}_elem{}", id, i);
                    (
                        retid.clone(),
                        quote! {
                            let (#retid, #used) = { #vtun };
                            #len += #used;
                            let #inid = &#inid[#used..];
                        },
                    )
                })
                .unzip::<_, _, Vec<_>, Vec<_>>();
            quote! {
                let #inid = &#id[0..];
                let mut #len = 0;
                #(#vtuns)*
                ((#(#ns,)*), #len)
            }
        }
        Value::Flags(_) => panic!("flags not at top level of valtype"),
        Value::Variant(_) => panic!("variant not at top level of valtype"),
        Value::Enum(_) => panic!("enum not at top level of valtype"),
        Value::Option(vt) => {
            let inid = format_ident!("{}_body", id);
            let tag = format_ident!("{}_tag", id);
            let value = format_ident!("{}_value", id);
            let used = format_ident!("{}_used", id);
            let tag_byte = emit_check(s, quote! { #id.first() }, "truncated value");
            let vtun = emit_hl_unmarshal_value(s, inid.clone(), vt);
            quote! {
                let #tag = *#tag_byte;
                if #tag != 0 {
                    let #inid = &#id[1..];
                    let (#value, #used) = { #vtun };
                    (::core::option::Option::Some(#value), #used + 1)
                } else {
                    (::core::option::Option::None, 1)
                }
            }
        }
        Value::Result(vt1, vt2) => {
            let inid = format_ident!("{}_body", id);
            let tag = format_ident!("{}_tag", id);
            let value = format_ident!("{}_value", id);
            let used = format_ident!("{}_used", id);
            let tag_byte = emit_check(s, quote! { #id.first() }, "truncated value");
            let vtun1 = if let Some(ref vt1) = **vt1 {
                emit_hl_unmarshal_value(s, inid.clone(), vt1)
            } else {
                quote! { ((), 0) }
            };
            let vtun2 = if let Some(ref vt2) = **vt2 {
                emit_hl_unmarshal_value(s, inid.clone(), vt2)
            } else {
                quote! { ((), 0) }
            };
            quote! {
                let #tag = *#tag_byte;
                let #inid = &#id[1..];
                if #tag == 0 {
                    let (#value, #used) = { #vtun1 };
                    (::core::result::Result::Ok(#value), #used + 1)
                } else {
                    let (#value, #used) = { #vtun2 };
                    (::core::result::Result::Err(#value), #used + 1)
                }
            }
        }
        Value::Own(ht) => {
            let vi = resolve_handleable_to_resource(s, ht);
            tracing::debug!("resolved ht to r (1) {:?} {:?}", ht, vi);
            let index = format_ident!("{}_index", id);
            let handle = emit_check(s, quote! { #id.first_chunk::<4>() }, "truncated value");
            if s.is_guest {
                let rid = format_ident!("HostResource{}", vi);
                if s.is_wasmtime_guest {
                    quote! {
                        let #index = u32::from_le_bytes(*#handle);
                        (::wasmtime::component::Resource::<#rid>::new_own(#index), 4)
                    }
                } else {
                    quote! {
                        let #index = u32::from_le_bytes(*#handle);
                        (#rid { rep: #index }, 4)
                    }
                }
            } else {
                let rid = format_ident!("resource{}", vi);
                let value = format_ident!("{}_value", id);
                let entry = emit_check(
                    s,
                    quote! {
                        __rts.#rid
                            .get(#index as usize)
                            .and_then(::hyperlight_common::resource::ResourceEntry::take)
                    },
                    "invalid resource handle",
                );
                quote! {
                    let #index = u32::from_le_bytes(*#handle);
                    let #value = #entry;
                    (#value, 4)
                }
            }
        }
        Value::Borrow(ht) => {
            let vi = resolve_handleable_to_resource(s, ht);
            tracing::debug!("resolved ht to r (2) {:?} {:?}", ht, vi);
            let index = format_ident!("{}_index", id);
            let handle = emit_check(s, quote! { #id.first_chunk::<4>() }, "truncated value");
            if s.is_guest {
                let rid = format_ident!("HostResource{}", vi);
                if s.is_wasmtime_guest {
                    quote! {
                        let #index = u32::from_le_bytes(*#handle);
                        (::wasmtime::component::Resource::<#rid>::new_borrow(#index), 4)
                    }
                } else {
                    // The guest does not own a borrowed handle, so
                    // `ManuallyDrop` keeps it from being dropped.
                    //
                    // If we tried to actually return a reference
                    // here, rustc would get mad about the temporary
                    // constructed here not living long enough, so
                    // instead we return the temporary and construct
                    // the reference elsewhere. It might be a bit more
                    // principled to have a separate
                    // HostResourceXXBorrow struct that implements
                    // AsRef<HostResourceXX> or something in the
                    // future...
                    quote! {
                        let #index = u32::from_le_bytes(*#handle);

                        (::core::mem::ManuallyDrop::new(#rid { rep: #index }), 4)
                    }
                }
            } else {
                let rid = format_ident!("resource{}", vi);
                let value = format_ident!("{}_value", id);
                let entry = emit_check(
                    s,
                    quote! {
                        __rts.#rid
                            .get(#index as usize)
                            .and_then(::hyperlight_common::resource::ResourceEntry::borrow)
                    },
                    "invalid resource handle",
                );
                quote! {
                    let #index = u32::from_le_bytes(*#handle);
                    let #value = #entry;
                    (#value, 4)
                }
            }
        }
        Value::Stream(_) => {
            let (take, reader) = emit_hl_take_reader(s, &id);

            // A stream bridge converts the Hyperlight reader to one of its module.
            let reader = match emit_stream_bridge(s) {
                Some(bridge) => quote! { #bridge::stream_from_hl(&mut __hl_bridge_cx, #reader) },
                None => quote! { #reader },
            };

            quote! {
                #take
                (#reader, 4)
            }
        }
        Value::Future(vt) => {
            let (take, future) = emit_hl_take_future(s, &id, vt.as_ref().as_ref());

            // A stream bridge converts the Hyperlight future to one of its module.
            let future = match emit_stream_bridge(s) {
                Some(bridge) => quote! { #bridge::future_from_hl(&mut __hl_bridge_cx, #future) },
                None => future,
            };

            quote! {
                #take
                (#future, 4)
            }
        }
        Value::Var(tv, _) => {
            let Some(Tyvar::Bound(n)) = tv else {
                panic!("impossible tyvar")
            };
            let ResolvedBoundVar::Definite {
                final_bound_var: n,
                ty: Defined::Value(vt),
            } = s.resolve_bound_var(*n)
            else {
                panic!("unresolvable tyvar (2)");
            };
            let vt = vt.clone();
            emit_hl_unmarshal_toplevel_value(s, id, Tyvar::Bound(n), &vt)
        }
    }
}

/// Emit code to marshal a value from a toplevel type (i.e. types that
/// cannot be represented inline in a valtype).
/// - `id`: an ident of a Rust value of the Rust type (as defined by
///   the [`crate::rtypes`] module) of the given value type that is
///   being marshaled from; also used as the beginning of any other
///   identifiers that this code declares
/// - `tv`: the tyvar that we followed to get to this type
/// - `vt`: the value type that we are marshaling
///
/// The token stream produced will be an expression which typechecks
/// as `Vec<u8`>`.
pub fn emit_hl_marshal_toplevel_value(
    s: &mut State,
    id: Ident,
    tv: Tyvar,
    vt: &Value,
) -> TokenStream {
    let tname = rtypes::emit_var_ref_value(s, &tv);
    let mut s = s.clone();
    let Tyvar::Bound(n) = tv else {
        panic!("impossible tyvar")
    };
    s.var_offset += n as usize + 1;
    let s = &mut s;
    match vt {
        Value::Record(rfs) => {
            let retid = format_ident!("{}_record", id);
            let fields = rfs
                .iter()
                .map(|rf| {
                    let field_name = kebab_to_var(rf.name.name);
                    let fieldid = format_ident!("{}_field_{}", id, field_name);
                    let vtun = emit_hl_marshal_value(s, fieldid.clone(), &rf.ty);
                    quote! {
                        let #fieldid = #id.#field_name;
                        #retid.extend({ #vtun });
                    }
                })
                .collect::<Vec<_>>();
            quote! {
                let mut #retid = alloc::vec::Vec::new();
                #(#fields)*
                #retid
            }
        }
        Value::Flags(ns) => {
            let bytes = usize::div_ceil(ns.len(), 8);
            let bytesid = format_ident!("{}_bytes", id);
            let fields = ns
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    let byte_offset = i / 8;
                    let bit_offset = i % 8;
                    let is_set = if s.is_wasmtime_guest {
                        let const_name = kebab_to_flags_const(n.name);
                        quote! { #id.contains(#tname::#const_name) }
                    } else {
                        let fieldid = kebab_to_var(n.name);
                        quote! { #id.#fieldid }
                    };
                    quote! {
                        #bytesid[#byte_offset] |= (if #is_set { 1 } else { 0 }) << #bit_offset;
                    }
                })
                .collect::<Vec<_>>();
            quote! {
                let mut #bytesid = [0; #bytes];
                #(#fields)*
                alloc::vec::Vec::from(#bytesid)
            }
        }
        Value::Variant(vcs) => {
            let retid = format_ident!("{}_ret", id);
            let bodyid = format_ident!("{}_body", id);
            let vcs = vcs
                .iter()
                .enumerate()
                .map(|(i, vc)| {
                    let i = i as u32;
                    let case_name = kebab_to_cons(vc.name.name);
                    match &vc.ty {
                        Some(ty) => {
                            let vtun = emit_hl_marshal_value(s, bodyid.clone(), ty);
                            quote! {
                               #tname::#case_name(#bodyid) => {
                                    #retid.extend(u32::to_le_bytes(#i));
                                    #retid.extend({ #vtun })
                                }
                            }
                        }
                        None => {
                            quote! {
                                #tname::#case_name => {
                                    #retid.extend(u32::to_le_bytes(#i));
                                }
                            }
                        }
                    }
                })
                .collect::<Vec<_>>();
            quote! {
                let mut #retid = alloc::vec::Vec::new();
                match #id {
                    #(#vcs)*
                }
                #retid
            }
        }
        Value::Enum(ns) => {
            let vcs = ns.iter().enumerate().map(|(i, n)| {
                let case_name = kebab_to_cons(n.name);
                let i = i as u32;
                quote! { #tname::#case_name => #i }
            });
            quote! {
                alloc::vec::Vec::from(u32::to_le_bytes(match #id {
                    #(#vcs,)*
                }))
            }
        }
        _ => emit_hl_marshal_value(s, id, vt),
    }
}

/// Emit code to marshal a value from an inline-able value type
/// - `id`: an ident of a Rust value of the Rust type (as defined by
///   the [`crate::rtypes`] module) of the given value type that is
///   being marshaled from; also used as the beginning of any other
///   identifiers that this code declares
/// - `vt`: the value type that we are marshaling
///
/// The token stream produced will be an expression which typechecks
/// as `Vec<u8>`.
pub fn emit_hl_marshal_value(s: &mut State, id: Ident, vt: &Value) -> TokenStream {
    match vt {
        Value::Bool => quote! {
            alloc::vec![if #id { 1u8 } else { 0u8 }]
        },
        Value::S(_) | Value::U(_) | Value::F(_) => {
            let (tid, _) = rtypes::numeric_rtype(vt);
            quote! { alloc::vec::Vec::from(#tid::to_le_bytes(#id)) }
        }
        Value::Char => quote! {
            alloc::vec::Vec::from((#id as u32).to_le_bytes())
        },
        Value::String => {
            let retid = format_ident!("{}_string", id);
            let bytesid = format_ident!("{}_bytes", id);
            quote! {
                let mut #retid = alloc::vec::Vec::new();
                let #bytesid = #id.into_bytes();
                #retid.extend(alloc::vec::Vec::from(u32::to_le_bytes(#bytesid.len() as u32)));
                #retid.extend(#bytesid);
                #retid
            }
        }
        Value::List(vt) => {
            let retid = format_ident!("{}_list", id);
            let inid = format_ident!("{}_elem", id);
            let len = format_ident!("{}_len", id);
            let vtun = emit_hl_marshal_value(s, inid.clone(), vt);
            quote! {
                let mut #retid = alloc::vec::Vec::new();
                let #len = #id.len();
                #retid.extend(alloc::vec::Vec::from(u32::to_le_bytes(#len as u32)));
                for #inid in #id {
                    #retid.extend({ #vtun })
                }
                #retid
            }
        }
        Value::FixList(vt, _size) => {
            let retid = format_ident!("{}_fixlist", id);
            let inid = format_ident!("{}_elem", id);
            let vtun = emit_hl_marshal_value(s, inid.clone(), vt);
            quote! {
                let mut #retid = alloc::vec::Vec::new();
                for #inid in #id {
                    #retid.extend({ #vtun })
                }
                #retid
            }
        }
        Value::Record(_) => panic!("record not at top level of valtype"),
        Value::Tuple(vts) => {
            let retid = format_ident!("{}_tuple", id);
            let inid = format_ident!("{}_elem", id);
            let vtuns = vts.iter().enumerate().map(|(i, vt)| {
                let i = syn::Index::from(i);
                let vtun = emit_hl_marshal_value(s, inid.clone(), vt);
                quote! {
                    let #inid = #id.#i;
                    #retid.extend({ #vtun });
                }
            });
            quote! {
                let mut #retid = alloc::vec::Vec::new();
                #(#vtuns)*
                #retid
            }
        }
        Value::Flags(_) => panic!("flags not at top level of valtype"),
        Value::Variant(_) => panic!("flags not at top level of valtype"),
        Value::Enum(_) => panic!("flags not at top level of valtype"),
        Value::Option(vt) => {
            let bodyid = format_ident!("{}_body", id);
            let retid = format_ident!("{}_ret", id);
            let vtun = emit_hl_marshal_value(s, bodyid.clone(), vt);
            quote! {
                match #id {
                    ::core::option::Option::Some(#bodyid) => {
                        let mut #retid = alloc::vec::Vec::from(u8::to_le_bytes(1));
                        #retid.extend({ #vtun });
                        #retid
                    },
                    ::core::option::Option::None => alloc::vec::Vec::from(u8::to_le_bytes(0))
                }
            }
        }
        Value::Result(vt1, vt2) => {
            let bodyid = format_ident!("{}_body", id);
            let retid = format_ident!("{}_ret", id);
            let vtun1 = if let Some(ref vt1) = **vt1 {
                let vtun = emit_hl_marshal_value(s, bodyid.clone(), vt1);
                quote! { #retid.extend({ #vtun }); }
            } else {
                quote! {}
            };
            let vtun2 = if let Some(ref vt2) = **vt2 {
                let vtun = emit_hl_marshal_value(s, bodyid.clone(), vt2);
                quote! { #retid.extend({ #vtun }); }
            } else {
                quote! {}
            };
            quote! {
                match #id {
                    ::core::result::Result::Ok(#bodyid) => {
                        let mut #retid = alloc::vec::Vec::from(u8::to_le_bytes(0));
                        #vtun1
                        #retid
                    },
                    ::core::result::Result::Err(#bodyid) => {
                        let mut #retid = alloc::vec::Vec::from(u8::to_le_bytes(1));
                        #vtun2
                        #retid
                    },
                }
            }
        }
        Value::Own(ht) => {
            let vi = resolve_handleable_to_resource(s, ht);
            tracing::debug!("resolved ht to r (3) {:?} {:?}", ht, vi);
            if s.is_guest {
                let rep = if s.is_wasmtime_guest {
                    quote! { #id.rep() }
                } else {
                    // The host owns the value from here on, so the
                    // handle must not be dropped.
                    quote! { ::core::mem::ManuallyDrop::new(#id).rep }
                };
                quote! {
                    alloc::vec::Vec::from(u32::to_le_bytes(#rep))
                }
            } else {
                let rid = format_ident!("resource{}", vi);
                let index = format_ident!("{}_index", id);
                quote! {
                    let #index = __rts.#rid.len();
                    __rts.#rid.push_back(::hyperlight_common::resource::ResourceEntry::give(#id));
                    alloc::vec::Vec::from(u32::to_le_bytes(#index as u32))
                }
            }
        }
        Value::Borrow(ht) => {
            let vi = resolve_handleable_to_resource(s, ht);
            tracing::debug!("resolved ht to r (6) {:?} {:?}", ht, vi);
            if s.is_guest {
                let call = if s.is_wasmtime_guest {
                    quote! { () }
                } else {
                    quote! {}
                };
                quote! {
                    alloc::vec::Vec::from(u32::to_le_bytes(#id.rep #call))
                }
            } else {
                let rid = format_ident!("resource{}", vi);
                let index = format_ident!("{}_index", id);
                let guard = format_ident!("{}_guard", id);
                let entry = format_ident!("{}_entry", id);
                quote! {
                    let #index = __rts.#rid.len();
                    let (#guard, #entry) = unsafe {
                        // # Safety
                        // The returned resource guard is placed in
                        // the `__to_cleanup` list, which is
                        // unconditionally dropped at the end of this function
                        ::hyperlight_common::resource::ResourceEntry::lend(#id)
                    };
                    __to_cleanup.push(Box::new(#guard));
                    __rts.#rid.push_back(#entry);
                    alloc::vec::Vec::from(u32::to_le_bytes(#index as u32))
                }
            }
        }
        Value::Stream(_) => {
            // A stream bridge converts the reader of its module to a Hyperlight one.
            if let Some(bridge) = emit_stream_bridge(s) {
                let reader = format_ident!("{}_reader", id);
                let push = emit_hl_push_reader(&reader);

                quote! {
                    let #reader = #bridge::stream_to_hl(&mut __hl_bridge_cx, #id);
                    #push
                }
            } else {
                emit_hl_push_reader(&id)
            }
        }
        Value::Future(vt) => {
            let vt = vt.as_ref().as_ref();

            // A stream bridge converts the future of its module to a Hyperlight one.
            if let Some(bridge) = emit_stream_bridge(s) {
                let future = format_ident!("{}_future", id);
                let push = emit_hl_push_future(s, &future, vt);

                quote! {
                    let #future = #bridge::future_to_hl(&mut __hl_bridge_cx, #id);
                    #push
                }
            } else {
                emit_hl_push_future(s, &id, vt)
            }
        }
        Value::Var(tv, _) => {
            let Some(Tyvar::Bound(n)) = tv else {
                panic!("impossible tyvar")
            };
            let ResolvedBoundVar::Definite {
                final_bound_var: n,
                ty: Defined::Value(vt),
            } = s.resolve_bound_var(*n)
            else {
                panic!("unresolvable tyvar (2)");
            };
            let vt = vt.clone();
            emit_hl_marshal_toplevel_value(s, id, Tyvar::Bound(n), &vt)
        }
    }
}

/// Emit code to unmarshal a parameter with value type `pt` from a
/// slice named by `id`. The resultant token stream will be an
/// expression which typechecks at the Rust type (as defined by the
/// [`crate::rtypes`] module) of the given value type. Malformed input
/// fails as in [`emit_hl_unmarshal_value`].
pub fn emit_hl_unmarshal_param(s: &mut State, id: Ident, pt: &Value) -> TokenStream {
    let toks = emit_hl_unmarshal_value(s, id, pt);
    // Slight hack to avoid rust complaints about deserialised
    // resource borrow lifetimes.
    fn is_borrow(vt: &Value) -> bool {
        match vt {
            Value::Borrow(_) => true,
            Value::Var(_, vt) => is_borrow(vt),
            _ => false,
        }
    }
    if s.is_guest && !s.is_wasmtime_guest && is_borrow(pt) {
        quote! { &*({ #toks }.0) }
    } else {
        quote! { { #toks }.0 }
    }
}

/// Emit code to unmarshal the result of a function with result type
/// `rt` from a slice named by `id`. The resultant token stream
/// will be an expression which typechecks at the Rust type (as
/// defined by the [`crate::rtypes`] module) of the unnamed type of
/// the result, or unit if named results are used. Malformed input
/// fails as in [`emit_hl_unmarshal_value`].
///
/// Precondition: the result type must only be a named result if there
/// are no names in it (i.e. a unit type)
pub fn emit_hl_unmarshal_result(s: &mut State, id: Ident, rt: &etypes::Result<'_>) -> TokenStream {
    match rt {
        Some(vt) => {
            let toks = emit_hl_unmarshal_value(s, id, vt);
            quote! { { #toks }.0 }
        }
        None => quote! { () },
    }
}

/// Emit code to marshal a parameter with value type `pt` from a
/// Rust value named by `id`. The resultant token stream will be an
/// expression which typechecks as `Vec<u8>`.
pub fn emit_hl_marshal_param(s: &mut State, id: Ident, pt: &Value) -> TokenStream {
    let toks = emit_hl_marshal_value(s, id, pt);
    quote! { { #toks } }
}

/// Emit code to marshal the result of a function with result type
/// `rt` from a Rust value named by `id`. The resultant token stream
/// will be an expression that which typechecks as `Vec<u8>`.
///
/// Precondition: the result type must only be a named result if there
/// are no names in it (a unit type)
pub fn emit_hl_marshal_result(s: &mut State, id: Ident, rt: &etypes::Result) -> TokenStream {
    match rt {
        None => quote! { ::alloc::vec::Vec::<u8>::new() },
        Some(vt) => {
            let toks = emit_hl_marshal_value(s, id, vt);
            quote! { { #toks } }
        }
    }
}

/// The result of `ft` as a call returns it.
///
/// An async call returns a future at once, and the callee writes the result to it.
pub fn lowered_result<'a>(ft: &Func<'a>) -> etypes::Result<'a> {
    if ft.async_ {
        Some(Value::Future(Box::new(ft.result.clone())))
    } else {
        ft.result.clone()
    }
}

/// Emit code to marshal the lowered result of `ft`, as [`lowered_result`] gives it, from a Rust
/// value named by `id`. The resultant token stream will be an expression which typechecks as
/// `Vec<u8>`.
///
/// The glue creates the result future of an async function as a Hyperlight future, so it
/// marshals without the stream bridge.
pub fn emit_hl_marshal_lowered_result(s: &mut State, id: Ident, ft: &Func) -> TokenStream {
    if !ft.async_ {
        return emit_hl_marshal_result(s, id, &ft.result);
    }

    let push = emit_hl_push_future(s, &id, ft.result.as_ref());

    quote! { { #push } }
}

/// Emit code to unmarshal the lowered result of `ft`, as [`lowered_result`] gives it, from a
/// slice named by `id`. The resultant token stream will be an expression which typechecks at the
/// Rust type of the result for a sync function, as [`emit_hl_unmarshal_result`] emits it, and as
/// a Hyperlight `FutureReader` of that type for an async one.
///
/// The glue awaits the result future of an async function as a Hyperlight future, so it
/// unmarshals without the stream bridge.
pub fn emit_hl_unmarshal_lowered_result(s: &mut State, id: Ident, ft: &Func) -> TokenStream {
    if !ft.async_ {
        return emit_hl_unmarshal_result(s, id, &ft.result);
    }

    let (take, future) = emit_hl_take_future(s, &id, ft.result.as_ref());

    // The `(value, length)` pair of a future, unwrapped as `emit_hl_unmarshal_result` unwraps it.
    quote! { { #take (#future, 4) }.0 }
}

/// Whether a value of type `vt` holds a stream or a future.
///
/// A call passes the streams of its parameters in a reader list after them, and returns the
/// streams of its result in a reader list next to the result bytes. A stream marshals as its
/// u32 index in the list named `__hl_readers`. A future marshals as the stream that carries its
/// value.
pub fn has_stream(vt: &Value) -> bool {
    match vt {
        Value::Stream(_) | Value::Future(_) => true,
        Value::List(vt) | Value::FixList(vt, _) | Value::Option(vt) | Value::Var(_, vt) => {
            has_stream(vt)
        }
        Value::Record(rfs) => rfs.iter().any(|rf| has_stream(&rf.ty)),
        Value::Tuple(vts) => vts.iter().any(has_stream),
        Value::Variant(vcs) => vcs.iter().filter_map(|vc| vc.ty.as_ref()).any(has_stream),
        Value::Result(vt1, vt2) => [vt1, vt2]
            .into_iter()
            .filter_map(|vt| vt.as_ref().as_ref())
            .any(has_stream),
        Value::Bool
        | Value::S(_)
        | Value::U(_)
        | Value::F(_)
        | Value::Char
        | Value::String
        | Value::Flags(_)
        | Value::Enum(_)
        | Value::Own(_)
        | Value::Borrow(_) => false,
    }
}

/// Return whether `pred` holds for a function of `exports` or of the instances in it.
pub(crate) fn any_func(exports: &[ExternDecl], pred: fn(&Func) -> bool) -> bool {
    exports.iter().any(|ed| match &ed.desc {
        ExternDesc::Func(ft) => pred(ft),
        ExternDesc::Instance(it) => any_func(&it.exports, pred),
        _ => false,
    })
}

/// Emit the bound that the host wrapper needs on its imports type to implement `exports`.
///
/// Async calls and the codecs of futures with resources box closures that capture the resource
/// table, whose type names the imports. Every stream and future counts, to keep the rule simple.
pub(crate) fn emit_wrapper_imports_bound(exports: &[ExternDecl]) -> TokenStream {
    let needs_static = |ft: &Func| {
        let mut tys = ft.params.iter().map(|p| &p.ty).chain(&ft.result);

        ft.async_ || tys.any(has_stream)
    };

    if any_func(exports, needs_static) {
        quote! { + 'static }
    } else {
        TokenStream::new()
    }
}

/// Emit a statement that declares the empty reader list `__hl_readers`, which marshaled streams
/// are pushed to.
pub fn emit_hl_marshal_readers() -> TokenStream {
    quote! { let mut __hl_readers = alloc::vec::Vec::new(); }
}

/// Emit a statement that turns the received reader list `__hl_readers` into the slots that
/// unmarshaled streams are taken from.
pub fn emit_hl_unmarshal_readers() -> TokenStream {
    quote! {
        let mut __hl_readers = __hl_readers
            .into_iter()
            .map(::core::option::Option::Some)
            .collect::<alloc::vec::Vec<_>>();
    }
}

/// Emit code that pushes the Hyperlight reader named by `reader` to `__hl_readers`. The
/// resultant token stream will be an expression which typechecks as `Vec<u8>`, the u32 index of
/// the reader in the list.
fn emit_hl_push_reader(reader: &Ident) -> TokenStream {
    let index = format_ident!("{}_index", reader);

    quote! {
        let #index = __hl_readers.len();
        __hl_readers.push(#reader);
        alloc::vec::Vec::from(u32::to_le_bytes(#index as u32))
    }
}

/// Emit code that turns the Hyperlight future reader named by `future` with payload `vt` into the
/// reader of the stream that carries its value, and pushes that to `__hl_readers`. The resultant
/// token stream will be an expression which typechecks as `Vec<u8>`, the u32 index of the reader
/// in the list.
fn emit_hl_push_future(s: &mut State, future: &Ident, vt: Option<&Value>) -> TokenStream {
    let stream = format_ident!("{}_stream", future);
    let into_stream_with = emit_future_into_stream_with(s, future.clone(), vt);
    let push = emit_hl_push_reader(&stream);

    quote! {
        let #stream = { #into_stream_with };
        #push
    }
}

/// Emit statements that take the Hyperlight reader whose u32 index starts the slice named by
/// `id` out of `__hl_readers`, and the name of the local they bind it to.
///
/// A slot holds its reader until the first take, so an index that is out of range or already
/// taken is malformed input.
fn emit_hl_take_reader(s: &State, id: &Ident) -> (TokenStream, Ident) {
    let index = format_ident!("{}_index", id);
    let reader = format_ident!("{}_reader", id);
    let index_bytes = emit_check(s, quote! { #id.first_chunk::<4>() }, "truncated value");

    let slot = emit_check(
        s,
        quote! {
            __hl_readers
                .get_mut(#index as usize)
                .and_then(::core::option::Option::take)
        },
        "invalid stream index",
    );

    let take = quote! {
        let #index = u32::from_le_bytes(*#index_bytes);
        let #reader = #slot;
    };

    (take, reader)
}

/// Emit statements that take the reader of the stream that carries a future's value out of
/// `__hl_readers`, as [`emit_hl_take_reader`] does, and an expression that turns it into the
/// Hyperlight future reader with payload `vt`.
fn emit_hl_take_future(
    s: &mut State,
    id: &Ident,
    vt: Option<&Value>,
) -> (TokenStream, TokenStream) {
    let decode = emit_future_decode(s, vt);
    let (take, reader) = emit_hl_take_reader(s, id);

    let future = quote! {
        ::hyperlight_common::future::FutureReader::from_stream_with(#reader, #decode)
    };

    (take, future)
}

/// Emit the path of the module that represents streams and futures in the glue being emitted, or
/// `None` if the glue uses Hyperlight readers. See [`State::stream_bridge`].
///
/// The wasmtime guest glue cannot hand Hyperlight readers to Wasmtime, so it panics there when
/// no bridge is set.
pub(crate) fn emit_stream_bridge(s: &State) -> Option<TokenStream> {
    if s.is_wasmtime_guest && s.stream_bridge.is_none() {
        panic!("wasmtime guest streams and futures need a bridge");
    }

    s.stream_bridge.clone()
}

/// Emit an expression that turns the future reader `id` with payload `vt` into the reader of
/// the stream that carries its value.
///
/// Payloads with a `FutureValue` impl use it. Bindings marshal the others as calls marshal them.
/// A host payload with an owned resource goes into the resource table. A later write fails when
/// the table is gone or held by the writing thread.
fn emit_future_into_stream_with(s: &mut State, id: Ident, vt: Option<&Value>) -> TokenStream {
    let Some(vt) = vt.filter(|vt| !is_future_value(vt)) else {
        return quote! {
            ::hyperlight_common::future::FutureReader::into_stream_with(
                #id,
                ::hyperlight_common::future::PayloadType::RAW
                    .with(::hyperlight_common::future::FutureValue::encode),
            )
        };
    };

    let name = payload_type_name(s, vt);
    let marshal = emit_hl_marshal_value(s, format_ident!("__hl_value"), vt);
    let encode = format_ident!("{}_encode", id);

    if s.is_guest || !has_own(vt) {
        return quote! {
            let #encode = ::hyperlight_common::future::FutureReader::value_encoder(
                &#id,
                |__hl_value| ::core::convert::From::from({ #marshal }),
            );
            ::hyperlight_common::future::FutureReader::into_stream_with(
                #id,
                ::hyperlight_common::future::PayloadType::named(#name).with(#encode),
            )
        };
    }

    let table = emit_table_weak(s);
    let lock = emit_table_lock();

    quote! {
        let #encode = ::hyperlight_common::future::FutureReader::encoder(
            &#id,
            &*__rts,
            |__rts, __hl_value| ::core::convert::From::from({ #marshal }),
        );
        ::hyperlight_common::future::FutureReader::into_stream_split(
            #id,
            ::hyperlight_common::future::PayloadType::named(#name).with((
                |__hl_value| #encode(&mut *__rts, __hl_value),
                {
                    #table
                    move |__hl_value| {
                        #lock
                        ::core::option::Option::Some(#encode(&mut *__rts, __hl_value))
                    }
                },
            )),
        )
    }
}

/// Emit the codec whose function decodes the value of a future with payload `vt` from the bytes
/// that its stream carries.
///
/// Bindings unmarshal payloads without a `FutureValue` impl. A valid value uses every byte, so
/// trailing bytes make it invalid. Host unmarshaling errors make it invalid too. A host payload
/// with an owned resource takes it from the resource table, which the function locks. The
/// function returns `None` when the table is gone or held by the reading thread.
fn emit_future_decode(s: &mut State, vt: Option<&Value>) -> TokenStream {
    let Some(vt) = vt.filter(|vt| !is_future_value(vt)) else {
        return quote! {
            ::hyperlight_common::future::PayloadType::RAW
                .with(::hyperlight_common::future::FutureValue::decode)
        };
    };

    let name = payload_type_name(s, vt);
    let unmarshal = emit_hl_unmarshal_value(s, format_ident!("__hl_payload"), vt);

    let unmarshal = if s.is_guest {
        unmarshal
    } else {
        quote! {
            (|| -> ::std::result::Result<_, ::hyperlight_host::error::HyperlightError> {
                ::std::result::Result::Ok({ #unmarshal })
            })()
            .ok()?
        }
    };

    let (table, lock) = if !s.is_guest && has_own(vt) {
        (emit_table_weak(s), emit_table_lock())
    } else {
        (TokenStream::new(), TokenStream::new())
    };

    quote! {
        ::hyperlight_common::future::PayloadType::named(#name).with({
            #table
            move |__hl_bytes: ::hyperlight_common::func::Bytes| {
                #lock
                let __hl_payload = &__hl_bytes[..];
                let (__hl_value, __hl_len) = { #unmarshal };
                (__hl_len == __hl_payload.len()).then_some(__hl_value)
            }
        })
    }
}

/// Return the name of the future payload type `vt` in WIT syntax, which `PayloadType` compares.
///
/// Payload types can share a Rust type, such as two resources that an implementation gives the
/// same type, so a resource renders as `own` with its table index. A named type renders as its
/// kind, since it has its own Rust type.
fn payload_type_name(s: &mut State, vt: &Value) -> String {
    match vt {
        Value::Bool => String::from("bool"),
        Value::S(w) => format!("s{}", w.width()),
        Value::U(w) => format!("u{}", w.width()),
        Value::F(w) => format!("f{}", w.width()),
        Value::Char => String::from("char"),
        Value::String => String::from("string"),
        Value::List(vt) => format!("list<{}>", payload_type_name(s, vt)),
        Value::FixList(vt, n) => format!("list<{}, {n}>", payload_type_name(s, vt)),
        Value::Tuple(vts) => {
            let vts: Vec<_> = vts.iter().map(|vt| payload_type_name(s, vt)).collect();
            format!("tuple<{}>", vts.join(", "))
        }
        Value::Option(vt) => format!("option<{}>", payload_type_name(s, vt)),
        Value::Result(ok, err) => {
            let [ok, err] = [ok, err].map(|vt| match &**vt {
                Some(vt) => payload_type_name(s, vt),
                None => String::from("_"),
            });

            format!("result<{ok}, {err}>")
        }
        Value::Own(ht) => format!("own<{}>", resolve_handleable_to_resource(s, ht)),
        Value::Record(_) => String::from("record"),
        Value::Variant(_) => String::from("variant"),
        Value::Enum(_) => String::from("enum"),
        Value::Flags(_) => String::from("flags"),
        Value::Borrow(_) => panic!("impossible: future payloads cannot hold borrows"),
        Value::Stream(_) | Value::Future(_) => {
            panic!("future payloads cannot hold streams or futures")
        }
        Value::Var(tv, _) => {
            let Some(Tyvar::Bound(n)) = tv else {
                panic!("impossible tyvar")
            };
            let ResolvedBoundVar::Definite {
                final_bound_var: n,
                ty: Defined::Value(vt),
            } = s.resolve_bound_var(*n)
            else {
                panic!("unresolvable tyvar (2)");
            };

            let mut s = s.clone();
            s.var_offset += n as usize + 1;
            payload_type_name(&mut s, &vt)
        }
    }
}

/// Whether a value of type `vt` holds an owned resource.
///
/// Host future codecs of such payloads use the resource table.
fn has_own(vt: &Value) -> bool {
    match vt {
        Value::Own(_) => true,
        Value::List(vt) | Value::FixList(vt, _) => has_own(vt),
        Value::Option(vt) | Value::Var(_, vt) => has_own(vt),
        Value::Record(rfs) => rfs.iter().any(|rf| has_own(&rf.ty)),
        Value::Tuple(vts) => vts.iter().any(has_own),
        Value::Variant(vcs) => vcs.iter().flat_map(|vc| &vc.ty).any(has_own),
        Value::Result(ok, err) => ok.iter().chain(err.iter()).any(has_own),
        Value::Bool
        | Value::S(_)
        | Value::U(_)
        | Value::F(_)
        | Value::Char
        | Value::String
        | Value::Flags(_)
        | Value::Enum(_)
        | Value::Borrow(_)
        | Value::Stream(_)
        | Value::Future(_) => false,
    }
}

/// Whether a value of type `vt` holds a borrowed resource.
///
/// Host glue unmarshals a borrow as a reference into the resource table.
pub(crate) fn has_borrow(vt: &Value) -> bool {
    match vt {
        Value::Borrow(_) => true,
        Value::List(vt) | Value::FixList(vt, _) => has_borrow(vt),
        Value::Option(vt) | Value::Var(_, vt) => has_borrow(vt),
        Value::Record(rfs) => rfs.iter().any(|rf| has_borrow(&rf.ty)),
        Value::Tuple(vts) => vts.iter().any(has_borrow),
        Value::Variant(vcs) => vcs.iter().flat_map(|vc| &vc.ty).any(has_borrow),
        Value::Result(ok, err) => ok.iter().chain(err.iter()).any(has_borrow),
        Value::Bool
        | Value::S(_)
        | Value::U(_)
        | Value::F(_)
        | Value::Char
        | Value::String
        | Value::Flags(_)
        | Value::Enum(_)
        | Value::Own(_)
        | Value::Stream(_)
        | Value::Future(_) => false,
    }
}

/// Emit a statement that downgrades the `Arc` of the resource table into `__hl_table`, for a
/// future codec that outlives the call.
///
/// The table can hold the codec through a resource, so a strong reference would keep the table
/// alive after its sandbox drops.
fn emit_table_weak(s: &State) -> TokenStream {
    let Some(arc) = &s.rts_arc else {
        panic!("host future codecs need the resource table");
    };

    quote! { let __hl_table = ::std::sync::Arc::downgrade(&#arc); }
}

/// Emit statements that lock `__hl_table` into `__rts`, the table that resource marshaling uses.
/// The codec returns `None` when the table is gone, or when a host function with a borrowed
/// parameter holds it on this thread.
fn emit_table_lock() -> TokenStream {
    quote! {
        let __hl_table = __hl_table.upgrade()?;
        let mut __rts = ::hyperlight_host::sandbox::lock_table(&__hl_table)?;
    }
}

/// Whether the Rust type of the future payload `vt` is `String` or `Vec<u8>`, which implement
/// `FutureValue`.
///
/// A future without a payload carries `()`, which implements it too.
fn is_future_value(vt: &Value) -> bool {
    match unwrap_value(vt) {
        Value::String => true,
        Value::List(vt) => matches!(unwrap_value(vt), Value::U(IntWidth::I8)),
        _ => false,
    }
}

/// Look through the aliases around `vt`, which have the Rust type of the value that they hold.
fn unwrap_value<'v, 'a>(vt: &'v Value<'a>) -> &'v Value<'a> {
    match vt {
        Value::Var(_, vt) => unwrap_value(vt),
        vt => vt,
    }
}
