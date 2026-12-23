// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

//! A bunch of utilities used by the actual code emit functions
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::vec::Vec;

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::Ident;

use crate::etypes::{
    BoundedTyvar, Defined, ExternDecl, ExternDesc, Handleable, ImportExport, TypeBound, Tyvar,
};

fn version_to_kebab(version: &[&str]) -> String {
    version
        .join("-")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

/// Scan a list of import extern decls for interface name collisions.
/// Returns short import names that need disambiguating.
pub fn find_colliding_import_names(imports: &[ExternDecl]) -> HashSet<String> {
    let mut counts = HashMap::<String, usize>::new();
    for ed in imports {
        if let ExternDesc::Instance(_) = &ed.desc {
            let wn = split_wit_name(ed.kebab_name);
            *counts.entry(wn.name.to_string()).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .filter(|(_, c)| *c > 1)
        .map(|(n, _)| n)
        .collect()
}

/// Return `(type_name, getter_name)` for an import instance.
///
/// Colliding interface names are emitted with their namespace-qualified name,
/// plus the version suffix when present:
/// `wasi:http/types` -> `WasiHttpTypes` / `wasi_http_types`.
pub fn import_member_names(wn: &WitName, collisions: &HashSet<String>) -> (Ident, Ident) {
    if collisions.contains(wn.name) {
        if wn.namespaces.is_empty() {
            let mut type_name = component_first_camel(wn.name);
            let mut getter = wn.name.to_string();
            if !wn._version.is_empty() {
                let v = version_to_kebab(&wn._version);
                getter.push_str("-v");
                getter.push_str(&v);
                type_name.push('V');
                type_name.push_str(&component_first_camel(&v));
            }
            return (format_ident!("{}", type_name), kebab_to_getter(&getter));
        }

        let (package, namespaces) = wn
            .namespaces
            .split_last()
            .expect("colliding qualified imports have a package component");

        // Preserve package hyphens as `_` so `a:bc/types` and
        // `a:b-c/types` don't collide.
        let mut getter_components = namespaces
            .iter()
            .map(|ns| ns.replace('-', ""))
            .collect::<Vec<_>>();
        getter_components.push(package.replace('-', "_"));
        let getter_prefix = getter_components.join("_");
        let mut qualified_getter = format!("{}-{}", getter_prefix, wn.name);

        // Use the same boundary-preserving approach for type names.
        let mut type_prefix: String = namespaces
            .iter()
            .map(|ns| component_first_camel(ns))
            .collect();
        type_prefix.push_str(&component_first_camel(&package.replace('-', "_")));
        let mut type_name = format!("{}{}", type_prefix, component_first_camel(wn.name));

        if !wn._version.is_empty() {
            let v = version_to_kebab(&wn._version);
            qualified_getter.push_str("-v");
            qualified_getter.push_str(&v);
            type_name.push('V');
            type_name.push_str(&component_first_camel(&v));
        }
        (
            format_ident!("{}", type_name),
            kebab_to_getter(&qualified_getter),
        )
    } else {
        (kebab_to_type(wn.name), kebab_to_getter(wn.name))
    }
}

/// Capitalize only the first letter of a kebab component, removing hyphens
/// without capitalizing subsequent sub-words.
fn component_first_camel(s: &str) -> String {
    let mut result = String::new();
    let mut chars = s.chars();
    if let Some(first) = chars.next() {
        result.extend(first.to_uppercase());
    }
    for c in chars {
        if c != '-' {
            result.push(c);
        }
    }
    result
}

/// A representation of a trait definition that we will eventually
/// emit. This is used to allow easily adding onto the trait each time
/// we see an extern decl.
#[derive(Clone, Debug, Default)]
pub struct Trait {
    /// A set of supertrait constraints, each associated with a
    /// bindings module path
    pub supertraits: BTreeMap<Vec<Ident>, TokenStream>,
    /// Keep track for each type variable of:
    /// - The identifier that we use for it in the generated source
    /// - Whether it comes from a component type variable, and if so,
    ///   which one. (Most do; the I: Imports on the main component
    ///   trait is the main one that doesn't).
    /// - Whether there are any bounds on it
    pub tvs: BTreeMap<Ident, (Option<u32>, TokenStream)>,
    /// Raw tokens of the contents of the trait
    pub items: TokenStream,
}
impl Trait {
    pub fn new() -> Self {
        Self {
            supertraits: BTreeMap::new(),
            tvs: BTreeMap::new(),
            items: TokenStream::new(),
        }
    }
    /// Collect the component tyvar indices that correspond to the
    /// type variables on this trait.
    ///
    /// Precondition: all of the type
    /// variables on this trait do correspond to component variables.
    pub fn tv_idxs(&self) -> Vec<u32> {
        self.tvs.iter().map(|(_, (n, _))| n.unwrap()).collect()
    }
    /// See [`State::adjust_vars`].
    pub fn adjust_vars(&mut self, n: u32) {
        for (v, _) in self.tvs.values_mut() {
            if let Some(v) = v.as_mut() {
                *v += n;
            }
        }
    }
    /// Build a token stream of all type variables and trait bounds on
    /// them, e.g. what you would put "inside" the <> in trait T<...>.
    pub fn tv_toks_inner(&mut self) -> TokenStream {
        let tvs = self
            .tvs
            .iter()
            .map(|(k, (_, v))| {
                let colon = if v.is_empty() {
                    quote! {}
                } else {
                    quote! { : }
                };
                quote! { #k #colon #v }
            })
            .collect::<Vec<_>>();
        quote! { #(#tvs),* }
    }
    /// Build a token stream for the type variable part of the trait
    /// declaration
    pub fn tv_toks(&mut self) -> TokenStream {
        let p = quote! { P: ::hyperlight_common::component::Positivity };
        if !self.tvs.is_empty() {
            let toks = self.tv_toks_inner();
            quote! { <#p, #toks> }
        } else {
            quote! { <#p> }
        }
    }
    /// Build a token stream for this entire trait definition
    pub fn into_tokens(&mut self, n: Ident) -> TokenStream {
        let trait_colon = if !self.supertraits.is_empty() {
            quote! { : }
        } else {
            quote! {}
        };
        let supertraits = self
            .supertraits
            .iter()
            .map(|(is, ts)| {
                quote! { #(#is)::*#ts }
            })
            .collect::<Vec<_>>();
        let tvs = self.tv_toks();
        let items = &self.items;
        quote! {
            pub trait #n #tvs #trait_colon #(#supertraits)+* { #items }
        }
    }
}

/// A representation of a module definition that we will eventually
/// emit. This is used to allow easily adding onto the module each time
/// we see a relevant decl.
#[derive(Clone, Debug, Default)]
pub struct Mod {
    pub submods: BTreeMap<Ident, Mod>,
    pub items: TokenStream,
    pub traits: BTreeMap<Ident, Trait>,
    pub impls: BTreeMap<(Vec<Ident>, Ident), (TokenStream, TokenStream)>,
}
impl Mod {
    pub fn empty() -> Self {
        Self {
            submods: BTreeMap::new(),
            items: TokenStream::new(),
            traits: BTreeMap::new(),
            impls: BTreeMap::new(),
        }
    }
    /// Get a reference to a sub-module, creating it if necessary
    pub fn submod<'a>(&'a mut self, i: Ident) -> &'a mut Self {
        self.submods.entry(i).or_insert(Self::empty())
    }
    /// Get an immutable reference to a sub-module
    ///
    /// Precondition: the named submodule must already exist
    pub fn submod_immut<'a>(&'a self, i: Ident) -> &'a Self {
        &self.submods[&i]
    }
    /// Get a reference to a trait definition in this module, creating
    /// it if necessary
    pub fn r#trait<'a>(&'a mut self, i: Ident) -> &'a mut Trait {
        self.traits.entry(i).or_default()
    }
    /// Get an immutable reference to a trait definition in this module
    ///
    /// Precondition: the named trait must already exist
    pub fn trait_immut<'a>(&'a self, i: Ident) -> &'a Trait {
        &self.traits[&i]
    }
    /// Get a reference to an impl block that is in this module,
    /// creating it if necessary.
    ///
    /// Currently, we don't track much information about these, so
    /// it's just a mutable token stream.
    pub fn r#impl<'a>(&'a mut self, t: Vec<Ident>, i: Ident) -> &'a mut (TokenStream, TokenStream) {
        self.impls.entry((t, i)).or_default()
    }
    /// See [`State::adjust_vars`].
    pub fn adjust_vars(&mut self, n: u32) {
        self.submods
            .iter_mut()
            .map(|(_, m)| m.adjust_vars(n))
            .for_each(drop);
        self.traits
            .iter_mut()
            .map(|(_, t)| t.adjust_vars(n))
            .for_each(drop);
    }
    /// Build a token stream for this entire module
    pub fn into_tokens(self) -> TokenStream {
        let mut tt = TokenStream::new();
        for (k, v) in self.submods {
            let vt = v.into_tokens();
            tt.extend(quote! {
                pub mod #k { #vt }
            });
        }
        for (n, mut t) in self.traits {
            tt.extend(t.into_tokens(n));
        }
        tt.extend(self.items);
        for ((ns, i), (tvi, t)) in self.impls {
            tt.extend(quote! {
                impl #(#ns)::* #tvi for #i { #t }
            })
        }
        tt
    }
}

/// Unlike [`tv::ResolvedTyvar`], which is mostly concerned with free
/// variables and leaves bound variables alone, this tells us the most
/// information that we have at codegen time for a top level bound
/// variable.
pub enum ResolvedBoundVar<'a> {
    Definite {
        /// The final variable offset (relative to s.var_offset) that
        /// we followed to get to this definite type, used
        /// occasionally to name things.
        final_bound_var: u32,
        /// The actual definite type that this resolved to
        ty: Defined<'a>,
    },
    Resource {
        /// A resource-type index. Currently a resource-type index is
        /// the same as the de Bruijn index of the tyvar that
        /// introduced the resource type, but is never affected by
        /// e.g. s.var_offset.
        rtidx: u32,
    },
}

/// A whole grab-bag of useful state to have while emitting bindings.
/// `M` holds the output. [`Mod`] holds Rust output.
#[derive(Debug)]
pub struct State<'a, 'b, M = Mod> {
    /// A pointer to the output that everything we emit will end up in
    pub root_mod: &'a mut M,
    /// A cursor to the current submodule (under [`State::root_mod`]),
    /// where decls that we are looking at right now should end up
    pub mod_cursor: Vec<Ident>,
    /// If we are currently processing decls that should end up inside
    /// a trait (representing an instance or a resource), this names
    /// the trait where they should end up.
    pub cur_trait: Option<Ident>,
    /// We use a "helper module" for auxiliary definitions: for
    /// example, an instance represented by `InstanceTrait` would end
    /// up with nominal definitions for its nontrivial types in
    /// `instance_trait::Type`.  This keeps track of the name of that
    /// module, if it presently exists.
    pub cur_helper_mod: Option<Ident>,
    /// Whether the trait/type definition that we are currently
    /// emitting is in the helper module or the main module
    /// corresponding directly to the wit package. This is important
    /// to get references to other types correct.
    pub is_helper: bool,
    /// All the bound variables in the component type that we are
    /// currently processing
    pub bound_vars: &'a mut VecDeque<BoundedTyvar<'b>>,
    /// An offset into bound_vars from which any variable indices we
    /// see in the source component type will be resolved; used to
    /// deal with the fact that when we recurse down into a type in
    /// the Eq bound of a type variable, its variables are offset from
    /// ours (since we use de Bruijn indices).
    pub var_offset: usize,
    /// A path through instance import/export names from the root
    /// component type to the type we are currently processing. This
    /// is used with [`crate::etypes::TyvarOrigin`] to decide whether
    /// a type variable we encounter is "locally defined", i.e. should
    /// have a type definition emitted for it in this module.
    pub origin: Vec<ImportExport<'b>>,
    /// A set of type variables that we encountered while emitting the
    /// type bound for a type variable.
    pub cur_needs_vars: Option<&'a mut BTreeSet<u32>>,
    /// A map from type variables to the type variables used in their
    /// bounds, used to ensure that we are parametrized over the
    /// things we need to be
    pub vars_needs_vars: &'a mut VecDeque<BTreeSet<u32>>,
    /// The Rust type parameter used to represent the type that
    /// implements the imports of a component
    pub import_param_var: Option<Ident>,
    /// The Rust type parameter used to represent the current Rust
    /// state type. In particular, this should let one find a `Self`
    /// which Rust understands to be an impl of the instance trait
    /// that `s.origin` refers to.
    ///
    /// # Note \[Origin paths and self parameters in impl codegen for higher-order components\]
    ///
    /// When extending impl (host.rs/guest.rs, as opposed to
    /// rtypes.rs) codegen to higher-order components, it's not
    /// entirely clear whether we should have this/the origin path
    /// always refer to the true root component, or just to the
    /// nearest component in which we are currently working.  At first
    /// glance, updating the origin path at all during impl codegen
    /// seems like a bad idea, since the impl should be instantiating
    /// the Rust tyvars and can't generate new ones for
    /// non-locally-defined types the way that rtypes codegen
    /// can. However, it may be the case that referring to a tyvar
    /// that does not follow our local definedness rules at the
    /// granularity of components will be impossible due to the
    /// `outer_boundary` rules! If this does turn out to be the case,
    /// then updating `origin` on every instance the way that rtypes
    /// does will still be a bad idea, but we might want to consider
    /// updating it once per /component/.
    ///
    /// Whether or not `origin` gets updated, the trait bounds in
    /// `self_param_var` need to match this. Currently, code in
    /// host.rs/guest.rs does not update `origin`, but does update
    /// `self_param_var`, which will need to be fixed when extending
    /// higher-order component bindings generation to impls.
    pub self_param_var: Option<TokenStream>,
    /// The Rust type parameter used to represent the type that
    /// provides the positivity of the (eventual use of the) current
    /// component
    pub positivity_param: Option<TokenStream>,
    /// Whether we are emitting an implementation of the component
    /// interfaces, or just the types of the interface
    pub is_impl: bool,
    /// A namespace path and a name representing the Rust trait
    /// generated for the root component that we started codegen from
    pub root_component_name: Option<(TokenStream, &'a str)>,
    /// Whether we are generating code for the Hyperlight host or the
    /// Hyperlight guest
    pub is_guest: bool,
    /// A temporary hack to enable some special cases used by the
    /// wasmtime guest emit. When that is refactored to use the host
    /// guest emit, this can go away.
    pub is_wasmtime_guest: bool,
    /// Set of interface names that collide across different packages
    /// (e.g. "types" appears in both wasi:filesystem/types and wasi:http/types).
    /// When a name is in this set, the parent namespace is prepended to
    /// disambiguate the trait member name.
    pub colliding_import_names: HashSet<String>,
    /// Full kebab name of the instance whose functions are being
    /// emitted, e.g. `wasi:http/types@0.2.0`. Wire function names are
    /// derived from it.
    pub cur_instance: Option<String>,
    /// Whether the host glue being emitted holds the resource table
    /// locked in `__rts`. Otherwise it locks the table, whose `Arc`
    /// is `__hl_rt`, for each access.
    pub holds_table: bool,
    /// The path of a module that represents streams and futures in
    /// the glue being emitted, for glue that hands them to another
    /// runtime, such as Wasmtime in hyperlight-wasm. When it is set,
    /// the bindings map `stream<u8>` to the module's
    /// `StreamReader<u8>` and `future<T>` to its `FutureReader<T>`,
    /// and marshaling converts them to and from Hyperlight readers.
    /// The glue binds the state that the conversions need, such as a
    /// Wasmtime store, mutably to `__hl_bridge_cx`, and each function
    /// takes `&mut __hl_bridge_cx` and a reader:
    ///
    /// - `stream_to_hl` turns a `StreamReader<u8>` of the module into
    ///   a Hyperlight one.
    /// - `stream_from_hl` turns a Hyperlight `StreamReader<u8>` into
    ///   one of the module.
    /// - `future_to_hl` turns a `FutureReader<T>` of the module into a
    ///   Hyperlight one.
    /// - `future_from_hl` turns a Hyperlight `FutureReader<T>` into one
    ///   of the module.
    ///
    /// The result future of an async function is a Hyperlight future
    /// that the glue creates or awaits, so
    /// [`crate::hl::emit_hl_marshal_lowered_result`] and
    /// [`crate::hl::emit_hl_unmarshal_lowered_result`] convert it
    /// without the bridge.
    ///
    /// The wasmtime guest glue cannot use Hyperlight readers, so it
    /// needs a bridge for streams and futures.
    pub stream_bridge: Option<TokenStream>,
}

/// Create a State with all of its &mut references pointing to
/// sensible things, run a function that emits code into the state,
/// and then generate a token stream representing everything emitted
pub fn run_state<'b, F: for<'a> FnMut(&mut State<'a, 'b>)>(
    is_guest: bool,
    is_wasmtime_guest: bool,
    mut f: F,
) -> TokenStream {
    let mut root_mod = Mod::empty();
    let mut bound_vars = std::collections::VecDeque::new();
    let mut vars_needs_vars = std::collections::VecDeque::new();
    {
        let mut state = State::new(
            &mut root_mod,
            &mut bound_vars,
            &mut vars_needs_vars,
            is_guest,
            is_wasmtime_guest,
        );
        f(&mut state);
    }
    root_mod.into_tokens()
}

impl<'a, 'b, M> State<'a, 'b, M> {
    pub fn new(
        root_mod: &'a mut M,
        bound_vars: &'a mut VecDeque<BoundedTyvar<'b>>,
        vars_needs_vars: &'a mut VecDeque<BTreeSet<u32>>,
        is_guest: bool,
        is_wasmtime_guest: bool,
    ) -> Self {
        Self {
            root_mod,
            mod_cursor: Vec::new(),
            cur_trait: None,
            cur_helper_mod: None,
            is_helper: false,
            bound_vars,
            var_offset: 0,
            origin: Vec::new(),
            cur_needs_vars: None,
            vars_needs_vars,
            import_param_var: None,
            self_param_var: None,
            positivity_param: None,
            is_impl: false,
            root_component_name: None,
            is_guest,
            is_wasmtime_guest,
            colliding_import_names: HashSet::new(),
            cur_instance: None,
            holds_table: false,
            stream_bridge: None,
        }
    }
    pub fn clone<'c>(&'c mut self) -> State<'c, 'b, M> {
        State {
            root_mod: self.root_mod,
            mod_cursor: self.mod_cursor.clone(),
            cur_trait: self.cur_trait.clone(),
            cur_helper_mod: self.cur_helper_mod.clone(),
            is_helper: self.is_helper,
            bound_vars: self.bound_vars,
            var_offset: self.var_offset,
            origin: self.origin.clone(),
            cur_needs_vars: self.cur_needs_vars.as_deref_mut(),
            vars_needs_vars: self.vars_needs_vars,
            import_param_var: self.import_param_var.clone(),
            positivity_param: self.positivity_param.clone(),
            self_param_var: self.self_param_var.clone(),
            is_impl: self.is_impl,
            root_component_name: self.root_component_name.clone(),
            is_guest: self.is_guest,
            is_wasmtime_guest: self.is_wasmtime_guest,
            colliding_import_names: self.colliding_import_names.clone(),
            cur_instance: self.cur_instance.clone(),
            holds_table: self.holds_table,
            stream_bridge: self.stream_bridge.clone(),
        }
    }
    /// Resolve a type variable as far as possible: either this ends
    /// up with a definition, in which case, let's get that, or it
    /// ends up with a resource type, in which case we return the
    /// resource index
    ///
    /// Distinct from [`Ctx::resolve_tv`], which is mostly concerned
    /// with free variables, because this is concerned entirely with
    /// bound variables.
    pub fn resolve_bound_var(&self, n: u32) -> ResolvedBoundVar<'b> {
        let noff = self.var_offset as u32 + n;
        match &self.bound_vars[noff as usize].bound {
            TypeBound::Eq(Defined::Handleable(Handleable::Var(Tyvar::Bound(nn)))) => {
                self.resolve_bound_var(n + 1 + nn)
            }
            TypeBound::Eq(t) => ResolvedBoundVar::Definite {
                final_bound_var: n,
                ty: t.clone(),
            },
            TypeBound::SubResource => ResolvedBoundVar::Resource { rtidx: noff },
        }
    }
}

impl<'a, 'b> State<'a, 'b> {
    /// Obtain a reference to the [`Mod`] that we are currently
    /// generating code in, creating it if necessary
    pub fn cur_mod<'c>(&'c mut self) -> &'c mut Mod {
        let mut m: &'c mut Mod = self.root_mod;
        for i in &self.mod_cursor {
            m = m.submod(i.clone());
        }
        if self.is_helper {
            m = m.submod(self.cur_helper_mod.clone().unwrap());
        }
        m
    }
    /// Obtain an immutable reference to the [`Mod`] that we are
    /// currently generating code in.
    ///
    /// Precondition: the module must already exist
    pub fn cur_mod_immut<'c>(&'c self) -> &'c Mod {
        let mut m: &'c Mod = self.root_mod;
        for i in &self.mod_cursor {
            m = m.submod_immut(i.clone());
        }
        if self.is_helper {
            m = m.submod_immut(self.cur_helper_mod.clone().unwrap());
        }
        m
    }
    /// Copy the state, changing its module cursor to emit code into a
    /// different module
    pub fn with_cursor<'c>(&'c mut self, cursor: Vec<Ident>) -> State<'c, 'b> {
        let mut s = self.clone();
        s.mod_cursor = cursor;
        s
    }
    /// Copy the state to emit the functions of the instance `wn`,
    /// moving the module cursor to its namespace.
    pub fn with_instance<'c>(&'c mut self, wn: &WitName) -> State<'c, 'b> {
        let mut s = self.with_cursor(wn.namespace_idents());
        s.cur_instance = Some(wn.kebab.to_string());
        s
    }
    /// Copy the state, replacing its [`State::cur_needs_vars`] reference,
    /// allowing a caller to capture the vars referenced by any emit
    /// run with the resultant state
    pub fn with_needs_vars<'c>(&'c mut self, needs_vars: &'c mut BTreeSet<u32>) -> State<'c, 'b> {
        let mut s = self.clone();
        s.cur_needs_vars = Some(needs_vars);
        s
    }
    /// Copy the state, replacing its [`State::root_mod`] reference,
    /// allowing a caller to capture _only_ the effects on
    /// [`State::cur_needs_vars`]/[`State::vars_needs_vars`] of an
    /// emit run with the resultant state
    pub fn for_var_effects_only<F: for<'c> FnOnce(&mut State<'c, 'b>)>(&mut self, f: F) {
        let mut new_mod = self.root_mod.clone();
        let mut s = self.clone();
        s.root_mod = &mut new_mod;
        f(&mut s);
    }

    /// Record that an emit sequence needed a var, given an absolute
    /// index for the var (i.e. ignoring [`State::var_offset`])
    pub fn need_noff_var(&mut self, n: u32) {
        self.cur_needs_vars.as_mut().map(|vs| vs.insert(n));
    }
    /// Use the [`State::cur_needs_vars`] map to populate
    /// [`State::vars_needs_vars`] for a var that we presumably just
    /// finished emitting a bound for
    pub fn record_needs_vars(&mut self, n: u32) {
        let un = n as usize;
        if self.vars_needs_vars.len() < un + 1 {
            self.vars_needs_vars.resize(un + 1, BTreeSet::new());
        }
        let Some(ref mut cnvs) = self.cur_needs_vars else {
            return;
        };
        tracing::debug!("debug varref: recording {:?} for var {:?}", cnvs.iter(), un);
        self.vars_needs_vars[un].extend(cnvs.iter());
    }
    /// Get a list of all the variables needed by a var, given its absolute
    /// index (i.e. ignoring [`State::var_offset`])
    pub fn get_noff_var_refs(&mut self, n: u32) -> BTreeSet<u32> {
        let un = n as usize;
        if self.vars_needs_vars.len() < un + 1 {
            return BTreeSet::new();
        };
        tracing::debug!(
            "debug varref: looking up {:?} for var {:?}",
            self.vars_needs_vars[un].iter(),
            un
        );
        self.vars_needs_vars[un].clone()
    }
    /// Find the exported name which gave rise to a component type
    /// variable, given its absolute index (i.e. ignoring
    /// [`State::var_offset`])
    pub fn noff_var_id(&self, n: u32) -> Ident {
        let origin = &self.bound_vars[n as usize].origin;
        let Some(name) = origin.last_name() else {
            panic!("missing origin on tyvar in rust emit")
        };
        let wn = split_wit_name(name);
        if origin.is_imported() {
            let (tn, _) = import_member_names(&wn, &self.colliding_import_names);
            tn
        } else {
            kebab_to_type(wn.name)
        }
    }
    /// Copy the state, changing it to emit into the helper module of
    /// the current trait
    pub fn helper<'c>(&'c mut self) -> State<'c, 'b> {
        let mut s = self.clone();
        s.is_helper = true;
        s
    }
    /// Construct a namespace token stream that can be emitted in the
    /// current module to refer to a name in the root module
    pub fn root_path(&self) -> TokenStream {
        if self.is_impl {
            return TokenStream::new();
        }
        let mut s = self
            .mod_cursor
            .iter()
            .map(|_| quote! { super })
            .collect::<Vec<_>>();
        if self.is_helper {
            s.push(quote! { super });
        }
        quote! { #(#s::)* }
    }
    /// Construct a namespace token stream that can be emitted in the
    /// current module to refer to a name in the helper module
    pub fn helper_path(&self) -> TokenStream {
        if self.is_impl {
            let c = &self.mod_cursor;
            let helper = self.cur_helper_mod.clone().unwrap();
            let h = if !self.is_helper {
                quote! { #helper:: }
            } else {
                TokenStream::new()
            };
            quote! { #(#c::)*#h }
        } else if self.is_helper {
            quote! { self:: }
        } else {
            let helper = self.cur_helper_mod.clone().unwrap();
            quote! { #helper:: }
        }
    }
    /// Emit a namespace token stream that can be emitted in the root
    /// module to refer to the current trait
    pub fn cur_trait_path(&self) -> TokenStream {
        let tns = &self.mod_cursor;
        let tid = self.cur_trait.clone().unwrap();
        quote! { #(#tns::)* #tid }
    }
    /// Add a supertrait constraint referring to a trait in the helper
    /// module; primarily used to add a constraint for the trait
    /// representing a resource type.
    pub fn add_helper_supertrait(&mut self, r: Ident) {
        let (Some(t), Some(hm)) = (self.cur_trait.clone(), &self.cur_helper_mod.clone()) else {
            panic!("invariant violation")
        };
        self.cur_mod()
            .r#trait(t)
            .supertraits
            .insert(vec![hm.clone(), r], TokenStream::new());
    }
    /// Obtain a reference to the [`Trait`] that we are currently
    /// generating code in, creating it if necessary.
    ///
    /// Precondition: we are currently generating code in a trait
    /// (i.e. [`State::cur_trait`] is not [`None`])
    pub fn cur_trait<'c>(&'c mut self) -> &'c mut Trait {
        let n = self.cur_trait.as_ref().unwrap().clone();
        self.cur_mod().r#trait(n)
    }
    /// Obtain an immutable reference to the [`Trait`] that we are
    /// currently generating code in.
    ///
    /// Precondition: we are currently generating code in a trait
    /// (i.e. [`State::cur_trait`] is not [`None`]), and that trait has
    /// already been created
    pub fn cur_trait_immut<'c>(&'c self) -> &'c Trait {
        let n = self.cur_trait.as_ref().unwrap().clone();
        self.cur_mod_immut().trait_immut(n)
    }
    /// Obtain a reference to the trait at the given module path and
    /// name from the root module, creating it and any named modules
    /// if necessary
    pub fn r#trait<'c>(&'c mut self, namespace: &'c [Ident], name: Ident) -> &'c mut Trait {
        let mut m: &'c mut Mod = self.root_mod;
        for i in namespace {
            m = m.submod(i.clone());
        }
        m.r#trait(name)
    }
    /// Add an import/export to [`State::origin`], reflecting that we are now
    /// looking at code underneath it
    ///
    /// origin_was_export does not keep track of whether the item
    /// overall was imported or exported from the root component
    /// (taking into account positivity); it just checks if this
    /// particular extern_decl was imported or exported from its
    /// parent instance (and so e.g. an export of an instance that is
    /// imported by the root component has origin_was_export).  Any
    /// decisions that depend on positivity from the root component
    /// should be made part of the
    /// [`hyperlight_common::component::Positivity`] trait, which
    /// correctly handles the fact that the same interface trait may
    /// be used in both positive and negative positions.
    pub fn push_origin<'c>(&'c mut self, origin_was_export: bool, name: &'b str) -> State<'c, 'b> {
        let mut s = self.clone();
        s.origin.push(if origin_was_export {
            ImportExport::Export(name)
        } else {
            ImportExport::Import(name)
        });
        s
    }
    /// Find out if a [`Defined`] type is actually a reference to a
    /// locally defined type variable, returning its index and bound
    /// if it is
    pub fn is_var_defn(&self, t: &Defined<'b>) -> Option<(u32, TypeBound<'b>)> {
        match t {
            Defined::Handleable(Handleable::Var(tv)) => match tv {
                Tyvar::Bound(n) => {
                    let bv = &self.bound_vars[self.var_offset + (*n as usize)];
                    tracing::debug!("checking an origin {:?} {:?}", bv.origin, self.origin);
                    if bv.origin.matches(self.origin.iter()) {
                        Some((*n, bv.bound.clone()))
                    } else {
                        None
                    }
                }
                Tyvar::Free(_) => panic!("free tyvar in finished type"),
            },
            _ => None,
        }
    }
    /// Find out if a variable is locally-defined given its absolute
    /// index, returning its origin and bound if it is
    pub fn is_noff_var_local<'c>(
        &'c self,
        n: u32,
    ) -> Option<(Vec<ImportExport<'c>>, TypeBound<'a>)> {
        let bv = &self.bound_vars[n as usize];
        bv.origin
            .is_local(self.origin.iter())
            .map(|path| (path, bv.bound.clone()))
    }
    /// Obtain an immutable reference to the trait at the specified
    /// namespace path, either from the root module (if `absolute`)
    /// is true, or from the current module
    ///
    /// Precondition: all named traits/modules must exist
    pub fn resolve_trait_immut(&self, absolute: bool, path: &[Ident]) -> &Trait {
        tracing::debug!("resolving trait {:?} {:?}", absolute, path);
        let mut m = if absolute {
            &*self.root_mod
        } else {
            self.cur_mod_immut()
        };
        for x in &path[0..path.len() - 1] {
            m = &m.submods[x];
        }
        &m.traits[&path[path.len() - 1]]
    }
    /// Shift all of the type variable indices over, because we have
    /// gone under some binders.  Used when we switch from looking at
    /// a component's import types (where type idxs are de Bruijn into
    /// the component's uvar list) to a component's export types
    /// (where type idx are de Bruijn first into the evar list and
    /// then the uvar list, as we go under the existential binders).
    pub fn adjust_vars(&mut self, n: u32) {
        self.vars_needs_vars
            .iter_mut()
            .enumerate()
            .for_each(|(i, vs)| {
                *vs = vs.iter().map(|v| v + n).collect();
                tracing::debug!("updated {:?} to {:?}", i, *vs);
            });
        for _ in 0..n {
            self.vars_needs_vars.push_front(BTreeSet::new());
        }
        self.root_mod.adjust_vars(n);
    }

    /// Construct a namespace path referring to the resource trait for
    /// a resource with the given name
    pub fn resource_trait_path(&self, r: Ident) -> Vec<Ident> {
        let mut path = self.mod_cursor.clone();
        let helper = self
            .cur_helper_mod
            .as_ref()
            .expect("There should always be a helper mod to hold a resource trait")
            .clone();
        path.push(helper);
        path.push(r);
        path
    }
}

/// A parsed representation of a WIT name, containing package
/// namespaces, an actual name, and possibly a SemVer version
#[derive(Debug, Clone)]
pub struct WitName<'a> {
    /// The unparsed name
    pub kebab: &'a str,
    pub namespaces: Vec<&'a str>,
    pub name: &'a str,
    pub _version: Vec<&'a str>,
}
impl<'a> WitName<'a> {
    /// Extract a list of Rust module names corresponding to the WIT
    /// namespace/package
    pub fn namespace_idents(&self) -> Vec<Ident> {
        self.namespaces
            .iter()
            .map(|x| kebab_to_namespace(x))
            .collect::<Vec<_>>()
    }
    /// Extract a token stream representing the Rust namespace path
    /// corresponding to the WIT namespace/package
    pub fn namespace_path(&self) -> TokenStream {
        let ns = self.namespace_idents();
        quote! { #(#ns)::* }
    }
}
/// Parse a kebab-name as a WIT name
pub fn split_wit_name(n: &str) -> WitName<'_> {
    let mut namespaces = Vec::new();
    let mut colon_components = n.split(':').rev();
    let last = colon_components.next().unwrap();
    namespaces.extend(colon_components.rev());
    let mut slash_components = last.split('/').rev();
    let mut versioned_name = slash_components.next().unwrap().split('@');
    let name = versioned_name.next().unwrap();
    namespaces.extend(slash_components.rev());
    WitName {
        kebab: n,
        namespaces,
        name,
        _version: versioned_name.collect(),
    }
}

fn kebab_to_snake(n: &str) -> Ident {
    if n == "self" {
        return format_ident!("self_");
    }
    let mut ret = String::new();
    for c in n.chars() {
        if c == '-' {
            ret.push('_');
            continue;
        }
        ret.push(c);
    }
    format_ident!("r#{}", ret)
}

fn kebab_to_camel(n: &str) -> Ident {
    let mut word_start = true;
    let mut ret = String::new();
    for c in n.chars() {
        if c == '-' {
            word_start = true;
            continue;
        }
        if word_start {
            ret.extend(c.to_uppercase())
        } else {
            ret.push(c)
        };
        word_start = false;
    }
    format_ident!("{}", ret)
}

/// Convert a kebab name to something suitable for use as a
/// (value-level) variable
///
/// The result never starts with `_`, so the bindings start their glue
/// locals with `__` to keep them apart from WIT names.
pub fn kebab_to_var(n: &str) -> Ident {
    kebab_to_snake(n)
}
/// Convert a kebab name to something suitable for use as a
/// type constructor
pub fn kebab_to_cons(n: &str) -> Ident {
    kebab_to_camel(n)
}
/// Convert a kebab name to something suitable for use as a getter
/// function name
pub fn kebab_to_getter(n: &str) -> Ident {
    kebab_to_snake(n)
}
/// Convert a kebab name to something suitable for use as a type name
pub fn kebab_to_type(n: &str) -> Ident {
    kebab_to_camel(n)
}
/// Convert a kebab name to something suitable for use as a module
/// name/namespace path entry
pub fn kebab_to_namespace(n: &str) -> Ident {
    kebab_to_snake(n)
}
/// From a kebab name for a Component, derive something suitable for
/// use as the name of the imports trait for that component
pub fn kebab_to_imports_name(trait_name: &str) -> Ident {
    format_ident!("{}Imports", kebab_to_type(trait_name))
}
/// From a kebab name for a Component, derive something suitable for
/// use as the name of the imports trait for that component
pub fn kebab_to_exports_name(trait_name: &str) -> Ident {
    format_ident!("{}Exports", kebab_to_type(trait_name))
}
/// Convert a kebab name to a SCREAMING_SNAKE_CASE identifier suitable
/// for use as a constant in a `wasmtime::component::flags!` invocation.
pub fn kebab_to_flags_const(n: &str) -> Ident {
    let s: String = n
        .chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect();
    format_ident!("{}", s)
}

/// The kinds of names that a function associated with a resource in
/// WIT can have
pub enum ResourceItemName {
    Constructor,
    Method(Ident),
    Static(Ident),
}

/// The kinds of names that a function in WIT can have
pub enum FnName {
    Associated(Ident, ResourceItemName),
    Plain(Ident),
}
/// Parse a kebab-name as a WIT function name, figuring out if it is
/// associated with a resource
pub fn kebab_to_fn(n: &str) -> FnName {
    if let Some(n) = n.strip_prefix("[constructor]") {
        return FnName::Associated(kebab_to_type(n), ResourceItemName::Constructor);
    }
    if let Some(n) = n.strip_prefix("[method]") {
        let mut i = n.split('.');
        let r = i.next().unwrap();
        let n = i.next().unwrap();
        return FnName::Associated(
            kebab_to_type(r),
            ResourceItemName::Method(kebab_to_snake(n)),
        );
    }
    if let Some(n) = n.strip_prefix("[static]") {
        let mut i = n.split('.');
        let r = i.next().unwrap();
        let n = i.next().unwrap();
        return FnName::Associated(
            kebab_to_type(r),
            ResourceItemName::Static(kebab_to_snake(n)),
        );
    }
    FnName::Plain(kebab_to_snake(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etypes::{ExternDecl, ExternDesc, Instance};

    /// Helper to build a minimal `ExternDecl` whose desc is an Instance.
    fn instance_decl(kebab_name: &str) -> ExternDecl<'_> {
        ExternDecl {
            kebab_name,
            desc: ExternDesc::Instance(Instance {
                exports: Vec::new(),
            }),
        }
    }

    /// Helper to build a minimal `ExternDecl` whose desc is a Func (not an Instance).
    fn func_decl(kebab_name: &str) -> ExternDecl<'_> {
        ExternDecl {
            kebab_name,
            desc: ExternDesc::Func(crate::etypes::Func {
                async_: false,
                params: Vec::new(),
                result: None,
            }),
        }
    }

    // --- split_wit_name tests ---

    #[test]
    fn split_wit_name_simple() {
        let wn = split_wit_name("my-interface");
        assert_eq!(wn.name, "my-interface");
        assert!(wn.namespaces.is_empty());
    }

    #[test]
    fn split_wit_name_with_package() {
        let wn = split_wit_name("wasi:http/types");
        assert_eq!(wn.name, "types");
        assert_eq!(wn.namespaces, vec!["wasi", "http"]);
    }

    #[test]
    fn split_wit_name_with_version() {
        let wn = split_wit_name("wasi:http/types@0.2.0");
        assert_eq!(wn.name, "types");
        assert_eq!(wn.namespaces, vec!["wasi", "http"]);
    }

    // --- find_colliding_import_names tests ---

    #[test]
    fn no_collisions_with_distinct_names() {
        let imports = vec![
            instance_decl("wasi:http/types"),
            instance_decl("wasi:filesystem/preopens"),
        ];
        let collisions = find_colliding_import_names(&imports);
        assert_eq!(collisions.len(), 0);
    }

    #[test]
    fn detects_collision_on_same_short_name() {
        let imports = vec![
            instance_decl("wasi:http/types"),
            instance_decl("wasi:filesystem/types"),
        ];
        let collisions = find_colliding_import_names(&imports);
        assert_eq!(collisions.len(), 1);
        assert!(collisions.contains("types"));
    }

    #[test]
    fn no_collision_for_non_instance_decls() {
        let imports = vec![instance_decl("wasi:http/types"), func_decl("types")];
        let collisions = find_colliding_import_names(&imports);
        assert_eq!(collisions.len(), 0);
    }

    #[test]
    fn multiple_collisions() {
        let imports = vec![
            instance_decl("a:foo/types"),
            instance_decl("b:bar/types"),
            instance_decl("a:foo/handler"),
            instance_decl("c:baz/handler"),
        ];
        let collisions = find_colliding_import_names(&imports);
        assert_eq!(collisions.len(), 2);
        assert!(collisions.contains("types"));
        assert!(collisions.contains("handler"));
    }

    #[test]
    fn single_import_no_collision() {
        let imports = vec![instance_decl("wasi:http/types")];
        let collisions = find_colliding_import_names(&imports);
        assert_eq!(collisions.len(), 0);
    }

    #[test]
    fn empty_imports_no_collision() {
        let collisions = find_colliding_import_names(&[]);
        assert_eq!(collisions.len(), 0);
    }

    // --- import_member_names tests ---

    #[test]
    fn no_collision_uses_short_name() {
        let wn = split_wit_name("wasi:http/types");
        let collisions = HashSet::new();
        let (ty, getter) = import_member_names(&wn, &collisions);
        assert_eq!(ty.to_string(), "Types");
        assert_eq!(getter.to_string(), "r#types");
    }

    #[test]
    fn collision_prepends_parent_namespace() {
        let wn = split_wit_name("wasi:http/types");
        let collisions = find_colliding_import_names(&[
            instance_decl("wasi:http/types"),
            instance_decl("wasi:filesystem/types"),
        ]);
        let (ty, getter) = import_member_names(&wn, &collisions);
        assert_eq!(ty.to_string(), "WasiHttpTypes");
        assert_eq!(getter.to_string(), "r#wasi_http_types");
    }

    #[test]
    fn collision_different_parents_produce_different_names() {
        let collisions = find_colliding_import_names(&[
            instance_decl("wasi:http/types"),
            instance_decl("wasi:filesystem/types"),
        ]);

        let wn_http = split_wit_name("wasi:http/types");
        let (ty_http, getter_http) = import_member_names(&wn_http, &collisions);

        let wn_fs = split_wit_name("wasi:filesystem/types");
        let (ty_fs, getter_fs) = import_member_names(&wn_fs, &collisions);

        assert_eq!(ty_http.to_string(), "WasiHttpTypes");
        assert_eq!(ty_fs.to_string(), "WasiFilesystemTypes");
        assert_eq!(getter_http.to_string(), "r#wasi_http_types");
        assert_eq!(getter_fs.to_string(), "r#wasi_filesystem_types");
    }

    #[test]
    fn collision_same_parent_different_package_produces_different_names() {
        let collisions = find_colliding_import_names(&[
            instance_decl("a:pkg/types"),
            instance_decl("b:pkg/types"),
        ]);

        let wn_a = split_wit_name("a:pkg/types");
        let (ty_a, getter_a) = import_member_names(&wn_a, &collisions);

        let wn_b = split_wit_name("b:pkg/types");
        let (ty_b, getter_b) = import_member_names(&wn_b, &collisions);

        assert_eq!(ty_a.to_string(), "APkgTypes");
        assert_eq!(getter_a.to_string(), "r#a_pkg_types");
        assert_eq!(ty_b.to_string(), "BPkgTypes");
        assert_eq!(getter_b.to_string(), "r#b_pkg_types");
    }

    #[test]
    fn colliding_bare_import_keeps_short_name() {
        let wn = split_wit_name("types");
        let collisions =
            find_colliding_import_names(&[instance_decl("types"), instance_decl("pkg:types")]);
        let (ty, getter) = import_member_names(&wn, &collisions);
        assert_eq!(ty.to_string(), "Types");
        assert_eq!(getter.to_string(), "r#types");
    }

    #[test]
    fn versioned_collision_adds_version_after_namespace() {
        let collisions = find_colliding_import_names(&[
            instance_decl("a:pkg/types@1.0.0"),
            instance_decl("a:pkg/types@2.0.0"),
        ]);

        let wn_v1 = split_wit_name("a:pkg/types@1.0.0");
        let (ty_v1, getter_v1) = import_member_names(&wn_v1, &collisions);

        let wn_v2 = split_wit_name("a:pkg/types@2.0.0");
        let (ty_v2, getter_v2) = import_member_names(&wn_v2, &collisions);

        assert_eq!(ty_v1.to_string(), "APkgTypesV100");
        assert_eq!(ty_v2.to_string(), "APkgTypesV200");
        assert_eq!(getter_v1.to_string(), "r#a_pkg_types_v1_0_0");
        assert_eq!(getter_v2.to_string(), "r#a_pkg_types_v2_0_0");
    }

    #[test]
    fn version_is_added_for_colliding_versioned_imports() {
        let collisions = find_colliding_import_names(&[
            instance_decl("a:pkg/types@1.0.0"),
            instance_decl("b:pkg/types@1.0.0"),
        ]);

        let wn = split_wit_name("a:pkg/types@1.0.0");
        let (ty, getter) = import_member_names(&wn, &collisions);

        assert_eq!(ty.to_string(), "APkgTypesV100");
        assert_eq!(getter.to_string(), "r#a_pkg_types_v1_0_0");
    }

    #[test]
    fn hyphenated_namespace_components_produce_distinct_type_names() {
        // "a:b-c/types" has a hyphenated package component, while
        // "a-b:c/types" has a hyphenated namespace component. Preserving the
        // package hyphen as `_` keeps the generated names distinct.
        let collisions = find_colliding_import_names(&[
            instance_decl("a:b-c/types"),
            instance_decl("a-b:c/types"),
        ]);

        let wn1 = split_wit_name("a:b-c/types");
        let wn2 = split_wit_name("a-b:c/types");
        let (ty1, getter1) = import_member_names(&wn1, &collisions);
        let (ty2, getter2) = import_member_names(&wn2, &collisions);

        assert_eq!(ty1.to_string(), "AB_cTypes");
        assert_eq!(getter1.to_string(), "r#a_b_c_types");
        assert_eq!(ty2.to_string(), "AbCTypes");
        assert_eq!(getter2.to_string(), "r#ab_c_types");
    }

    #[test]
    fn plain_and_hyphenated_namespace_components_produce_distinct_type_names() {
        let collisions = find_colliding_import_names(&[
            instance_decl("a:bc/types"),
            instance_decl("a:b-c/types"),
        ]);

        let wn_plain = split_wit_name("a:bc/types");
        let wn_hyphenated = split_wit_name("a:b-c/types");
        let (ty_plain, getter_plain) = import_member_names(&wn_plain, &collisions);
        let (ty_hyphenated, getter_hyphenated) = import_member_names(&wn_hyphenated, &collisions);

        assert_eq!(ty_plain.to_string(), "ABcTypes");
        assert_eq!(getter_plain.to_string(), "r#a_bc_types");
        assert_eq!(ty_hyphenated.to_string(), "AB_cTypes");
        assert_eq!(getter_hyphenated.to_string(), "r#a_b_c_types");
    }
}
