//! A bounded, syntax-backed proof of the Rust ownership class of a type.
//!
//! This module deliberately answers a smaller question than rustc.  It only
//! proves facts that are present in the syntax tree passed by the caller:
//! primitive and recursively aggregate `Copy`, local nominal declarations
//! with exact builtin trait evidence, ordinary moves, and references.  A
//! missing workspace/index fact is an incomplete answer, never a guess.
//!
//! The index owns no parser or analyzer state.  Building it is therefore safe
//! to do during semantic materialization: every syntax visit and every
//! fixed-point pass goes through the caller's charge callback.

use crate::declarations::rust_node_text;
use crate::graph_support::{
    rust_path_is_leading_absolute, rust_path_is_leading_absolute_bounded, rust_path_segments,
    rust_path_segments_bounded,
};
use crate::imports::RustImportBindingName;
use crate::lexical_scope::RustSyntaxRange;
use crate::lexical_scope::{
    RustGlobAbsenceOracle, RustTypeAuthority, RustTypeAuthorityUnknown, RustTypeHead,
    RustTypeHeadMemo, RustTypeHeadSelection, rust_type_head_selection_at_bounded,
    rust_type_head_selection_at_bounded_ref, rust_type_prelude_authority_at_bounded,
};
use crate::prelude::rust_std_type_fact;
use crate::syntax::{attribute_payload, unwrap_attributes};
use brokk_bifrost_core::analyzer::tree_walk::{
    has_child_of_kind as has_anonymous_child, named_children_vec as named_children,
};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use tree_sitter::Node;

/// The ownership fact used by Rust semantic lowering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RustOwnershipClass {
    /// A value with a scalar builtin type whose value can be copied.
    ScalarCopy,
    /// A value with an array, tuple, or proven local nominal type that can be
    /// copied.  Unlike a reference, a copy here receives distinct storage.
    AggregateCopy,
    /// A by-value operation consumes the source value.
    Move,
    /// A shared reference preserves aliasing.
    SharedReference,
    /// A mutable reference preserves aliasing.
    MutableReference,
    /// The tree contains an operation or type fact this bounded producer does
    /// not prove.
    Incomplete(RustOwnershipIncomplete),
}

impl RustOwnershipClass {
    /// The ownership of every builtin scalar, whether written or inferred.
    pub const PRIMITIVE_SCALAR: Self = Self::ScalarCopy;

    /// Apply the same element rule as a declared array type.
    pub fn array_of(element: Self) -> Self {
        let state = match element {
            Self::ScalarCopy | Self::AggregateCopy | Self::SharedReference => EvalState::Copy,
            Self::MutableReference | Self::Move => EvalState::Move,
            Self::Incomplete(reason) => EvalState::Incomplete(reason),
        };
        array_element_result(state).into_public()
    }

    /// Copy values and references cannot run Drop when replaced.
    pub fn is_definitely_non_dropping(&self) -> bool {
        matches!(
            self,
            Self::ScalarCopy | Self::AggregateCopy | Self::SharedReference | Self::MutableReference
        )
    }
}

/// Why a Rust ownership classification is incomplete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RustOwnershipIncomplete {
    GenericObligation,
    AmbiguousIdentity,
    UnresolvedPath,
    RawPointer,
    MacroExpansion,
    WrongTraitIdentity,
    /// A bare builtin trait spelling has no closed standard-prelude proof.
    UnprovenPreludeAuthority,
    CyclicNominal,
    MissingType,
    UnsupportedType,
}

/// Source binding evidence for a written primitive type at its own scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustPrimitiveTypeBinding {
    Unbound,
    Bound,
    Unknown(RustTypeAuthorityUnknown),
    NotPrimitive,
}

/// The exact non-call reference coercions this producer can prove.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RustReferenceCoercion {
    SharedAlias,
    MutableAlias,
    MutableToSharedReborrow,
    ArrayReferenceToSlice,
    Incomplete(RustOwnershipIncomplete),
}

/// The declaration identity of a local nominal type.
///
/// The source anchor is part of the identity even when two declarations have
/// the same lexical path.  The latter is how cfg alternatives and malformed
/// duplicate declarations remain ambiguous instead of silently overwriting a
/// map entry.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct RustNominalIdentity {
    module_path: Vec<String>,
    name: String,
    source_start: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct TraitEvidence {
    copy_count: usize,
    clone_count: usize,
    drop_count: usize,
    negative_copy: bool,
    wrong_builtin_count: usize,
    unproven_prelude: Option<RustTypeAuthorityUnknown>,
    malformed_derive: bool,
    derive_copy: bool,
    derive_clone: bool,
    derive_copy_qualified: bool,
    derive_clone_qualified: bool,
}

impl TraitEvidence {
    fn has_copy_proof(&self, builtin_root_shadowed: bool) -> bool {
        let derived_copy = self.derive_copy && self.derive_copy_qualified && !builtin_root_shadowed;
        let derived_clone =
            self.derive_clone && self.derive_clone_qualified && !builtin_root_shadowed;
        (self.copy_count == 1 || derived_copy)
            && (self.clone_count == 1 || derived_clone)
            && self.wrong_builtin_count == 0
            && !self.malformed_derive
    }

    fn has_invalid_copy_claim(&self, builtin_root_shadowed: bool) -> bool {
        self.wrong_builtin_count != 0
            || self.malformed_derive
            || self.copy_count > 1
            || self.clone_count > 1
            || (self.derive_copy && !self.derive_copy_qualified)
            || (self.derive_clone && !self.derive_clone_qualified)
            || (self.derive_copy && self.derive_copy_qualified && builtin_root_shadowed)
            || (self.derive_clone && self.derive_clone_qualified && builtin_root_shadowed)
            || (self.copy_count != 0 && self.clone_count == 0 && !self.derive_clone)
            || (self.derive_copy && self.clone_count == 0 && !self.derive_clone)
    }
}

#[derive(Clone, Debug)]
struct NominalDeclaration {
    identity: RustNominalIdentity,
    payload_types: Vec<RustSyntaxRange>,
    struct_drop_fields: Option<Vec<(Option<RustSyntaxRange>, RustSyntaxRange)>>,
    generic: bool,
    generic_drop_obligation: bool,
    malformed_payload: bool,
    evidence: TraitEvidence,
    drop_impl_method: Option<RustSyntaxRange>,
    drop_impl_ambiguous: bool,
    /// Parser recovery left this declaration, or a trait impl that may be for
    /// it, in an `ERROR` node that can have swallowed the enclosing module.
    /// The module path and trait evidence are then no proof.
    recovered: bool,
}

#[derive(Clone, Debug)]
struct ImportBinding {
    module_path: Vec<String>,
    local_name: String,
    target_path: Vec<String>,
    wildcard: bool,
    /// The enclosing module may be lost, as for a recovered declaration.
    recovered: bool,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ShadowedBinding {
    module_path: Vec<String>,
    name: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NominalState {
    Pending,
    Copy,
    Move,
    Incomplete(RustOwnershipIncomplete),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EvalState {
    Copy,
    Move,
    Pending,
    Incomplete(RustOwnershipIncomplete),
}

enum TypeEvaluation<'tree> {
    Leaf(EvalState),
    Alias(Node<'tree>),
    Option(Node<'tree>),
    Aggregate(Vec<Node<'tree>>),
}

#[derive(Clone, Debug)]
struct PendingImpl<'tree> {
    module_path: Vec<String>,
    node: Node<'tree>,
    trait_node: Option<Node<'tree>>,
    target_node: Node<'tree>,
    negative: bool,
    generic: bool,
}

/// What one path's standard-path proof established, before it is compared
/// with an expected item.
#[derive(Debug)]
enum StandardPathProof {
    NotProven,
    /// The path names exactly this canonical path.
    Exact(Vec<String>),
    /// An unbound head that is not a standard root: only a language prelude
    /// name, checked against the expected item, can prove these names.
    Prelude(Vec<String>),
}

/// Root names whose standard terminal was certified by the selected owner.
/// The enum is an assumption input, not proof by itself.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RustStandardRoot {
    Std,
    Core,
    Alloc,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustStandardRootBinderEvidence {
    pub root_file: brokk_bifrost_core::analyzer::ProjectFile,
    pub source_oid: git2::Oid,
    pub range: brokk_bifrost_core::analyzer::model::Range,
}

impl RustStandardRoot {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Std => "std",
            Self::Core => "core",
            Self::Alloc => "alloc",
        }
    }
}

/// The bounded ownership/type/trait producer for one Rust syntax tree.
#[derive(Debug)]
pub struct RustOwnershipIndex<'tree, 'source> {
    plain_scope: Option<&'source crate::lexical_scope::RustPlainScope<'tree>>,
    source: &'source str,
    root: Node<'tree>,
    facts: Cow<'source, RustOwnershipFacts>,
    /// Standard-path proofs by path node id. The lowerer asks about one
    /// callee path for dozens of standard items, and each proof walks the
    /// lexical scope chain, so the walk runs once per path (#7585).
    standard_path_proofs: RefCell<HashMap<usize, StandardPathProof>>,
    /// Query-owned assumptions; native lowering starts with no certified roots.
    certified_standard_roots: RefCell<HashSet<RustStandardRoot>>,
    type_heads: RustTypeHeadMemo,
    prelude_type_heads: RustTypeHeadMemo,
    #[cfg(test)]
    lexical_module_context_steps: AtomicUsize,
    #[cfg(test)]
    standard_path_proof_walks: AtomicUsize,
}

/// Source-only ownership tables, retained by a request's existing file owner.
/// Node-id keys are valid only against that owner's unchanged parser trees.
#[derive(Clone, Debug)]
pub struct RustOwnershipFacts {
    declarations: Vec<NominalDeclaration>,
    by_path: HashMap<Vec<String>, Vec<usize>>,
    imports: Vec<ImportBinding>,
    shadowed_names: HashSet<ShadowedBinding>,
    states: HashMap<usize, NominalState>,
    /// Per-proof cap supplied by the original semantic preparation.
    /// Per-proof cap supplied by the semantic lowerer's existing work budget.
    standard_path_work_limit: usize,
    module_context_by_node: HashMap<usize, Option<usize>>,
    lexical_modules: Vec<LexicalModuleContext>,
}

impl RustOwnershipFacts {
    pub fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::allocated_table_slot_bytes;
        let vec_str_bytes = |items: &Vec<String>| {
            allocation_size(
                items
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
            )
            .saturating_add(
                items
                    .iter()
                    .map(|item| allocation_size(item.capacity()))
                    .sum(),
            )
        };
        let mut bytes = std::mem::size_of::<Self>()
            .saturating_add(allocation_size(
                self.declarations
                    .capacity()
                    .saturating_mul(std::mem::size_of::<NominalDeclaration>()),
            ))
            .saturating_add(allocated_table_slot_bytes::<(Vec<String>, Vec<usize>)>(
                self.by_path.capacity(),
            ))
            .saturating_add(allocation_size(
                self.imports
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ImportBinding>()),
            ))
            .saturating_add(allocated_table_slot_bytes::<ShadowedBinding>(
                self.shadowed_names.capacity(),
            ))
            .saturating_add(allocated_table_slot_bytes::<(usize, NominalState)>(
                self.states.capacity(),
            ))
            .saturating_add(allocated_table_slot_bytes::<(usize, Option<usize>)>(
                self.module_context_by_node.capacity(),
            ))
            .saturating_add(allocation_size(
                self.lexical_modules
                    .capacity()
                    .saturating_mul(std::mem::size_of::<LexicalModuleContext>()),
            ));
        for declaration in &self.declarations {
            bytes = bytes
                .saturating_add(vec_str_bytes(&declaration.identity.module_path))
                .saturating_add(allocation_size(declaration.identity.name.capacity()))
                .saturating_add(allocation_size(
                    declaration
                        .payload_types
                        .capacity()
                        .saturating_mul(std::mem::size_of::<RustSyntaxRange>()),
                ));
            if let Some(fields) = &declaration.struct_drop_fields {
                bytes = bytes.saturating_add(allocation_size(fields.capacity().saturating_mul(
                    std::mem::size_of::<(Option<RustSyntaxRange>, RustSyntaxRange)>(),
                )));
            }
        }
        for (path, indices) in &self.by_path {
            bytes = bytes
                .saturating_add(vec_str_bytes(path))
                .saturating_add(allocation_size(
                    indices
                        .capacity()
                        .saturating_mul(std::mem::size_of::<usize>()),
                ));
        }
        for import in &self.imports {
            bytes = bytes
                .saturating_add(vec_str_bytes(&import.module_path))
                .saturating_add(allocation_size(import.local_name.capacity()))
                .saturating_add(vec_str_bytes(&import.target_path));
        }
        for shadowed in &self.shadowed_names {
            bytes = bytes
                .saturating_add(vec_str_bytes(&shadowed.module_path))
                .saturating_add(allocation_size(shadowed.name.capacity()));
        }
        for module in &self.lexical_modules {
            bytes = bytes.saturating_add(allocation_size(
                module.name.as_ref().map_or(0, String::capacity),
            ));
        }
        bytes
    }
}

impl std::ops::Deref for RustOwnershipIndex<'_, '_> {
    type Target = RustOwnershipFacts;
    fn deref(&self) -> &Self::Target {
        &self.facts
    }
}
impl std::ops::DerefMut for RustOwnershipIndex<'_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.facts.to_mut()
    }
}

impl<'tree, 'source> RustOwnershipIndex<'tree, 'source> {
    /// Consume a completed source-only build; proof memos are never retained.
    pub fn into_facts(self) -> RustOwnershipFacts {
        self.facts.into_owned()
    }

    /// Borrow completed tables with fresh per-target proof state. The caller
    /// holds the same primary and embedded trees that supplied every node id.
    pub fn from_facts(
        scope: &'source crate::lexical_scope::RustPlainScope<'tree>,
        facts: &'source RustOwnershipFacts,
    ) -> Self {
        Self {
            plain_scope: Some(scope),
            source: scope.source(),
            root: scope.root(),
            facts: Cow::Borrowed(facts),
            type_heads: RustTypeHeadMemo::default(),
            prelude_type_heads: RustTypeHeadMemo::default(),
            standard_path_proofs: RefCell::new(HashMap::new()),
            certified_standard_roots: RefCell::new(HashSet::new()),
            #[cfg(test)]
            lexical_module_context_steps: AtomicUsize::new(0),
            #[cfg(test)]
            standard_path_proof_walks: AtomicUsize::new(0),
        }
    }

    /// Select a type head through the paired plain index when the site is in
    /// its tree; fragment sites keep the walk.
    fn type_head_at<F, E>(
        &self,
        site: Node<'tree>,
        name: &str,
        memo: &RustTypeHeadMemo,
        charge: &mut F,
    ) -> Result<RustTypeHead<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.type_head_selection_at(site, name, memo, charge, None)
            .map(|selection| selection.head)
    }

    fn type_head_selection_at<F, E>(
        &self,
        site: Node<'tree>,
        name: &str,
        memo: &RustTypeHeadMemo,
        charge: &mut F,
        glob_absence: Option<RustGlobAbsenceOracle<'_>>,
    ) -> Result<RustTypeHeadSelection<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if let Some(scope) = self.plain_scope
            && scope.contains(site)
        {
            return scope.type_head_selection_with_memo(site, name, memo, charge, glob_absence);
        }
        rust_type_head_selection_at_bounded(
            self.root,
            self.source,
            site,
            name,
            memo,
            charge,
            glob_absence,
        )
    }

    /// Scan declarations, exact local trait evidence, and lexical imports,
    /// then solve nominal payload dependencies to a fixed point.
    pub fn build<F, E>(
        root: Node<'tree>,
        source: &'source str,
        standard_path_work_limit: usize,
        charge: F,
    ) -> Result<Self, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        Self::build_with_scope_input(root, source, None, standard_path_work_limit, charge)
    }

    pub fn build_with_plain_scope<F, E>(
        scope: &'source crate::lexical_scope::RustPlainScope<'tree>,
        standard_path_work_limit: usize,
        charge: F,
    ) -> Result<Self, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        Self::build_with_scope_input(
            scope.root(),
            scope.source(),
            Some(scope),
            standard_path_work_limit,
            charge,
        )
    }

    fn build_with_scope_input<F, E>(
        root: Node<'tree>,
        source: &'source str,
        plain_scope: Option<&'source crate::lexical_scope::RustPlainScope<'tree>>,
        standard_path_work_limit: usize,
        mut charge: F,
    ) -> Result<Self, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let mut declarations = Vec::new();
        let mut pending_impls = Vec::new();
        let mut recovered_trait_impl = false;
        let mut imports = Vec::new();
        let mut shadowed_names = HashSet::new();
        let mut module_context_by_node = HashMap::new();
        let mut lexical_modules = Vec::new();
        let mut stack = vec![ScanFrame {
            node: root,
            module_path: Vec::new(),
            module_context: None,
            under_macro: false,
            under_attribute: false,
            recovered: false,
        }];

        while let Some(frame) = stack.pop() {
            charge(1)?;
            let mut node = frame.node;
            while let Some(payload) = attribute_payload(node) {
                module_context_by_node.insert(node.id(), frame.module_context);
                let attributes = node.child_by_field_name("attributes");
                for child in named_children(node).into_iter().rev() {
                    charge(1)?;
                    if child != payload {
                        // Attributes on a module belong to its enclosing module.
                        // They never enter the declaration/import collection below.
                        // Other siblings are comments or recovered source (#22648).
                        stack.push(ScanFrame {
                            node: child,
                            module_path: frame.module_path.clone(),
                            module_context: frame.module_context,
                            under_macro: frame.under_macro,
                            under_attribute: Some(child) == attributes,
                            recovered: frame.recovered,
                        });
                    }
                }
                node = payload;
            }
            let recovered = frame.recovered || node.is_error();
            // An attribute value is an expression, so it can hold items, but
            // they declare nothing outside it. Inline attributes on members,
            // parameters, variants and patterns, and inner attributes, are not
            // wrapped in an attribute wrapper, so recognize their containers
            // directly. Source that recovery put inside the attribute may be
            // the file's own items and is still scanned.
            let under_attribute = (frame.under_attribute
                || matches!(
                    node.kind(),
                    "attributes" | "attribute_item" | "attribute" | "inner_attribute_item"
                ))
                && !recovered;
            module_context_by_node.insert(frame.node.id(), frame.module_context);
            module_context_by_node.insert(node.id(), frame.module_context);
            let macro_context =
                frame.under_macro || matches!(node.kind(), "macro_invocation" | "macro_definition");

            if node.kind() == "use_declaration" && !macro_context && !under_attribute {
                collect_imports(
                    node,
                    source,
                    &frame.module_path,
                    recovered,
                    &mut imports,
                    &mut shadowed_names,
                    &mut charge,
                )?;
            }

            if !macro_context && !under_attribute {
                if let Some(declaration) = nominal_declaration(
                    node,
                    source,
                    &frame.module_path,
                    recovered,
                    &mut shadowed_names,
                ) {
                    declarations.push(declaration);
                }
                if node.kind() == "impl_item" && recovered {
                    // Without its module, neither the trait nor the target can
                    // be resolved, and either may be an import alias.
                    recovered_trait_impl |= node.child_by_field_name("trait").is_some();
                } else if node.kind() == "impl_item" {
                    pending_impls.push(PendingImpl {
                        module_path: frame.module_path.clone(),
                        node,
                        trait_node: node.child_by_field_name("trait"),
                        target_node: node
                            .child_by_field_name("type")
                            .expect("Rust impl items always have a target type"),
                        negative: has_anonymous_child(node, "!"),
                        generic: node.child_by_field_name("type_parameters").is_some()
                            || has_where_clause(node),
                    });
                }
            }

            let mut child_module_path = frame.module_path.clone();
            let mut child_module_context = frame.module_context;
            if !macro_context
                && node.kind() == "mod_item"
                && let Some(name) = node
                    .child_by_field_name("name")
                    .filter(|name| name.kind() == "identifier")
                    .map(|name| rust_node_text(name, source).to_string())
            {
                child_module_path.push(name.clone());
                child_module_context = Some(lexical_modules.len());
                lexical_modules.push(LexicalModuleContext {
                    parent: frame.module_context,
                    name: Some(name),
                });
            }
            if node.is_error() {
                child_module_context = Some(lexical_modules.len());
                lexical_modules.push(LexicalModuleContext {
                    parent: frame.module_context,
                    name: None,
                });
            }

            let children = named_children(node);
            for child in children.into_iter().rev() {
                stack.push(ScanFrame {
                    node: child,
                    module_path: child_module_path.clone(),
                    module_context: child_module_context,
                    under_macro: macro_context,
                    under_attribute,
                    recovered,
                });
            }
        }

        if recovered_trait_impl {
            // It may give any declaration here Copy or Drop behavior.
            for declaration in &mut declarations {
                charge(1)?;
                declaration.recovered = true;
            }
        }

        let mut by_path: HashMap<Vec<String>, Vec<usize>> = HashMap::new();
        for (index, declaration) in declarations.iter().enumerate() {
            by_path
                .entry(declaration_path(declaration))
                .or_default()
                .push(index);
        }

        let mut index = Self {
            plain_scope,
            source,
            root,
            facts: Cow::Owned(RustOwnershipFacts {
                declarations,
                by_path,
                imports,
                shadowed_names,
                states: HashMap::new(),
                standard_path_work_limit,
                module_context_by_node,
                lexical_modules,
            }),
            type_heads: RustTypeHeadMemo::default(),
            prelude_type_heads: RustTypeHeadMemo::default(),
            standard_path_proofs: RefCell::new(HashMap::new()),
            certified_standard_roots: RefCell::new(HashSet::new()),
            #[cfg(test)]
            lexical_module_context_steps: AtomicUsize::new(0),
            #[cfg(test)]
            standard_path_proof_walks: AtomicUsize::new(0),
        };
        for declaration_index in 0..index.declarations.len() {
            index
                .states
                .insert(declaration_index, NominalState::Pending);
        }

        for implementation in pending_impls {
            charge(1)?;
            index.apply_impl(implementation, &mut charge)?;
        }

        // A monotonic fixed point is enough: Pending becomes Copy, Move, or
        // Incomplete and never changes again.  The final pass below turns a
        // genuinely cyclic dependency into typed incompleteness.
        loop {
            let mut changed = false;
            for declaration_index in 0..index.declarations.len() {
                charge(1)?;
                let next = index.evaluate_declaration(declaration_index);
                let current = index
                    .states
                    .get(&declaration_index)
                    .copied()
                    .expect("all declarations receive an initial state");
                if next != NominalState::Pending && next != current {
                    index.states.insert(declaration_index, next);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        Ok(index)
    }

    /// Classify an exact Rust type node from the tree used to build this
    /// index.
    /// Give admitted operand nodes their opaque anchor's lexical module.
    /// This does not promote macro-written declarations or imports to primary
    /// authority; it only lets ordinary expression queries use exact nodes.
    pub fn register_embedded_syntax<F, E>(
        &mut self,
        forest: &brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxForest,
        mut charge: F,
    ) -> Result<(), E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        forest.for_each_node(|anchor, node| {
            charge(1)?;
            let context = *self
                .module_context_by_node
                .get(&anchor)
                .expect("embedded syntax anchor belongs to the indexed primary or parent fragment");
            self.module_context_by_node.insert(node.id(), context);
            Ok(())
        })
    }

    pub fn classify_type(&self, type_node: Node<'tree>) -> RustOwnershipClass {
        if has_macro_ancestor(type_node) {
            return RustOwnershipClass::Incomplete(RustOwnershipIncomplete::MacroExpansion);
        }
        if has_unsafe_ancestor(type_node) {
            return RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnsupportedType);
        }
        if type_node.kind() == "reference_type" {
            return classify_reference_type_bounded(type_node, &mut |_| {
                Ok::<_, std::convert::Infallible>(())
            })
            .expect("infallible legacy reference classification");
        }
        let state = self.classify_type_state(type_node);
        if type_node.kind() == "primitive_type" {
            return match state {
                EvalState::Copy => RustOwnershipClass::ScalarCopy,
                EvalState::Incomplete(reason) => RustOwnershipClass::Incomplete(reason),
                EvalState::Move => RustOwnershipClass::Move,
                EvalState::Pending => {
                    RustOwnershipClass::Incomplete(RustOwnershipIncomplete::CyclicNominal)
                }
            };
        }
        state.into_public()
    }

    /// Prove that a written primitive type names the builtin at its own site.
    /// Use this index's guarded lexical assumptions; Copy alone does not prove
    /// a primitive identity, because a same-spelled alias or nominal may be Copy.
    pub fn primitive_type_is_unbound_bounded<F, E>(
        &self,
        node: Node<'tree>,
        charge: F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.primitive_type_binding_bounded(node, charge)
            .map(|binding| binding == RustPrimitiveTypeBinding::Unbound)
    }

    /// Return the existing head proof's typed outcome instead of losing its gap.
    pub fn primitive_type_binding_bounded<F, E>(
        &self,
        node: Node<'tree>,
        charge: F,
    ) -> Result<RustPrimitiveTypeBinding, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.primitive_type_binding_with_glob_absence_bounded(node, charge, None)
    }

    /// Ask the same source owner about each glob only when this head needs it.
    pub fn primitive_type_binding_with_glob_absence_bounded<F, E>(
        &self,
        node: Node<'tree>,
        mut charge: F,
        glob_absence: Option<RustGlobAbsenceOracle<'_>>,
    ) -> Result<RustPrimitiveTypeBinding, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        charge(1)?;
        if node.kind() != "primitive_type" {
            return Ok(RustPrimitiveTypeBinding::NotPrimitive);
        }
        let name = rust_node_text(node, self.source);
        charge(name.len())?;
        let selection =
            self.type_head_selection_at(node, name, &self.type_heads, &mut charge, glob_absence)?;
        let binding = match selection.head {
            RustTypeHead::Unbound => RustPrimitiveTypeBinding::Unbound,
            RustTypeHead::Item(_) | RustTypeHead::Import { .. } => RustPrimitiveTypeBinding::Bound,
            RustTypeHead::Unknown => match selection.authority {
                RustTypeAuthority::Unknown(reason) => RustPrimitiveTypeBinding::Unknown(reason),
                _ => unreachable!("an unknown type head carries its authority refusal"),
            },
        };
        charge(0)?;
        Ok(binding)
    }

    /// Prove the ordered, owned tuple layout of this exact source type.
    /// #5911: aliases are evaluated in their declaration's scope, never in
    /// the destructuring caller's scope. Callback failure publishes no layout.
    pub fn tuple_component_types_bounded<F, E>(
        &self,
        type_node: Node<'tree>,
        mut charge: F,
    ) -> Result<Result<Vec<Node<'tree>>, RustOwnershipIncomplete>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let node = match self.normalized_type_bounded(type_node, &mut charge)? {
            Ok(node) => node,
            Err(reason) => return Ok(Err(reason)),
        };
        if node.kind() != "tuple_type" {
            return Ok(Err(RustOwnershipIncomplete::UnsupportedType));
        }
        let mut components = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            charge(1)?;
            if matches!(child.kind(), "line_comment" | "block_comment") {
                continue;
            }
            if !is_type_node(child) {
                return Ok(Err(RustOwnershipIncomplete::UnsupportedType));
            }
            components.push(child);
        }
        charge(0)?;
        Ok(Ok(components))
    }

    fn normalized_type_bounded<F, E>(
        &self,
        mut node: Node<'tree>,
        charge: &mut F,
    ) -> Result<Result<Node<'tree>, RustOwnershipIncomplete>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        charge(0)?;
        let mut ancestor = Some(node);
        loop {
            charge(1)?;
            let Some(current) = ancestor else {
                return Ok(Err(RustOwnershipIncomplete::UnresolvedPath));
            };
            if current.id() == self.root.id() {
                break;
            }
            ancestor = current.parent();
        }
        let mut visited = HashSet::new();
        loop {
            charge(1)?;
            if !visited.insert(node.id()) {
                return Ok(Err(RustOwnershipIncomplete::CyclicNominal));
            }
            if node.has_error()
                || has_macro_ancestor_bounded(node, charge)?
                || has_unsafe_ancestor_bounded(node, charge)?
            {
                return Ok(Err(RustOwnershipIncomplete::UnsupportedType));
            }
            if let Some(inner) = crate::type_syntax::rust_parenthesized_type_inner(node) {
                node = inner;
                continue;
            }
            if matches!(
                node.kind(),
                "primitive_type" | "type_identifier" | "scoped_type_identifier" | "generic_type"
            ) {
                match self.type_expansion_bounded(node, charge)? {
                    Some(TypeEvaluation::Alias(target)) => {
                        node = target;
                        continue;
                    }
                    Some(TypeEvaluation::Leaf(EvalState::Incomplete(reason))) => {
                        return Ok(Err(reason));
                    }
                    _ => {}
                }
            }
            charge(0)?;
            return Ok(Ok(node));
        }
    }

    /// Ownership for tuple components, including transparent nongeneric
    /// aliases and the independently proven conditional Copy of std Option.
    /// New proof work uses the caller's existing work/cancellation callback.
    pub fn classify_type_bounded<F, E>(
        &self,
        type_node: Node<'tree>,
        mut charge: F,
    ) -> Result<RustOwnershipClass, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let type_node = match self.normalized_type_bounded(type_node, &mut charge)? {
            Ok(node) => node,
            Err(reason) => return Ok(RustOwnershipClass::Incomplete(reason)),
        };
        // References retain their alias/reborrow class; a tuple referent is
        // not permission to copy or move the owned tuple behind the borrow.
        if type_node.kind() == "reference_type" {
            // Normalization already checked the alias RHS ancestry with this
            // callback. Classify the reference without re-entering legacy walks.
            return classify_reference_type_bounded(type_node, &mut charge);
        }
        let state =
            self.evaluate_type_state_bounded(type_node, &mut charge, &mut |node, charge| {
                self.type_expansion_bounded(node, charge)
            })?;
        charge(0)?;
        Ok(
            if type_node.kind() == "primitive_type" && state == EvalState::Copy {
                RustOwnershipClass::PRIMITIVE_SCALAR
            } else {
                state.into_public()
            },
        )
    }

    fn type_expansion_bounded<F, E>(
        &self,
        node: Node<'tree>,
        charge: &mut F,
    ) -> Result<Option<TypeEvaluation<'tree>>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if node.kind() == "tuple_type" {
            let mut children = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                charge(1)?;
                if matches!(child.kind(), "line_comment" | "block_comment") {
                    continue;
                }
                if !is_type_node(child) {
                    return Ok(Some(TypeEvaluation::Leaf(EvalState::Incomplete(
                        RustOwnershipIncomplete::UnsupportedType,
                    ))));
                }
                children.push(child);
            }
            return Ok(Some(TypeEvaluation::Aggregate(children)));
        }
        let name = if node.kind() == "generic_type" {
            let Some(name) = node.child_by_field_name("type") else {
                return Ok(Some(TypeEvaluation::Leaf(EvalState::Incomplete(
                    RustOwnershipIncomplete::MissingType,
                ))));
            };
            name
        } else {
            node
        };
        let path = if name.kind() == "primitive_type" {
            charge(1)?;
            vec![name]
        } else {
            let Some(path) = rust_path_segments_bounded(name, &mut *charge)? else {
                return Ok(None);
            };
            path
        };
        charge(path.len())?;
        let names = path
            .iter()
            .map(|node| rust_node_text(*node, self.source))
            .collect::<Vec<_>>();
        let Some(first) = names.first() else {
            return Ok(None);
        };
        let absolute = rust_path_is_leading_absolute_bounded(name, &mut *charge)?;
        let actual_head = self.type_head_at(name, first, &self.type_heads, charge)?;
        let head = if absolute {
            // Keep activation/opaque-scope refusal at the actual site even
            // though an absolute name selects its head at the crate root.
            if matches!(actual_head, RustTypeHead::Unknown) {
                return Ok(Some(TypeEvaluation::Leaf(EvalState::Incomplete(
                    RustOwnershipIncomplete::UnresolvedPath,
                ))));
            }
            self.type_head_at(self.root, first, &self.type_heads, charge)?
        } else {
            actual_head
        };
        if node.kind() != "generic_type"
            && names.len() == 1
            && !absolute
            && let RustTypeHead::Item(item) = &head
        {
            if item.kind() == "type_item" {
                let target = item.child_by_field_name("type");
                let valid = item.child_by_field_name("type_parameters").is_none()
                    && !has_where_clause_bounded(*item, charge)?;
                return Ok(Some(if valid {
                    target
                        .map(TypeEvaluation::Alias)
                        .unwrap_or(TypeEvaluation::Leaf(EvalState::Incomplete(
                            RustOwnershipIncomplete::MissingType,
                        )))
                } else {
                    TypeEvaluation::Leaf(EvalState::Incomplete(
                        RustOwnershipIncomplete::GenericObligation,
                    ))
                }));
            }
            // Preserve the exact selected local nominal, not a pooled
            // same-spelled declaration from another lexical block.
            let mut state = None;
            for (index, declaration) in self.declarations.iter().enumerate() {
                charge(1)?;
                if declaration.identity.source_start == item.start_byte() {
                    state = self.states.get(&index).copied();
                    break;
                }
            }
            return Ok(Some(TypeEvaluation::Leaf(match state {
                Some(NominalState::Copy) => EvalState::Copy,
                Some(NominalState::Move) => EvalState::Move,
                Some(NominalState::Pending) => EvalState::Pending,
                Some(NominalState::Incomplete(reason)) => EvalState::Incomplete(reason),
                None => EvalState::Incomplete(RustOwnershipIncomplete::UnresolvedPath),
            })));
        }
        if node.kind() == "primitive_type" {
            return Ok(Some(TypeEvaluation::Leaf(
                if matches!(head, RustTypeHead::Unbound) && is_copy_primitive(node, self.source) {
                    EvalState::Copy
                } else {
                    EvalState::Incomplete(RustOwnershipIncomplete::UnresolvedPath)
                },
            )));
        }
        if node.kind() == "generic_type" {
            // This is the specific language/library rule Option<T>: Copy
            // when T: Copy. The table supplies identity/arity, not Copy:
            // its inert-drop facts also include non-Copy String/Vec/Box.
            let option = rust_std_type_fact("Option").expect("reviewed Option identity and arity");
            assert_eq!(
                option.type_arguments, 1,
                "conditional Option Copy has one payload"
            );
            let canonical = match head {
                RustTypeHead::Unbound if names == ["Option"] && !absolute => true,
                RustTypeHead::Unbound => {
                    names.len() == option.path.len()
                        && matches!(names[0], "core" | "std")
                        && names[1..] == option.path[1..]
                }
                RustTypeHead::Import { path, declaration } => {
                    let mut target = path;
                    for name in names.iter().skip(1) {
                        charge(1)?;
                        charge(name.len())?;
                        target.push((*name).to_string());
                    }
                    // An import's own root is resolved at the import site by
                    // the shared selector, before it can supply std identity.
                    let root_unbound = if let Some(first) = target.first() {
                        matches!(
                            self.type_head_at(declaration, first, &self.type_heads, charge)?,
                            RustTypeHead::Unbound
                        )
                    } else {
                        false
                    };
                    root_unbound
                        && target.len() == option.path.len()
                        && matches!(target[0].as_str(), "core" | "std")
                        && target.iter().skip(1).map(String::as_str).eq(option
                            .path
                            .iter()
                            .skip(1)
                            .copied())
                }
                _ => false,
            };
            if canonical {
                let arguments = node.child_by_field_name("type_arguments");
                let mut actual = Vec::new();
                if let Some(arguments) = arguments {
                    let mut cursor = arguments.walk();
                    for argument in arguments.named_children(&mut cursor) {
                        charge(1)?;
                        if !matches!(argument.kind(), "line_comment" | "block_comment") {
                            actual.push(argument);
                        }
                    }
                }
                if actual.len() == option.type_arguments
                    && actual.iter().all(|argument| is_type_node(*argument))
                {
                    return Ok(Some(TypeEvaluation::Option(actual[0])));
                }
            }
            return Ok(Some(TypeEvaluation::Leaf(EvalState::Incomplete(
                RustOwnershipIncomplete::GenericObligation,
            ))));
        }
        Ok(Some(TypeEvaluation::Leaf(EvalState::Incomplete(
            RustOwnershipIncomplete::UnresolvedPath,
        ))))
    }

    /// Classify a local nominal declaration for destructor queries.
    ///
    /// Unlike a transfer, destructor behavior does not depend on whether the
    /// type mention is inside unsafe code. A raw-pointer read can duplicate
    /// storage, but cannot change the declaration's Copy or Drop evidence.
    /// Macro expansion remains incomplete, as it does for transfer queries.
    pub fn classify_nominal_type_for_drop(&self, type_node: Node<'tree>) -> RustOwnershipClass {
        if has_macro_ancestor(type_node) {
            return RustOwnershipClass::Incomplete(RustOwnershipIncomplete::MacroExpansion);
        }
        self.classify_nominal_reference(type_node).into_public()
    }

    /// Classify the selected declaration itself, after a caller has resolved
    /// its exact source range. This does not resolve a name in this file: a
    /// declaration in another file may have the same spelling.
    pub fn classify_selected_nominal_declaration(
        &self,
        declaration: Node<'tree>,
    ) -> RustOwnershipClass {
        if !matches!(declaration.kind(), "struct_item" | "enum_item")
            || has_macro_ancestor(declaration)
        {
            return RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnsupportedType);
        }
        let mut matching = self
            .declarations
            .iter()
            .enumerate()
            .filter(|(_, candidate)| candidate.identity.source_start == declaration.start_byte());
        let Some((index, _)) = matching.next() else {
            return RustOwnershipClass::Incomplete(RustOwnershipIncomplete::AmbiguousIdentity);
        };
        if matching.next().is_some() {
            return RustOwnershipClass::Incomplete(RustOwnershipIncomplete::AmbiguousIdentity);
        }
        match self
            .states
            .get(&index)
            .copied()
            .expect("indexed declaration has state")
        {
            NominalState::Move => RustOwnershipClass::Move,
            NominalState::Copy => RustOwnershipClass::AggregateCopy,
            NominalState::Incomplete(reason) => RustOwnershipClass::Incomplete(reason),
            NominalState::Pending => {
                RustOwnershipClass::Incomplete(RustOwnershipIncomplete::CyclicNominal)
            }
        }
    }

    /// The start byte of the one struct, enum or union declaration in this
    /// file that the written type path `type_node` names from its own module,
    /// after imports and module nesting. `None` when the path names no
    /// declaration of this file, several of them, or sits in macro syntax.
    pub fn resolved_local_nominal_start(&self, type_node: Node<'tree>) -> Option<usize> {
        if has_macro_ancestor(type_node) {
            return None;
        }
        let index = self.unique_nominal_candidate_index(type_node).ok()?;
        Some(self.declarations[index].identity.source_start)
    }

    /// Resolve a local nominal type's exact, nongeneric `Drop::drop` body.
    ///
    /// This returns a method only when the impl's trait path resolved to the
    /// builtin `core::ops::Drop`/`std::ops::Drop` identity while building this
    /// index and the target type names one unique local declaration.
    pub fn drop_impl_method_for_type(
        &self,
        type_node: Node<'tree>,
    ) -> Result<Option<Node<'tree>>, RustOwnershipIncomplete> {
        let index = self.unique_nominal_candidate_index(type_node)?;
        let declaration = &self.declarations[index];
        if declaration.generic_drop_obligation {
            return Err(RustOwnershipIncomplete::GenericObligation);
        }
        match declaration.evidence.drop_count {
            0 => Ok(None),
            1 if !declaration.drop_impl_ambiguous => declaration
                .drop_impl_method
                .map(|anchor| Some(anchor.resolve(self.root)))
                .ok_or(RustOwnershipIncomplete::UnsupportedType),
            _ => Err(RustOwnershipIncomplete::AmbiguousIdentity),
        }
    }

    /// Return a local struct's fields in declaration order for Rust drop glue.
    ///
    /// Enum fields are variant-dependent and unions have no implicit field
    /// drop order, so those shapes remain explicitly incomplete to the caller.
    pub fn drop_fields_for_type(
        &self,
        type_node: Node<'tree>,
    ) -> Result<Vec<(Option<Node<'tree>>, Node<'tree>)>, RustOwnershipIncomplete> {
        let index = self.unique_nominal_candidate_index(type_node)?;
        let declaration = &self.declarations[index];
        if declaration.generic_drop_obligation {
            return Err(RustOwnershipIncomplete::GenericObligation);
        }
        declaration
            .struct_drop_fields
            .as_ref()
            .map(|fields| {
                fields
                    .iter()
                    .map(|(name, ty)| {
                        (
                            name.map(|anchor| anchor.resolve(self.root)),
                            ty.resolve(self.root),
                        )
                    })
                    .collect()
            })
            .ok_or(RustOwnershipIncomplete::UnsupportedType)
    }

    /// Whether a type node resolves, through imports and modules, to exactly
    /// one struct or enum declared in this file. A type alias, an external
    /// type or an ambiguous name is not.
    pub fn resolves_unique_nominal_declaration(&self, type_node: Node<'tree>) -> bool {
        self.unique_nominal_candidate_index(type_node).is_ok()
    }

    /// Resolve a structured standard path while charging all proof work to
    /// the caller. A refused charge leaves no reusable proof behind.
    pub fn resolves_any_standard_path_charged<F, E>(
        &self,
        path_node: Node<'tree>,
        expected: &[&[&str]],
        mut charge: F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let proof = self.standard_path_proof_bounded(path_node, &mut charge)?;
        for path in expected {
            charge(1)?;
            if standard_path_proof_matches(&proof, path) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The nominal declaration question with the caller's work ledger.
    pub fn resolves_unique_nominal_declaration_charged<F, E>(
        &self,
        type_node: Node<'tree>,
        mut charge: F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        Ok(self
            .unique_nominal_candidate_index_charged(type_node, &mut charge)?
            .is_some())
    }

    fn unique_nominal_candidate_index_charged<F, E>(
        &self,
        type_node: Node<'tree>,
        charge: &mut F,
    ) -> Result<Option<usize>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let Some(path_nodes) = rust_path_segments_bounded(type_node, &mut *charge)? else {
            return Ok(None);
        };
        charge(path_nodes.len())?;
        let path = path_nodes
            .iter()
            .map(|node| rust_node_text(*node, self.source).to_string())
            .collect::<Vec<_>>();
        // A module-path census alone cannot distinguish imports, block-local
        // items, shadowing, or visibility. Only a unique lexical selection of
        // a module-scope item is proof here. Qualified paths and re-exports
        // require the structured cross-file resolver and remain unproven.
        if path.len() != 1 {
            return Ok(None);
        }
        let selection = self.standard_path_head_at(type_node, &path[0], charge, &mut None)?;
        let RustTypeHead::Item(item) = selection.head else {
            return Ok(None);
        };
        let Some(parent) = item.parent() else {
            return Ok(None);
        };
        let module_scope = parent.kind() == "source_file"
            || (parent.kind() == "declaration_list"
                && parent
                    .parent()
                    .is_some_and(|node| node.kind() == "mod_item"));
        if !module_scope {
            return Ok(None);
        }
        let Some(module_path) = self.lexical_module_path_charged(type_node, charge)? else {
            return Ok(None);
        };
        let Some(candidates) =
            self.resolve_nominal_candidates_charged(&module_path, &path, charge)?
        else {
            return Ok(None);
        };
        if candidates.len() != 1
            || self.declarations[candidates[0]].recovered
            || self.declarations[candidates[0]].identity.source_start != item.start_byte()
        {
            return Ok(None);
        }
        Ok(Some(candidates[0]))
    }

    /// Struct or enum payload types of a uniquely resolved local nominal.
    /// `None` means the declaration, its fields, or its generic obligations
    /// cannot be proven from this index; callback refusal publishes no result.
    pub fn nominal_payload_types_charged<F, E>(
        &self,
        type_node: Node<'tree>,
        mut charge: F,
    ) -> Result<Option<Vec<Node<'tree>>>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let mut ancestor = Some(type_node);
        while let Some(node) = ancestor {
            charge(1)?;
            if matches!(node.kind(), "macro_invocation" | "token_tree") {
                return Ok(None);
            }
            ancestor = node.parent();
        }
        let Some(index) = self.unique_nominal_candidate_index_charged(type_node, &mut charge)?
        else {
            return Ok(None);
        };
        let declaration = &self.declarations[index];
        if declaration.generic_drop_obligation || declaration.malformed_payload {
            return Ok(None);
        }
        let start = declaration.identity.source_start;
        let mut candidate = self
            .root
            .descendant_for_byte_range(start, start.saturating_add(1));
        let mut is_struct_or_enum = false;
        while let Some(node) = candidate {
            charge(1)?;
            if matches!(node.kind(), "struct_item" | "enum_item") {
                is_struct_or_enum = true;
                break;
            }
            if node.kind() == "union_item" {
                break;
            }
            candidate = node.parent();
        }
        if !is_struct_or_enum {
            return Ok(None);
        }
        charge(declaration.payload_types.len())?;
        Ok(Some(
            declaration
                .payload_types
                .iter()
                .map(|range| range.resolve(self.root))
                .collect(),
        ))
    }

    /// Prove that one structured Rust path from the indexed tree names an
    /// exact standard-library item, accounting for lexical imports, aliases,
    /// and shadowing.
    ///
    /// `expected` is the canonical path, such as `core::ptr::read`. The
    /// standard prelude is consulted only for language-defined names and only
    /// when no local or imported binding shadows that name.
    /// This source-only premise does not distinguish a renamed Cargo dependency
    /// from the standard root. #14436 tracks convergence on the selected strict
    /// predicate below and deletion of this transitional lax answer.
    pub fn resolves_standard_path(&self, path_node: Node<'tree>, expected: &[&str]) -> bool {
        let mut proofs = self.standard_path_proofs.borrow_mut();
        let proof = proofs.entry(path_node.id()).or_insert_with(|| {
            let mut remaining = self.standard_path_work_limit;
            let mut charge = |work: usize| {
                remaining = remaining.checked_sub(work).ok_or(())?;
                Ok::<_, ()>(())
            };
            self.standard_path_proof_bounded(path_node, &mut charge)
                .unwrap_or(StandardPathProof::NotProven)
        });
        standard_path_proof_matches(proof, expected)
    }

    /// The same proof with a selected glob-absence callback for every type-head
    /// lookup it makes. With no callback this is the source-only proof, so the
    /// cache keeps exactly the answers an existing caller would see.
    pub fn resolves_standard_path_with_glob_absence(
        &self,
        path_node: Node<'tree>,
        expected: &[&str],
        glob_absence: Option<RustGlobAbsenceOracle<'_>>,
    ) -> bool {
        let Some(glob_absence) = glob_absence else {
            return self.resolves_standard_path(path_node, expected);
        };
        let mut remaining = self.standard_path_work_limit;
        let mut charge = |work: usize| {
            remaining = remaining.checked_sub(work).ok_or(())?;
            Ok::<_, ()>(())
        };
        let mut glob_absence = Some(glob_absence);
        let proof = self
            .standard_path_proof_with_glob_absence_bounded(
                path_node,
                &mut charge,
                &mut glob_absence,
            )
            .unwrap_or(StandardPathProof::NotProven);
        // A selected proof is never cached: the next source-only caller must
        // still see the gap the glob inventory left.
        standard_path_proof_matches(&proof, expected)
    }

    /// Require the existing source path proof and the selected owner's standard
    /// terminal for its root. #14436 owns migration of the remaining consumers
    /// to this predicate and removal of the source-only standard-path answer.
    pub fn resolves_certified_standard_path(
        &self,
        path_node: Node<'tree>,
        expected: &[&str],
    ) -> bool {
        self.certified_standard_roots
            .borrow()
            .iter()
            .any(|root| expected.first().copied() == Some(root.name()))
            && self.resolves_standard_path(path_node, expected)
    }

    /// The same certified proof with a selected glob-absence callback.
    pub fn resolves_certified_standard_path_with_glob_absence(
        &self,
        path_node: Node<'tree>,
        expected: &[&str],
        glob_absence: Option<RustGlobAbsenceOracle<'_>>,
    ) -> bool {
        self.certified_standard_roots
            .borrow()
            .iter()
            .any(|root| expected.first().copied() == Some(root.name()))
            && self.resolves_standard_path_with_glob_absence(path_node, expected, glob_absence)
    }

    /// Lower one guarded alternate with isolated lexical and path proof memos.
    /// Macro and glob/name assumptions are not executable facts until their
    /// query-time identity and selected export-absence proofs are admitted.
    pub fn with_lexical_no_items_guards<T>(
        &self,
        guards: &[Node<'tree>],
        certified_standard_roots: &[RustStandardRoot],
        lower: impl FnOnce() -> T,
    ) -> T {
        struct Restore<'a> {
            paths: &'a RefCell<HashMap<usize, StandardPathProof>>,
            old_paths: Option<HashMap<usize, StandardPathProof>>,
            roots: &'a RefCell<HashSet<RustStandardRoot>>,
            old_roots: Option<HashSet<RustStandardRoot>>,
        }
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                self.paths
                    .replace(self.old_paths.take().expect("saved path proofs"));
                self.roots
                    .replace(self.old_roots.take().expect("saved standard roots"));
            }
        }
        let _restore = Restore {
            paths: &self.standard_path_proofs,
            old_paths: Some(self.standard_path_proofs.take()),
            roots: &self.certified_standard_roots,
            old_roots: Some(
                self.certified_standard_roots
                    .replace(certified_standard_roots.iter().copied().collect()),
            ),
        };
        self.type_heads
            .with_no_items_macros(guards.iter().map(Node::id).collect(), lower)
    }

    /// The part of a standard-path proof that does not depend on the expected
    /// item. Exhausting the work cap means not proven.
    fn standard_path_proof_bounded<F, E>(
        &self,
        path_node: Node<'tree>,
        charge: &mut F,
    ) -> Result<StandardPathProof, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.standard_path_proof_with_glob_absence_bounded(path_node, charge, &mut None)
    }

    /// The same proof, with an optional selected glob-absence callback for the
    /// path head, the absolute root, and the import root. The oracle is
    /// borrowed so all three lookups share it.
    fn standard_path_proof_with_glob_absence_bounded<F, E>(
        &self,
        path_node: Node<'tree>,
        charge: &mut F,
        glob_absence: &mut Option<RustGlobAbsenceOracle<'_>>,
    ) -> Result<StandardPathProof, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        #[cfg(test)]
        self.standard_path_proof_walks
            .fetch_add(1, Ordering::Relaxed);
        let Some(segments) = rust_path_segments_bounded(path_node, &mut *charge)? else {
            return Ok(StandardPathProof::NotProven);
        };
        let mut names = Vec::new();
        for segment in segments {
            let name = rust_node_text(segment, self.source);
            charge(name.len())?;
            names.push(name.to_string());
        }
        let Some(first) = names.first() else {
            return Ok(StandardPathProof::NotProven);
        };
        let absolute = rust_path_is_leading_absolute_bounded(path_node, &mut *charge)?;
        let actual_head = self
            .standard_path_head_at(path_node, first, charge, glob_absence)?
            .head;
        let head = if absolute {
            // As in conditional Copy, a leading root does not erase an
            // opaque or conditionally active use site.
            if matches!(actual_head, RustTypeHead::Unknown) {
                return Ok(StandardPathProof::NotProven);
            }
            self.standard_path_head_at(self.root, first, charge, glob_absence)?
                .head
        } else {
            actual_head
        };
        Ok(match head {
            RustTypeHead::Unbound if is_standard_root(first) => StandardPathProof::Exact(names),
            RustTypeHead::Unbound if !absolute => StandardPathProof::Prelude(names),
            RustTypeHead::Import { path, declaration } if !absolute => {
                // Import roots resolve where the import was written, not at
                // the use site. Local modules named std/core/alloc are not
                // evidence of a standard-library identity. Relative imports
                // stay local even if normalization leaves that spelling.
                let Some(root) = path.first() else {
                    return Ok(StandardPathProof::NotProven);
                };
                if !is_standard_root(root)
                    || !matches!(
                        self.standard_path_head_at(declaration, root, charge, glob_absence)?
                            .head,
                        RustTypeHead::Unbound
                    )
                {
                    return Ok(StandardPathProof::NotProven);
                }
                let Some(module_path) = self.lexical_module_path(declaration) else {
                    return Ok(StandardPathProof::NotProven);
                };
                charge(module_path.len())?;
                let mut target = resolve_standard_import_path(&module_path, &path);
                for name in names.into_iter().skip(1) {
                    charge(name.len())?;
                    target.push(name);
                }
                StandardPathProof::Exact(target)
            }
            _ => StandardPathProof::NotProven,
        })
    }

    /// One path-head selection for a standard-path proof, threading the
    /// selected glob oracle by reference.
    fn standard_path_head_at<F, E>(
        &self,
        site: Node<'tree>,
        name: &str,
        charge: &mut F,
        glob_absence: &mut Option<RustGlobAbsenceOracle<'_>>,
    ) -> Result<RustTypeHeadSelection<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if let Some(scope) = self.plain_scope
            && scope.contains(site)
        {
            return scope.type_head_selection_with_memo_ref(
                site,
                name,
                &self.type_heads,
                charge,
                glob_absence,
            );
        }
        rust_type_head_selection_at_bounded_ref(
            self.root,
            self.source,
            site,
            name,
            &self.type_heads,
            charge,
            glob_absence,
        )
    }

    fn lexical_module_path(&self, node: Node<'tree>) -> Option<Vec<String>> {
        self.lexical_module_path_charged(node, &mut |_| Ok::<_, std::convert::Infallible>(()))
            .expect("infallible module path walk")
    }

    /// The module path that encloses `node`, or `None` when parser recovery
    /// lost it.
    fn lexical_module_path_charged<F, E>(
        &self,
        node: Node<'tree>,
        charge: &mut F,
    ) -> Result<Option<Vec<String>>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let mut context = *self
            .module_context_by_node
            .get(&node.id())
            .expect("RustOwnershipIndex query nodes must come from its indexed syntax tree");
        let mut reversed = Vec::new();
        while let Some(context_id) = context {
            charge(1)?;
            #[cfg(test)]
            self.lexical_module_context_steps
                .fetch_add(1, Ordering::Relaxed);
            let module = self
                .lexical_modules
                .get(context_id)
                .expect("module context id is recorded during the ownership scan");
            let Some(name) = &module.name else {
                return Ok(None);
            };
            reversed.push(name.clone());
            context = module.parent;
        }
        reversed.reverse();
        charge(reversed.len())?;
        Ok(Some(reversed))
    }

    /// Classify a literal transfer only when its AST category agrees with an
    /// exact builtin destination type. The destination supplies Rust's
    /// otherwise-inferred literal type without treating arbitrary spelling as
    /// trait evidence.
    pub fn classify_literal_for_type(
        &self,
        literal: Node<'tree>,
        type_node: Node<'tree>,
    ) -> RustOwnershipClass {
        let compatible = match literal.kind() {
            "integer_literal" => is_integer_primitive(type_node, self.source),
            "float_literal" => is_float_primitive(type_node, self.source),
            "char_literal" => is_named_primitive(type_node, self.source, "char"),
            "boolean_literal" | "true" | "false" => {
                is_named_primitive(type_node, self.source, "bool")
            }
            "unit_expression" => type_node.kind() == "unit_type",
            _ => false,
        };
        if compatible {
            self.classify_type(type_node)
        } else {
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnsupportedType)
        }
    }

    /// Prove that two type nodes have the same exact structured type.  Paths
    /// are compared by their AST segments and local nominal resolution is
    /// required for each nominal segment; rendered spelling alone is never a
    /// proof of identity.
    pub fn exact_type_equivalence(
        &self,
        left: Node<'tree>,
        right: Node<'tree>,
    ) -> Result<bool, RustOwnershipIncomplete> {
        let mut pending = vec![(left, right)];
        while let Some((left, right)) = pending.pop() {
            if has_macro_ancestor(left) || has_macro_ancestor(right) {
                return Err(RustOwnershipIncomplete::MacroExpansion);
            }
            if has_unsafe_ancestor(left) || has_unsafe_ancestor(right) {
                return Err(RustOwnershipIncomplete::UnsupportedType);
            }
            if left.kind() != right.kind() {
                return Ok(false);
            }
            match left.kind() {
                "primitive_type" => {
                    if rust_node_text(left, self.source) != rust_node_text(right, self.source) {
                        return Ok(false);
                    }
                }
                "unit_type" => {}
                "integer_literal" | "float_literal" | "boolean_literal" | "char_literal" => {
                    if rust_node_text(left, self.source) != rust_node_text(right, self.source) {
                        return Ok(false);
                    }
                }
                "reference_type" => {
                    if reference_is_mutable(left) != reference_is_mutable(right) {
                        return Ok(false);
                    }
                    let left_referent =
                        reference_referent(left).ok_or(RustOwnershipIncomplete::MissingType)?;
                    let right_referent =
                        reference_referent(right).ok_or(RustOwnershipIncomplete::MissingType)?;
                    pending.push((left_referent, right_referent));
                }
                "array_type" => {
                    let left_element = rust_sequence_element_type(left)
                        .ok_or(RustOwnershipIncomplete::MissingType)?;
                    let right_element = rust_sequence_element_type(right)
                        .ok_or(RustOwnershipIncomplete::MissingType)?;
                    match (
                        left.child_by_field_name("length"),
                        right.child_by_field_name("length"),
                    ) {
                        (None, None) => {}
                        (Some(left_length), Some(right_length)) => {
                            pending.push((left_length, right_length));
                        }
                        _ => return Ok(false),
                    }
                    pending.push((left_element, right_element));
                }
                "tuple_type" => {
                    let left_children = named_children(left)
                        .into_iter()
                        .filter(|child| is_type_node(*child))
                        .collect::<Vec<_>>();
                    let right_children = named_children(right)
                        .into_iter()
                        .filter(|child| is_type_node(*child))
                        .collect::<Vec<_>>();
                    if left_children.len() != right_children.len() {
                        return Ok(false);
                    }
                    pending.extend(left_children.into_iter().zip(right_children));
                }
                "slice_type" => {
                    let left_element = rust_sequence_element_type(left)
                        .ok_or(RustOwnershipIncomplete::MissingType)?;
                    let right_element = rust_sequence_element_type(right)
                        .ok_or(RustOwnershipIncomplete::MissingType)?;
                    pending.push((left_element, right_element));
                }
                "type_identifier"
                | "identifier"
                | "scoped_type_identifier"
                | "scoped_identifier" => {
                    if !valid_path_shape(left)
                        || !valid_path_shape(right)
                        || contains_generic(left)
                        || contains_generic(right)
                    {
                        return Err(RustOwnershipIncomplete::GenericObligation);
                    }
                    let left_identity = self.nominal_identity_index(left)?;
                    let right_identity = self.nominal_identity_index(right)?;
                    if left_identity != right_identity {
                        return Ok(false);
                    }
                }
                "pointer_type" => return Err(RustOwnershipIncomplete::RawPointer),
                "generic_type" => {
                    return Err(RustOwnershipIncomplete::GenericObligation);
                }
                _ => return Err(RustOwnershipIncomplete::UnsupportedType),
            }
        }
        Ok(true)
    }

    /// Prove a non-call reference alias/coercion between source and target
    /// types.  The result is intentionally separate from ownership class:
    /// mutable-to-shared reborrow and array-reference unsizing both preserve
    /// alias identity but have distinct structural evidence.
    pub fn classify_reference_coercion(
        &self,
        source_type: Node<'tree>,
        target_type: Node<'tree>,
    ) -> RustReferenceCoercion {
        let Some(source_referent) = reference_referent(source_type) else {
            return RustReferenceCoercion::Incomplete(RustOwnershipIncomplete::UnsupportedType);
        };
        let Some(target_referent) = reference_referent(target_type) else {
            return RustReferenceCoercion::Incomplete(RustOwnershipIncomplete::UnsupportedType);
        };
        self.classify_reference_parts(
            reference_is_mutable(source_type),
            source_referent,
            reference_is_mutable(target_type),
            target_referent,
        )
    }

    /// Prove the same reference coercions for declared and expression borrows.
    pub fn classify_reference_parts(
        &self,
        source_mutable: bool,
        source_referent: Node<'tree>,
        target_mutable: bool,
        target_referent: Node<'tree>,
    ) -> RustReferenceCoercion {
        if target_mutable && !source_mutable {
            return RustReferenceCoercion::Incomplete(RustOwnershipIncomplete::UnsupportedType);
        }

        if !target_mutable && source_mutable {
            match self.exact_type_equivalence(source_referent, target_referent) {
                Ok(true) => return RustReferenceCoercion::MutableToSharedReborrow,
                Ok(false) => {}
                Err(reason) => return RustReferenceCoercion::Incomplete(reason),
            }
        }
        if source_mutable == target_mutable {
            match self.exact_type_equivalence(source_referent, target_referent) {
                Ok(true) => {
                    return if target_mutable {
                        RustReferenceCoercion::MutableAlias
                    } else {
                        RustReferenceCoercion::SharedAlias
                    };
                }
                Ok(false) => {}
                Err(reason) => return RustReferenceCoercion::Incomplete(reason),
            }
        }

        if source_referent.kind() == "array_type"
            && source_referent.child_by_field_name("length").is_some()
            && (target_referent.kind() == "slice_type"
                || (target_referent.kind() == "array_type"
                    && target_referent.child_by_field_name("length").is_none()))
        {
            let Some(source_element) = rust_sequence_element_type(source_referent) else {
                return RustReferenceCoercion::Incomplete(RustOwnershipIncomplete::MissingType);
            };
            let Some(target_element) = rust_sequence_element_type(target_referent) else {
                return RustReferenceCoercion::Incomplete(RustOwnershipIncomplete::MissingType);
            };
            match self.exact_type_equivalence(source_element, target_element) {
                Ok(true) => return RustReferenceCoercion::ArrayReferenceToSlice,
                Ok(false) => {}
                Err(reason) => return RustReferenceCoercion::Incomplete(reason),
            }
        }
        RustReferenceCoercion::Incomplete(RustOwnershipIncomplete::UnsupportedType)
    }

    fn classify_type_state(&self, type_node: Node<'tree>) -> EvalState {
        // Existing unbounded callers keep their original syntax-only envelope.
        // Alias/Option traversal is admitted only through the charged API.
        self.evaluate_type_state_bounded(
            type_node,
            &mut |_| Ok::<_, std::convert::Infallible>(()),
            &mut |_, _| Ok(None),
        )
        .expect("infallible legacy ownership evaluation")
    }

    fn evaluate_type_state_bounded<F, E, P>(
        &self,
        type_node: Node<'tree>,
        charge: &mut F,
        expand: &mut P,
    ) -> Result<EvalState, E>
    where
        F: FnMut(usize) -> Result<(), E>,
        P: FnMut(Node<'tree>, &mut F) -> Result<Option<TypeEvaluation<'tree>>, E>,
    {
        let mut values = HashMap::new();
        let mut plans = HashMap::new();
        let mut active = HashSet::new();
        let mut stack = vec![(type_node, false)];
        while let Some((node, finish)) = stack.pop() {
            charge(1)?;
            let key = node.id();
            if values.contains_key(&key) {
                continue;
            }
            if finish {
                let plan = plans.remove(&key).expect("scheduled ownership plan");
                let result = match plan {
                    TypeEvaluation::Alias(child) => values[&child.id()],
                    TypeEvaluation::Option(child) => match values[&child.id()] {
                        EvalState::Copy => EvalState::Copy,
                        EvalState::Pending => EvalState::Pending,
                        EvalState::Incomplete(reason) => EvalState::Incomplete(reason),
                        EvalState::Move => {
                            EvalState::Incomplete(RustOwnershipIncomplete::GenericObligation)
                        }
                    },
                    TypeEvaluation::Aggregate(children) => {
                        if node.kind() == "array_type" {
                            array_element_result(values[&children[0].id()])
                        } else {
                            aggregate_result(children.iter().map(|child| values[&child.id()]))
                        }
                    }
                    TypeEvaluation::Leaf(_) => unreachable!("leaves finish immediately"),
                };
                active.remove(&key);
                values.insert(key, result);
                continue;
            }
            if !active.insert(key) {
                values.insert(
                    key,
                    EvalState::Incomplete(RustOwnershipIncomplete::CyclicNominal),
                );
                continue;
            }
            let plan = if has_macro_ancestor_bounded(node, charge)? {
                TypeEvaluation::Leaf(EvalState::Incomplete(
                    RustOwnershipIncomplete::MacroExpansion,
                ))
            } else if has_unsafe_ancestor_bounded(node, charge)? {
                TypeEvaluation::Leaf(EvalState::Incomplete(
                    RustOwnershipIncomplete::UnsupportedType,
                ))
            } else {
                match node.kind() {
                    "array_type" => match rust_sequence_element_type(node) {
                        Some(element) => TypeEvaluation::Aggregate(vec![element]),
                        None => TypeEvaluation::Leaf(EvalState::Incomplete(
                            RustOwnershipIncomplete::MissingType,
                        )),
                    },
                    "tuple_type" => expand(node, charge)?.unwrap_or_else(|| {
                        TypeEvaluation::Aggregate(
                            named_children(node)
                                .into_iter()
                                .filter(|child| is_type_node(*child))
                                .collect(),
                        )
                    }),
                    "primitive_type" => expand(node, charge)?.unwrap_or_else(|| {
                        TypeEvaluation::Leaf(if is_copy_primitive(node, self.source) {
                            EvalState::Copy
                        } else {
                            EvalState::Incomplete(RustOwnershipIncomplete::UnsupportedType)
                        })
                    }),
                    "unit_type" => TypeEvaluation::Leaf(EvalState::Copy),
                    "reference_type" => TypeEvaluation::Leaf(match reference_referent(node) {
                        None => EvalState::Incomplete(RustOwnershipIncomplete::MissingType),
                        Some(referent) if referent.kind() == "pointer_type" => {
                            EvalState::Incomplete(RustOwnershipIncomplete::RawPointer)
                        }
                        Some(_) if reference_is_mutable_bounded(node, charge)? => EvalState::Move,
                        Some(_) => EvalState::Copy,
                    }),
                    "pointer_type" => TypeEvaluation::Leaf(EvalState::Incomplete(
                        RustOwnershipIncomplete::RawPointer,
                    )),
                    "type_identifier"
                    | "identifier"
                    | "scoped_type_identifier"
                    | "scoped_identifier" => expand(node, charge)?.unwrap_or_else(|| {
                        TypeEvaluation::Leaf(self.classify_nominal_reference(node))
                    }),
                    "generic_type" => expand(node, charge)?.unwrap_or(TypeEvaluation::Leaf(
                        EvalState::Incomplete(RustOwnershipIncomplete::GenericObligation),
                    )),
                    _ => TypeEvaluation::Leaf(EvalState::Incomplete(
                        RustOwnershipIncomplete::UnsupportedType,
                    )),
                }
            };
            match plan {
                TypeEvaluation::Leaf(state) => {
                    active.remove(&key);
                    values.insert(key, state);
                }
                plan => {
                    let child_count = match &plan {
                        TypeEvaluation::Alias(_) | TypeEvaluation::Option(_) => 1,
                        TypeEvaluation::Aggregate(children) => children.len(),
                        TypeEvaluation::Leaf(_) => unreachable!(),
                    };
                    charge(child_count)?;
                    let children = match &plan {
                        TypeEvaluation::Alias(child) | TypeEvaluation::Option(child) => {
                            vec![*child]
                        }
                        TypeEvaluation::Aggregate(children) => children.clone(),
                        TypeEvaluation::Leaf(_) => unreachable!(),
                    };
                    plans.insert(key, plan);
                    charge(1)?;
                    stack.push((node, true));
                    for child in children.into_iter().rev() {
                        charge(1)?;
                        stack.push((child, false));
                    }
                }
            }
        }
        charge(0)?;
        Ok(values[&type_node.id()])
    }

    fn classify_nominal_reference(&self, type_node: Node<'tree>) -> EvalState {
        if !valid_path_shape(type_node) {
            return EvalState::Incomplete(RustOwnershipIncomplete::UnsupportedType);
        }
        let index = match self.unique_nominal_candidate_index(type_node) {
            Ok(index) => index,
            Err(reason) => return EvalState::Incomplete(reason),
        };
        match self
            .states
            .get(&index)
            .copied()
            .expect("nominal candidate is indexed")
        {
            NominalState::Pending => EvalState::Pending,
            NominalState::Copy => EvalState::Copy,
            NominalState::Move => EvalState::Move,
            NominalState::Incomplete(reason) => EvalState::Incomplete(reason),
        }
    }

    fn nominal_identity_index(
        &self,
        type_node: Node<'tree>,
    ) -> Result<usize, RustOwnershipIncomplete> {
        if !valid_path_shape(type_node) || contains_generic(type_node) {
            return Err(RustOwnershipIncomplete::GenericObligation);
        }
        let index = self.unique_nominal_candidate_index(type_node)?;
        match self
            .states
            .get(&index)
            .copied()
            .expect("nominal candidate is indexed")
        {
            NominalState::Pending => Err(RustOwnershipIncomplete::CyclicNominal),
            NominalState::Incomplete(reason) => Err(reason),
            NominalState::Copy | NominalState::Move => Ok(index),
        }
    }

    fn unique_nominal_candidate_index(
        &self,
        type_node: Node<'tree>,
    ) -> Result<usize, RustOwnershipIncomplete> {
        let path_nodes =
            rust_path_segments(type_node).ok_or(RustOwnershipIncomplete::UnresolvedPath)?;
        let path = path_nodes
            .iter()
            .map(|segment| rust_node_text(*segment, self.source).to_string())
            .collect::<Vec<_>>();
        let module_path = self
            .lexical_module_path(type_node)
            .ok_or(RustOwnershipIncomplete::AmbiguousIdentity)?;
        let candidates = self
            .resolve_nominal_candidates(&module_path, &path)
            .ok_or(RustOwnershipIncomplete::UnresolvedPath)?;
        if candidates.len() != 1 {
            return Err(RustOwnershipIncomplete::AmbiguousIdentity);
        }
        if self.declarations[candidates[0]].recovered {
            return Err(RustOwnershipIncomplete::AmbiguousIdentity);
        }
        Ok(candidates[0])
    }

    fn resolve_nominal_candidates(
        &self,
        module_path: &[String],
        path: &[String],
    ) -> Option<Vec<usize>> {
        self.resolve_nominal_candidates_charged(module_path, path, &mut |_| {
            Ok::<_, std::convert::Infallible>(())
        })
        .expect("infallible nominal lookup")
    }

    fn resolve_nominal_candidates_charged<F, E>(
        &self,
        module_path: &[String],
        path: &[String],
        charge: &mut F,
    ) -> Result<Option<Vec<usize>>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        charge(1)?;
        if path.is_empty() {
            return Ok(None);
        }
        if path[0] == "crate" {
            let found = self.by_path.get(&path[1..]);
            charge(found.map_or(0, Vec::len))?;
            return Ok(found.cloned());
        }
        let mut aliases = Vec::new();
        for import in &self.imports {
            charge(1)?;
            if !import.wildcard && import.local_name == path[0] {
                charge(import.module_path.len())?;
                if is_lexically_visible(module_path, &import.module_path) {
                    aliases.push(import);
                }
            }
        }
        if aliases.len() > 1 || aliases.iter().any(|alias| alias.recovered) {
            return Ok(Some(Vec::new()));
        }
        if let Some(alias) = aliases.first() {
            charge(
                alias
                    .module_path
                    .len()
                    .saturating_add(alias.target_path.len())
                    .saturating_add(path.len()),
            )?;
            let Some(mut target) = resolve_relative_path(&alias.module_path, &alias.target_path)
            else {
                return Ok(None);
            };
            target.extend(path.iter().skip(1).cloned());
            let found = self.by_path.get(&target);
            charge(found.map_or(0, Vec::len))?;
            return Ok(found.cloned());
        }
        let mut ancestor_count = module_path.len();
        loop {
            charge(ancestor_count.saturating_add(path.len()).saturating_add(1))?;
            let mut candidate = module_path[..ancestor_count].to_vec();
            candidate.extend(path.iter().cloned());
            if let Some(found) = self.by_path.get(&candidate) {
                charge(found.len())?;
                return Ok(Some(found.clone()));
            }
            if ancestor_count == 0 {
                break;
            }
            ancestor_count -= 1;
        }
        Ok(None)
    }

    fn evaluate_declaration(&self, declaration_index: usize) -> NominalState {
        let declaration = &self.declarations[declaration_index];
        if declaration.recovered {
            return NominalState::Incomplete(RustOwnershipIncomplete::AmbiguousIdentity);
        }
        if declaration.generic {
            return NominalState::Incomplete(RustOwnershipIncomplete::GenericObligation);
        }
        if declaration.malformed_payload {
            return NominalState::Incomplete(RustOwnershipIncomplete::MissingType);
        }
        if declaration.evidence.unproven_prelude.is_some() {
            return NominalState::Incomplete(RustOwnershipIncomplete::UnprovenPreludeAuthority);
        }
        let builtin_root_shadowed = self
            .name_is_shadowed(&declaration.identity.module_path, "core")
            || self.name_is_shadowed(&declaration.identity.module_path, "std");
        if declaration
            .evidence
            .has_invalid_copy_claim(builtin_root_shadowed)
        {
            return NominalState::Incomplete(RustOwnershipIncomplete::WrongTraitIdentity);
        }
        if declaration.evidence.drop_count != 0 || declaration.evidence.negative_copy {
            return NominalState::Move;
        }

        let mut saw_pending = false;
        let mut saw_move = false;
        for payload in &declaration.payload_types {
            match self.classify_type_state(payload.resolve(self.root)) {
                EvalState::Copy => {}
                EvalState::Move => saw_move = true,
                EvalState::Pending => saw_pending = true,
                EvalState::Incomplete(reason) => return NominalState::Incomplete(reason),
            }
        }
        if saw_move {
            return NominalState::Move;
        }
        if saw_pending {
            return NominalState::Pending;
        }
        if declaration.evidence.has_copy_proof(builtin_root_shadowed) {
            NominalState::Copy
        } else {
            // A Copy implementation may be in another same-crate module or
            // file.  Without an exact non-Copy payload or local negative/Drop
            // evidence, this producer cannot call the type a move.
            NominalState::Incomplete(RustOwnershipIncomplete::UnsupportedType)
        }
    }

    fn apply_impl<F, E>(
        &mut self,
        implementation: PendingImpl<'tree>,
        charge: &mut F,
    ) -> Result<(), E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if implementation.generic || has_macro_ancestor(implementation.node) {
            return Ok(());
        }
        if !valid_path_shape(implementation.target_node)
            || contains_generic(implementation.target_node)
        {
            return Ok(());
        }
        let Some(target_path_nodes) = rust_path_segments(implementation.target_node) else {
            return Ok(());
        };
        let target_path = target_path_nodes
            .iter()
            .map(|segment| rust_node_text(*segment, self.source).to_string())
            .collect::<Vec<_>>();
        let Some(candidates) =
            self.resolve_nominal_candidates(&implementation.module_path, &target_path)
        else {
            return Ok(());
        };
        if candidates.len() != 1 {
            for candidate in candidates {
                self.declarations[candidate].evidence.wrong_builtin_count += 1;
            }
            return Ok(());
        }
        let declaration_index = candidates[0];
        let Some(trait_node) = implementation.trait_node else {
            return Ok(());
        };
        let trait_kind =
            match self.builtin_trait_kind(trait_node, &implementation.module_path, charge)? {
                Ok(Some(kind)) => kind,
                Ok(None) => {
                    if path_terminal_is_builtin(trait_node, self.source) {
                        self.declarations[declaration_index]
                            .evidence
                            .wrong_builtin_count += 1;
                    }
                    return Ok(());
                }
                Err(reason) => {
                    self.declarations[declaration_index]
                        .evidence
                        .unproven_prelude = Some(reason);
                    return Ok(());
                }
            };
        if implementation.negative {
            if trait_kind == BuiltinTrait::Copy {
                self.declarations[declaration_index].evidence.negative_copy = true;
            }
            return Ok(());
        }
        let drop_method = if trait_kind == BuiltinTrait::Drop {
            let methods = implementation
                .node
                .child_by_field_name("body")
                .map(named_children)
                .unwrap_or_default()
                .into_iter()
                .filter(|member| {
                    member.kind() == "function_item"
                        && member
                            .child_by_field_name("name")
                            .is_some_and(|name| rust_node_text(name, self.source) == "drop")
                })
                .collect::<Vec<_>>();
            (methods.len() == 1).then(|| methods[0])
        } else {
            None
        };
        let declaration = &mut self.declarations[declaration_index];
        match trait_kind {
            BuiltinTrait::Copy => declaration.evidence.copy_count += 1,
            BuiltinTrait::Clone => declaration.evidence.clone_count += 1,
            BuiltinTrait::Drop => {
                declaration.evidence.drop_count += 1;
                match (declaration.drop_impl_method, drop_method) {
                    (None, Some(method)) if !declaration.drop_impl_ambiguous => {
                        declaration.drop_impl_method = Some(RustSyntaxRange::of(method));
                    }
                    _ => declaration.drop_impl_ambiguous = true,
                }
            }
        }
        Ok(())
    }

    fn builtin_trait_kind<F, E>(
        &self,
        node: Node<'tree>,
        module_path: &[String],
        charge: &mut F,
    ) -> Result<Result<Option<BuiltinTrait>, RustTypeAuthorityUnknown>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let Some(kind) = builtin_trait_path_kind(node, self.source) else {
            return Ok(Ok(None));
        };
        let segments = rust_path_segments_bounded(node, &mut *charge)?
            .expect("builtin trait path already has structured segments");
        if segments.len() != 1 {
            return Ok(Ok(qualified_builtin_trait_kind(
                node,
                self.source,
                module_path,
                &self.shadowed_names,
            )));
        }
        let name = rust_node_text(segments[0], self.source);
        let selection = if let Some(scope) = self.plain_scope
            && scope.contains(node)
            && self.prelude_type_heads.no_items_macros.borrow().is_empty()
        {
            scope.prelude_type_head(node, name, charge)?
        } else {
            rust_type_prelude_authority_at_bounded(
                self.root,
                self.source,
                node,
                name,
                &self.prelude_type_heads,
                charge,
            )?
        };
        match selection.authority {
            RustTypeAuthority::ProvenPrelude => Ok(Ok(Some(kind))),
            RustTypeAuthority::Unknown(reason) => Ok(Err(reason)),
            RustTypeAuthority::Bound => {
                // An explicit import is not implicit-prelude evidence. Its
                // written root needs the selected crate edition: a 2015 use
                // resolves from the crate root, including inside a child
                // module. This file-only producer has no edition authority.
                Ok(Err(match selection.head {
                    RustTypeHead::Import { .. } => RustTypeAuthorityUnknown::ExplicitImport,
                    _ => RustTypeAuthorityUnknown::LocalBinding,
                }))
            }
        }
    }

    fn name_is_shadowed(&self, module_path: &[String], name: &str) -> bool {
        name_is_shadowed(&self.shadowed_names, module_path, name)
    }
}

impl EvalState {
    fn into_public(self) -> RustOwnershipClass {
        match self {
            Self::Copy => RustOwnershipClass::AggregateCopy,
            Self::Move => RustOwnershipClass::Move,
            Self::Pending => RustOwnershipClass::Incomplete(RustOwnershipIncomplete::CyclicNominal),
            Self::Incomplete(reason) => RustOwnershipClass::Incomplete(reason),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BuiltinTrait {
    Copy,
    Clone,
    Drop,
}

#[derive(Clone, Debug)]
struct LexicalModuleContext {
    parent: Option<usize>,
    /// `None` is the unknown module of an `ERROR` node's contents: recovery
    /// can have swallowed the `mod` items that enclosed them.
    name: Option<String>,
}

#[derive(Clone, Debug)]
struct ScanFrame<'tree> {
    node: Node<'tree>,
    module_path: Vec<String>,
    module_context: Option<usize>,
    under_macro: bool,
    under_attribute: bool,
    /// An `ERROR` node encloses this one.
    recovered: bool,
}

fn nominal_declaration<'tree>(
    node: Node<'tree>,
    source: &str,
    module_path: &[String],
    recovered: bool,
    shadowed: &mut HashSet<ShadowedBinding>,
) -> Option<NominalDeclaration> {
    let node = unwrap_attributes(node);
    let expected_kind = match node.kind() {
        "struct_item" => "struct",
        "enum_item" => "enum",
        "union_item" => "union",
        "trait_item" | "mod_item" => {
            if let Some(name) = node
                .child_by_field_name("name")
                .map(|name| rust_node_text(name, source))
            {
                shadowed.insert(ShadowedBinding {
                    module_path: module_path.to_vec(),
                    name: name.to_string(),
                });
            }
            return None;
        }
        _ => return None,
    };
    let name = node
        .child_by_field_name("name")
        .map(|name| rust_node_text(name, source).to_string())?;
    shadowed.insert(ShadowedBinding {
        module_path: module_path.to_vec(),
        name: name.clone(),
    });
    let identity = RustNominalIdentity {
        module_path: module_path.to_vec(),
        name,
        source_start: node.start_byte(),
    };
    let (payload_types, malformed_payload) = payload_types(node, expected_kind);
    let struct_drop_fields = (expected_kind == "struct")
        .then(|| struct_drop_fields(node))
        .flatten();
    let evidence = derive_evidence(node, source);
    Some(NominalDeclaration {
        identity,
        payload_types: payload_types.into_iter().map(RustSyntaxRange::of).collect(),
        struct_drop_fields: struct_drop_fields.map(|fields| {
            fields
                .into_iter()
                .map(|(name, ty)| (name.map(RustSyntaxRange::of), RustSyntaxRange::of(ty)))
                .collect()
        }),
        generic: node.child_by_field_name("type_parameters").is_some() || has_where_clause(node),
        generic_drop_obligation: has_where_clause(node)
            || crate::syntax::rust_item_has_type_or_const_parameters(node),
        malformed_payload,
        evidence,
        drop_impl_method: None,
        drop_impl_ambiguous: false,
        recovered,
    })
}

fn struct_drop_fields<'tree>(node: Node<'tree>) -> Option<Vec<(Option<Node<'tree>>, Node<'tree>)>> {
    let Some(body) = node.child_by_field_name("body") else {
        return Some(Vec::new());
    };
    match body.kind() {
        "field_declaration_list" => {
            let mut fields = Vec::new();
            for field in named_children(body) {
                if is_field_list_metadata(field) {
                    continue;
                }
                if field.kind() != "field_declaration" {
                    return None;
                }
                // `c:` has a zero-width type node, which has no syntax range to
                // resolve again and names no type.
                fields.push((
                    field.child_by_field_name("name"),
                    field
                        .child_by_field_name("type")
                        .filter(|ty| !ty.is_missing())?,
                ));
            }
            Some(fields)
        }
        // Every remaining named child of an ordered field list is one field's
        // type, so a type the parser could not classify still keeps its
        // position instead of silently disappearing from drop order.
        "ordered_field_declaration_list" => named_children(body)
            .into_iter()
            .filter(|child| !is_field_list_metadata(*child))
            .map(|ty| (!ty.is_missing()).then_some((None, ty)))
            .collect(),
        _ => None,
    }
}

/// Named children of a field list that are not field types: comments, field
/// attributes, and visibility modifiers. Any other named child is a field
/// (or its type), and a collector that cannot account for one must refuse the
/// whole payload instead of returning a shorter field list.
fn is_field_list_metadata(node: Node<'_>) -> bool {
    node.is_extra() || matches!(node.kind(), "attributes" | "visibility_modifier")
}

fn payload_types<'tree>(node: Node<'tree>, expected_kind: &str) -> (Vec<Node<'tree>>, bool) {
    let Some(body) = node.child_by_field_name("body") else {
        return (Vec::new(), false);
    };
    let mut result = Vec::new();
    let mut malformed = false;
    if expected_kind == "enum" {
        for variant in named_children(body) {
            if variant.kind() != "enum_variant" {
                continue;
            }
            if let Some(variant_body) = variant.child_by_field_name("body") {
                collect_body_types(variant_body, &mut result, &mut malformed);
            }
        }
    } else {
        collect_body_types(body, &mut result, &mut malformed);
    }
    (result, malformed)
}

fn collect_body_types<'tree>(
    body: Node<'tree>,
    result: &mut Vec<Node<'tree>>,
    malformed: &mut bool,
) {
    match body.kind() {
        "field_declaration_list" => {
            for field in named_children(body) {
                if is_field_list_metadata(field) {
                    continue;
                }
                if field.kind() != "field_declaration" {
                    *malformed = true;
                    continue;
                }
                match field.child_by_field_name("type") {
                    Some(type_node) if is_type_node(type_node) && !type_node.is_missing() => {
                        result.push(type_node)
                    }
                    _ => *malformed = true,
                }
            }
        }
        "ordered_field_declaration_list" => {
            for child in named_children(body) {
                if is_field_list_metadata(child) {
                    continue;
                }
                if is_type_node(child) && !child.is_missing() {
                    result.push(child);
                } else {
                    *malformed = true;
                }
            }
        }
        _ => *malformed = true,
    }
}

fn derive_evidence(node: Node<'_>, source: &str) -> TraitEvidence {
    let mut evidence = TraitEvidence::default();
    let Some(attributes) = crate::resolution::rust_item_effective_attributes(node, source) else {
        return evidence;
    };
    for attribute in attributes {
        let Some(path) = attribute.path.first().copied() else {
            continue;
        };
        if attribute.path.len() == 1
            && path.kind() == "identifier"
            && rust_node_text(path, source) == "derive"
        {
            // A conditional derive is not evidence that the type implements
            // Copy or Clone in every configuration.
            if attribute.from_cfg_attr {
                continue;
            }
            let Some(arguments) = attribute.arguments else {
                evidence.malformed_derive = true;
                continue;
            };
            let Ok(traits) = derive_builtin_traits(arguments, source) else {
                evidence.malformed_derive = true;
                continue;
            };
            for (trait_kind, qualified) in traits {
                match trait_kind {
                    BuiltinTrait::Copy => {
                        evidence.derive_copy = true;
                        evidence.derive_copy_qualified |= qualified;
                    }
                    BuiltinTrait::Clone => {
                        evidence.derive_clone = true;
                        evidence.derive_clone_qualified |= qualified;
                    }
                    BuiltinTrait::Drop => evidence.malformed_derive = true,
                }
            }
        }
    }
    evidence
}

/// Read derive paths from the token tree's sibling structure. Tree-sitter
/// retains each identifier and `::` token even though it does not wrap the
/// path in a scoped-identifier node; no source-text parser is needed.
fn derive_builtin_traits(
    arguments: Node<'_>,
    source: &str,
) -> Result<Vec<(BuiltinTrait, bool)>, ()> {
    if arguments.kind() != "token_tree" || arguments.child_count() < 2 {
        return Err(());
    }
    let mut cursor = arguments.walk();
    let children = arguments.children(&mut cursor).collect::<Vec<_>>();
    let mut index = 1;
    let end = children.len() - 1;
    let mut traits = Vec::new();
    while index < end {
        if children[index].kind() == "," {
            index += 1;
            continue;
        }
        if children[index].kind() != "identifier" {
            return Err(());
        }
        let mut segments = vec![rust_node_text(children[index], source)];
        index += 1;
        while index < end && children[index].kind() == "::" {
            let Some(segment) = children
                .get(index + 1)
                .filter(|segment| index + 1 < end && segment.kind() == "identifier")
            else {
                return Err(());
            };
            segments.push(rust_node_text(*segment, source));
            index += 2;
        }
        if let Some(kind) = builtin_trait_names_kind(&segments) {
            traits.push((kind, segments.len() > 1));
        } else if segments.last().is_some_and(|name| is_builtin_name(name)) {
            return Err(());
        }
        if index < end && children[index].kind() != "," {
            return Err(());
        }
    }
    Ok(traits)
}

fn collect_imports<F, E>(
    node: Node<'_>,
    source: &str,
    module_path: &[String],
    recovered: bool,
    imports: &mut Vec<ImportBinding>,
    shadowed: &mut HashSet<ShadowedBinding>,
    charge: &mut F,
) -> Result<(), E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    for leaf in crate::imports::rust_imports_with_visibility_from_use_declaration_bounded(
        node,
        source,
        &mut *charge,
    )? {
        charge(1)?;
        let import = leaf.import;
        charge(module_path.len())?;
        for segment in import.path() {
            charge(1)?;
            charge(segment.len())?;
        }
        match import.binding_name() {
            RustImportBindingName::Glob => {
                for name in ["Copy", "Clone", "Drop"] {
                    charge(1)?;
                    shadowed.insert(ShadowedBinding {
                        module_path: module_path.to_vec(),
                        name: name.to_string(),
                    });
                }
                imports.push(ImportBinding {
                    module_path: module_path.to_vec(),
                    local_name: String::new(),
                    target_path: import.path().to_vec(),
                    wildcard: true,
                    recovered,
                });
            }
            RustImportBindingName::Named(name) => {
                if name == "_" {
                    continue;
                }
                charge(name.len())?;
                shadowed.insert(ShadowedBinding {
                    module_path: module_path.to_vec(),
                    name: name.to_string(),
                });
                imports.push(ImportBinding {
                    module_path: module_path.to_vec(),
                    local_name: name.to_string(),
                    target_path: import.path().to_vec(),
                    wildcard: false,
                    recovered,
                });
            }
            RustImportBindingName::Unnamed => {}
        }
    }
    charge(0)?;
    Ok(())
}

fn qualified_builtin_trait_kind(
    node: Node<'_>,
    source: &str,
    module_path: &[String],
    shadowed: &HashSet<ShadowedBinding>,
) -> Option<BuiltinTrait> {
    let kind = builtin_trait_path_kind(node, source)?;
    let names = rust_path_segments(node)?
        .iter()
        .map(|segment| rust_node_text(*segment, source))
        .collect::<Vec<_>>();
    debug_assert!(
        names.len() > 1,
        "bare traits require lexical prelude authority"
    );
    let rooted = rust_path_is_leading_absolute(node);
    (rooted || !name_is_shadowed(shadowed, module_path, names[0])).then_some(kind)
}

fn builtin_trait_path_kind(node: Node<'_>, source: &str) -> Option<BuiltinTrait> {
    if !valid_path_shape(node) || contains_generic(node) {
        return None;
    }
    let nodes = rust_path_segments(node)?;
    let names = nodes
        .iter()
        .map(|segment| rust_node_text(*segment, source))
        .collect::<Vec<_>>();
    builtin_trait_names_kind(&names)
}

fn builtin_trait_names_kind(names: &[&str]) -> Option<BuiltinTrait> {
    let last = *names.last()?;
    let kind = match last {
        "Copy" => BuiltinTrait::Copy,
        "Clone" => BuiltinTrait::Clone,
        "Drop" => BuiltinTrait::Drop,
        _ => return None,
    };
    if names.len() == 1 {
        return Some(kind);
    }
    let expected = match kind {
        BuiltinTrait::Copy => ["marker", last],
        BuiltinTrait::Clone => ["clone", last],
        BuiltinTrait::Drop => ["ops", last],
    };
    if names.len() == 3
        && (names[0] == "core" || names[0] == "std")
        && names[1] == expected[0]
        && names[2] == expected[1]
    {
        Some(kind)
    } else {
        None
    }
}

fn name_is_shadowed(
    shadowed: &HashSet<ShadowedBinding>,
    module_path: &[String],
    name: &str,
) -> bool {
    shadowed.iter().any(|binding| {
        binding.name == name && is_lexically_visible(module_path, &binding.module_path)
    })
}

fn path_terminal_is_builtin(node: Node<'_>, source: &str) -> bool {
    rust_path_segments(node)
        .and_then(|segments| segments.last().copied())
        .is_some_and(|last| is_builtin_name(rust_node_text(last, source)))
}

fn array_element_result(element: EvalState) -> EvalState {
    aggregate_result(std::iter::once(element))
}

fn aggregate_result(states: impl Iterator<Item = EvalState>) -> EvalState {
    let mut saw_pending = false;
    for state in states {
        match state {
            EvalState::Copy => {}
            EvalState::Move => return EvalState::Move,
            EvalState::Pending => saw_pending = true,
            EvalState::Incomplete(reason) => return EvalState::Incomplete(reason),
        }
    }
    if saw_pending {
        EvalState::Pending
    } else {
        EvalState::Copy
    }
}

fn is_builtin_name(name: &str) -> bool {
    matches!(name, "Copy" | "Clone" | "Drop")
}

fn is_copy_primitive(node: Node<'_>, source: &str) -> bool {
    is_integer_primitive(node, source)
        || is_float_primitive(node, source)
        || is_named_primitive(node, source, "bool")
        || is_named_primitive(node, source, "char")
}

/// Whether `node` is a written primitive integer type such as `usize`.
pub fn rust_is_integer_primitive_type(node: Node<'_>, source: &str) -> bool {
    is_integer_primitive(node, source)
}

fn is_integer_primitive(node: Node<'_>, source: &str) -> bool {
    node.kind() == "primitive_type"
        && matches!(
            rust_node_text(node, source),
            "u8" | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
        )
}

fn is_float_primitive(node: Node<'_>, source: &str) -> bool {
    node.kind() == "primitive_type" && matches!(rust_node_text(node, source), "f32" | "f64")
}

fn is_named_primitive(node: Node<'_>, source: &str, name: &str) -> bool {
    node.kind() == "primitive_type" && rust_node_text(node, source) == name
}

fn is_type_node(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "primitive_type"
            | "unit_type"
            | "never_type"
            | "reference_type"
            | "pointer_type"
            | "array_type"
            | "slice_type"
            | "tuple_type"
            | "type_identifier"
            | "identifier"
            | "scoped_type_identifier"
            | "scoped_identifier"
            | "generic_type"
    )
}

fn declaration_path(declaration: &NominalDeclaration) -> Vec<String> {
    let mut path = declaration.identity.module_path.clone();
    path.push(declaration.identity.name.clone());
    path
}

fn has_where_clause(node: Node<'_>) -> bool {
    has_where_clause_bounded(node, &mut |_| Ok::<_, std::convert::Infallible>(()))
        .expect("infallible legacy where-clause inspection")
}

fn has_named_child_bounded<F, E>(node: Node<'_>, kind: &str, charge: &mut F) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        charge(1)?;
        if child.kind() == kind {
            return Ok(true);
        }
    }
    Ok(false)
}

fn has_where_clause_bounded<F, E>(node: Node<'_>, charge: &mut F) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    has_named_child_bounded(node, "where_clause", charge)
}

pub(crate) fn has_macro_ancestor(node: Node<'_>) -> bool {
    has_macro_ancestor_bounded(node, &mut |_| Ok::<_, std::convert::Infallible>(()))
        .expect("infallible legacy macro ancestry")
}

pub(crate) fn has_macro_ancestor_bounded<F, E>(
    mut node: Node<'_>,
    charge: &mut F,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    loop {
        charge(1)?;
        let Some(parent) = node.parent() else {
            return Ok(false);
        };
        if matches!(parent.kind(), "macro_invocation" | "macro_definition") {
            return Ok(true);
        }
        node = parent;
    }
}

fn has_unsafe_ancestor(node: Node<'_>) -> bool {
    has_unsafe_ancestor_bounded(node, &mut |_| Ok::<_, std::convert::Infallible>(()))
        .expect("infallible legacy unsafe ancestry")
}

fn has_unsafe_modifier_bounded<F, E>(node: Node<'_>, charge: &mut F) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        charge(1)?;
        if child.kind() == "unsafe" {
            return Ok(true);
        }
    }
    Ok(false)
}

fn has_unsafe_ancestor_bounded<F, E>(mut node: Node<'_>, charge: &mut F) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    loop {
        charge(1)?;
        let Some(parent) = node.parent() else {
            return Ok(false);
        };
        if parent.kind() == "unsafe_block" {
            return Ok(true);
        }
        if parent.kind() == "function_modifiers" && has_unsafe_modifier_bounded(parent, charge)? {
            return Ok(true);
        }
        if matches!(parent.kind(), "function_item" | "function_signature_item") {
            let mut cursor = parent.walk();
            for child in parent.named_children(&mut cursor) {
                charge(1)?;
                if child.kind() == "function_modifiers"
                    && has_unsafe_modifier_bounded(child, charge)?
                {
                    return Ok(true);
                }
            }
        }
        node = parent;
    }
}

fn contains_generic(node: Node<'_>) -> bool {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == "generic_type" || current.kind() == "generic_type_with_turbofish" {
            return true;
        }
        stack.extend(named_children(current));
    }
    false
}

fn valid_path_shape(node: Node<'_>) -> bool {
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        match current.kind() {
            "identifier" | "type_identifier" | "self" | "super" | "crate" => {}
            "scoped_identifier" | "scoped_type_identifier" => {
                if !current
                    .child_by_field_name("name")
                    .is_some_and(|name| matches!(name.kind(), "identifier" | "type_identifier"))
                {
                    return false;
                }
                if let Some(path) = current.child_by_field_name("path") {
                    pending.push(path);
                }
            }
            _ => return false,
        }
    }
    true
}

fn reference_referent(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "reference_type").then(|| node.child_by_field_name("type"))?
}

fn reference_is_mutable(node: Node<'_>) -> bool {
    reference_is_mutable_bounded(node, &mut |_| Ok::<_, std::convert::Infallible>(()))
        .expect("infallible legacy reference mutability")
}

fn reference_is_mutable_bounded<F, E>(node: Node<'_>, charge: &mut F) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    Ok(node.kind() == "reference_type"
        && has_named_child_bounded(node, "mutable_specifier", charge)?)
}

fn has_mutable_reference_specifier(node: Node<'_>) -> bool {
    has_named_child_bounded(node, "mutable_specifier", &mut |_| {
        Ok::<_, std::convert::Infallible>(())
    })
    .expect("infallible legacy mutable specifier")
}

fn classify_reference_type_bounded<F, E>(
    node: Node<'_>,
    charge: &mut F,
) -> Result<RustOwnershipClass, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    assert_eq!(node.kind(), "reference_type");
    charge(1)?;
    let class =
        if reference_referent(node).is_some_and(|referent| referent.kind() == "pointer_type") {
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::RawPointer)
        } else if reference_is_mutable_bounded(node, charge)? {
            RustOwnershipClass::MutableReference
        } else {
            RustOwnershipClass::SharedReference
        };
    charge(0)?;
    Ok(class)
}

/// The grammar-owned element type of an array or slice.
pub fn rust_sequence_element_type(node: Node<'_>) -> Option<Node<'_>> {
    matches!(node.kind(), "array_type" | "slice_type")
        .then(|| node.child_by_field_name("element"))?
}

fn is_lexically_visible(current: &[String], binding_module: &[String]) -> bool {
    current.starts_with(binding_module)
}

fn resolve_relative_path(base: &[String], path: &[String]) -> Option<Vec<String>> {
    let first = path.first()?;
    if first == "crate" {
        return Some(path[1..].to_vec());
    }
    let mut result = base.to_vec();
    let mut index = 0;
    if first == "self" {
        index = 1;
    } else {
        while index < path.len() && path[index] == "super" {
            result.pop();
            index += 1;
        }
        if index == 0 {
            result.extend(path.iter().cloned());
            return Some(result);
        }
    }
    result.extend(path.iter().skip(index).cloned());
    Some(result)
}

fn resolve_standard_import_path(base: &[String], path: &[String]) -> Vec<String> {
    if path.first().is_some_and(|first| is_standard_root(first)) {
        path.to_vec()
    } else {
        resolve_relative_path(base, path).unwrap_or_else(|| path.to_vec())
    }
}

fn is_standard_root(name: &str) -> bool {
    matches!(name, "alloc" | "core" | "std")
}

/// Whether one proof answers the expected canonical path.
fn standard_path_proof_matches(proof: &StandardPathProof, expected: &[&str]) -> bool {
    match proof {
        StandardPathProof::NotProven => false,
        StandardPathProof::Exact(path) => {
            path.iter().map(String::as_str).eq(expected.iter().copied())
        }
        StandardPathProof::Prelude(names) => is_standard_prelude_path(expected, names),
    }
}

fn is_standard_prelude_path(expected: &[&str], names: &[String]) -> bool {
    match expected {
        ["alloc" | "std", "boxed", "Box", suffix @ ..] => {
            names.first().is_some_and(|name| name == "Box")
                && names
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .eq(suffix.iter().copied())
        }
        ["alloc" | "std", "vec", "Vec", suffix @ ..] => {
            names.first().is_some_and(|name| name == "Vec")
                && names
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .eq(suffix.iter().copied())
        }
        ["alloc" | "std", "string", "String", suffix @ ..] => {
            names.first().is_some_and(|name| name == "String")
                && names
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .eq(suffix.iter().copied())
        }
        [
            "core" | "std",
            "option",
            item @ ("Option" | "Some" | "None"),
            suffix @ ..,
        ] => {
            names.first().is_some_and(|name| name == item)
                && names
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .eq(suffix.iter().copied())
        }
        ["core" | "std", "result", "Result", suffix @ ..] => {
            names.first().is_some_and(|name| name == "Result")
                && names
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .eq(suffix.iter().copied())
        }
        ["core" | "std", "mem", "drop"] => names == ["drop"],
        ["core" | "std", "panic", "panic"] => names == ["panic"],
        _ => false,
    }
}

/// The value operand of `&`/`&mut`; the mutable specifier is deliberately not
/// returned as an operand.  This is the AST-backed fix for the old
/// first-named-child bug (`&mut *source`).
pub fn rust_reference_expression_value(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "reference_expression").then(|| node.child_by_field_name("value"))?
}

/// The referent type of `&T` or `&mut T`.
pub fn rust_reference_type_referent(node: Node<'_>) -> Option<Node<'_>> {
    reference_referent(node)
}

/// Whether a reference type or reference expression is mutable.
pub fn rust_reference_is_mutable(node: Node<'_>) -> bool {
    (node.kind() == "reference_type" || node.kind() == "reference_expression")
        && has_mutable_reference_specifier(node)
}

/// Whether a node is nested in an unsafe block, item, or function.
pub fn rust_node_is_in_unsafe_context(node: Node<'_>) -> bool {
    has_unsafe_ancestor(node)
}

/// Charged variant used while collecting structural call facts.
pub fn rust_node_is_in_unsafe_context_bounded<F, E>(
    node: Node<'_>,
    charge: &mut F,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E> + ?Sized,
{
    has_unsafe_ancestor_bounded(node, &mut |amount| charge(amount))
}

/// The operand of an exact builtin dereference expression (`*value`).
pub fn rust_dereference_operand(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "unary_expression"
        || node.child(0).is_none_or(|operator| operator.kind() != "*")
    {
        return None;
    }
    // A comment can stand between the operator and its operand.
    node.named_children(&mut node.walk())
        .find(|child| !child.is_extra())
}

#[cfg(test)]
mod tests {
    #[test]
    fn standard_root_existing_hashes_match_pre_alloc_enum() {
        use std::hash::{Hash, Hasher};
        #[derive(Hash)]
        enum Previous {
            Std,
            Core,
        }
        fn hash(value: impl Hash) -> u64 {
            let mut state = std::collections::hash_map::DefaultHasher::new();
            value.hash(&mut state);
            state.finish()
        }
        assert_eq!(hash(super::RustStandardRoot::Std), hash(Previous::Std));
        assert_eq!(hash(super::RustStandardRoot::Core), hash(Previous::Core));
    }
    use super::*;
    use crate::test_helpers::parse_rust as parse;

    #[test]
    fn same_scope_glob_requires_type_namespace_candidate() {
        for (source, name, expected) in [
            (
                "mod a { pub fn X() {} } mod b { pub struct X; } use a::X; use b::*; struct S { x: X }",
                "X",
                "unknown",
            ),
            (
                "mod a { pub fn X() {} } mod b { pub struct X; } use b::*; use a::X; struct S { x: X }",
                "X",
                "unknown",
            ),
            (
                "mod a { pub fn i32() {} } mod b { pub struct i32; } use a::i32; use b::*; struct S { x: i32 }",
                "i32",
                "unknown",
            ),
            (
                "mod b { pub struct X; } use b::*; struct X; struct S { x: X }",
                "X",
                "item",
            ),
        ] {
            let tree = parse(source);
            let index =
                RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                    .unwrap();
            let mut stack = vec![tree.root_node()];
            let mut field_type = None;
            while let Some(node) = stack.pop() {
                if node.kind() == "field_declaration" {
                    field_type = node.child_by_field_name("type");
                }
                stack.extend(named_children(node));
            }
            let head = index
                .type_head_at(
                    field_type.expect("field"),
                    name,
                    &index.type_heads,
                    &mut |_| Ok::<_, ()>(()),
                )
                .unwrap();
            let actual = match head {
                RustTypeHead::Unknown => "unknown",
                RustTypeHead::Item(_) => "item",
                _ => "other",
            };
            assert_eq!(actual, expected, "{source}");
        }
    }

    #[test]
    fn local_alias_over_glob_supplies_ownership_fact() {
        let source = "mod b { pub struct X; } use b::*; type X = (); struct S { x: X }";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let mut stack = vec![tree.root_node()];
        let mut field_type = None;
        while let Some(node) = stack.pop() {
            if node.kind() == "field_declaration" {
                field_type = node.child_by_field_name("type");
            }
            stack.extend(named_children(node));
        }
        assert_eq!(
            index
                .classify_type_bounded(field_type.expect("field"), |_| Ok::<_, ()>(()))
                .unwrap(),
            RustOwnershipClass::AggregateCopy,
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16487: an import with unknown namespace cannot outrank a same-scope glob"
    )]
    fn unproven_import_does_not_beat_same_scope_glob() {
        // (source, head of the field type `Mutex`, standard path proven)
        let cases: &[(&str, &str, bool)] = &[
            // The walk cannot prove the namespace of an import target, even
            // for std paths, so local and external globs remain open.
            (
                "mod other { pub struct Mutex; } use std::sync::Mutex; use other::*; struct Target { value: Mutex }",
                "unknown",
                false,
            ),
            (
                "mod other { pub struct Mutex; } use other::*; use std::sync::Mutex; struct Target { value: Mutex }",
                "unknown",
                false,
            ),
            (
                "use std::sync::Mutex; use external::*; struct Target { value: Mutex }",
                "unknown",
                false,
            ),
            (
                "use external::*; use std::sync::Mutex; struct Target { value: Mutex }",
                "unknown",
                false,
            ),
            // A glob in an inner scope can rebind the outer explicit import.
            (
                "use std::sync::Mutex; mod other { pub struct Mutex; } fn f() { use other::*; struct Target { value: Mutex } }",
                "unknown",
                false,
            ),
            // A glob with no explicit import stays open.
            (
                "use external::*; struct Target { value: Mutex }",
                "unknown",
                false,
            ),
        ];
        let mut failures = Vec::new();
        for &(source, head, proven) in cases {
            let tree = parse(source);
            let index =
                RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                    .unwrap();
            let mut stack = vec![tree.root_node()];
            let mut field_type = None;
            while let Some(node) = stack.pop() {
                if node.kind() == "field_declaration" {
                    field_type = node.child_by_field_name("type");
                }
                stack.extend(named_children(node));
            }
            let node = field_type.expect("target field");
            let actual_head = match index
                .type_head_at(node, "Mutex", &index.type_heads, &mut |_| Ok::<_, ()>(()))
                .unwrap()
            {
                RustTypeHead::Import { path, .. } => format!("import {}", path.join("::")),
                RustTypeHead::Unknown => "unknown".to_owned(),
                other => format!("{other:?}"),
            };
            let actual_proven = index.resolves_standard_path(node, &["std", "sync", "Mutex"]);
            if (actual_head.as_str(), actual_proven) != (head, proven) {
                failures.push((source, head, proven, actual_head, actual_proven));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11532: standard macro statements vetoed allocation path proofs"
    )]
    fn guarded_macro_standard_path_proofs_restore_base_memos() {
        for argument in ["1", "{ struct X; 1 }"] {
            let source =
                format!("fn f() {{ println!(\"{{}}\", {argument}); std::alloc::alloc(layout); }}");
            let tree = parse(&source);
            let root = tree.root_node();
            let index =
                RustOwnershipIndex::build(root, &source, 100_000, |_| Ok::<_, ()>(())).unwrap();
            let mut stack = vec![root];
            let mut invocation = None;
            let mut path = None;
            while let Some(node) = stack.pop() {
                if node.kind() == "macro_invocation" {
                    invocation = Some(node);
                }
                if node.kind() == "call_expression" {
                    path = node.child_by_field_name("function");
                }
                stack.extend(named_children(node));
            }
            let path = path.expect("allocator call");
            let expected = &["std", "alloc", "alloc"];
            assert!(!index.resolves_standard_path(path, expected));
            index.with_lexical_no_items_guards(&[invocation.unwrap()], &[], || {
                assert!(index.resolves_standard_path(path, expected));
                assert!(index.resolves_standard_path(path, expected));
            });
            assert!(!index.resolves_standard_path(path, expected));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: an unread generator in a parent or sibling module does not enter the child scope"
    )]
    fn standard_path_lexical_guard_stops_at_the_module_boundary() {
        for source in [
            "macro_rules! m { () => { mod core {} } } m!(); mod child { fn f() { core::ptr::write(p, 1); } }",
            "mod other { macro_rules! m { () => { mod core {} } } m!(); } mod child { fn f() { core::ptr::write(p, 1); } }",
        ] {
            let tree = parse(source);
            let root = tree.root_node();
            let index =
                RustOwnershipIndex::build(root, source, 100_000, |_| Ok::<_, ()>(())).unwrap();
            let mut pending = vec![root];
            let mut path = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "call_expression" {
                    path = node.child_by_field_name("function");
                }
                pending.extend(named_children(node));
            }
            assert!(
                index.resolves_standard_path(path.expect("child call"), &["core", "ptr", "write"]),
                "{source}"
            );
        }
    }

    #[test]
    fn bounded_primitives_require_complete_no_items_guards() {
        for primitive_name in [
            "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "i128", "u128", "isize", "usize",
            "f32", "f64", "bool", "char",
        ] {
            for (extra, copy) in [
                (String::new(), true),
                ("opaque!();".to_owned(), false),
                (format!("struct {primitive_name};"), false),
            ] {
                let source = format!(
                    "fn f() {{ let value: {primitive_name}; println!(\"hello\"); {extra} }}"
                );
                let tree = parse(&source);
                let root = tree.root_node();
                let index =
                    RustOwnershipIndex::build(root, &source, 100_000, |_| Ok::<_, ()>(())).unwrap();
                let mut pending = vec![root];
                let mut primitive = None;
                let mut guarded = None;
                while let Some(node) = pending.pop() {
                    if node.kind() == "primitive_type" {
                        primitive = Some(node);
                    }
                    if node.kind() == "macro_invocation"
                        && node
                            .child_by_field_name("macro")
                            .is_some_and(|name| rust_node_text(name, &source) == "println")
                    {
                        guarded = Some(node);
                    }
                    pending.extend(named_children(node));
                }
                let ty = primitive.unwrap();
                let classify = || {
                    index
                        .classify_type_bounded(ty, |_| Ok::<_, ()>(()))
                        .unwrap()
                };
                assert_ne!(classify(), RustOwnershipClass::PRIMITIVE_SCALAR);
                index.with_lexical_no_items_guards(&[guarded.unwrap()], &[], || {
                    assert_eq!(
                        classify() == RustOwnershipClass::PRIMITIVE_SCALAR,
                        copy,
                        "{source}"
                    );
                    assert_eq!(
                        classify() == RustOwnershipClass::PRIMITIVE_SCALAR,
                        copy,
                        "memo replay: {source}"
                    );
                });
                assert_ne!(
                    classify(),
                    RustOwnershipClass::PRIMITIVE_SCALAR,
                    "base memo restored: {source}"
                );
            }
        }
    }

    fn all_type_nodes<'tree>(root: Node<'tree>) -> Vec<Node<'tree>> {
        let mut result = Vec::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if is_type_node(node) {
                result.push(node);
            }
            stack.extend(named_children(node));
        }
        result
    }

    fn type_named<'tree>(root: Node<'tree>, source: &str, expected: &str) -> Node<'tree> {
        all_type_nodes(root)
            .into_iter()
            .find(|node| rust_node_text(*node, source) == expected)
            .unwrap_or_else(|| panic!("type node {expected:?} not found"))
    }

    #[test]
    fn mutable_reference_payload_prevents_an_aggregate_copy_proof() {
        let source = "#[derive(core::marker::Copy, core::clone::Clone)] struct NotCopy(&'static mut u8); fn f(value: NotCopy) {}\n";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        assert_ne!(
            index.classify_type(type_named(tree.root_node(), source, "NotCopy")),
            RustOwnershipClass::AggregateCopy
        );
    }

    #[test]
    fn requires_exact_copy_and_clone_evidence_and_handles_drop() {
        let source = "#[derive(core::marker::Copy, core::clone::Clone)] struct Good(u8);\nstruct Plain(u8);\nstruct Dropped(u8);\nimpl core::ops::Drop for Dropped {}\nstruct Negative(u8);\nimpl !core::marker::Copy for Negative {}\n";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Good")),
            RustOwnershipClass::AggregateCopy
        );
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Plain")),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnsupportedType)
        );
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Dropped")),
            RustOwnershipClass::Move
        );
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Negative")),
            RustOwnershipClass::Move
        );
    }

    #[test]
    fn rejects_generic_raw_wrong_identity_and_ambiguous_types() {
        let source = "struct A<T>(T);\nstruct S(u8);\nstruct S(u8);\nimpl foo::Copy for S {}\nfn f(a: A<u8>, p: *const u8) {}\n";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        assert!(matches!(
            index.classify_type(type_named(tree.root_node(), source, "A<u8>")),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::GenericObligation)
        ));
        assert!(matches!(
            index.classify_type(type_named(tree.root_node(), source, "*const u8")),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::RawPointer)
        ));
        assert!(matches!(
            index.classify_type(type_named(tree.root_node(), source, "S")),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::AmbiguousIdentity)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4975: unsafe type mentions suppressed declaration-based destructor proofs"
    )]
    fn destructor_classification_preserves_unsafe_transfer_and_macro_boundaries() {
        let source = "#[derive(core::marker::Copy, core::clone::Clone)] struct Pair(u32); unsafe fn f(value: Pair, unknown: Missing) {} opaque!(Pair);";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let ty = all_type_nodes(tree.root_node())
            .into_iter()
            .find(|node| rust_node_text(*node, source) == "Pair" && has_unsafe_ancestor(*node))
            .expect("unsafe parameter type");
        assert_eq!(
            index.classify_type(ty),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnsupportedType)
        );
        assert_eq!(
            index.classify_nominal_type_for_drop(ty),
            RustOwnershipClass::AggregateCopy
        );
        assert_eq!(
            index.classify_nominal_type_for_drop(type_named(tree.root_node(), source, "Missing")),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnresolvedPath)
        );
        let mut stack = vec![tree.root_node()];
        let macro_type = loop {
            let node = stack.pop().expect("macro argument exists");
            if has_macro_ancestor(node) && rust_node_text(node, source) == "Pair" {
                break node;
            }
            stack.extend(named_children(node));
        };
        assert_eq!(
            index.classify_nominal_type_for_drop(macro_type),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::MacroExpansion)
        );
    }

    #[test]
    fn keeps_unsafe_contexts_incomplete() {
        let source = "unsafe fn f(value: u32) -> u32 { value } fn g(value: u32) { unsafe { let copied = value; } }\n";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let unsafe_type = all_type_nodes(tree.root_node())
            .into_iter()
            .find(|node| {
                rust_node_text(*node, source) == "u32" && rust_node_is_in_unsafe_context(*node)
            })
            .expect("unsafe function type");
        assert_eq!(
            index.classify_type(unsafe_type),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnsupportedType)
        );
        let unsafe_value = {
            let mut stack = vec![tree.root_node()];
            loop {
                let node = stack.pop().expect("unsafe value expression");
                if node.kind() == "identifier"
                    && rust_node_text(node, source) == "value"
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "let_declaration")
                {
                    break node;
                }
                stack.extend(named_children(node));
            }
        };
        assert!(rust_node_is_in_unsafe_context(unsafe_value));
    }

    #[test]
    fn absolute_builtin_trait_path_and_unshadowed_prelude_are_proven() {
        let source = "mod Copy {}\n#[derive(core::marker::Copy, core::clone::Clone)]\nstruct Qualified(u8);\n#[derive(Copy, Clone)]\nstruct Shadowed(u8);\nstruct Good(u8);\nimpl core::marker::Copy for Good {}\nimpl core::clone::Clone for Good {}\nstruct Bad(u8);\nimpl Copy for Bad {}\nimpl Clone for Bad {}\n";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Qualified")),
            RustOwnershipClass::AggregateCopy
        );
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Shadowed")),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::WrongTraitIdentity)
        );
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Good")),
            RustOwnershipClass::AggregateCopy
        );
        assert!(matches!(
            index.classify_type(type_named(tree.root_node(), source, "Bad")),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnprovenPreludeAuthority)
        ));

        let source = "struct Spelled(u8);\nimpl Copy for Spelled {}\nimpl Clone for Spelled {}\n";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Spelled")),
            RustOwnershipClass::AggregateCopy
        );
    }

    #[test]
    fn resolves_standard_pointer_paths_through_exact_imports_and_shadowing() {
        let source = "use core::ptr as raw; use std::boxed::Box as HeapBox; struct LocalBox(u8); fn f(pointer: *mut u8) { let _ = raw::read(pointer); let _ = HeapBox::from_raw(pointer); let _ = Box::into_raw(pointer); } mod ptr { fn read() {} } fn shadowed() { ptr::read(); }";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let mut stack = vec![tree.root_node()];
        let mut read_path = None;
        let mut box_path = None;
        let mut prelude_box_path = None;
        let mut local_path = None;
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression"
                && let Some(function) = node.child_by_field_name("function")
            {
                match rust_node_text(function, source) {
                    "raw::read" => read_path = Some(function),
                    "HeapBox::from_raw" => box_path = Some(function),
                    "Box::into_raw" => prelude_box_path = Some(function),
                    "ptr::read" => local_path = Some(function),
                    _ => {}
                }
            }
            stack.extend(named_children(node));
        }
        assert!(index.resolves_standard_path(
            read_path.expect("imported pointer read call"),
            &["core", "ptr", "read"]
        ));
        assert!(index.resolves_standard_path(
            box_path.expect("aliased Box constructor"),
            &["std", "boxed", "Box", "from_raw"]
        ));
        assert!(index.resolves_standard_path(
            prelude_box_path.expect("prelude Box constructor"),
            &["std", "boxed", "Box", "into_raw"]
        ));
        assert!(!index.resolves_standard_path(
            local_path.expect("local ptr module call"),
            &["core", "ptr", "read"]
        ));

        let source = "struct Box(u8); fn f() { let _value: Box = Box(0); }";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let mut stack = vec![tree.root_node()];
        let mut box_type = None;
        while let Some(node) = stack.pop() {
            if node.kind() == "type_identifier" && rust_node_text(node, source) == "Box" {
                box_type = Some(node);
            }
            stack.extend(named_children(node));
        }
        assert!(!index.resolves_standard_path(
            box_type.expect("shadowed Box type"),
            &["std", "boxed", "Box"]
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4848: standard path lowering repeated tree-sitter parent searches per call"
    )]
    fn resolves_many_standard_paths_from_nested_module_contexts() {
        let module_depth = 24;
        let call_count = 48;
        let calls = "core::mem::drop(());".repeat(call_count);
        let mut source = format!("fn f() {{ {calls} }}");
        for depth in (0..module_depth).rev() {
            source = format!("mod m{depth} {{ {source} }}");
        }

        let tree = parse(&source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), &source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let mut paths = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression"
                && let Some(function) = node.child_by_field_name("function")
            {
                paths.push(function);
            }
            stack.extend(named_children(node));
        }
        assert_eq!(paths.len(), call_count);

        for path in paths {
            assert!(index.resolves_standard_path(path, &["core", "mem", "drop"]));
        }
        assert_eq!(
            index.lexical_module_context_steps.load(Ordering::Relaxed),
            0,
            "unbound standard roots need no import-module path reconstruction"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7585: each standard item asked about one call path repeated its lexical scope walk"
    )]
    fn standard_path_questions_about_one_path_share_one_proof() {
        let source =
            "use std::mem::forget as leak; fn f() { leak(()); drop(()); core::ptr::read(p); }";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let mut paths = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression"
                && let Some(function) = node.child_by_field_name("function")
            {
                paths.push(function);
            }
            stack.extend(named_children(node));
        }
        assert_eq!(paths.len(), 3);
        let items: [&[&str]; 4] = [
            &["core", "ptr", "read"],
            &["std", "mem", "drop"],
            &["std", "mem", "forget"],
            &["std", "boxed", "Box", "new"],
        ];
        for path in &paths {
            let proven = items
                .iter()
                .filter(|item| index.resolves_standard_path(*path, item))
                .copied()
                .collect::<Vec<_>>();
            let expected: &[&str] = match rust_node_text(*path, source) {
                "leak" => &["std", "mem", "forget"],
                "drop" => &["std", "mem", "drop"],
                "core::ptr::read" => &["core", "ptr", "read"],
                other => panic!("unexpected call path {other}"),
            };
            assert_eq!(proven, [expected], "{}", rust_node_text(*path, source));
        }
        assert_eq!(
            index.standard_path_proof_walks.load(Ordering::Relaxed),
            paths.len()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6249: outer module attributes must inherit the enclosing lexical module"
    )]
    fn attribute_macros_keep_the_enclosing_module_context() {
        let source = r#"mod outer {
            #[doc = concat!("module", "attribute")]
            pub mod inner { fn body() { stringify!(body_macro); } }
        }"#;
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let mut macros = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "macro_invocation" {
                let name = rust_node_text(node.child_by_field_name("macro").unwrap(), source);
                let expected = if name == "concat" {
                    vec!["outer"]
                } else {
                    vec!["outer", "inner"]
                };
                assert!(index.module_context_by_node.contains_key(&node.id()));
                assert_eq!(
                    index.lexical_module_path(node).unwrap(),
                    expected,
                    "{}",
                    node.to_sexp()
                );
                macros.push(name);
            }
            stack.extend(named_children(node));
        }
        assert_eq!(macros.len(), 2, "{macros:?}");
    }

    /// `unsafe` cannot name a macro. Recovery from this call puts the module's
    /// items in an `ERROR` beside the attribute and loses `mod m`.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22648: items recovered beside an attribute panicked the ownership scan"
    )]
    fn recovered_items_never_prove_the_parent_module() {
        let with_module_body = |items: &str| {
            format!(
                r#"
struct Placed(String);
fn root(placed: Placed, lost: Lost, imported: Imported) {{}}
mod other {{ pub struct Imported(String); }}
#[allow(dead_code)]
mod m {{
    {items}
    unsafe! {{
        a: "a b c",
    }}
}}
"#
            )
        };
        // Whether the item starting at `item` is recovered, then which of the
        // three types the valid `root` parameters name resolve, then the drop
        // evidence for Placed.
        let observe = |items: &str, item: &str| {
            let source = with_module_body(items);
            let tree = parse(&source);
            let root = tree.root_node();
            let start = source.find(item).unwrap();
            let node = root.descendant_for_byte_range(start, start + 1);
            let recovered =
                std::iter::successors(node, |node| node.parent()).any(|node| node.is_error());
            let index =
                RustOwnershipIndex::build(root, &source, 100_000, |_| Ok::<_, ()>(())).unwrap();
            let root_type = |prefix: &str, name: &str| {
                let start = source.find(prefix).unwrap() + prefix.len();
                let node = root
                    .descendant_for_byte_range(start, start + name.len())
                    .unwrap();
                assert_eq!(rust_node_text(node, &source), name);
                node
            };
            let resolved = [
                ("placed: ", "Placed"),
                ("lost: ", "Lost"),
                ("imported: ", "Imported"),
            ]
            .map(|(prefix, name)| {
                index
                    .resolved_local_nominal_start(root_type(prefix, name))
                    .is_some()
            });
            let drop_known = index
                .drop_impl_method_for_type(root_type("placed: ", "Placed"))
                .is_ok();
            (recovered, resolved, drop_known)
        };

        let items = "use other::Imported; struct Lost(String);";
        assert_eq!(
            observe(items, "struct Lost"),
            (true, [true, false, false], true)
        );
        // A recovered reference does not see the root's types: `m` may bind
        // the name through a glob.
        let source = with_module_body("fn f(inner: Placed) {}");
        let tree = parse(&source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), &source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let start = source.find("inner: Placed").unwrap() + "inner: ".len();
        let inner = tree
            .root_node()
            .descendant_for_byte_range(start, start + "Placed".len())
            .unwrap();
        assert_eq!(rust_node_text(inner, &source), "Placed");
        assert_eq!(index.resolved_local_nominal_start(inner), None);
        // The impl's alias, not only its spelling, can name the root's type.
        let items = "use super::Placed as P; impl Drop for P { fn drop(&mut self) {} }";
        assert_eq!(
            observe(items, "impl Drop"),
            (true, [false, false, false], false)
        );
    }

    /// Attribute values are expressions, so a well-formed tree can hold an
    /// item there. It declares nothing in the enclosing module.
    #[test]
    fn items_in_attribute_values_declare_nothing() {
        for source in [
            "#[doc = { struct Hidden; 1 }] fn f(value: Hidden) {}",
            "#![doc = { struct Hidden; 1 }]\nfn f(value: Hidden) {}",
            "struct S { #[doc = { struct Hidden; 1 }] field: u8 }\nfn f(value: Hidden) {}",
        ] {
            let tree = parse(source);
            let root = tree.root_node();
            assert!(!root.has_error(), "{source}: {}", root.to_sexp());
            let item = source.find("struct Hidden").unwrap();
            let node = root.descendant_for_byte_range(item, item + 1).unwrap();
            assert!(
                std::iter::successors(Some(node), |node| node.parent())
                    .any(|node| node.kind() == "struct_item"),
                "{source}: {}",
                root.to_sexp()
            );
            let index =
                RustOwnershipIndex::build(root, source, 100_000, |_| Ok::<_, ()>(())).unwrap();
            let start = source.find("value: Hidden").unwrap() + "value: ".len();
            let hidden = root
                .descendant_for_byte_range(start, start + "Hidden".len())
                .unwrap();
            assert_eq!(rust_node_text(hidden, source), "Hidden");
            assert_eq!(index.resolved_local_nominal_start(hidden), None, "{source}");
        }
    }

    #[test]
    fn resolves_only_the_exact_local_drop_impl_body() {
        let source = "struct Owned; impl core::ops::Drop for Owned { fn drop(&mut self) {} } fn f(value: Owned) {}";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let ty = type_named(tree.root_node(), source, "Owned");
        let method = index
            .drop_impl_method_for_type(ty)
            .expect("exact Drop type")
            .expect("Drop impl method");
        assert_eq!(method.kind(), "function_item");
        assert_eq!(
            method
                .child_by_field_name("name")
                .map(|name| rust_node_text(name, source)),
            Some("drop")
        );

        let source =
            "struct Owned; mod custom { pub trait Drop {} } impl custom::Drop for Owned {}";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        assert_eq!(
            index.drop_impl_method_for_type(type_named(tree.root_node(), source, "Owned")),
            Ok(None)
        );

        let source = "struct Field; struct Owner { first: Field, second: u8 }";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let fields = index
            .drop_fields_for_type(type_named(tree.root_node(), source, "Owner"))
            .expect("nongeneric local struct fields");
        assert_eq!(fields.len(), 2);
        assert_eq!(
            fields[0].0.map(|name| rust_node_text(name, source)),
            Some("first")
        );
        assert_eq!(
            fields[1].0.map(|name| rust_node_text(name, source)),
            Some("second")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22745: a field with no written type panicked ownership in debug builds and took another type in release"
    )]
    fn a_field_without_a_type_leaves_its_struct_unproven() {
        for body in ["{ c: }", "(pub(crate) );"] {
            let source =
                format!("#[derive(Clone, Copy)] struct Q {body}\nfn f(q: Q, intact: u8) {{}}");
            let tree = parse(&source);
            let root = tree.root_node();
            assert!(root.has_error(), "{source}");
            let index =
                RustOwnershipIndex::build(root, &source, 100_000, |_| Ok::<_, ()>(())).unwrap();
            let ty = type_named(root, &source, "Q");
            assert_eq!(
                index.drop_fields_for_type(ty),
                Err(RustOwnershipIncomplete::UnsupportedType),
                "{source}"
            );
            assert_eq!(
                index.classify_type(ty),
                RustOwnershipClass::Incomplete(RustOwnershipIncomplete::MissingType),
                "{source}"
            );
            assert_eq!(
                index.classify_type(type_named(root, &source, "u8")),
                RustOwnershipClass::ScalarCopy,
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "3dc93c95f31f: quicksilver round 3 on brokk-bifrost-rust: array unsizing strengthened a shared borrow"
    )]
    fn quicksilver_reference_unsizing_preserves_mutability() {
        let source = "fn f(a: &[u8; 2], b: &mut [u8; 2], c: &[u8], d: &mut [u8]) {}";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        for (from, to, allowed) in [
            ("&[u8; 2]", "&mut [u8]", false),
            ("&[u8; 2]", "&[u8]", true),
            ("&mut [u8; 2]", "&mut [u8]", true),
            ("&mut [u8; 2]", "&[u8]", true),
        ] {
            let actual = index.classify_reference_coercion(
                type_named(tree.root_node(), source, from),
                type_named(tree.root_node(), source, to),
            );
            assert_eq!(
                actual,
                if allowed {
                    RustReferenceCoercion::ArrayReferenceToSlice
                } else {
                    RustReferenceCoercion::Incomplete(RustOwnershipIncomplete::UnsupportedType)
                },
                "{from} -> {to}"
            );
        }
    }

    #[test]
    fn proves_reference_reborrow_and_array_slice_unsizing_structurally() {
        let source = "fn f(a: &[u8; 2], b: &[u8], c: &mut u8, d: &u8) {}\n";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let array_reference = type_named(tree.root_node(), source, "&[u8; 2]");
        let slice_reference = type_named(tree.root_node(), source, "&[u8]");
        let mutable_reference = type_named(tree.root_node(), source, "&mut u8");
        let shared_reference = type_named(tree.root_node(), source, "&u8");
        assert_eq!(
            index.classify_reference_coercion(array_reference, slice_reference),
            RustReferenceCoercion::ArrayReferenceToSlice
        );
        assert_eq!(
            index.classify_reference_coercion(mutable_reference, shared_reference),
            RustReferenceCoercion::MutableToSharedReborrow
        );
        assert!(
            index
                .exact_type_equivalence(shared_reference, shared_reference)
                .expect("reference type is structurally supported")
        );
    }

    #[test]
    fn reference_expression_operand_excludes_mutability_and_exposes_exact_deref() {
        let source = "fn f(source: &mut u8) { let a = &mut *source; let b = &mut source; }\n";
        let tree = parse(source);
        let mut references = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "reference_expression" {
                references.push(node);
            }
            stack.extend(named_children(node));
        }
        references.sort_by_key(Node::start_byte);
        let [dereference_borrow, direct_borrow] = references.as_slice() else {
            panic!("expected the two reference expressions, found {references:#?}");
        };

        let dereference = rust_reference_expression_value(*dereference_borrow)
            .expect("mutable borrow has a value field");
        assert_eq!(rust_node_text(dereference, source), "*source");
        assert_eq!(
            rust_node_text(
                rust_dereference_operand(dereference).expect("builtin dereference operand"),
                source,
            ),
            "source"
        );
        assert_eq!(
            rust_node_text(
                rust_reference_expression_value(*direct_borrow)
                    .expect("near-miss mutable borrow has a value field"),
                source,
            ),
            "source"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6844: standard-path proof inferred Option despite a disabled implicit prelude"
    )]
    fn standard_path_proof_respects_disabled_prelude() {
        let source = "#![no_implicit_prelude]\nfn f(value: Option<usize>) {}";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let option = type_named(tree.root_node(), source, "Option");
        assert!(!index.resolves_standard_path(option, &["core", "option", "Option"]));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6844: standard-path proof ignored a local Option type alias"
    )]
    fn standard_path_proof_rejects_local_option_alias() {
        let source =
            "struct NotCopy<T>(T); type Option<T> = NotCopy<T>; fn f(value: Option<usize>) {}";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let option = type_named(tree.root_node(), source, "Option<usize>");
        assert!(matches!(
            index.classify_type(option),
            RustOwnershipClass::Incomplete(_)
        ));
        assert!(!index.resolves_standard_path(
            option.child_by_field_name("type").unwrap(),
            &["core", "option", "Option"]
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6844: a generic parameter named Box acquired standard-library identity"
    )]
    fn standard_path_proof_rejects_generic_wrapper_parameter() {
        let source = "fn f<Box>(value: Box) {}";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        assert!(!index.resolves_standard_path(
            type_named(tree.root_node(), source, "Box"),
            &["std", "boxed", "Box"]
        ));
    }

    #[test]
    fn standard_path_proof_exhaustion_withholds_identity() {
        let source = "fn f(value: std::boxed::Box<u8>) {}";
        let tree = parse(source);
        let path = type_named(tree.root_node(), source, "std::boxed::Box");
        for (limit, proven) in [(0, false), (100_000, true)] {
            let index =
                RustOwnershipIndex::build(tree.root_node(), source, limit, |_| Ok::<_, ()>(()))
                    .unwrap();
            assert_eq!(
                index.resolves_standard_path(path, &["std", "boxed", "Box"]),
                proven,
                "work limit {limit}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6844: relative imports of a local std module acquired external standard identity"
    )]
    fn standard_path_proof_rejects_relative_standard_spelling() {
        let source = "mod std { pub mod boxed { pub struct Box<T>(pub T); } } use crate::std::boxed::Box as FromCrate; use self::std::boxed::Box as FromSelf; fn f(a: FromCrate<u8>, b: FromSelf<u8>) {}";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        for name in ["FromCrate", "FromSelf"] {
            assert!(
                !index.resolves_standard_path(
                    type_named(tree.root_node(), source, name),
                    &["std", "boxed", "Box"]
                ),
                "{name} names a local type"
            );
        }
    }

    #[test]
    fn nested_trait_shadow_does_not_poison_outer_qualified_derives() {
        let source = "#[derive(core::marker::Copy, core::clone::Clone)] struct Outer(u8); mod nested { trait Copy {} struct Inner(u8); impl Copy for Inner {} } fn f(value: Outer) {}\n";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Outer")),
            RustOwnershipClass::AggregateCopy
        );
        assert_eq!(
            index.classify_type(type_named(tree.root_node(), source, "Inner")),
            RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnprovenPreludeAuthority)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#10389: raw import alias lost the Option Copy proof")]
    fn raw_option_alias_keeps_copy_proof() {
        let source = "use std::option::Option as r#type; fn f() { let value: r#type<i32>; }";
        let tree = parse(source);
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        assert_eq!(
            index
                .classify_type_bounded(
                    type_named(tree.root_node(), source, "r#type<i32>"),
                    |_| Ok::<_, ()>(())
                )
                .unwrap(),
            RustOwnershipClass::AggregateCopy
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5911: tuple-let component initialization lacked alias-rebased type and Option Copy proof"
    )]
    fn tuple_components_keep_alias_scope_option_identity_and_stops() {
        // Invalid/cfg-ambiguous type declarations below are intentional
        // refusal controls. Parsing them is not evidence of Rust validity.
        let source = r#"
use core::option::Option as Maybe;
struct NotCopy<T>(T);
type SizeHint = (usize, Option<usize>);
type Pair = (usize, usize);
type Borrow = &'static usize;
type CycleA = CycleB;
type CycleB = CycleA;
fn ordinary() {
    let direct: (usize, usize);
    let pair: Pair;
    let size: SizeHint;
    let optional: Maybe<usize>;
    let nested: Option<Option<usize>>;
    let alias_reference: Borrow;
    let borrowed: &Pair;
    let mutable_payload: Option<&'static mut usize>;
    let unknown_payload: Option<Missing>;
    let inert_is_not_copy: Option<String>;
    let other_generic: Vec<usize>;
    let too_many_arguments: Option<usize, usize>;
    let non_type_argument: Option<3>;
    let cycle: CycleA;
}
fn local_shadow() {
    let forward: Pair;
    type Pair = (usize, bool);
    type Option<T> = NotCopy<T>;
    let rebased: SizeHint;
    let local_option: Option<usize>;
}
fn import_shadow() {
    use core::option::Option as Choice;
    use crate::NotCopy as Choice;
    let ambiguous: Choice<usize>;
}
fn conditional_import() {
    #[cfg(feature = "maybe")]
    use core::option::Option as Conditional;
    let conditional: Conditional<usize>;
}
fn opaque_scope() {
    opaque!();
    let macro_scope: Option<usize>;
}
fn wildcard_scope() {
    use crate::unknown::*;
    let wildcard: Option<usize>;
}
fn generic<Option>(generic_parameter: Option) {}
fn primitive_generic<usize>() {
    let generic_primitive: usize;
    let generic_payload: Option<usize>;
}
fn primitive_shadow() {
    type usize = NotCopy<u8>;
    let shadowed_primitive: usize;
    let shadowed_payload: Option<usize>;
    let rhs_rebased: SizeHint;
}
fn shadow_root() {
    mod core { pub mod option { pub struct Option<T>(T); } }
    use core::option::Option as Wrong;
    let wrong_root: Wrong<usize>;
    let absolute: ::core::option::Option<usize>;
    let absolute_option: ::Option<usize>;
}
mod disabled_owner {
    #![no_implicit_prelude]
    type Pair = (usize, Option<usize>);
    fn probe() { let nested_disabled: Pair; }
}
mod conditional_owner {
    #![cfg(feature = "maybe")]
    fn probe() { let inner_activation: Option<usize>; }
}
fn grouped_imports() {
    use core::option::{Option as FirstChoice, Option as SecondChoice, Option as ThirdChoice};
    let grouped: ThirdChoice<usize>;
}
"#;
        let tree = parse(source);
        let root = tree.root_node();
        let index = RustOwnershipIndex::build(root, source, 100_000, |_| Ok::<_, ()>(())).unwrap();
        let declared_type = |name: &str| {
            let mut stack = vec![root];
            while let Some(node) = stack.pop() {
                if matches!(node.kind(), "let_declaration" | "parameter")
                    && node
                        .child_by_field_name("pattern")
                        .is_some_and(|pattern| rust_node_text(pattern, source) == name)
                {
                    return node.child_by_field_name("type").expect("annotated binding");
                }
                stack.extend(named_children(node));
            }
            panic!("missing test binding {name}");
        };
        for name in ["direct", "pair", "size", "rebased", "rhs_rebased"] {
            let ty = declared_type(name);
            let components = index
                .tuple_component_types_bounded(ty, |_| Ok::<_, ()>(()))
                .unwrap()
                .unwrap();
            assert_eq!(components.len(), 2, "{name}");
            assert_eq!(rust_node_text(components[0], source), "usize", "{name}");
            assert_eq!(
                index
                    .classify_type_bounded(ty, |_| Ok::<_, ()>(()))
                    .unwrap(),
                RustOwnershipClass::AggregateCopy,
                "{name}"
            );
            for component in components {
                assert!(
                    matches!(
                        index
                            .classify_type_bounded(component, |_| Ok::<_, ()>(()))
                            .unwrap(),
                        RustOwnershipClass::ScalarCopy | RustOwnershipClass::AggregateCopy
                    ),
                    "{name}"
                );
            }
        }
        let forward = index
            .tuple_component_types_bounded(declared_type("forward"), |_| Ok::<_, ()>(()))
            .unwrap()
            .unwrap();
        assert_eq!(
            rust_node_text(forward[1], source),
            "bool",
            "local item shadows before its declaration"
        );
        for name in ["optional", "nested", "absolute", "grouped"] {
            assert_eq!(
                index
                    .classify_type_bounded(declared_type(name), |_| Ok::<_, ()>(()))
                    .unwrap(),
                RustOwnershipClass::AggregateCopy,
                "{name}"
            );
        }
        for name in ["alias_reference", "borrowed"] {
            assert_eq!(
                index
                    .classify_type_bounded(declared_type(name), |_| Ok::<_, ()>(()))
                    .unwrap(),
                RustOwnershipClass::SharedReference,
                "{name}"
            );
            assert!(
                index
                    .tuple_component_types_bounded(declared_type(name), |_| Ok::<_, ()>(()))
                    .unwrap()
                    .is_err(),
                "{name}"
            );
        }
        for name in [
            "local_option",
            "ambiguous",
            "conditional",
            "generic_parameter",
            "wrong_root",
            "mutable_payload",
            "unknown_payload",
            "inert_is_not_copy",
            "other_generic",
            "absolute_option",
            "nested_disabled",
            "inner_activation",
            "macro_scope",
            "wildcard",
            "too_many_arguments",
            "non_type_argument",
            "generic_primitive",
            "generic_payload",
            "shadowed_primitive",
            "shadowed_payload",
        ] {
            assert!(
                matches!(
                    index
                        .classify_type_bounded(declared_type(name), |_| Ok::<_, ()>(()))
                        .unwrap(),
                    RustOwnershipClass::Incomplete(_)
                ),
                "{name}"
            );
        }
        assert_eq!(
            index
                .tuple_component_types_bounded(declared_type("cycle"), |_| Ok::<_, ()>(()))
                .unwrap(),
            Err(RustOwnershipIncomplete::CyclicNominal)
        );
        let mut charged = 0;
        assert!(
            index
                .tuple_component_types_bounded(declared_type("size"), |work| {
                    charged += work;
                    if charged > 4 { Err(()) } else { Ok(()) }
                })
                .is_err()
        );
        let mut worked = false;
        assert!(
            index
                .classify_type_bounded(declared_type("size"), |work| {
                    if work == 0 && worked {
                        return Err(());
                    }
                    worked |= work != 0;
                    Ok(())
                })
                .is_err(),
            "a terminal stop cannot publish Copy"
        );
        // Nested ownership evaluation revisits ancestry for each component.
        // Interrupt those actual parent walks, rather than only the initial
        // root admission or a later type-head lookup.
        let nested_source = "unsafe fn probe(value: ((((u8,),),),)) {}";
        let nested_tree = parse(nested_source);
        let nested_type = type_named(nested_tree.root_node(), nested_source, "u8");
        let mut macro_work = 0;
        assert_eq!(
            has_macro_ancestor_bounded(nested_type, &mut |work| {
                macro_work += work;
                if macro_work == 3 { Err(()) } else { Ok(()) }
            }),
            Err(())
        );
        assert_eq!(macro_work, 3);
        let mut unsafe_work = 0;
        assert_eq!(
            has_unsafe_ancestor_bounded(nested_type, &mut |work| {
                unsafe_work += work;
                if unsafe_work == 3 { Err(()) } else { Ok(()) }
            }),
            Err(())
        );
        assert_eq!(unsafe_work, 3);
        assert!(has_unsafe_ancestor(nested_type));
        assert!(!has_macro_ancestor(nested_type));

        // Child scans must stop inside the helper, including alias admission
        // and reference payload evaluation after normalized ancestry succeeds.
        let inspection_source = "type Alias = u8; fn refs(value: & /* one */ /* two */ mut u8) {}";
        let inspection_tree = parse(inspection_source);
        let alias = inspection_tree.root_node().named_child(0).expect("alias");
        assert_eq!(alias.kind(), "type_item");
        assert_eq!(
            has_where_clause_bounded(alias, &mut |_| Err::<(), _>(())),
            Err(())
        );
        let reference = type_named(
            inspection_tree.root_node(),
            inspection_source,
            "& /* one */ /* two */ mut u8",
        );
        assert_eq!(
            reference_is_mutable_bounded(reference, &mut |_| Err::<(), _>(())),
            Err(())
        );
        assert_eq!(
            classify_reference_type_bounded(reference, &mut |_| Ok::<_, ()>(())),
            Ok(RustOwnershipClass::MutableReference)
        );
        let mut reference_work = 0;
        assert_eq!(
            classify_reference_type_bounded(reference, &mut |work| {
                reference_work += work;
                if reference_work == 2 { Err(()) } else { Ok(()) }
            }),
            Err(())
        );
        assert_eq!(reference_work, 2);

        // Stop inside the exact path walker, not in ownership ancestry.
        let absolute_type = declared_type("absolute");
        let head = absolute_type
            .child_by_field_name("type")
            .expect("Option constructor");
        let complete_path = rust_path_segments(head).expect("structured core Option path");
        assert_eq!(complete_path.len(), 3);
        let mut path_work = 0;
        assert!(
            rust_path_segments_bounded(head, |work| {
                path_work += work;
                if path_work >= 2 { Err(()) } else { Ok(()) }
            })
            .is_err(),
            "no partially retained path can escape a stop"
        );
        assert_eq!(path_work, 2);

        // The collector's post-owner check precedes its pending use-tree
        // stack. Permit several steps past that check, then interrupt the
        // real prefix/group traversal before it can finish collecting leaves.
        let mut pending = vec![root];
        let grouped_use = loop {
            let node = pending.pop().expect("grouped import fixture");
            if node.kind() == "use_declaration"
                && node
                    .child_by_field_name("argument")
                    .is_some_and(|argument| argument.kind() == "scoped_use_list")
            {
                break node;
            }
            pending.extend(named_children(node));
        };
        let leaves = crate::imports::rust_imports_with_visibility_from_use_declaration_bounded(
            grouped_use,
            source,
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert_eq!(leaves.len(), 3);
        assert_eq!(
            leaves
                .iter()
                .map(|leaf| leaf.import.info.alias.as_deref())
                .collect::<Vec<_>>(),
            vec![
                Some("FirstChoice"),
                Some("SecondChoice"),
                Some("ThirdChoice")
            ]
        );
        let mut after_owner_setup = false;
        let mut tree_steps = 0;
        let stopped = crate::imports::rust_imports_with_visibility_from_use_declaration_bounded(
            grouped_use,
            source,
            |work| {
                if work == 0 {
                    after_owner_setup = true;
                }
                if after_owner_setup && work != 0 {
                    tree_steps += 1;
                    if tree_steps == 6 {
                        return Err(());
                    }
                }
                Ok(())
            },
        );
        assert!(after_owner_setup);
        assert_eq!(tree_steps, 6);
        assert!(
            stopped.is_err(),
            "no partial leaf list is a complete import answer"
        );

        let disabled_source = "#![no_implicit_prelude]\nfn f(value: Option<usize>) {}";
        let disabled_tree = parse(disabled_source);
        let disabled_index =
            RustOwnershipIndex::build(disabled_tree.root_node(), disabled_source, 100_000, |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
        let ty = named_children(disabled_tree.root_node())
            .into_iter()
            .find(|node| node.kind() == "function_item")
            .unwrap()
            .child_by_field_name("parameters")
            .unwrap()
            .named_child(0)
            .unwrap()
            .child_by_field_name("type")
            .unwrap();
        assert!(matches!(
            disabled_index
                .classify_type_bounded(ty, |_| Ok::<_, ()>(()))
                .unwrap(),
            RustOwnershipClass::Incomplete(_)
        ));

        // #5911: Copy component types and a tentative local ID do not prove
        // a bare pattern name binds. In particular, a unit constant can be an
        // irrefutable pattern. These controls exercise the independent scope
        // proof without consulting either ownership or the local inventory.
        let binding_source = r#"
const UNIT: () = ();
static STATIC_UNIT: () = ();
struct Empty;
enum Choice { Zero }
fn unit_control(sh: ((), usize)) { let (UNIT, low) = sh; }
fn variable_control(sh: ((), usize)) { let (unit, mut low) = sh; }
fn rebound(a: usize, b: usize) { let (a, b) = (b, a); }
fn prior_local(sh: ((), usize)) { let unit = (); let (unit, low) = sh; }
fn raw_constant(sh: ((), usize)) { let (r#UNIT, low) = sh; }
fn raw_binding(sh: ((), usize)) { let (r#plain, low) = sh; }
fn forward_const(sh: ((), usize)) {
    let (FORWARD, low) = sh;
    const FORWARD: () = ();
}
fn static_control(sh: ((), usize)) { let (STATIC_UNIT, low) = sh; }
fn constructor_control(sh: (Empty, usize)) { let (Empty, low) = sh; }
fn imported(sh: ((), usize)) {
    use crate::UNIT as Imported;
    let (Imported, low) = sh;
}
fn imported_variant(sh: (Choice, usize)) {
    use crate::Choice::Zero;
    let (Zero, low) = sh;
}
fn wildcard(sh: (Choice, usize)) {
    use crate::Choice::*;
    let (Zero, low) = sh;
}
fn late_wildcard(sh: ((), usize)) {
    let (fresh, low) = sh;
    use crate::unknown::*;
}
fn prelude(sh: (Option<usize>, usize)) { let (None, low) = sh; }
fn generic<const N: usize>(sh: (usize, usize)) { let (N, low) = sh; }
fn conditional(sh: ((), usize)) {
    #[cfg(feature = "maybe")]
    const CONDITIONAL: () = ();
    let (CONDITIONAL, low) = sh;
}
fn macro_scope(sh: ((), usize)) { opaque!(); let (fresh, low) = sh; }
fn late_macro(sh: ((), usize)) { let (fresh, low) = sh; opaque!(); }
mod container {
    const NESTED: () = ();
    fn nested(sh: ((), usize)) { let (NESTED, low) = sh; }
}
struct Owner;
impl Owner {
    fn associated(sh: ((), usize)) { let (fresh, low) = sh; }
}
"#;
        let binding_tree = parse(binding_source);
        let binding_root = binding_tree.root_node();
        let pattern_in = |function: &str, name: &str| {
            let mut pending = vec![binding_root];
            while let Some(node) = pending.pop() {
                if node.kind() == "function_item"
                    && node
                        .child_by_field_name("name")
                        .is_some_and(|node| rust_node_text(node, binding_source) == function)
                {
                    let body = node.child_by_field_name("body").expect("fixture body");
                    for declaration in named_children(body) {
                        if declaration.kind() != "let_declaration" {
                            continue;
                        }
                        let pattern = declaration.child_by_field_name("pattern").unwrap();
                        if pattern.kind() != "tuple_pattern" {
                            continue;
                        }
                        for leaf in named_children(pattern) {
                            if rust_node_text(leaf, binding_source) == name {
                                return leaf;
                            }
                        }
                    }
                    panic!("missing tuple leaf {function}::{name}");
                }
                pending.extend(named_children(node));
            }
            panic!("missing function {function}");
        };
        for (function, name, expected) in [
            ("unit_control", "UNIT", false),
            ("unit_control", "low", true),
            ("variable_control", "unit", true),
            ("variable_control", "mut low", true),
            ("rebound", "a", true),
            ("rebound", "b", true),
            ("prior_local", "unit", true),
            ("raw_constant", "UNIT", false),
            ("raw_binding", "plain", true),
            ("forward_const", "FORWARD", false),
            ("static_control", "STATIC_UNIT", false),
            ("constructor_control", "Empty", false),
            ("imported", "Imported", false),
            ("imported", "low", true),
            ("imported_variant", "Zero", false),
            ("wildcard", "Zero", false),
            ("late_wildcard", "fresh", false),
            ("prelude", "None", false),
            ("generic", "N", false),
            ("conditional", "CONDITIONAL", false),
            ("macro_scope", "fresh", false),
            ("late_macro", "fresh", false),
            ("nested", "NESTED", false),
            ("associated", "fresh", false),
        ] {
            let leaf = pattern_in(function, name);
            assert_eq!(
                crate::lexical_scope::rust_pattern_identifier_binding_bounded(
                    binding_root,
                    binding_source,
                    leaf,
                    &mut |_| Ok::<_, ()>(()),
                ),
                Ok(expected),
                "{function}::{name}",
            );
        }
        let mut_leaf = pattern_in("variable_control", "mut low");
        let mut_name = named_children(mut_leaf)
            .into_iter()
            .find(|node| node.kind() == "identifier")
            .unwrap();
        assert_eq!(
            crate::lexical_scope::rust_pattern_identifier_binding_bounded(
                binding_root,
                binding_source,
                mut_name,
                &mut |_| Ok::<_, ()>(()),
            ),
            Ok(true),
        );

        // Stop at the final observation of an otherwise successful proof, so
        // neither completed scope traversal nor a tentative ID can hide a late
        // cancellation. This necessarily reaches beyond ancestor enumeration.
        let leaf = pattern_in("imported", "low");
        let mut complete_calls = 0;
        assert_eq!(
            crate::lexical_scope::rust_pattern_identifier_binding_bounded(
                binding_root,
                binding_source,
                leaf,
                &mut |_| {
                    complete_calls += 1;
                    Ok::<_, ()>(())
                },
            ),
            Ok(true),
        );
        let mut stopped_calls = 0;
        assert_eq!(
            crate::lexical_scope::rust_pattern_identifier_binding_bounded(
                binding_root,
                binding_source,
                leaf,
                &mut |_| {
                    stopped_calls += 1;
                    if stopped_calls == complete_calls {
                        Err(())
                    } else {
                        Ok(())
                    }
                },
            ),
            Err(()),
        );
        assert_eq!(stopped_calls, complete_calls);
    }

    #[test]
    fn charge_callback_bounds_scan_and_fixed_point() {
        let tree = parse("struct A(u8);");
        let mut charges = 0usize;
        let result =
            RustOwnershipIndex::build(tree.root_node(), "struct A(u8);", 100_000, |work| {
                charges += work;
                if charges > 2 { Err(()) } else { Ok(()) }
            });
        assert!(result.is_err());
        assert!(charges > 0);
    }
    use crate::lexical_scope::RustGlobTypeName;

    fn outermost_type_with_suffix<'tree>(
        root: Node<'tree>,
        source: &str,
        suffix: &str,
    ) -> Node<'tree> {
        all_type_nodes(root)
            .into_iter()
            .filter(|node| rust_node_text(*node, source).ends_with(suffix))
            .find(|node| !node.parent().is_some_and(|parent| is_type_node(parent)))
            .unwrap_or_else(|| panic!("type ending in {suffix:?} not found"))
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16487: a glob sibling of a value import silently closed the standard path"
    )]
    fn standard_path_with_glob_absence_proves_through_a_glob() {
        for (source, target_name, expected_asked) in [
            (
                "use local_mod::*; fn f() { let _value: std::sync::Mutex; }",
                "std::sync::Mutex",
                "std",
            ),
            (
                "use std::sync::Mutex; fn f() { use local_mod::*; let _value: Mutex; }",
                "Mutex",
                "Mutex",
            ),
        ] {
            let tree = parse(source);
            let root = tree.root_node();
            let index =
                RustOwnershipIndex::build(root, source, 100_000, |_| Ok::<_, ()>(())).unwrap();
            let path = if target_name.contains("::") {
                outermost_type_with_suffix(root, source, target_name)
            } else {
                type_named(root, source, target_name)
            };
            assert!(
                !index.resolves_standard_path(path, &["std", "sync", "Mutex"]),
                "a source-only proof never clears a glob: {source}"
            );

            let mut asked = Vec::new();
            let mut oracle = |_: usize, key: &RustGlobTypeName| {
                asked.push(key.name.clone());
                true
            };
            assert!(
                index.resolves_standard_path_with_glob_absence(
                    path,
                    &["std", "sync", "Mutex"],
                    Some(&mut oracle)
                ),
                "{source}"
            );
            assert_eq!(asked, [expected_asked], "{source}");
            assert!(
                !index.resolves_standard_path(path, &["std", "sync", "Mutex"]),
                "a selected proof must not leak into the source-only cache: {source}"
            );

            let mut deny_oracle = |_: usize, key: &RustGlobTypeName| key.name != expected_asked;
            assert!(
                !index.resolves_standard_path_with_glob_absence(
                    path,
                    &["std", "sync", "Mutex"],
                    Some(&mut deny_oracle)
                ),
                "a denied {expected_asked} glob name fails closed: {source}"
            );
        }

        // Preserve #16545 on master verbatim in PR 1: a same-scope import next
        // to a glob stays OpenGlobInventory; PR 2 owns closing same-scope globs
        // for import candidates under the R10 pair.
        let same_scope = "use std::sync::Mutex; use local_mod::*; fn f() { let _value: Mutex; }";
        let tree = parse(same_scope);
        let root = tree.root_node();
        let index =
            RustOwnershipIndex::build(root, same_scope, 100_000, |_| Ok::<_, ()>(())).unwrap();
        let path = type_named(root, same_scope, "Mutex");
        let mut allow_all = |_: usize, _: &RustGlobTypeName| true;
        assert!(
            !index.resolves_standard_path_with_glob_absence(
                path,
                &["std", "sync", "Mutex"],
                Some(&mut allow_all)
            ),
            "PR 1 keeps #16545 same-scope import+glob refusal intact"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16487: a value-only binding next to a glob acquired a standard identity"
    )]
    fn standard_path_with_glob_absence_stays_closed_for_value_only_bindings() {
        let source = "use local_mod::*; fn Mutex() {} fn f() { Mutex(); }";
        let tree = parse(source);
        let root = tree.root_node();
        let index = RustOwnershipIndex::build(root, source, 100_000, |_| Ok::<_, ()>(())).unwrap();
        let mut path = None;
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.kind() == "call_expression"
                && let Some(function) = node.child_by_field_name("function")
            {
                path = Some(function);
            }
            pending.extend(named_children(node));
        }
        let path = path.expect("value-only call");
        let mut oracle = |_: usize, _: &RustGlobTypeName| true;
        assert!(!index.resolves_standard_path_with_glob_absence(
            path,
            &["std", "sync", "Mutex"],
            Some(&mut oracle)
        ));
        let mut oracle = |_: usize, _: &RustGlobTypeName| false;
        assert!(!index.resolves_standard_path_with_glob_absence(
            path,
            &["std", "sync", "Mutex"],
            Some(&mut oracle)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16487: an absolute standard root was proved without clearing the glob"
    )]
    fn standard_path_with_glob_absence_proves_an_absolute_root() {
        let source = "use local_mod::*; fn f() { let _value: ::std::sync::Mutex; }";
        let tree = parse(source);
        let root = tree.root_node();
        let index = RustOwnershipIndex::build(root, source, 100_000, |_| Ok::<_, ()>(())).unwrap();
        let path = outermost_type_with_suffix(root, source, "std::sync::Mutex");
        assert!(!index.resolves_standard_path(path, &["std", "sync", "Mutex"]));
        let mut oracle = |_: usize, _: &RustGlobTypeName| true;
        assert!(index.resolves_standard_path_with_glob_absence(
            path,
            &["std", "sync", "Mutex"],
            Some(&mut oracle)
        ));
        let mut oracle = |_: usize, key: &RustGlobTypeName| key.name != "std";
        assert!(!index.resolves_standard_path_with_glob_absence(
            path,
            &["std", "sync", "Mutex"],
            Some(&mut oracle)
        ));
        // Certification is still an assumption of the certified predicate.
        let mut oracle = |_: usize, _: &RustGlobTypeName| true;
        assert!(!index.resolves_certified_standard_path_with_glob_absence(
            path,
            &["std", "sync", "Mutex"],
            Some(&mut oracle)
        ));
        index.with_lexical_no_items_guards(&[], &[RustStandardRoot::Std], || {
            let mut oracle = |_: usize, _: &RustGlobTypeName| true;
            assert!(index.resolves_certified_standard_path_with_glob_absence(
                path,
                &["std", "sync", "Mutex"],
                Some(&mut oracle)
            ));
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a derived item made the rest of its scope unusable to a standard path"
    )]
    fn guarded_builtin_derive_clears_a_standard_path() {
        let source = "#[derive(Clone, Default)] struct Mutex; fn f() { let _v: std::sync::Mutex; }";
        let tree = parse(source);
        let root = tree.root_node();
        let index = RustOwnershipIndex::build(root, source, 100_000, |_| Ok::<_, ()>(())).unwrap();
        let path = type_named(root, source, "std::sync::Mutex");
        let derive = {
            let mut pending = vec![root];
            let mut found = None;
            while let Some(node) = pending.pop() {
                if node.kind() == "struct_item"
                    && node
                        .child_by_field_name("name")
                        .is_some_and(|name| rust_node_text(name, source) == "Mutex")
                {
                    found = Some(node);
                }
                pending.extend(named_children(node));
            }
            found.expect("derived struct")
        };
        assert!(
            !index.resolves_standard_path(path, &["std", "sync", "Mutex"]),
            "without a guard the derived item still closes the scope"
        );
        index.with_lexical_no_items_guards(&[derive], &[], || {
            assert!(index.resolves_standard_path(path, &["std", "sync", "Mutex"]));
        });
        assert!(
            !index.resolves_standard_path(path, &["std", "sync", "Mutex"]),
            "the base proof is restored after the guarded lowering"
        );
    }
}

#[cfg(test)]
mod reference_grammar_boundary {
    use super::*;
    use crate::test_helpers::{PATH_GRAMMAR_SOURCE, grammar_node, parse_rust};

    #[test]
    fn reference_grammar_fields_and_byte_spans() {
        let tree = parse_rust(PATH_GRAMMAR_SOURCE);
        assert!(!tree.root_node().has_error());
        // kind, reference bytes/text, operand field, operand bytes/kind/text,
        // mutable_specifier bytes. The inner &mut T is a separate grammar node.
        for (kind, start, end, text, field, a, b, operand_kind, operand, mutable) in [
            (
                "reference_type",
                145,
                147,
                "&T",
                "type",
                146,
                147,
                "type_identifier",
                "T",
                None,
            ),
            (
                "reference_type",
                152,
                158,
                "&mut T",
                "type",
                157,
                158,
                "type_identifier",
                "T",
                Some((153, 156)),
            ),
            (
                "reference_type",
                163,
                170,
                "&&mut T",
                "type",
                164,
                170,
                "reference_type",
                "&mut T",
                None,
            ),
            (
                "reference_type",
                164,
                170,
                "&mut T",
                "type",
                169,
                170,
                "type_identifier",
                "T",
                Some((165, 168)),
            ),
            (
                "reference_type",
                175,
                185,
                "&'a mut \u{0394}",
                "type",
                183,
                185,
                "type_identifier",
                "\u{0394}",
                Some((179, 182)),
            ),
            (
                "reference_expression",
                338,
                344,
                "&value",
                "value",
                339,
                344,
                "identifier",
                "value",
                None,
            ),
            (
                "reference_expression",
                354,
                365,
                "&mut *value",
                "value",
                359,
                365,
                "unary_expression",
                "*value",
                Some((355, 358)),
            ),
        ] {
            let node = grammar_node(tree.root_node(), kind, start, end, text);
            let operand = grammar_node(tree.root_node(), operand_kind, a, b, operand);
            assert_eq!(node.child_by_field_name(field), Some(operand));
            assert_eq!(rust_reference_is_mutable(node), mutable.is_some());
            assert_eq!(has_mutable_reference_specifier(node), mutable.is_some());
            if kind == "reference_type" {
                assert_eq!(rust_reference_type_referent(node), Some(operand));
                assert_eq!(rust_reference_expression_value(node), None);
            } else {
                assert_eq!(rust_reference_expression_value(node), Some(operand));
                assert_eq!(rust_reference_type_referent(node), None);
            }
            let mut cursor = node.walk();
            let specifier = node
                .named_children(&mut cursor)
                .find(|child| child.kind() == "mutable_specifier");
            assert_eq!(specifier.map(|n| (n.start_byte(), n.end_byte())), mutable);
            if let Some(specifier) = specifier {
                assert_eq!(
                    specifier.utf8_text(PATH_GRAMMAR_SOURCE.as_bytes()).unwrap(),
                    "mut"
                );
                assert_ne!(specifier, operand);
            }
        }
        let lifetime = grammar_node(tree.root_node(), "lifetime", 176, 178, "'a");
        assert_eq!(lifetime.parent().unwrap().kind(), "reference_type");
    }
}

#[cfg(test)]
mod ownership_evidence_boundaries {
    use super::*;

    #[test]
    fn ownership_payload_identity_and_reference_boundaries() {
        // Contradictory Copy claims must still inspect named fields and nested
        // references; a mutable reference never supplies a Copy payload proof.
        // Negative non-Copy impls provide no positive destructor/clone evidence.
        // The crate-qualified custom trait bypasses local-head rejection,
        // keeping the standard-trait identity check observable.
        let source = concat!(
            "#[derive(core::marker::Copy, core::clone::Clone)] struct Shared { field: &'static u8 }\n",
            "#[derive(core::marker::Copy, core::clone::Clone)] struct Mutable { field: &'static mut u8 }\n",
            "#[derive(core::marker::Copy, core::clone::Clone)] struct Tuple(&'static mut u8);\n",
            "struct NegativeDrop; impl !core::ops::Drop for NegativeDrop {}\n",
            "struct NegativeClone; impl core::marker::Copy for NegativeClone {} impl !core::clone::Clone for NegativeClone {}\n",
            "mod custom { pub trait Copy {} } struct Wrong; impl crate::custom::Copy for Wrong {} impl core::clone::Clone for Wrong {}\n",
            "fn types(a: Shared, b: Mutable, c: Tuple, d: NegativeDrop, e: NegativeClone, f: Wrong, x: &u8, y: &mut u8) {}\n",
            "unsafe trait UnsafeTrait { fn safe_method() { helper(); } }\n",
            "unsafe impl UnsafeTrait for Shared { fn safe_method() { helper(); } }\n",
            "unsafe fn unsafe_function() { helper(); }\n",
        );
        let tree = crate::test_helpers::parse_rust(source);
        assert!(!tree.root_node().has_error());
        let mut nodes = Vec::new();
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            nodes.push(node);
            pending.extend(named_children(node));
        }
        let index =
            RustOwnershipIndex::build(tree.root_node(), source, 100_000, |_| Ok::<_, ()>(()))
                .unwrap();
        let parameters = nodes
            .iter()
            .copied()
            .filter(|node| node.kind() == "parameter")
            .map(|node| node.child_by_field_name("type").unwrap())
            .collect::<Vec<_>>();
        for (name, expected) in [
            ("Shared", RustOwnershipClass::AggregateCopy),
            ("Mutable", RustOwnershipClass::Move),
            ("Tuple", RustOwnershipClass::Move),
            (
                "NegativeDrop",
                RustOwnershipClass::Incomplete(RustOwnershipIncomplete::UnsupportedType),
            ),
            (
                "NegativeClone",
                RustOwnershipClass::Incomplete(RustOwnershipIncomplete::WrongTraitIdentity),
            ),
            (
                "Wrong",
                RustOwnershipClass::Incomplete(RustOwnershipIncomplete::WrongTraitIdentity),
            ),
        ] {
            let ty = parameters
                .iter()
                .copied()
                .find(|node| rust_node_text(*node, source) == name)
                .unwrap();
            assert_eq!(index.classify_type(ty), expected, "{name}");
        }
        // Reflexive coercions preserve alias identity for both mutabilities.
        for (text, expected) in [
            ("&u8", RustReferenceCoercion::SharedAlias),
            ("&mut u8", RustReferenceCoercion::MutableAlias),
        ] {
            let ty = parameters
                .iter()
                .copied()
                .find(|node| rust_node_text(*node, source) == text)
                .unwrap();
            assert_eq!(ty.kind(), "reference_type");
            assert_eq!(
                ty.child_by_field_name("type").unwrap().kind(),
                "primitive_type"
            );
            assert_eq!(index.classify_reference_coercion(ty, ty), expected);
        }
        // Unsafe traits and impls do not make safe method bodies unsafe.
        let mut unsafe_contexts = nodes
            .iter()
            .copied()
            .filter(|node| node.kind() == "call_expression")
            .map(|node| (node.start_byte(), rust_node_is_in_unsafe_context(node)))
            .collect::<Vec<_>>();
        unsafe_contexts.sort_unstable();
        assert_eq!(
            unsafe_contexts
                .into_iter()
                .map(|(_, value)| value)
                .collect::<Vec<_>>(),
            [false, false, true]
        );
    }
}
