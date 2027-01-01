//! Query-local Rust implementation evidence for modeled method competition.
//!
//! Absence is a proof, never the absence of a positive row. The artifact
//! inventories close only their source set; workspace impls are checked too.

use brokk_bifrost_semantic_model::analyzer::semantic_model::ReceiverAdjustmentModelExt;

use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelNamespace;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedModelAuthority;

use crate::analyzer::RustAnalyzer;
use crate::analyzer::semantic_model::{
    GenericTraitBound, ImplementedTraitFact, MemberFact, RustSelfPattern, SemanticModelSymbol,
    TypeRef,
};
use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::{
    SemanticModelOverlay, owner_declaration,
};
use brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels;
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_rust::declarations::rust_node_text;
use brokk_bifrost_rust::graph_support::RustFactSource;
use brokk_bifrost_rust::header_evidence::Implements;
use brokk_bifrost_semantic_model::analyzer::semantic_model::model::{
    additional_implementation_may_apply, provably_does_not_implement,
};
use std::sync::Arc;

type LoweredSourceType = (Option<Arc<SemanticModelSymbol>>, TypeRef);

/// Select the catalog's Deref identity, never an unqualified spelling.
fn catalog_deref_trait(overlay: &dyn SelectedModelAuthority) -> Option<Arc<SemanticModelSymbol>> {
    overlay
        .rust_deref_type_named("core.ops.Deref")
        .or_else(|| overlay.rust_deref_type_named("std.ops.Deref"))
}

pub(super) fn catalog_owner(
    overlay: &dyn SelectedModelAuthority,
    ty: &TypeRef,
) -> Option<Arc<SemanticModelSymbol>> {
    match ty {
        TypeRef::Named { name, .. } => {
            if super::call_conversion::primitive_for_spelling(name).is_some() {
                overlay.rust_deref_type_named(&format!("core.primitive.{name}"))
            } else {
                overlay.rust_deref_type_named(name)
            }
        }
        TypeRef::Declared { id, .. } => overlay.rust_deref_type_id(id),
        TypeRef::Slice { .. } => overlay.rust_deref_type_named("core.primitive.slice"),
        TypeRef::FixedArray { .. } => overlay.rust_deref_type_named("core.primitive.array"),
        TypeRef::Tuple { elements } if elements.is_empty() => overlay
            .rust_deref_type_named("core.primitive.unit")
            .or_else(|| overlay.rust_deref_type_named("core.primitive.tuple")),
        _ => None,
    }
}

fn catalog_member(
    active: &ResolvedActiveSemanticModels,
    symbol: &SemanticModelSymbol,
) -> Option<Arc<MemberFact>> {
    let mut records = active.all_member_records_with_id(&symbol.id);
    if let Some(open) = records.open_for_language(&symbol.language) {
        let _cause = SemanticModelOverlay::record_open_proof(
            open,
            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelTraitMember,
        );
        return None;
    }
    records
        .rows
        .find(|record| record.shard.manifest.semantic_sha256 == symbol.provenance.pack_digest)
        .map(|record| record.into_record())
}

fn catalog_deref_adjustment(
    overlay: &dyn SelectedModelAuthority,
    active: &ResolvedActiveSemanticModels,
    receiver: &SemanticModelSymbol,
) -> Option<crate::analyzer::semantic_model::ReceiverAdjustment> {
    if receiver.provenance.pack_id != "bifrost.rust-stdlib"
        || receiver.provenance.extraction.is_none()
    {
        return None;
    }
    let deref = catalog_deref_trait(overlay)?;
    let family = overlay.rust_deref_members(&receiver.id)?;
    let mut selected = None;
    for symbol in &family {
        if symbol.name != "deref" {
            continue;
        }
        let member = catalog_member(active, symbol)?;
        let Some(implemented) = member.implemented_trait.as_ref() else {
            continue;
        };
        if !catalog_owner(overlay, implemented).is_some_and(|owner| owner.id == deref.id) {
            continue;
        }
        if selected.replace(member).is_some() {
            return None;
        }
    }
    let member = selected?;
    if !matches!(
        member.self_form,
        Some(crate::analyzer::semantic_model::RustSelfForm::Shared)
    ) || !member
        .signature
        .as_ref()
        .is_some_and(|signature| signature.parameters.is_empty())
    {
        return None;
    }
    let crate::analyzer::semantic_model::Locator::Artifact { path, symbol } = &member.locator
    else {
        return None;
    };
    let matched = active.procedure_summaries_for(
        crate::analyzer::semantic_model::ProcedureSummaryTargetKey::new(
            "rust", path, symbol, true, 0,
        ),
    );
    if matched.applicability
        != crate::analyzer::semantic_model::ProcedureSummaryApplicability::Complete
        || matched.disposition
            != crate::analyzer::semantic_model::SemanticModelMatchDisposition::Unique
    {
        return None;
    }
    let [summary] = matched.records.as_slice() else {
        return None;
    };
    let adjustment = crate::analyzer::semantic_model::ReceiverAdjustment::from_selected(
        &member,
        &summary.record,
    )?;
    Some(adjustment)
}

fn catalog_is_open_type_shape(ty: &TypeRef) -> bool {
    matches!(
        ty,
        TypeRef::Unknown
            | TypeRef::TypeParameter { .. }
            | TypeRef::Projection { .. }
            | TypeRef::Array { .. }
            | TypeRef::Wildcard { .. }
            | TypeRef::Function { .. }
            | TypeRef::Map { .. }
            | TypeRef::Channel { .. }
    )
}

fn catalog_scalar_primitive_name(ty: &TypeRef) -> Option<&str> {
    let TypeRef::Named {
        name, arguments, ..
    } = ty
    else {
        return None;
    };
    if !arguments.is_empty() {
        return None;
    }
    if super::call_conversion::primitive_for_spelling(name).is_some() {
        return Some(name.as_str());
    }
    name.strip_prefix("core.primitive.")
        .or_else(|| name.strip_prefix("std.primitive."))
        .filter(|short| super::call_conversion::primitive_for_spelling(short).is_some())
}

fn catalog_canonicalize_builtin_shape(
    overlay: &dyn SelectedModelAuthority,
    ty: TypeRef,
) -> TypeRef {
    match &ty {
        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
            let name = match &ty {
                TypeRef::Named { name, .. } => Some(name.clone()),
                TypeRef::Declared { .. } => {
                    catalog_owner(overlay, &ty).map(|s| s.qualified_name.clone())
                }
                _ => None,
            };
            match name.as_deref() {
                Some("core.primitive.slice" | "std.primitive.slice") => TypeRef::Slice {
                    element: Box::new(arguments.first().cloned().unwrap_or(TypeRef::Unknown)),
                },
                Some("core.primitive.array" | "std.primitive.array") => TypeRef::FixedArray {
                    element: Box::new(arguments.first().cloned().unwrap_or(TypeRef::Unknown)),
                    length: "_".to_owned(),
                },
                Some("core.primitive.unit" | "std.primitive.unit") if arguments.is_empty() => {
                    TypeRef::Tuple {
                        elements: Vec::new(),
                    }
                }
                Some(prim_name)
                    if arguments.is_empty()
                        && matches!(&ty, TypeRef::Declared { .. })
                        && prim_name
                            .strip_prefix("core.primitive.")
                            .or_else(|| prim_name.strip_prefix("std.primitive."))
                            .is_some_and(|short| {
                                short == "str"
                                    || short == "never"
                                    || super::call_conversion::primitive_for_spelling(short)
                                        .is_some()
                            }) =>
                {
                    let short = prim_name
                        .strip_prefix("core.primitive.")
                        .or_else(|| prim_name.strip_prefix("std.primitive."))
                        .expect("checked prefix");
                    TypeRef::Named {
                        name: format!("core.primitive.{short}"),
                        arguments: Vec::new(),
                        nullable: false,
                    }
                }
                _ => ty,
            }
        }
        _ => ty,
    }
}

fn catalog_same_type_head(
    overlay: &dyn SelectedModelAuthority,
    left: &TypeRef,
    right: &TypeRef,
) -> Option<bool> {
    let left = catalog_canonicalize_builtin_shape(overlay, left.clone());
    let right = catalog_canonicalize_builtin_shape(overlay, right.clone());
    let left = &left;
    let right = &right;
    if catalog_is_open_type_shape(left) || catalog_is_open_type_shape(right) {
        return None;
    }
    let left_scalar = catalog_scalar_primitive_name(left);
    let right_scalar = catalog_scalar_primitive_name(right);
    if let (Some(l), Some(r)) = (left_scalar, right_scalar) {
        return Some(l == r);
    }
    let left_owner = catalog_owner(overlay, left)?;
    let right_owner = catalog_owner(overlay, right)?;
    if (left_owner.kind == crate::analyzer::semantic_model::SemanticModelSymbolKind::TypeAlias
        && super::call_conversion::modeled_primitive(&left_owner.qualified_name).is_none())
        || (right_owner.kind == crate::analyzer::semantic_model::SemanticModelSymbolKind::TypeAlias
            && super::call_conversion::modeled_primitive(&right_owner.qualified_name).is_none())
    {
        return None;
    }
    Some(left_owner.id == right_owner.id)
}

/// Model-only selection shared by legacy Deref and the selected receiver bridge.
/// The callback decides whether an otherwise matching impl's bounds are proved.
fn catalog_associated_type(
    overlay: &dyn SelectedModelAuthority,
    active: &ResolvedActiveSemanticModels,
    receiver: &SemanticModelSymbol,
    actual: &TypeRef,
    trait_: &SemanticModelSymbol,
    name: &str,
    mut proves_bounds: impl FnMut(
        &ImplementedTraitFact,
        &std::collections::HashMap<String, TypeRef>,
    ) -> bool,
) -> Option<TypeRef> {
    let declaration = owner_declaration(active, receiver)?;
    let mut target = None;
    let mut proven = false;
    for fact in &declaration.implemented_traits {
        if fact.is_negative
            || !catalog_owner(overlay, &fact.trait_type).is_some_and(|owner| owner.id == trait_.id)
        {
            continue;
        }
        let mut bindings = std::collections::HashMap::new();
        if let Some(pattern) = &fact.self_pattern {
            pattern
                .bind_type_arguments(actual, &mut bindings, |left, right| {
                    catalog_same_type_head(overlay, left, right)
                })
                .and_then(|matched| matched.then_some(()))?;
        }
        if matches!(&fact.trait_type, TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } if !arguments.is_empty())
        {
            return None;
        }
        bindings.insert("Self".into(), actual.clone());
        proven |= proves_bounds(fact, &bindings);
        let binding = fact
            .associated_types
            .iter()
            .find(|binding| binding.name == name)?;
        let found = substitute(&binding.r#type, &bindings, 16)?;
        if target.as_ref().is_some_and(|old| old != &found) {
            return None;
        }
        target = Some(found);
    }
    proven.then_some(target).flatten()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogDerefBounds {
    Unconditional,
    NeedsDeref(Vec<TypeRef>),
}

pub enum CatalogDerefAnswer {
    Proved {
        target: TypeRef,
        bounds_class: CatalogDerefBounds,
        certificate: Option<crate::analyzer::semantic_model::ReceiverAdjustment>,
    },
    NoImpl,
    Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel),
    Cancelled,
}

/// Resolve only from the active model. This does not discharge recursive Deref
/// obligations or consult workspace analysis.
///
/// `Proved` does not need closed impl inventories: by coherence at most one
/// `Deref` impl applies to a type, so a matching catalog impl whose bounds are
/// proved fixes the unique `Target` whatever other crates contain. The orphan
/// rule is NOT the argument: `&T`, `&mut T`, `Box<T>` and `Pin<T>` are
/// fundamental, so another crate may implement `Deref` for them over a local
/// type. For the same reason `NoImpl` is only a catalog fact, never proof that
/// no impl exists; the selected receiver hook answers it as incomplete.
pub fn catalog_deref_step(
    overlay: &dyn SelectedModelAuthority,
    active: &ResolvedActiveSemanticModels,
    receiver: &SemanticModelSymbol,
    actual: &TypeRef,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> CatalogDerefAnswer {
    if cancellation.is_cancelled() {
        return CatalogDerefAnswer::Cancelled;
    }
    let Some(deref) = catalog_deref_trait(overlay) else {
        return CatalogDerefAnswer::Incomplete(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTraitUnavailable,
        );
    };
    let Some(declaration) = owner_declaration(active, receiver) else {
        return CatalogDerefAnswer::Incomplete(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefOwnerUnavailable,
        );
    };
    if actual.contains_unknown()
        || actual.contains_erased_rust_type_equality()
        || !catalog_owner(overlay, actual).is_some_and(|owner| owner.id == receiver.id)
    {
        return CatalogDerefAnswer::Incomplete(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefSubjectUnknown,
        );
    }
    let mut any = false;
    let mut unknown_trait = false;
    for fact in &declaration.implemented_traits {
        if cancellation.is_cancelled() {
            return CatalogDerefAnswer::Cancelled;
        }
        let Some(owner) = catalog_owner(overlay, &fact.trait_type) else {
            unknown_trait = true;
            continue;
        };
        if owner.id == deref.id {
            if fact.is_negative || (fact.self_pattern.is_none() && !fact.type_parameters.is_empty())
            {
                return CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefSelectionIncomplete);
            }
            any = true;
        }
    }
    if !any {
        if unknown_trait {
            return CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTraitIdentityUnknown);
        }
        let Some(trait_declaration) = owner_declaration(active, &deref) else {
            return CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefFamilyIncomplete);
        };
        return if declaration.implemented_traits_complete
            && trait_declaration.generic_trait_impls_complete
            && trait_declaration.generic_trait_impls.is_empty()
        {
            CatalogDerefAnswer::NoImpl
        } else {
            CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefFamilyIncomplete)
        };
    }
    if declaration.implemented_traits.iter().any(|fact| {
        catalog_owner(overlay, &fact.trait_type).is_some_and(|owner| owner.id == deref.id)
            && fact.associated_types.iter().any(|binding| {
                binding.name == "Target" && matches!(binding.r#type, TypeRef::Projection { .. })
            })
    }) {
        return CatalogDerefAnswer::Incomplete(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefProjectionTarget,
        );
    }
    let mut classes = Vec::new();
    let mut unsupported = None;
    let target = catalog_associated_type(
        overlay,
        active,
        receiver,
        actual,
        &deref,
        "Target",
        |fact, bindings| {
            let mut obligations = Vec::new();
            for bound in &fact.bounds {
                if bound.maybe {
                    continue;
                }
                if matches!(
                    &bound.bound.trait_type,
                    TypeRef::Named { name, arguments, .. }
                        if arguments.is_empty() && matches!(name.as_str(), "core.marker.Sized" | "std.marker.Sized")
                ) {
                    unsupported = Some(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefSizedRelaxationUnknown);
                    return false;
                }
                let Some(bound_owner) = catalog_owner(overlay, &bound.bound.trait_type) else {
                    unsupported = Some(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefBoundUnsupported);
                    return false;
                };
                if bound_owner.id == deref.id {
                    if !matches!(&bound.subject, TypeRef::TypeParameter { name } if fact.type_parameters.contains(name))
                        || !matches!(&bound.bound.trait_type, TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } if arguments.is_empty())
                        || bound.bound.is_negative
                        || !bound.bound.bounds.is_empty()
                        || !bound.bound.associated_types.is_empty()
                    {
                        unsupported = Some(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefBoundUnsupported);
                        return false;
                    }
                    let Some(subject) = substitute(&bound.subject, bindings, 16) else {
                        unsupported = Some(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefBoundUnsupported);
                        return false;
                    };
                    obligations.push(subject);
                } else if matches!(
                    bound_owner.qualified_name.as_str(),
                    "core.marker.Sized" | "std.marker.Sized"
                ) {
                    // Rustdoc's TypeFact currently drops declaration-level ?Sized.
                    unsupported = Some(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefSizedRelaxationUnknown);
                    return false;
                } else {
                    unsupported = Some(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefBoundUnsupported);
                    return false;
                }
            }
            classes.push(if obligations.is_empty() {
                CatalogDerefBounds::Unconditional
            } else {
                CatalogDerefBounds::NeedsDeref(obligations)
            });
            true
        },
    );
    if cancellation.is_cancelled() {
        return CatalogDerefAnswer::Cancelled;
    }
    if let Some(reason) = unsupported {
        return CatalogDerefAnswer::Incomplete(reason);
    }
    if unknown_trait {
        return CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTraitIdentityUnknown);
    }
    let Some(trait_declaration) = owner_declaration(active, &deref) else {
        return CatalogDerefAnswer::Incomplete(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefFamilyIncomplete,
        );
    };
    for rule in &trait_declaration.generic_trait_impls {
        let mut bindings = std::collections::HashMap::new();
        match rule
            .self_pattern
            .bind_type_arguments(actual, &mut bindings, |left, right| {
                catalog_same_type_head(overlay, left, right)
            }) {
            Some(false) => continue,
            None => {
                return CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefGenericFamilyUnsupported);
            }
            Some(true) => {}
        }
        let represented = declaration.implemented_traits.iter().any(|fact| {
            fact.self_pattern.as_ref() == Some(&rule.self_pattern)
                && fact.type_parameters == rule.type_parameters
                && fact.bounds == rule.bounds
                && fact.is_negative == rule.implementation.is_negative
                && fact.trait_type == rule.implementation.trait_type
                && fact.associated_types == rule.implementation.associated_types
        });
        if !represented {
            return CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefGenericFamilyUnsupported);
        }
    }
    let Some(target) = target else {
        return CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefSelectionIncomplete);
    };
    if target.contains_unknown() || target.contains_erased_rust_type_equality() {
        return CatalogDerefAnswer::Incomplete(
            brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefTargetUnknown,
        );
    }
    let Some(first) = classes.first() else {
        return CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefSelectionIncomplete);
    };
    if classes.iter().any(|class| class != first) {
        return CatalogDerefAnswer::Incomplete(brokk_bifrost_resolution::resolution::model::FrozenLabel::CatalogDerefSelectionAmbiguous);
    }
    CatalogDerefAnswer::Proved {
        target,
        bounds_class: first.clone(),
        certificate: catalog_deref_adjustment(overlay, active, receiver),
    }
}

/// A trait member is not joined to the impl that produced it in legacy packs.
/// This is the single admission point for a future member-specific impl header.
pub(super) fn trait_member_applicability(
    _owner: &SemanticModelSymbol,
    declaration: &crate::analyzer::semantic_model::TypeFact,
    _receiver: &TypeRef,
    _member: Option<&MemberFact>,
) -> InherentMemberApplicability {
    if !declaration.type_parameters.is_empty()
        || declaration.name.starts_with("core.primitive.")
        || declaration.name.starts_with("std.primitive.")
    {
        InherentMemberApplicability::Unknown {
            stop_reason: "external_receiver_type_arguments_unknown",
            gap_detail: None,
        }
    } else {
        InherentMemberApplicability::Applicable
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum InherentMemberApplicability {
    Applicable,
    Inapplicable,
    Unknown {
        stop_reason: &'static str,
        gap_detail: Option<Box<str>>,
    },
}

/// Optional call-site evidence supplied by `modeled_members::select` when
/// evaluating inherent impl applicability (`#14617`, `#15332`).
pub(super) struct InherentCallContext<'a, 'tree> {
    pub file: &'a ProjectFile,
    pub source: &'a str,
    pub tree: &'tree tree_sitter::Tree,
    /// Written receiver type AST node when available (e.g. `Vec<LocalStruct>`).
    pub receiver_type_node: Option<tree_sitter::Node<'tree>>,
    /// Positional actual argument AST nodes (excluding `self` for method/UFCS calls).
    pub call_arguments: Option<&'a [tree_sitter::Node<'tree>]>,
    /// True only for bare-path receiverless associated calls (`Vec::new()`,
    /// `Box::new(val)`, `Wrapper::s_assoc()`) with no turbofish or bracketed type args.
    pub bare_unparameterized_qualifier: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoTrait {
    Unpin,
    Send,
    Sync,
}

/// Query-local structured type representation used only inside inherent bound
/// evaluation so workspace structs/enums and inferred numeric literals can prove
/// `Sized` / `Clone` without leaking synthetic names into `TypeRef`.
#[derive(Debug, Clone)]
enum BoundSubjectType {
    Model(TypeRef),
    /// A modeled generic nominal whose arguments may include workspace types
    /// (e.g. `Option<LocalClone>`, `Vec<LocalClone>`).
    ModelApplied {
        id: String,
        arguments: Vec<BoundSubjectType>,
    },
    /// An unsuffixed integer or float literal: every Rust numeric primitive
    /// satisfies `Sized`, `Clone`, and `Copy`, without fixing a concrete width.
    InferredNumeric,
    WorkspaceNominal {
        unit: CodeUnit,
        arguments: Vec<BoundSubjectType>,
    },
    ByRef {
        element: Box<BoundSubjectType>,
        /// `Some(false)` for `&T`, `Some(true)` for `&mut T`, `None` when erased.
        mutable: Option<bool>,
    },
    Pointer(Box<BoundSubjectType>),
    Slice(Box<BoundSubjectType>),
    FixedArray(Box<BoundSubjectType>),
    Tuple(Vec<BoundSubjectType>),
    /// A `dyn Trait` trait object: always `!Sized` and never `Clone`.
    TraitObject,
    Unknown,
}

impl BoundSubjectType {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }

    fn to_type_ref(&self) -> Option<TypeRef> {
        match self {
            Self::Model(ty) if !matches!(ty, TypeRef::Unknown) => Some(ty.clone()),
            Self::ModelApplied { id, arguments } => Some(TypeRef::Declared {
                id: id.clone(),
                arguments: arguments
                    .iter()
                    .map(|arg| arg.to_type_ref().unwrap_or(TypeRef::Unknown))
                    .collect(),
                nullable: false,
            }),
            Self::ByRef { element, .. } => Some(TypeRef::ByRef {
                element: Box::new(element.to_type_ref().unwrap_or(TypeRef::Unknown)),
                reference_kind: crate::analyzer::semantic_model::TypeRefReferenceKind::Lvalue,
            }),
            Self::Pointer(inner) => Some(TypeRef::Pointer {
                element: Box::new(inner.to_type_ref().unwrap_or(TypeRef::Unknown)),
            }),
            Self::Slice(inner) => Some(TypeRef::Slice {
                element: Box::new(inner.to_type_ref().unwrap_or(TypeRef::Unknown)),
            }),
            Self::FixedArray(inner) => Some(TypeRef::FixedArray {
                element: Box::new(inner.to_type_ref().unwrap_or(TypeRef::Unknown)),
                length: String::new(),
            }),
            Self::Tuple(elements) => Some(TypeRef::Tuple {
                elements: elements
                    .iter()
                    .map(|elem| elem.to_type_ref().unwrap_or(TypeRef::Unknown))
                    .collect(),
            }),
            _ => None,
        }
    }
}

thread_local! {
    static CALL_ARG_INFERENCE_DEPTH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

pub(super) const MAX_CALL_ARG_INFERENCE_DEPTH: u8 = 4;

/// The nesting of call-argument refinements this thread is inside. Answers
/// computed under it depend on it, so level-one proof memos key on it (#15461).
pub(super) fn current_call_arg_inference_depth() -> u8 {
    CALL_ARG_INFERENCE_DEPTH.with(std::cell::Cell::get)
}

/// Test hook: run as if already `depth` refinements deep, until dropped.
#[cfg(test)]
pub(super) struct CallArgInferenceDepthGuard(u8);

#[cfg(test)]
impl CallArgInferenceDepthGuard {
    pub(super) fn enter(depth: u8) -> Self {
        Self(CALL_ARG_INFERENCE_DEPTH.with(|cell| cell.replace(depth)))
    }
}

#[cfg(test)]
impl Drop for CallArgInferenceDepthGuard {
    fn drop(&mut self) {
        CALL_ARG_INFERENCE_DEPTH.with(|cell| cell.set(self.0));
    }
}

pub(super) struct ModelApplicability<'a, 'resolver> {
    analyzer: &'a dyn IAnalyzer,
    rust: &'a RustAnalyzer,
    overlay: &'a SemanticModelOverlay,
    active: &'a ResolvedActiveSemanticModels,
    resolver: &'resolver dyn super::std_types::RustTypeProofResolver,
    sized_parameters: std::collections::HashSet<String>,
    lexical_parameter_ranges: std::collections::HashMap<String, (usize, usize)>,
    lexical_parameter_bounds: std::collections::HashMap<String, Vec<Arc<SemanticModelSymbol>>>,
    /// The request's one recorder of impl-header typed stops: a header the
    /// scan reads records its operational stop through it, once.
    header_stops: std::cell::RefCell<super::impl_trait_header::HeaderStopRecorder>,
    /// The request's placement memo: each file's mounts are computed once.
    header_mounts: std::cell::RefCell<brokk_bifrost_rust::graph_support::MountMemo>,
}

impl<'a, 'resolver> ModelApplicability<'a, 'resolver> {
    pub(super) fn new(
        analyzer: &'a dyn IAnalyzer,
        rust: &'a RustAnalyzer,
        overlay: &'a SemanticModelOverlay,
        active: &'a ResolvedActiveSemanticModels,
        resolver: &'resolver dyn super::std_types::RustTypeProofResolver,
    ) -> Self {
        Self {
            analyzer,
            rust,
            overlay,
            active,
            resolver,
            sized_parameters: Default::default(),
            lexical_parameter_ranges: Default::default(),
            lexical_parameter_bounds: Default::default(),
            header_stops: Default::default(),
            header_mounts: Default::default(),
        }
    }

    pub(super) fn owner(&self, ty: &TypeRef) -> Option<Arc<SemanticModelSymbol>> {
        catalog_owner(self.overlay, ty)
    }

    pub(super) fn member(&self, symbol: &SemanticModelSymbol) -> Option<Arc<MemberFact>> {
        catalog_member(self.active, symbol)
    }

    pub(super) fn provably_absent(
        &self,
        receiver: &SemanticModelSymbol,
        trait_: &SemanticModelSymbol,
    ) -> bool {
        self.absent(receiver, trait_, 16)
    }

    // Method lookup can autoref the nominal receiver repeatedly. A proof that
    // X does not implement a trait does not exclude an implementation for &X.
    pub(super) fn reference_rule_may_match(
        &self,
        receiver: &SemanticModelSymbol,
        trait_: &SemanticModelSymbol,
        nominal_probe: bool,
    ) -> bool {
        let Some(declaration) = owner_declaration(self.active, trait_) else {
            return true;
        };
        declaration.generic_trait_impls.iter().any(|rule| {
            let RustSelfPattern::Reference { inner, .. } = &rule.self_pattern else {
                return false;
            };
            let mut pattern = inner.as_ref();
            while let RustSelfPattern::Reference { inner, .. } = pattern {
                pattern = inner;
            }
            if self.pattern(receiver, pattern) == Some(false) {
                return false;
            }
            // At an unborrowed nominal probe, a matching &T binds T to X.
            // Deeper reference patterns cannot match that probe. For borrowed
            // receivers T may itself be a reference, so do not substitute X.
            if nominal_probe && let RustSelfPattern::Parameter { name } = pattern {
                let bindings = [(name.clone(), self.abstract_receiver(receiver))]
                    .into_iter()
                    .collect();
                if rule
                    .bounds
                    .iter()
                    .chain(&rule.implementation.bounds)
                    .any(|bound| {
                        !bound.maybe
                            && self.evaluate_trait_bound(bound, &bindings, 16) == Some(false)
                    })
                {
                    return false;
                }
            }
            true
        })
    }

    pub(super) fn additional_implementation_may_apply(
        &self,
        receiver: &SemanticModelSymbol,
        trait_: &SemanticModelSymbol,
        actual: &TypeRef,
        artifact_excludes: impl FnOnce() -> bool,
    ) -> Option<bool> {
        additional_implementation_may_apply(
            artifact_excludes,
            || self.workspace_coherence_allows_impl(receiver, trait_, actual),
            || external_workspace_impl_may_apply(self.analyzer, self.rust, trait_, receiver, self),
        )
    }

    fn workspace_coherence_allows_impl(
        &self,
        receiver: &SemanticModelSymbol,
        trait_: &SemanticModelSymbol,
        actual: &TypeRef,
    ) -> bool {
        // #6542: a downstream crate cannot implement a foreign trait with no
        // type arguments for a foreign, non-fundamental type head. Its local
        // generic arguments do not make that head local. No workspace scan or
        // opaque macro can add a legal impl for this pair. Parameterized traits
        // can admit a local trait argument (AsMut<Local> for Vec<u8>); fundamental
        // wrappers (&, &mut, Box, Pin) can expose a local receiver. Preserve the
        // conservative path for those wrappers, even references to foreign
        // types, and for declarations without source-artifact authority.
        if receiver.provenance.extraction.is_none()
            || trait_.provenance.extraction.is_none()
            || matches!(actual, TypeRef::ByRef { .. } | TypeRef::Pointer { .. })
            || [
                "alloc.boxed.Box",
                "std.boxed.Box",
                "core.pin.Pin",
                "std.pin.Pin",
            ]
            .iter()
            .any(|name| {
                receiver.qualified_name == *name
                    || receiver.aliases.iter().any(|alias| alias == name)
            })
        {
            return true;
        }
        !owner_declaration(self.active, trait_).is_some_and(|fact| fact.type_parameters.is_empty())
            || owner_declaration(self.active, receiver).is_none_or(|fact| {
                !matches!(
                    fact.type_kind,
                    crate::analyzer::semantic_model::TypeKind::Struct
                        | crate::analyzer::semantic_model::TypeKind::Enum
                        | crate::analyzer::semantic_model::TypeKind::Union
                )
            })
    }

    // Recursion has an explicit, small depth bound. Cyclic obligations and
    // projections stay unknown rather than turning into negative evidence.
    fn absent(
        &self,
        receiver: &SemanticModelSymbol,
        trait_: &SemanticModelSymbol,
        depth: u8,
    ) -> bool {
        self.absent_inner(receiver, trait_, depth, false)
    }

    fn absent_for_bound(
        &self,
        receiver: &SemanticModelSymbol,
        trait_: &SemanticModelSymbol,
        depth: u8,
    ) -> bool {
        self.absent_inner(receiver, trait_, depth, true)
    }

    fn absent_inner(
        &self,
        receiver: &SemanticModelSymbol,
        trait_: &SemanticModelSymbol,
        depth: u8,
        check_supertraits: bool,
    ) -> bool {
        if depth == 0 || receiver.provenance.pack_digest != trait_.provenance.pack_digest {
            return false;
        }
        let (Some(owner), Some(trait_fact)) = (
            owner_declaration(self.active, receiver),
            owner_declaration(self.active, trait_),
        ) else {
            return false;
        };
        let mut concrete_explicit_negative = false;
        let mut rule_explicit_negative = false;
        let proved_absent = provably_does_not_implement(
            &owner,
            &trait_fact,
            |fact| {
                let applicable = self.implementation_with_supertraits(
                    receiver,
                    fact,
                    depth - 1,
                    check_supertraits,
                );
                if fact.is_negative && applicable == Some(true) {
                    concrete_explicit_negative = true;
                }
                applicable
            },
            |rule| {
                if rule.implementation.is_negative
                    && !self
                        .owner(&rule.implementation.trait_type)
                        .is_some_and(|implemented| implemented.id == trait_.id)
                {
                    return None;
                }
                let matched = self.pattern(receiver, &rule.self_pattern);
                if matched == Some(false) {
                    return matched;
                }
                let self_param = match &rule.self_pattern {
                    RustSelfPattern::Parameter { name } => Some(name.as_str()),
                    _ => None,
                };
                let rule_bounds = self.bounds_with_supertraits(
                    receiver,
                    &rule.bounds,
                    self_param,
                    depth - 1,
                    check_supertraits,
                );
                let impl_bounds = self.bounds_with_supertraits(
                    receiver,
                    &rule.implementation.bounds,
                    self_param,
                    depth - 1,
                    check_supertraits,
                );
                let bounds = match (rule_bounds, impl_bounds) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                };
                let applicable = if bounds == Some(false) || matched == Some(true) {
                    bounds
                } else {
                    None
                };
                if rule.implementation.is_negative && applicable == Some(true) {
                    rule_explicit_negative = true;
                }
                applicable
            },
        );
        if !proved_absent {
            return false;
        }
        if !check_supertraits || concrete_explicit_negative || rule_explicit_negative {
            return true;
        }
        !self.supertrait_may_satisfy_bound(receiver, trait_, depth - 1)
    }

    fn pattern(&self, receiver: &SemanticModelSymbol, pattern: &RustSelfPattern) -> Option<bool> {
        match pattern {
            RustSelfPattern::Parameter { .. } => Some(true),
            RustSelfPattern::Reference { .. } => Some(false),
            RustSelfPattern::Constructor { owner, arguments } => {
                let primitive = match owner {
                    TypeRef::Slice { .. } => Some("slice"),
                    TypeRef::FixedArray { .. } => Some("array"),
                    TypeRef::Tuple { .. } => Some("tuple"),
                    TypeRef::Pointer { .. } => Some("pointer"),
                    _ => None,
                };
                if let Some(primitive) = primitive {
                    let name = format!("core.primitive.{primitive}");
                    // The head can contradict a nominal receiver, but a
                    // matching builtin shape still needs element/length proof.
                    return if receiver.qualified_name == name || receiver.aliases.contains(&name) {
                        None
                    } else {
                        Some(false)
                    };
                }
                // The constructor head remains an identity even when a
                // private artifact type has no externally published TypeFact.
                // Its absence from the overlay must not erase a contradiction.
                let same = match self.owner(owner) {
                    Some(expected) if expected.kind == crate::analyzer::semantic_model::SemanticModelSymbolKind::TypeAlias => return None,
                    Some(expected) => expected.id == receiver.id,
                    None => match owner {
                        TypeRef::Named { name, .. } => name == &receiver.qualified_name || receiver.aliases.contains(name),
                        TypeRef::Declared { id, .. } => id == &receiver.id,
                        _ => return None,
                    },
                };
                if !same {
                    return Some(false);
                }
                // Receiver owner evidence alone cannot disprove or establish
                // a specialization on its generic arguments.
                let mut seen = std::collections::HashSet::new();
                arguments
                    .iter()
                    .all(|arg| {
                        matches!(
                            arg,
                            RustSelfPattern::Parameter { name } if seen.insert(name.as_str())
                        )
                    })
                    .then_some(true)
            }
        }
    }

    fn implementation(
        &self,
        receiver: &SemanticModelSymbol,
        fact: &ImplementedTraitFact,
        depth: u8,
    ) -> Option<bool> {
        self.implementation_with_supertraits(receiver, fact, depth, false)
    }

    fn implementation_with_supertraits(
        &self,
        receiver: &SemanticModelSymbol,
        fact: &ImplementedTraitFact,
        depth: u8,
        check_supertraits: bool,
    ) -> Option<bool> {
        let matched = fact
            .self_pattern
            .as_ref()
            .map_or(Some(true), |pattern| self.pattern(receiver, pattern));
        if matched == Some(false) {
            return matched;
        }
        let bounds =
            self.bounds_with_supertraits(receiver, &fact.bounds, None, depth, check_supertraits);
        if bounds == Some(false) || matched == Some(true) {
            bounds
        } else {
            None
        }
    }

    fn bounds_with_supertraits(
        &self,
        receiver: &SemanticModelSymbol,
        bounds: &[GenericTraitBound],
        self_parameter: Option<&str>,
        depth: u8,
        check_supertraits: bool,
    ) -> Option<bool> {
        let mut unknown = false;
        for bound in bounds.iter().filter(|bound| !bound.maybe) {
            // A bare-parameter blanket rule's parameter denotes the receiver;
            // other subjects need substitution evidence, so remain unknown.
            let on_self = matches!(&bound.subject, TypeRef::TypeParameter { name } if name == "Self" || Some(name.as_str()) == self_parameter)
                || matches!(&bound.subject, TypeRef::Named { name, .. } if name == "Self" || Some(name.as_str()) == self_parameter);
            if !on_self {
                unknown = true;
                continue;
            }
            let Some(trait_) = self.owner(&bound.bound.trait_type) else {
                unknown = true;
                continue;
            };
            // A downstream impl with a local trait argument can invalidate
            // source-set absence. Without its substitution, retain unknown.
            if owner_declaration(self.active, &trait_)
                .is_some_and(|fact| fact.type_parameters.is_empty())
                && self.additional_implementation_may_apply(
                    receiver,
                    &trait_,
                    &self.abstract_receiver(receiver),
                    || self.absent_inner(receiver, &trait_, depth, check_supertraits),
                ) == Some(false)
            {
                return Some(false);
            }
            unknown = true;
        }
        if unknown { None } else { Some(true) }
    }

    pub(super) fn seed_lexical_scope<'tree>(
        &mut self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        anchor: tree_sitter::Node<'tree>,
    ) {
        self.sized_parameters.clear();
        self.lexical_parameter_ranges.clear();
        self.lexical_parameter_bounds.clear();
        let mut current = Some(anchor);
        let mut ancestors = Vec::new();
        let mut discovered = Vec::new();
        let mut seen = std::collections::HashSet::new();
        while let Some(node) = current {
            let kind = node.kind();
            if matches!(
                kind,
                "mod_item" | "source_file" | "foreign_mod_item" | "macro_definition"
            ) {
                break;
            }
            if matches!(
                kind,
                "struct_item"
                    | "enum_item"
                    | "union_item"
                    | "static_item"
                    | "impl_item"
                    | "trait_item"
                    | "function_item"
                    | "function_signature_item"
                    | "type_item"
                    | "const_item"
            ) {
                ancestors.push(node);
                if let Some(parameters) = node.child_by_field_name("type_parameters") {
                    let mut cursor = parameters.walk();
                    for parameter in parameters.named_children(&mut cursor) {
                        if parameter.kind() != "type_parameter" {
                            continue;
                        }
                        let Some(name_node) = parameter.child_by_field_name("name") else {
                            continue;
                        };
                        let name = rust_node_text(name_node, source);
                        if !seen.insert(name.to_owned()) {
                            continue;
                        }
                        discovered.push((
                            name.to_owned(),
                            (parameter.start_byte(), parameter.end_byte()),
                            name_node,
                            ancestors.len(),
                        ));
                    }
                }
                if matches!(
                    kind,
                    "function_item" | "function_signature_item" | "type_item" | "const_item"
                ) && let Some(parent) = node.parent().filter(|p| p.kind() == "declaration_list")
                    && let Some(container) = parent
                        .parent()
                        .filter(|c| matches!(c.kind(), "impl_item" | "trait_item"))
                {
                    current = Some(container);
                    continue;
                }
                break;
            }
            current = node.parent();
        }
        for (name, param_range, name_node, scope_len) in discovered {
            let mut bound_nodes = Vec::new();
            for owner_node in &ancestors[..scope_len] {
                bound_nodes.extend(brokk_bifrost_rust::structural::rust_declared_type_bounds(
                    *owner_node,
                    name_node,
                    source,
                ));
            }
            if !bounds_have_removed_trait_bound(&bound_nodes) {
                self.sized_parameters.insert(name.clone());
            }
            let roots =
                positive_modeled_bound_roots(self.analyzer, file, source, tree, bound_nodes, self);
            self.lexical_parameter_ranges
                .insert(name.clone(), param_range);
            self.lexical_parameter_bounds.insert(name, roots);
        }
    }

    pub(super) fn receiver_type<'tree>(
        &mut self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        ty: tree_sitter::Node<'tree>,
    ) -> Option<TypeRef> {
        self.seed_lexical_scope(file, source, tree, ty);
        self.source_type(file, source, tree, ty, 16)
    }

    /// Lower a written formal type under a shared node-allocation budget so
    /// geometric default-argument chains fail closed before cloning subtrees.
    pub(super) fn receiver_type_bounded_nodes<'tree>(
        &mut self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        ty: tree_sitter::Node<'tree>,
        remaining_nodes: &mut usize,
    ) -> Result<Option<TypeRef>, BoundedCompletionError> {
        self.seed_lexical_scope(file, source, tree, ty);
        self.source_type_with_budget(file, source, tree, ty, 16, Some(remaining_nodes))
    }

    /// Lower a written formal nominal type under a shared node-allocation budget,
    /// preserving the selected [`SemanticModelSymbol`] so callers can compare
    /// pack provenance (`pack_digest`) in addition to declaration ID across
    /// multiple active packs.
    pub(super) fn nominal_receiver_type_bounded_nodes<'tree>(
        &mut self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        ty: tree_sitter::Node<'tree>,
        remaining_nodes: &mut usize,
    ) -> Result<Option<(Arc<SemanticModelSymbol>, TypeRef)>, BoundedCompletionError> {
        self.seed_lexical_scope(file, source, tree, ty);
        Ok(self
            .source_type_with_budget_and_symbol(file, source, tree, ty, 16, Some(remaining_nodes))?
            .and_then(|(symbol, lowered)| symbol.map(|symbol| (symbol, lowered))))
    }

    /// Lower the qualifier of a scoped call (`Wrapper::run(w)`,
    /// `Wrapper::<u8>::run(w)`, `<Wrapper>::run(w)`), also returning whether
    /// the qualifier was an unparameterized bare expression path (`Vec::new()`,
    /// `Box::new(x)`) whose type arguments were left open (`TypeRef::Unknown`).
    /// Rust applies declaration type-parameter defaults on bracketed types and
    /// explicit turbofish lists.
    pub(super) fn qualifier_receiver_type_classified<'tree>(
        &mut self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        raw_qualifier: tree_sitter::Node<'tree>,
    ) -> Option<(TypeRef, bool)> {
        if raw_qualifier.kind() == "bracketed_type" {
            let mut inner = raw_qualifier;
            while inner.kind() == "bracketed_type" {
                inner = inner
                    .child_by_field_name("type")
                    .or_else(|| inner.named_child(0))?;
            }
            if inner.kind() == "qualified_type" {
                inner = inner.child_by_field_name("type")?;
            }
            return self
                .receiver_type(file, source, tree, inner)
                .map(|ty| (ty, false));
        }
        self.seed_lexical_scope(file, source, tree, raw_qualifier);
        if matches!(
            raw_qualifier.kind(),
            "generic_type" | "generic_type_with_turbofish"
        ) {
            return self
                .source_type(file, source, tree, raw_qualifier, 16)
                .map(|ty| (ty, false));
        }
        let (owner, arguments) = self
            .resolver
            .nominal_type_owner(file, source, raw_qualifier)?;
        if !arguments.is_empty() {
            return self
                .source_type(file, source, tree, raw_qualifier, 16)
                .map(|ty| (ty, false));
        }
        let symbol = crate::analyzer::RustOverlayCrates::new(Some(self.overlay))
            .referenceable_owner(&owner)
            .or_else(|| {
                self.overlay
                    .symbols_named_in_family(&owner, "rust", SemanticModelNamespace::TypeOrModule)
                    .unique()
            })?;
        let is_generic = owner_declaration(self.active, &symbol)
            .is_some_and(|decl| !decl.type_parameters.is_empty());
        Some((self.abstract_receiver(&symbol), is_generic))
    }

    /// Bounded variant of [`Self::qualifier_receiver_type_classified`] charging every
    /// lowered and default-completed node against `remaining_nodes`.
    pub(super) fn qualifier_receiver_type_bounded_nodes<'tree>(
        &mut self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        raw_qualifier: tree_sitter::Node<'tree>,
        remaining_nodes: &mut usize,
    ) -> Result<Option<TypeRef>, BoundedCompletionError> {
        if raw_qualifier.kind() == "bracketed_type" {
            let mut inner = raw_qualifier;
            while inner.kind() == "bracketed_type" {
                let Some(next) = inner
                    .child_by_field_name("type")
                    .or_else(|| inner.named_child(0))
                else {
                    return Ok(None);
                };
                inner = next;
            }
            if inner.kind() == "qualified_type" {
                let Some(next) = inner.child_by_field_name("type") else {
                    return Ok(None);
                };
                inner = next;
            }
            return self.receiver_type_bounded_nodes(file, source, tree, inner, remaining_nodes);
        }
        self.seed_lexical_scope(file, source, tree, raw_qualifier);
        if matches!(
            raw_qualifier.kind(),
            "generic_type" | "generic_type_with_turbofish"
        ) {
            return self.source_type_with_budget(
                file,
                source,
                tree,
                raw_qualifier,
                16,
                Some(remaining_nodes),
            );
        }
        let Some((owner, arguments)) =
            self.resolver
                .nominal_type_owner(file, source, raw_qualifier)
        else {
            return Ok(None);
        };
        if !arguments.is_empty() {
            return self.source_type_with_budget(
                file,
                source,
                tree,
                raw_qualifier,
                16,
                Some(remaining_nodes),
            );
        }
        let Some(symbol) = crate::analyzer::RustOverlayCrates::new(Some(self.overlay))
            .referenceable_owner(&owner)
            .or_else(|| {
                self.overlay
                    .symbols_named_in_family(&owner, "rust", SemanticModelNamespace::TypeOrModule)
                    .unique()
            })
        else {
            return Ok(None);
        };
        Ok(Some(self.abstract_receiver(&symbol)))
    }

    fn source_type<'tree>(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        ty: tree_sitter::Node<'tree>,
        depth: u8,
    ) -> Option<TypeRef> {
        self.source_type_with_budget(file, source, tree, ty, depth, None)
            .ok()
            .flatten()
    }

    fn source_type_with_budget<'tree>(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        ty: tree_sitter::Node<'tree>,
        depth: u8,
        node_budget: Option<&mut usize>,
    ) -> Result<Option<TypeRef>, BoundedCompletionError> {
        Ok(self
            .source_type_with_budget_and_symbol(file, source, tree, ty, depth, node_budget)?
            .map(|(_, lowered)| lowered))
    }

    fn source_type_with_budget_and_symbol<'tree>(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        ty: tree_sitter::Node<'tree>,
        depth: u8,
        mut node_budget: Option<&mut usize>,
    ) -> Result<Option<LoweredSourceType>, BoundedCompletionError> {
        if depth == 0 {
            return if node_budget.is_some() {
                Err(BoundedCompletionError::NodeLimitExceeded)
            } else {
                Ok(None)
            };
        }
        if let Some(remaining) = node_budget.as_deref_mut() {
            if *remaining == 0 {
                return Err(BoundedCompletionError::NodeLimitExceeded);
            }
            *remaining -= 1;
        }
        if ty.kind() == "reference_type" {
            let Some(inner_node) = ty.child_by_field_name("type") else {
                return Ok(None);
            };
            let Some(inner) = self.source_type_with_budget(
                file,
                source,
                tree,
                inner_node,
                depth - 1,
                node_budget,
            )?
            else {
                return Ok(None);
            };
            return Ok(Some((
                None,
                TypeRef::ByRef {
                    element: Box::new(inner),
                    reference_kind: crate::analyzer::semantic_model::TypeRefReferenceKind::Lvalue,
                },
            )));
        }
        if ty.kind() == "unit_type" {
            return Ok(Some((
                None,
                TypeRef::Tuple {
                    elements: Vec::new(),
                },
            )));
        }
        if ty.kind() == "tuple_type" {
            let mut cursor = ty.walk();
            let mut elements = Vec::new();
            for child in ty.named_children(&mut cursor) {
                let element = self
                    .source_type_with_budget(
                        file,
                        source,
                        tree,
                        child,
                        depth - 1,
                        node_budget.as_deref_mut(),
                    )?
                    .unwrap_or(TypeRef::Unknown);
                elements.push(element);
            }
            return Ok(Some((None, TypeRef::Tuple { elements })));
        }
        if matches!(ty.kind(), "array_type" | "slice_type") {
            let Some(element_node) = ty.child_by_field_name("element") else {
                return Ok(None);
            };
            let element = Box::new(
                self.source_type_with_budget(
                    file,
                    source,
                    tree,
                    element_node,
                    depth - 1,
                    node_budget,
                )?
                .unwrap_or(TypeRef::Unknown),
            );
            return Ok(
                if let Some(length_node) = ty.child_by_field_name("length") {
                    let length =
                        match super::semantic::rust_integer_literal_parts(source, length_node) {
                            Some((value, "" | "usize")) => value.to_string(),
                            // Preserve an explicit inferred wildcard `_` as `"_"`, while
                            // keeping unevaluated written lengths (such as `LEN` or `N`)
                            // distinct (`""`) so merging never silently equates them with
                            // a concrete length.
                            _ if rust_node_text(length_node, source).trim() == "_" => {
                                "_".to_owned()
                            }
                            _ => String::new(),
                        };
                    Some((None, TypeRef::FixedArray { element, length }))
                } else {
                    Some((None, TypeRef::Slice { element }))
                },
            );
        }
        if ty.kind() == "primitive_type" {
            return Ok(Some((
                None,
                TypeRef::Named {
                    name: format!("core.primitive.{}", rust_node_text(ty, source)),
                    arguments: vec![],
                    nullable: false,
                },
            )));
        }
        if ty.kind() == "type_identifier"
            && let Some(&(param_start, param_end)) = self
                .lexical_parameter_ranges
                .get(rust_node_text(ty, source))
            && brokk_bifrost_rust::lexical_scope::rust_type_identifier_selects_generic_parameter_bounded(
                tree.root_node(),
                source,
                ty,
                &mut |_| Ok::<(), ()>(()),
            )
            .unwrap_or(false)
        {
            let Some(outcome) = resolve_source_definition(self.analyzer, file, source, tree, ty, self) else {
                return Ok(None);
            };
            if outcome.definitions.is_empty()
                && outcome.lexical_definition.as_ref().is_some_and(|lexical| {
                    lexical
                        .source_file
                        .as_ref()
                        .is_none_or(|source_file| source_file == file)
                        && param_start <= lexical.declaration_range.start_byte
                        && lexical.declaration_range.end_byte <= param_end
                })
            {
                return Ok(Some((
                    None,
                    TypeRef::TypeParameter {
                        name: rust_node_text(ty, source).into(),
                    },
                )));
            }
        }
        let Some((owner, arguments)) = self.resolver.nominal_type_owner(file, source, ty) else {
            return Ok(None);
        };
        let Some(symbol) = crate::analyzer::RustOverlayCrates::new(Some(self.overlay))
            .referenceable_owner(&owner)
            .or_else(|| {
                self.overlay
                    .symbols_named_in_family(&owner, "rust", SemanticModelNamespace::TypeOrModule)
                    .unique()
            })
        else {
            return Ok(None);
        };
        let Some(fact) = owner_declaration(self.active, &symbol) else {
            return Ok(None);
        };
        let mut actual = Vec::with_capacity(arguments.len());
        for argument in arguments {
            let lowered = self
                .source_type_with_budget(
                    file,
                    source,
                    tree,
                    argument,
                    depth - 1,
                    node_budget.as_deref_mut(),
                )?
                .unwrap_or(TypeRef::Unknown);
            actual.push(lowered);
        }
        if let Some(remaining) = node_budget {
            complete_type_arguments_bounded(&fact, &mut actual, remaining)?;
        } else if complete_type_arguments(&fact, &mut actual).is_none() {
            return Ok(None);
        }
        let declared = TypeRef::Declared {
            id: symbol.id.clone(),
            arguments: actual,
            nullable: false,
        };
        Ok(Some((Some(symbol), declared)))
    }

    pub(super) fn abstract_receiver(&self, receiver: &SemanticModelSymbol) -> TypeRef {
        let arguments = owner_declaration(self.active, receiver)
            .map(|fact| vec![TypeRef::Unknown; fact.type_parameters.len()])
            .unwrap_or_default();
        TypeRef::Declared {
            id: receiver.id.clone(),
            arguments,
            nullable: false,
        }
    }

    pub(super) fn operator_outputs(
        &self,
        receiver: &SemanticModelSymbol,
        trait_: &SemanticModelSymbol,
        left: &brokk_bifrost_analysis::analyzer::usages::call_conversion::RustConversionType,
        right: &brokk_bifrost_analysis::analyzer::usages::call_conversion::RustConversionType,
        declaration: &crate::analyzer::semantic_model::TypeFact,
    ) -> Option<Vec<TypeRef>> {
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::RustConversionType;
        // StdIntrinsic has no declaration; it cannot select a modeled member.
        let RustConversionType::Model {
            symbol, arguments, ..
        } = left
        else {
            return None;
        };
        if !arguments.is_empty() || !declaration.implemented_traits_complete {
            return None;
        }
        let trait_declaration = owner_declaration(self.active, trait_)?;
        if !trait_declaration.generic_trait_impls_complete
            || !trait_declaration.generic_trait_impls.is_empty()
        {
            return None;
        }
        let actual = TypeRef::Declared {
            id: symbol.clone(),
            arguments: vec![],
            nullable: false,
        };
        let mut selected = Vec::new();
        for fact in &declaration.implemented_traits {
            if self.owner(&fact.trait_type)?.id != trait_.id {
                continue;
            }
            let mut bindings = std::collections::HashMap::new();
            if let Some(pattern) = &fact.self_pattern {
                self.bind_pattern(&actual, pattern, &mut bindings)?;
            }
            bindings.insert("Self".into(), actual.clone());
            let applied = substitute(&fact.trait_type, &bindings, 16)?;
            let arguments = match applied {
                TypeRef::Declared { arguments, .. } | TypeRef::Named { arguments, .. } => arguments,
                _ => return None,
            };
            let [rhs] = arguments.as_slice() else {
                return None;
            };
            match super::call_conversion::matches_model_type(right, rhs)? {
                false => continue,
                true => {
                    if fact.is_negative || !self.positive_bounds(&fact.bounds, &bindings, 16) {
                        return None;
                    }
                    let output = fact
                        .associated_types
                        .iter()
                        .find(|binding| binding.name == "Output")?;
                    selected.push(substitute(&output.r#type, &bindings, 16)?);
                }
            }
        }
        let _ = receiver;
        Some(selected)
    }

    pub(super) fn deref_target(
        &self,
        receiver: &SemanticModelSymbol,
        actual: &TypeRef,
    ) -> Option<TypeRef> {
        let deref = catalog_deref_trait(self.overlay)?;
        self.selected_associated_type(receiver, actual, &deref, "Target")
    }

    /// Whether `receiver`'s implemented-trait facts list every impl it has.
    pub(super) fn implemented_traits_complete(&self, receiver: &SemanticModelSymbol) -> bool {
        owner_declaration(self.active, receiver)
            .is_some_and(|declaration| declaration.implemented_traits_complete)
    }

    /// A positive owner fact proves a trait item can be called, but cannot
    /// identify which unjoined member record supplied that implementation.
    pub(super) fn positive_direct_trait_implementation(
        &self,
        receiver: &SemanticModelSymbol,
        actual: &TypeRef,
        trait_: &SemanticModelSymbol,
    ) -> bool {
        owner_declaration(self.active, trait_).is_some_and(|decl| decl.type_parameters.is_empty())
            && self.binds_positive_direct_trait_fact(receiver, actual, trait_)
    }

    /// A positive owner fact proves a generic trait's item can be called when
    /// every type parameter has a default: the fact's empty argument list then
    /// names one concrete instantiation (`str: PartialEq` is
    /// `PartialEq<str>`). The selection names the open trait item, not an
    /// implementation (#16903).
    pub(super) fn positive_defaulted_trait_implementation(
        &self,
        receiver: &SemanticModelSymbol,
        actual: &TypeRef,
        trait_: &SemanticModelSymbol,
    ) -> bool {
        owner_declaration(self.active, trait_).is_some_and(|decl| {
            decl.type_parameter_defaults.len() == decl.type_parameters.len()
                && decl.type_parameter_defaults.iter().all(Option::is_some)
                && self.binds_positive_direct_trait_fact(receiver, actual, trait_)
        })
    }

    /// Whether `receiver` records a non-negative fact for `trait_` with an
    /// empty instantiation whose self pattern binds `actual` and whose bounds
    /// hold.
    fn binds_positive_direct_trait_fact(
        &self,
        receiver: &SemanticModelSymbol,
        actual: &TypeRef,
        trait_: &SemanticModelSymbol,
    ) -> bool {
        if actual.contains_unknown() || actual.contains_erased_rust_type_equality() {
            return false;
        }
        owner_declaration(self.active, receiver).is_some_and(|declaration| {
            declaration.implemented_traits.iter().any(|fact| {
                if fact.is_negative
                    || !self
                        .owner(&fact.trait_type)
                        .is_some_and(|owner| owner.id == trait_.id)
                    || !matches!(
                        &fact.trait_type,
                        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. }
                            if arguments.is_empty()
                    )
                {
                    return false;
                }
                let Some(pattern) = &fact.self_pattern else {
                    return false;
                };
                let mut bindings = std::collections::HashMap::new();
                if self.bind_pattern(actual, pattern, &mut bindings).is_none() {
                    return false;
                }
                bindings.insert("Self".into(), actual.clone());
                self.positive_bounds(&fact.bounds, &bindings, 16)
            })
        })
    }

    /// The associated type `name` that `receiver`'s implemented-trait facts bind
    /// for the non-generic `trait_` at `actual`. Every fact for the trait must
    /// match `actual`, hold its bounds for at least one fact, and agree on one
    /// concrete answer; a missing binding, a pattern that cannot bind, a generic
    /// trait or two different answers give no answer, so callers keep the type
    /// open.
    pub(super) fn selected_associated_type(
        &self,
        receiver: &SemanticModelSymbol,
        actual: &TypeRef,
        trait_: &SemanticModelSymbol,
        name: &str,
    ) -> Option<TypeRef> {
        catalog_associated_type(
            self.overlay,
            self.active,
            receiver,
            actual,
            trait_,
            name,
            |fact, bindings| self.positive_bounds(&fact.bounds, bindings, 16),
        )
    }

    pub(super) fn deref_adjustment(
        &self,
        receiver: &SemanticModelSymbol,
    ) -> Option<crate::analyzer::semantic_model::ReceiverAdjustment> {
        catalog_deref_adjustment(self.overlay, self.active, receiver)
    }

    fn bind_pattern(
        &self,
        actual: &TypeRef,
        pattern: &RustSelfPattern,
        bindings: &mut std::collections::HashMap<String, TypeRef>,
    ) -> Option<()> {
        pattern
            .bind_type_arguments(actual, bindings, |actual, owner| {
                self.same_type_head(actual, owner)
            })
            .and_then(|matched| matched.then_some(()))
    }

    pub(super) fn inherent_member_applicability(
        &self,
        receiver: &SemanticModelSymbol,
        declaration: &crate::analyzer::semantic_model::TypeFact,
        actual_nominal: &TypeRef,
        symbol: &SemanticModelSymbol,
        fact: &MemberFact,
    ) -> InherentMemberApplicability {
        self.inherent_member_applicability_with_context(
            receiver,
            declaration,
            actual_nominal,
            symbol,
            fact,
            None,
        )
    }

    pub(super) fn inherent_member_applicability_with_context(
        &self,
        receiver: &SemanticModelSymbol,
        declaration: &crate::analyzer::semantic_model::TypeFact,
        mut actual_nominal: &TypeRef,
        symbol: &SemanticModelSymbol,
        fact: &MemberFact,
        call_ctx: Option<&InherentCallContext<'_, '_>>,
    ) -> InherentMemberApplicability {
        while let TypeRef::ByRef { element, .. } = actual_nominal {
            actual_nominal = element;
        }
        let bare_unparameterized_qualifier =
            call_ctx.is_some_and(|ctx| ctx.bare_unparameterized_qualifier);
        let mut bindings = std::collections::HashMap::new();
        let mut workspace_bindings: std::collections::HashMap<String, BoundSubjectType> =
            std::collections::HashMap::new();
        let mut unproven_self_args = false;
        let mut bare_self_type: Option<TypeRef> = None;
        if !declaration.type_parameters.is_empty() {
            let actual_arguments = match actual_nominal {
                TypeRef::Declared { arguments, .. } | TypeRef::Named { arguments, .. } => {
                    let mut arguments = arguments.clone();
                    if complete_type_arguments(declaration, &mut arguments).is_none() {
                        return InherentMemberApplicability::Unknown {
                            stop_reason: "external_receiver_type_arguments_unknown",
                            gap_detail: None,
                        };
                    }
                    arguments
                }
                TypeRef::Slice { element } if declaration.type_parameters.len() == 1 => {
                    vec![(**element).clone()]
                }
                TypeRef::FixedArray { element, .. } if declaration.type_parameters.len() == 1 => {
                    vec![(**element).clone()]
                }
                TypeRef::FixedArray { element, .. } if declaration.type_parameters.len() == 2 => {
                    vec![(**element).clone(), TypeRef::Unknown]
                }
                _ => {
                    return InherentMemberApplicability::Unknown {
                        stop_reason: "external_receiver_type_arguments_unknown",
                        gap_detail: None,
                    };
                }
            };
            if actual_arguments.len() != declaration.type_parameters.len() {
                return InherentMemberApplicability::Unknown {
                    stop_reason: "external_receiver_type_arguments_unknown",
                    gap_detail: None,
                };
            }
            let Some(impl_arguments) = fact.inherent_impl_self_arguments.as_ref() else {
                return InherentMemberApplicability::Unknown {
                    stop_reason: "external_receiver_type_arguments_unknown",
                    gap_detail: None,
                };
            };
            if impl_arguments.len() != actual_arguments.len() {
                return InherentMemberApplicability::Unknown {
                    stop_reason: "external_receiver_type_arguments_unknown",
                    gap_detail: None,
                };
            }
            match self.unify_inherent_self_arguments_with_mode(
                &actual_arguments,
                impl_arguments,
                &mut bindings,
                bare_unparameterized_qualifier,
            ) {
                Some(false) => return InherentMemberApplicability::Inapplicable,
                Some(true) => {
                    if bare_unparameterized_qualifier {
                        let instantiated = impl_arguments
                            .iter()
                            .map(|arg| substitute(arg, &bindings, 16).unwrap_or(TypeRef::Unknown))
                            .collect();
                        bare_self_type = Some(TypeRef::Declared {
                            id: receiver.id.clone(),
                            arguments: instantiated,
                            nullable: false,
                        });
                    }
                }
                None => unproven_self_args = true,
            }
            if let Some(ctx) = call_ctx
                && let Some(receiver_ty_node) = ctx.receiver_type_node
            {
                self.extract_receiver_bound_bindings(
                    ctx.file,
                    ctx.source,
                    ctx.tree,
                    receiver_ty_node,
                    impl_arguments,
                    &mut bindings,
                    &mut workspace_bindings,
                );
            }
        }
        if let Some(ctx) = call_ctx
            && let Some(call_arguments) = ctx.call_arguments
        {
            self.refine_bindings_from_call_arguments(
                ctx.file,
                ctx.source,
                ctx.tree,
                fact,
                call_arguments,
                &mut bindings,
                &mut workspace_bindings,
            );
            if bare_unparameterized_qualifier
                && !unproven_self_args
                && let Some(impl_arguments) = fact.inherent_impl_self_arguments.as_ref()
            {
                let instantiated = impl_arguments
                    .iter()
                    .map(|arg| substitute(arg, &bindings, 16).unwrap_or(TypeRef::Unknown))
                    .collect();
                bare_self_type = Some(TypeRef::Declared {
                    id: receiver.id.clone(),
                    arguments: instantiated,
                    nullable: false,
                });
            }
        }
        bindings.insert(
            "Self".into(),
            bare_self_type.unwrap_or_else(|| actual_nominal.clone()),
        );
        let Some(bounds) = fact.inherent_impl_bounds.as_ref() else {
            let unrecorded_rustdoc_inherent_bounds = matches!(
                fact.member_kind,
                crate::analyzer::semantic_model::MemberKind::Method
                    | crate::analyzer::semantic_model::MemberKind::Constructor
                    | crate::analyzer::semantic_model::MemberKind::Function
            ) && !matches!(
                declaration.type_kind,
                crate::analyzer::semantic_model::TypeKind::Module
                    | crate::analyzer::semantic_model::TypeKind::Trait
                    | crate::analyzer::semantic_model::TypeKind::TypeAlias
            ) && symbol.provenance.producer
                == "bifrost-rustdoc-json"
                && super::external::rustdoc_producer_retains_negative_sized(
                    &symbol.provenance.producer_version,
                );
            return if declaration.type_parameters.is_empty() && !unrecorded_rustdoc_inherent_bounds
            {
                InherentMemberApplicability::Applicable
            } else if unproven_self_args {
                InherentMemberApplicability::Unknown {
                    stop_reason: "external_receiver_type_arguments_unknown",
                    gap_detail: None,
                }
            } else {
                InherentMemberApplicability::Unknown {
                    stop_reason: "external_inherent_impl_bound_unproved",
                    gap_detail: Some(
                        format!(
                            "unrecorded inherent impl bounds on {}.{}",
                            receiver.qualified_name, symbol.name
                        )
                        .into(),
                    ),
                }
            };
        };
        let mut first_unproved_bound = None;
        for bound in bounds.iter().filter(|bound| !bound.maybe) {
            match self.evaluate_trait_bound(bound, &bindings, 16) {
                Some(false) => return InherentMemberApplicability::Inapplicable,
                Some(true) => {}
                None => {
                    if let Some(ws_verdict) =
                        self.evaluate_workspace_bound(bound, &workspace_bindings)
                    {
                        if ws_verdict {
                            continue;
                        }
                        return InherentMemberApplicability::Inapplicable;
                    }
                    if self.is_primitive_slice_or_array_wf_sized_bound(
                        receiver,
                        fact.inherent_impl_self_arguments.as_deref(),
                        &bindings,
                        bound,
                    ) {
                        continue;
                    }
                    if self.is_by_value_formal_param_wf_sized_bound(
                        fact,
                        &bindings,
                        &workspace_bindings,
                        bound,
                        call_ctx,
                    ) {
                        continue;
                    }
                    first_unproved_bound.get_or_insert_with(|| {
                        format!(
                            "{}.{} requires unproved bound {}",
                            receiver.qualified_name,
                            symbol.name,
                            self.describe_trait_bound(bound)
                        )
                    });
                }
            }
        }
        if unproven_self_args {
            InherentMemberApplicability::Unknown {
                stop_reason: "external_receiver_type_arguments_unknown",
                gap_detail: None,
            }
        } else if let Some(detail) = first_unproved_bound {
            InherentMemberApplicability::Unknown {
                stop_reason: "external_inherent_impl_bound_unproved",
                gap_detail: Some(detail.into()),
            }
        } else {
            InherentMemberApplicability::Applicable
        }
    }

    fn is_primitive_slice_or_array_owner(symbol: &SemanticModelSymbol) -> bool {
        matches!(
            symbol.qualified_name.as_str(),
            "core.primitive.slice"
                | "std.primitive.slice"
                | "core.primitive.array"
                | "std.primitive.array"
        ) || symbol.aliases.iter().any(|alias| {
            matches!(
                alias.as_str(),
                "core.primitive.slice"
                    | "std.primitive.slice"
                    | "core.primitive.array"
                    | "std.primitive.array"
            )
        })
    }

    fn is_wf_sized_element_param(pattern: &TypeRef, param_name: &str) -> bool {
        match pattern {
            TypeRef::TypeParameter { name } => name == param_name,
            TypeRef::FixedArray { element, .. } => {
                Self::is_wf_sized_element_param(element, param_name)
            }
            _ => false,
        }
    }

    fn is_plain_positive_trait_bound(bound: &GenericTraitBound) -> bool {
        !bound.maybe
            && !bound.bound.is_negative
            && bound.bound.self_pattern.is_none()
            && bound.bound.bounds.is_empty()
            && bound.bound.type_parameters.is_empty()
            && bound.bound.associated_types.is_empty()
    }

    /// In Rust, `[T]` and `[T; N]` require `T: Sized` by type well-formedness
    /// on every instantiation. Already-shipped schema-45 packs retain
    /// `T: core.marker.Sized` on synthetic `core.primitive.{slice,array}` impls
    /// because rustdoc emits no struct declaration item for primitive slices
    /// or arrays (`#14617`). Never discharge for `?Sized` owners or non-`Sized`
    /// bounds, and never override a refuted `Some(false)` or `?Sized` lexical param.
    fn is_primitive_slice_or_array_wf_sized_bound(
        &self,
        receiver: &SemanticModelSymbol,
        impl_arguments: Option<&[TypeRef]>,
        bindings: &std::collections::HashMap<String, TypeRef>,
        bound: &GenericTraitBound,
    ) -> bool {
        if !Self::is_primitive_slice_or_array_owner(receiver)
            || !Self::is_plain_positive_trait_bound(bound)
            || !self.is_sized_trait_type(&bound.bound.trait_type)
        {
            return false;
        }
        let TypeRef::TypeParameter { name } = &bound.subject else {
            return false;
        };
        if matches!(
            bindings.get(name),
            Some(TypeRef::TypeParameter { name: lex }) if !self.sized_parameters.contains(lex)
        ) {
            return false;
        }
        impl_arguments
            .and_then(|args| args.first())
            .is_some_and(|first| Self::is_wf_sized_element_param(first, name))
    }

    /// Discharge `T: Sized` when the selected inherent callable takes `T`
    /// strictly by value (`x: T`, never `&T`/`&mut T`/`*const T`), `T` is not
    /// shadowed by a method-level type parameter, `T` is still `Unknown` (not a
    /// known `?Sized` lexical parameter or workspace DST), and the actual call
    /// argument is not a dereference expression `*expr` whose referent may be
    /// unsized (`#14617`).
    fn is_by_value_formal_param_wf_sized_bound(
        &self,
        fact: &MemberFact,
        bindings: &std::collections::HashMap<String, TypeRef>,
        workspace_bindings: &std::collections::HashMap<String, BoundSubjectType>,
        bound: &GenericTraitBound,
        call_ctx: Option<&InherentCallContext<'_, '_>>,
    ) -> bool {
        if !Self::is_plain_positive_trait_bound(bound)
            || !self.is_sized_trait_type(&bound.bound.trait_type)
        {
            return false;
        }
        let TypeRef::TypeParameter { name } = &bound.subject else {
            return false;
        };
        if !matches!(bindings.get(name), Some(TypeRef::Unknown))
            || workspace_bindings.contains_key(name)
        {
            return false;
        }
        let Some(args) = call_ctx.and_then(|ctx| ctx.call_arguments) else {
            return false;
        };
        let Some(signature) = fact.signature.as_ref() else {
            return false;
        };
        if signature.parameters.iter().any(|param| param.variadic)
            || signature.parameters.len() != args.len()
            || signature.type_parameters.iter().any(|param| param == name)
        {
            return false;
        }
        signature
            .parameters
            .iter()
            .zip(args)
            .any(|(formal, actual)| {
                matches!(&formal.r#type, TypeRef::TypeParameter { name: param } if param == name)
                    && !Self::is_deref_expression(*actual)
            })
    }

    fn is_deref_expression(mut node: tree_sitter::Node<'_>) -> bool {
        while node.kind() == "parenthesized_expression" {
            let Some(child) = node.named_child(0) else {
                break;
            };
            node = child;
        }
        brokk_bifrost_rust::ownership::rust_dereference_operand(node).is_some()
    }

    fn pattern_contains_open_shape(ty: &TypeRef) -> bool {
        let mut pending = vec![ty];
        while let Some(current) = pending.pop() {
            match current {
                TypeRef::TypeParameter { .. } => {}
                TypeRef::Unknown
                | TypeRef::Projection { .. }
                | TypeRef::Array { .. }
                | TypeRef::Wildcard { .. }
                | TypeRef::Function { .. }
                | TypeRef::Map { .. }
                | TypeRef::Channel { .. } => return true,
                TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                    pending.extend(arguments);
                }
                TypeRef::Tuple { elements } => pending.extend(elements),
                TypeRef::Slice { element }
                | TypeRef::ByRef { element, .. }
                | TypeRef::Pointer { element }
                | TypeRef::FixedArray { element, .. } => pending.push(element),
            }
        }
        false
    }

    fn bind_pattern_parameters_unknown(
        ty: &TypeRef,
        bindings: &mut std::collections::HashMap<String, TypeRef>,
    ) {
        let mut pending = vec![ty];
        while let Some(current) = pending.pop() {
            match current {
                TypeRef::TypeParameter { name } => {
                    bindings.entry(name.clone()).or_insert(TypeRef::Unknown);
                }
                TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                    pending.extend(arguments);
                }
                TypeRef::Tuple { elements } => pending.extend(elements),
                TypeRef::Slice { element }
                | TypeRef::ByRef { element, .. }
                | TypeRef::Pointer { element }
                | TypeRef::FixedArray { element, .. } => pending.push(element),
                _ => {}
            }
        }
    }

    fn describe_trait_bound(&self, bound: &GenericTraitBound) -> String {
        let subject = match &bound.subject {
            TypeRef::TypeParameter { name } => name.clone(),
            TypeRef::Named { name, .. } => name.clone(),
            TypeRef::Declared { id, .. } => self
                .overlay
                .symbols_with_id_in_family(id, "rust")
                .unique()
                .map_or_else(|| id.clone(), |symbol| symbol.qualified_name.clone()),
            other => format!("{other:?}"),
        };
        let trait_name = match &bound.bound.trait_type {
            TypeRef::Named { name, .. } => name.clone(),
            TypeRef::Declared { id, .. } => self
                .overlay
                .symbols_with_id_in_family(id, "rust")
                .unique()
                .map_or_else(|| id.clone(), |symbol| symbol.qualified_name.clone()),
            other => format!("{other:?}"),
        };
        format!("{subject}: {trait_name}")
    }

    fn unify_inherent_self_arguments_with_mode(
        &self,
        actual_arguments: &[TypeRef],
        impl_arguments: &[TypeRef],
        bindings: &mut std::collections::HashMap<String, TypeRef>,
        bare_unparameterized_qualifier: bool,
    ) -> Option<bool> {
        let mut pending: Vec<(TypeRef, TypeRef)> = actual_arguments
            .iter()
            .cloned()
            .zip(impl_arguments.iter().cloned())
            .collect();
        let mut unproven = false;
        while let Some((actual, pattern)) = pending.pop() {
            let actual = self.canonicalize_builtin_shape(actual);
            let pattern = self.canonicalize_builtin_shape(pattern);
            if let TypeRef::TypeParameter { name } = pattern {
                if let Some(old) = bindings.get(&name) {
                    match self.type_refs_match(old, &actual) {
                        Some(false) => return Some(false),
                        Some(true) => {}
                        None => unproven = true,
                    }
                } else {
                    bindings.insert(name, actual);
                }
                continue;
            }
            if bare_unparameterized_qualifier && actual == TypeRef::Unknown {
                if Self::pattern_contains_open_shape(&pattern) {
                    unproven = true;
                } else {
                    Self::bind_pattern_parameters_unknown(&pattern, bindings);
                }
                continue;
            }
            if Self::is_open_type_shape(&actual) || self.is_unresolved_alias(&actual) {
                unproven = true;
                continue;
            }
            match pattern {
                TypeRef::TypeParameter { .. } => unreachable!(),
                TypeRef::Declared { .. } | TypeRef::Named { .. } => {
                    match self.same_type_head(&actual, &pattern) {
                        Some(false) => return Some(false),
                        None => {
                            unproven = true;
                            continue;
                        }
                        Some(true) => {}
                    }
                    let Some(mut act_args) = self.completed_nominal_arguments(&actual) else {
                        unproven = true;
                        continue;
                    };
                    let Some(mut pat_args) = self.completed_nominal_arguments(&pattern) else {
                        unproven = true;
                        continue;
                    };
                    if act_args.len() != pat_args.len() {
                        return Some(false);
                    }
                    pending.extend(act_args.drain(..).zip(pat_args.drain(..)));
                }
                TypeRef::Tuple {
                    elements: pat_elems,
                } => match actual {
                    TypeRef::Tuple {
                        elements: act_elems,
                    } => {
                        if act_elems.len() != pat_elems.len() {
                            return Some(false);
                        }
                        pending.extend(act_elems.into_iter().zip(pat_elems));
                    }
                    _ => return Some(false),
                },
                TypeRef::Slice { element: pat_elem } => match actual {
                    TypeRef::Slice { element: act_elem } => pending.push((*act_elem, *pat_elem)),
                    _ => return Some(false),
                },
                TypeRef::FixedArray {
                    element: pat_elem,
                    length: pat_len,
                } => match actual {
                    TypeRef::FixedArray {
                        element: act_elem,
                        length: act_len,
                    } => {
                        match Self::fixed_array_lengths_match(&act_len, &pat_len) {
                            Some(false) => return Some(false),
                            Some(true) => {}
                            None => unproven = true,
                        }
                        pending.push((*act_elem, *pat_elem));
                    }
                    _ => return Some(false),
                },
                TypeRef::ByRef {
                    element: pat_elem,
                    reference_kind: pat_rk,
                } => match actual {
                    TypeRef::ByRef {
                        element: act_elem,
                        reference_kind: act_rk,
                    } => {
                        if act_rk != pat_rk {
                            return Some(false);
                        }
                        // TypeRef::ByRef erases Rust shared (&T) vs mutable (&mut T)
                        // reference mutability; inspect the referent to still reject
                        // provable referent mismatches while keeping equality unproved.
                        unproven = true;
                        pending.push((*act_elem, *pat_elem));
                    }
                    _ => return Some(false),
                },
                TypeRef::Pointer { element: pat_elem } => match actual {
                    TypeRef::Pointer { element: act_elem } => {
                        // TypeRef::Pointer erases Rust *const T vs *mut T mutability.
                        unproven = true;
                        pending.push((*act_elem, *pat_elem));
                    }
                    _ => return Some(false),
                },
                _ => unproven = true,
            }
        }
        (!unproven).then_some(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_receiver_bound_bindings<'tree>(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        mut receiver_ty_node: tree_sitter::Node<'tree>,
        impl_arguments: &[TypeRef],
        bindings: &mut std::collections::HashMap<String, TypeRef>,
        workspace_bindings: &mut std::collections::HashMap<String, BoundSubjectType>,
    ) {
        while receiver_ty_node.kind() == "reference_type" {
            let Some(inner) = receiver_ty_node.child_by_field_name("type") else {
                return;
            };
            receiver_ty_node = inner;
        }
        let empty_subst = std::collections::HashMap::new();
        let actual_arg_nodes: Vec<tree_sitter::Node<'tree>> = match receiver_ty_node.kind() {
            "generic_type" | "generic_type_with_turbofish" => receiver_ty_node
                .child_by_field_name("type_arguments")
                .map(source_type_arguments)
                .unwrap_or_default(),
            "slice_type" | "array_type" => receiver_ty_node
                .child_by_field_name("element")
                .into_iter()
                .collect(),
            _ => return,
        };
        let empty_shadow = std::collections::HashSet::new();
        for (arg_node, pattern) in actual_arg_nodes.into_iter().zip(impl_arguments) {
            let subject =
                self.source_bound_subject_type(file, source, tree, arg_node, &empty_subst, true, 8);
            if !subject.is_unknown() {
                self.refine_from_formal_pattern(
                    pattern,
                    &subject,
                    &empty_shadow,
                    bindings,
                    workspace_bindings,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn refine_bindings_from_call_arguments<'tree>(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        fact: &MemberFact,
        call_arguments: &[tree_sitter::Node<'tree>],
        bindings: &mut std::collections::HashMap<String, TypeRef>,
        workspace_bindings: &mut std::collections::HashMap<String, BoundSubjectType>,
    ) {
        let Some(signature) = fact.signature.as_ref() else {
            return;
        };
        if signature.parameters.iter().any(|param| param.variadic)
            || signature.parameters.len() != call_arguments.len()
        {
            return;
        }
        let method_type_params: std::collections::HashSet<&str> = signature
            .type_parameters
            .iter()
            .map(String::as_str)
            .collect();
        let needs_refinement =
            |formal_ty: &TypeRef,
             bindings: &std::collections::HashMap<String, TypeRef>,
             workspace_bindings: &std::collections::HashMap<String, BoundSubjectType>| {
                let mut needed = false;
                brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(
                    std::slice::from_ref(formal_ty),
                    |ty| {
                        if let TypeRef::TypeParameter { name } = ty
                            && !method_type_params.contains(name.as_str())
                            && matches!(bindings.get(name), Some(TypeRef::Unknown))
                            && !workspace_bindings.contains_key(name)
                        {
                            needed = true;
                        }
                    },
                );
                needed
            };
        for (formal, actual_arg) in signature.parameters.iter().zip(call_arguments) {
            if !needs_refinement(&formal.r#type, bindings, workspace_bindings) {
                continue;
            }
            let current_depth = current_call_arg_inference_depth();
            if current_depth >= MAX_CALL_ARG_INFERENCE_DEPTH {
                // A fixed nesting bound, the same stop the other bounded
                // type walks record: the bindings stay weaker, never silently.
                super::std_types::incomplete_proof("depth_limit");
                continue;
            }
            CALL_ARG_INFERENCE_DEPTH.with(|cell| cell.set(current_depth + 1));
            let actual_ty = self.infer_call_argument_bound_type(file, source, tree, *actual_arg, 8);
            CALL_ARG_INFERENCE_DEPTH.with(|cell| cell.set(current_depth));
            if !actual_ty.is_unknown() {
                self.refine_from_formal_pattern(
                    &formal.r#type,
                    &actual_ty,
                    &method_type_params,
                    bindings,
                    workspace_bindings,
                );
            }
        }
    }

    fn refine_from_formal_pattern(
        &self,
        formal: &TypeRef,
        actual: &BoundSubjectType,
        method_type_params: &std::collections::HashSet<&str>,
        bindings: &mut std::collections::HashMap<String, TypeRef>,
        workspace_bindings: &mut std::collections::HashMap<String, BoundSubjectType>,
    ) {
        if actual.is_unknown() {
            return;
        }
        let formal = self.canonicalize_builtin_shape(formal.clone());
        match &formal {
            TypeRef::TypeParameter { name } => {
                if method_type_params.contains(name.as_str()) {
                    return;
                }
                if !workspace_bindings.contains_key(name)
                    && bindings.get(name).is_some_and(TypeRef::contains_unknown)
                {
                    if matches!(bindings.get(name), Some(TypeRef::Unknown))
                        && let Some(ty_ref) = actual.to_type_ref()
                    {
                        bindings.insert(name.clone(), ty_ref);
                    }
                    workspace_bindings.insert(name.clone(), actual.clone());
                }
            }
            TypeRef::ByRef {
                element: pat_elem, ..
            } => {
                if let BoundSubjectType::ByRef {
                    element: act_elem, ..
                } = actual
                {
                    self.refine_from_formal_pattern(
                        pat_elem,
                        act_elem,
                        method_type_params,
                        bindings,
                        workspace_bindings,
                    );
                }
            }
            TypeRef::Pointer { element: pat_elem } => {
                if let BoundSubjectType::Pointer(act_elem) = actual {
                    self.refine_from_formal_pattern(
                        pat_elem,
                        act_elem,
                        method_type_params,
                        bindings,
                        workspace_bindings,
                    );
                }
            }
            TypeRef::Slice { element: pat_elem } => match actual {
                BoundSubjectType::Slice(act_elem) | BoundSubjectType::FixedArray(act_elem) => {
                    self.refine_from_formal_pattern(
                        pat_elem,
                        act_elem,
                        method_type_params,
                        bindings,
                        workspace_bindings,
                    );
                }
                BoundSubjectType::Model(ty_ref) => {
                    let canon = self.canonicalize_builtin_shape(ty_ref.clone());
                    if let TypeRef::Slice { element } | TypeRef::FixedArray { element, .. } = canon
                    {
                        self.refine_from_formal_pattern(
                            pat_elem,
                            &BoundSubjectType::Model(*element),
                            method_type_params,
                            bindings,
                            workspace_bindings,
                        );
                    } else if let Some(owner) = self.owner(&canon)
                        && let Some(deref) = self.deref_target(&owner, &canon)
                        && let TypeRef::Slice { element } = self.canonicalize_builtin_shape(deref)
                    {
                        self.refine_from_formal_pattern(
                            pat_elem,
                            &BoundSubjectType::Model(*element),
                            method_type_params,
                            bindings,
                            workspace_bindings,
                        );
                    }
                }
                BoundSubjectType::ModelApplied { id, arguments } => {
                    if let Some(owner) = self.overlay.symbols_with_id_in_family(id, "rust").unique()
                        && matches!(
                            owner.qualified_name.as_str(),
                            "alloc.vec.Vec" | "std.vec.Vec"
                        )
                        && let Some(first) = arguments.first()
                    {
                        self.refine_from_formal_pattern(
                            pat_elem,
                            first,
                            method_type_params,
                            bindings,
                            workspace_bindings,
                        );
                    }
                }
                _ => {}
            },
            TypeRef::FixedArray {
                element: pat_elem, ..
            } => match actual {
                BoundSubjectType::FixedArray(act_elem) => {
                    self.refine_from_formal_pattern(
                        pat_elem,
                        act_elem,
                        method_type_params,
                        bindings,
                        workspace_bindings,
                    );
                }
                BoundSubjectType::Model(TypeRef::FixedArray { element, .. }) => {
                    self.refine_from_formal_pattern(
                        pat_elem,
                        &BoundSubjectType::Model((**element).clone()),
                        method_type_params,
                        bindings,
                        workspace_bindings,
                    );
                }
                _ => {}
            },
            TypeRef::Tuple {
                elements: pat_elems,
            } => {
                if let BoundSubjectType::Tuple(act_elems) = actual
                    && act_elems.len() == pat_elems.len()
                {
                    for (pat, act) in pat_elems.iter().zip(act_elems) {
                        self.refine_from_formal_pattern(
                            pat,
                            act,
                            method_type_params,
                            bindings,
                            workspace_bindings,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    fn infer_call_argument_bound_type<'tree>(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        mut expr: tree_sitter::Node<'tree>,
        depth: u8,
    ) -> BoundSubjectType {
        if depth == 0 {
            return BoundSubjectType::Unknown;
        }
        while expr.kind() == "parenthesized_expression" {
            let Some(child) = expr.named_child(0) else {
                return BoundSubjectType::Unknown;
            };
            expr = child;
        }
        if expr.kind() == "unit_expression" {
            return BoundSubjectType::Tuple(Vec::new());
        }
        if expr.kind() == "reference_expression"
            && let Some(inner) =
                brokk_bifrost_rust::ownership::rust_reference_expression_value(expr)
        {
            let mut cursor = expr.walk();
            let mutable = expr
                .children(&mut cursor)
                .any(|child| child.kind() == "mutable_specifier");
            let inner_ty =
                self.infer_call_argument_bound_type(file, source, tree, inner, depth - 1);
            return BoundSubjectType::ByRef {
                element: Box::new(inner_ty),
                mutable: Some(mutable),
            };
        }
        if let Some(inner) = brokk_bifrost_rust::ownership::rust_dereference_operand(expr) {
            let inner_ty =
                self.infer_call_argument_bound_type(file, source, tree, inner, depth - 1);
            return match inner_ty {
                BoundSubjectType::ByRef { element, .. } | BoundSubjectType::Pointer(element) => {
                    *element
                }
                BoundSubjectType::Model(
                    TypeRef::ByRef { element, .. } | TypeRef::Pointer { element },
                ) => self.type_ref_to_bound_subject(*element),
                _ => BoundSubjectType::Unknown,
            };
        }
        if let Some(literal) = brokk_bifrost_rust::syntax::rust_literal_type(expr, source) {
            match literal {
                brokk_bifrost_rust::syntax::RustLiteralType::Exact {
                    primitive,
                    reference_layers,
                } => {
                    let mut ty = BoundSubjectType::Model(TypeRef::Named {
                        name: format!("core.primitive.{primitive}"),
                        arguments: Vec::new(),
                        nullable: false,
                    });
                    for _ in 0..reference_layers {
                        ty = BoundSubjectType::ByRef {
                            element: Box::new(ty),
                            mutable: Some(false),
                        };
                    }
                    return ty;
                }
                brokk_bifrost_rust::syntax::RustLiteralType::InferredNumeric => {
                    return BoundSubjectType::InferredNumeric;
                }
                brokk_bifrost_rust::syntax::RustLiteralType::Unsupported => {}
            }
        }
        if expr.kind() == "array_expression" {
            let mut cursor = expr.walk();
            let children: Vec<_> = expr.named_children(&mut cursor).collect();
            if let Some(first) = children.first() {
                let elem =
                    self.infer_call_argument_bound_type(file, source, tree, *first, depth - 1);
                if !elem.is_unknown() {
                    return BoundSubjectType::FixedArray(Box::new(elem));
                }
            }
        }
        if expr.kind() == "tuple_expression" {
            let mut cursor = expr.walk();
            let elems = expr
                .named_children(&mut cursor)
                .map(|child| {
                    self.infer_call_argument_bound_type(file, source, tree, child, depth - 1)
                })
                .collect::<Vec<_>>();
            if !elems.is_empty() && elems.iter().all(|elem| !elem.is_unknown()) {
                return BoundSubjectType::Tuple(elems);
            }
        }
        if expr.kind() == "struct_expression"
            && let Some(name_node) = expr.child_by_field_name("name")
            && let Some(outcome) =
                resolve_source_definition(self.analyzer, file, source, tree, name_node, self)
            && let [unit] = outcome.definitions.as_slice()
        {
            let empty_subst = std::collections::HashMap::new();
            let arguments = name_node
                .child_by_field_name("type_arguments")
                .map(source_type_arguments)
                .unwrap_or_default()
                .into_iter()
                .map(|arg| {
                    self.source_bound_subject_type(
                        file,
                        source,
                        tree,
                        arg,
                        &empty_subst,
                        true,
                        depth - 1,
                    )
                })
                .collect();
            return BoundSubjectType::WorkspaceNominal {
                unit: unit.clone(),
                arguments,
            };
        }
        let receiver_facts = super::native_points::ReceiverFactsRequest::new(
            self.analyzer,
            self.resolver.cancellation(),
        )
        .for_proof_source(self.analyzer, self.rust, file, source, tree);
        if let Some(ty_node) = receiver_facts.declared_receiver_type(source, tree, expr) {
            let empty_subst = std::collections::HashMap::new();
            let mut bound_ty = self.source_bound_subject_type(
                file,
                source,
                tree,
                ty_node,
                &empty_subst,
                true,
                depth - 1,
            );
            if !bound_ty.is_unknown() {
                if receiver_facts.implicit_receiver_is_borrowed(tree, expr) {
                    bound_ty = BoundSubjectType::ByRef {
                        element: Box::new(bound_ty),
                        mutable: None,
                    };
                }
                return bound_ty;
            }
        }
        if let Some(modeled) = self.resolver.modeled_receiver_type(file, expr)
            && !matches!(modeled, TypeRef::Unknown)
        {
            return self.type_ref_to_bound_subject(modeled);
        }
        if let Ok(conv) =
            super::call_conversion::expression_conversion_type(self.analyzer, file, source, expr)
        {
            return self.conversion_type_to_bound_subject(&conv);
        }
        BoundSubjectType::Unknown
    }

    fn type_ref_to_bound_subject(&self, ty: TypeRef) -> BoundSubjectType {
        match ty {
            TypeRef::Unknown => BoundSubjectType::Unknown,
            TypeRef::ByRef { element, .. } => BoundSubjectType::ByRef {
                element: Box::new(self.type_ref_to_bound_subject(*element)),
                mutable: None,
            },
            TypeRef::Pointer { element } => {
                BoundSubjectType::Pointer(Box::new(self.type_ref_to_bound_subject(*element)))
            }
            TypeRef::Slice { element } => {
                BoundSubjectType::Slice(Box::new(self.type_ref_to_bound_subject(*element)))
            }
            TypeRef::FixedArray { element, .. } => {
                BoundSubjectType::FixedArray(Box::new(self.type_ref_to_bound_subject(*element)))
            }
            TypeRef::Tuple { elements } => BoundSubjectType::Tuple(
                elements
                    .into_iter()
                    .map(|elem| self.type_ref_to_bound_subject(elem))
                    .collect(),
            ),
            other => BoundSubjectType::Model(other),
        }
    }

    fn conversion_type_to_bound_subject(
        &self,
        conv: &brokk_bifrost_analysis::analyzer::usages::call_conversion::RustConversionType,
    ) -> BoundSubjectType {
        use brokk_bifrost_analysis::analyzer::usages::call_conversion::{
            RustConversionType, RustPrimitive,
        };
        match conv {
            RustConversionType::Primitive(prim) => {
                let name = match prim {
                    RustPrimitive::Bool => "core.primitive.bool",
                    RustPrimitive::Char => "core.primitive.char",
                    RustPrimitive::Str => "core.primitive.str",
                    RustPrimitive::U8 => "core.primitive.u8",
                    RustPrimitive::U16 => "core.primitive.u16",
                    RustPrimitive::U32 => "core.primitive.u32",
                    RustPrimitive::U64 => "core.primitive.u64",
                    RustPrimitive::U128 => "core.primitive.u128",
                    RustPrimitive::Usize => "core.primitive.usize",
                    RustPrimitive::I8 => "core.primitive.i8",
                    RustPrimitive::I16 => "core.primitive.i16",
                    RustPrimitive::I32 => "core.primitive.i32",
                    RustPrimitive::I64 => "core.primitive.i64",
                    RustPrimitive::I128 => "core.primitive.i128",
                    RustPrimitive::Isize => "core.primitive.isize",
                    RustPrimitive::F32 => "core.primitive.f32",
                    RustPrimitive::F64 => "core.primitive.f64",
                };
                BoundSubjectType::Model(TypeRef::Named {
                    name: name.to_owned(),
                    arguments: Vec::new(),
                    nullable: false,
                })
            }
            RustConversionType::Declaration(unit) => BoundSubjectType::WorkspaceNominal {
                unit: unit.clone(),
                arguments: Vec::new(),
            },
            RustConversionType::AppliedDeclaration {
                declaration,
                arguments,
            } => BoundSubjectType::WorkspaceNominal {
                unit: declaration.clone(),
                arguments: arguments
                    .iter()
                    .map(|arg| self.conversion_type_to_bound_subject(arg))
                    .collect(),
            },
            RustConversionType::Model {
                symbol, arguments, ..
            } => {
                let args: Vec<BoundSubjectType> = arguments
                    .iter()
                    .map(|arg| self.conversion_type_to_bound_subject(arg))
                    .collect();
                if args
                    .iter()
                    .any(|arg| matches!(arg, BoundSubjectType::WorkspaceNominal { .. }))
                {
                    BoundSubjectType::ModelApplied {
                        id: symbol.clone(),
                        arguments: args,
                    }
                } else {
                    BoundSubjectType::Model(TypeRef::Declared {
                        id: symbol.clone(),
                        arguments: args
                            .into_iter()
                            .map(|arg| arg.to_type_ref().unwrap_or(TypeRef::Unknown))
                            .collect(),
                        nullable: false,
                    })
                }
            }
            RustConversionType::Reference { mutable, referent } => BoundSubjectType::ByRef {
                element: Box::new(self.conversion_type_to_bound_subject(referent)),
                mutable: Some(*mutable),
            },
            RustConversionType::Slice { element } => {
                BoundSubjectType::Slice(Box::new(self.conversion_type_to_bound_subject(element)))
            }
            RustConversionType::Array { element, .. } => BoundSubjectType::FixedArray(Box::new(
                self.conversion_type_to_bound_subject(element),
            )),
            RustConversionType::Tuple(elements) => BoundSubjectType::Tuple(
                elements
                    .iter()
                    .map(|elem| self.conversion_type_to_bound_subject(elem))
                    .collect(),
            ),
            RustConversionType::Unit => BoundSubjectType::Tuple(Vec::new()),
            RustConversionType::StdIntrinsic { .. } => BoundSubjectType::Unknown,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn source_bound_subject_type<'tree>(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &'tree tree_sitter::Tree,
        ty: tree_sitter::Node<'tree>,
        param_subst: &std::collections::HashMap<String, BoundSubjectType>,
        use_lexical_scope: bool,
        depth: u8,
    ) -> BoundSubjectType {
        if depth == 0 {
            return BoundSubjectType::Unknown;
        }
        match ty.kind() {
            "reference_type" => {
                let Some(inner) = ty.child_by_field_name("type") else {
                    return BoundSubjectType::Unknown;
                };
                let mut cursor = ty.walk();
                let mutable = ty
                    .children(&mut cursor)
                    .any(|child| child.kind() == "mutable_specifier");
                BoundSubjectType::ByRef {
                    element: Box::new(self.source_bound_subject_type(
                        file,
                        source,
                        tree,
                        inner,
                        param_subst,
                        use_lexical_scope,
                        depth - 1,
                    )),
                    mutable: Some(mutable),
                }
            }
            "pointer_type" => {
                let Some(inner) = ty.child_by_field_name("type") else {
                    return BoundSubjectType::Unknown;
                };
                BoundSubjectType::Pointer(Box::new(self.source_bound_subject_type(
                    file,
                    source,
                    tree,
                    inner,
                    param_subst,
                    use_lexical_scope,
                    depth - 1,
                )))
            }
            "unit_type" => BoundSubjectType::Tuple(Vec::new()),
            "tuple_type" => {
                let mut cursor = ty.walk();
                let elements = ty
                    .named_children(&mut cursor)
                    .map(|child| {
                        self.source_bound_subject_type(
                            file,
                            source,
                            tree,
                            child,
                            param_subst,
                            use_lexical_scope,
                            depth - 1,
                        )
                    })
                    .collect();
                BoundSubjectType::Tuple(elements)
            }
            "slice_type" | "array_type" => {
                let Some(element) = ty.child_by_field_name("element") else {
                    return BoundSubjectType::Unknown;
                };
                let lowered = Box::new(self.source_bound_subject_type(
                    file,
                    source,
                    tree,
                    element,
                    param_subst,
                    use_lexical_scope,
                    depth - 1,
                ));
                if ty.child_by_field_name("length").is_some() {
                    BoundSubjectType::FixedArray(lowered)
                } else {
                    BoundSubjectType::Slice(lowered)
                }
            }
            "dynamic_type" => BoundSubjectType::TraitObject,
            "primitive_type" => BoundSubjectType::Model(TypeRef::Named {
                name: format!("core.primitive.{}", rust_node_text(ty, source)),
                arguments: Vec::new(),
                nullable: false,
            }),
            _ => {
                if ty.kind() == "type_identifier"
                    && let Some(bound) = param_subst.get(rust_node_text(ty, source))
                {
                    return bound.clone();
                }
                if use_lexical_scope
                    && ty.kind() == "type_identifier"
                    && let Some(&(param_start, param_end)) = self
                        .lexical_parameter_ranges
                        .get(rust_node_text(ty, source))
                    && brokk_bifrost_rust::lexical_scope::rust_type_identifier_selects_generic_parameter_bounded(
                        tree.root_node(),
                        source,
                        ty,
                        &mut |_| Ok::<(), ()>(()),
                    )
                    .unwrap_or(false)
                    && let Some(outcome) =
                        resolve_source_definition(self.analyzer, file, source, tree, ty, self)
                    && outcome.definitions.is_empty()
                    && outcome.lexical_definition.as_ref().is_some_and(|lexical| {
                        lexical
                            .source_file
                            .as_ref()
                            .is_none_or(|source_file| source_file == file)
                            && param_start <= lexical.declaration_range.start_byte
                            && lexical.declaration_range.end_byte <= param_end
                    })
                {
                    return BoundSubjectType::Model(TypeRef::TypeParameter {
                        name: rust_node_text(ty, source).into(),
                    });
                }
                if let Some((owner, arguments)) = self.resolver.nominal_type_owner(file, source, ty)
                    && let Some(symbol) =
                        crate::analyzer::RustOverlayCrates::new(Some(self.overlay))
                            .referenceable_owner(&owner)
                            .or_else(|| {
                                self.overlay
                                    .symbols_named_in_family(
                                        &owner,
                                        "rust",
                                        SemanticModelNamespace::TypeOrModule,
                                    )
                                    .unique()
                            })
                    && let Some(fact) = owner_declaration(self.active, &symbol)
                {
                    let lowered_args: Vec<BoundSubjectType> = arguments
                        .into_iter()
                        .map(|arg| {
                            self.source_bound_subject_type(
                                file,
                                source,
                                tree,
                                arg,
                                param_subst,
                                use_lexical_scope,
                                depth - 1,
                            )
                        })
                        .collect();
                    let has_workspace_arg = lowered_args.iter().any(|arg| {
                        matches!(
                            arg,
                            BoundSubjectType::WorkspaceNominal { .. }
                                | BoundSubjectType::ModelApplied { .. }
                                | BoundSubjectType::TraitObject
                                | BoundSubjectType::InferredNumeric
                        )
                    });
                    if has_workspace_arg {
                        let mut completed_args = lowered_args;
                        for idx in completed_args.len()..fact.type_parameters.len() {
                            if let Some(
                                crate::analyzer::semantic_model::GenericParameterDefault::Type {
                                    r#type,
                                },
                            ) = fact
                                .type_parameter_defaults
                                .get(idx)
                                .and_then(Option::as_ref)
                            {
                                completed_args.push(self.type_ref_to_bound_subject(r#type.clone()));
                            } else {
                                completed_args.push(BoundSubjectType::Unknown);
                            }
                        }
                        return BoundSubjectType::ModelApplied {
                            id: symbol.id.clone(),
                            arguments: completed_args,
                        };
                    }
                    let mut actual = lowered_args
                        .into_iter()
                        .map(|arg| arg.to_type_ref().unwrap_or(TypeRef::Unknown))
                        .collect::<Vec<_>>();
                    if complete_type_arguments(&fact, &mut actual).is_some() {
                        return BoundSubjectType::Model(TypeRef::Declared {
                            id: symbol.id.clone(),
                            arguments: actual,
                            nullable: false,
                        });
                    }
                }
                if let Some(outcome) =
                    resolve_source_definition(self.analyzer, file, source, tree, ty, self)
                    && let [unit] = outcome.definitions.as_slice()
                {
                    let args = ty
                        .child_by_field_name("type_arguments")
                        .map(source_type_arguments)
                        .unwrap_or_default()
                        .into_iter()
                        .map(|arg| {
                            self.source_bound_subject_type(
                                file,
                                source,
                                tree,
                                arg,
                                param_subst,
                                use_lexical_scope,
                                depth - 1,
                            )
                        })
                        .collect();
                    return BoundSubjectType::WorkspaceNominal {
                        unit: unit.clone(),
                        arguments: args,
                    };
                }
                BoundSubjectType::Unknown
            }
        }
    }

    fn is_clone_trait_type(&self, trait_type: &TypeRef) -> bool {
        match trait_type {
            TypeRef::Named {
                name, arguments, ..
            } if arguments.is_empty()
                && matches!(name.as_str(), "core.clone.Clone" | "std.clone.Clone") =>
            {
                true
            }
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. }
                if arguments.is_empty() =>
            {
                self.owner(trait_type).is_some_and(|symbol| {
                    matches!(
                        symbol.qualified_name.as_str(),
                        "core.clone.Clone" | "std.clone.Clone"
                    ) || symbol.aliases.iter().any(|alias| {
                        matches!(alias.as_str(), "core.clone.Clone" | "std.clone.Clone")
                    })
                })
            }
            _ => false,
        }
    }

    fn clone_trait_symbol(&self) -> Option<Arc<SemanticModelSymbol>> {
        self.overlay
            .symbols_named_in_family(
                "core.clone.Clone",
                "rust",
                SemanticModelNamespace::TypeOrModule,
            )
            .unique()
            .or_else(|| {
                self.overlay
                    .symbols_named_in_family(
                        "std.clone.Clone",
                        "rust",
                        SemanticModelNamespace::TypeOrModule,
                    )
                    .unique()
            })
    }

    /// Evaluate a plain positive `Sized` or `Clone` bound against a query-local
    /// `BoundSubjectType` (workspace struct/enum, inferred numeric literal, or
    /// `dyn Trait`). Returns `Some(true)` if proved, `Some(false)` if provably
    /// refuted (e.g. workspace DST struct or `dyn Trait` for `Sized`), or `None`
    /// if unproved.
    fn evaluate_workspace_bound(
        &self,
        bound: &GenericTraitBound,
        workspace_bindings: &std::collections::HashMap<String, BoundSubjectType>,
    ) -> Option<bool> {
        if !Self::is_plain_positive_trait_bound(bound) {
            return None;
        }
        let TypeRef::TypeParameter { name } = &bound.subject else {
            return None;
        };
        let subject = workspace_bindings.get(name)?;
        let mut visiting = std::collections::HashSet::new();
        if self.is_sized_trait_type(&bound.bound.trait_type) {
            self.evaluate_bound_subject_sized(subject, 8, &mut visiting)
        } else if self.is_clone_trait_type(&bound.bound.trait_type) {
            self.evaluate_bound_subject_clone(subject, 8, &mut visiting)
                .then_some(true)
        } else {
            let auto_trait = self.auto_trait_of(&bound.bound.trait_type)?;
            (matches!(subject, BoundSubjectType::InferredNumeric)
                || subject
                    .to_type_ref()
                    .is_some_and(|ty| self.auto_trait_holds(&ty, auto_trait, 8, &mut 64)))
            .then_some(true)
        }
    }

    fn evaluate_bound_subject_sized(
        &self,
        ty: &BoundSubjectType,
        depth: u8,
        visiting: &mut std::collections::HashSet<CodeUnit>,
    ) -> Option<bool> {
        if depth == 0 {
            return None;
        }
        match ty {
            BoundSubjectType::Unknown => None,
            BoundSubjectType::InferredNumeric
            | BoundSubjectType::ByRef { .. }
            | BoundSubjectType::Pointer(_) => Some(true),
            BoundSubjectType::Slice(_) | BoundSubjectType::TraitObject => Some(false),
            BoundSubjectType::FixedArray(elem) => {
                self.evaluate_bound_subject_sized(elem, depth - 1, visiting)
            }
            BoundSubjectType::Tuple(elements) => elements.last().map_or(Some(true), |last| {
                self.evaluate_bound_subject_sized(last, depth - 1, visiting)
            }),
            BoundSubjectType::Model(ty_ref) => self.evaluate_sized(ty_ref, depth),
            BoundSubjectType::ModelApplied { id, arguments } => {
                let lowered = TypeRef::Declared {
                    id: id.clone(),
                    arguments: arguments
                        .iter()
                        .map(|arg| arg.to_type_ref().unwrap_or(TypeRef::Unknown))
                        .collect(),
                    nullable: false,
                };
                self.evaluate_sized(&lowered, depth)
            }
            BoundSubjectType::WorkspaceNominal { unit, arguments } => {
                if !visiting.insert(unit.clone()) {
                    return None;
                }
                let result = self.workspace_nominal_is_sized(unit, arguments, depth - 1, visiting);
                visiting.remove(unit);
                result
            }
        }
    }

    fn workspace_nominal_is_sized(
        &self,
        unit: &CodeUnit,
        arguments: &[BoundSubjectType],
        depth: u8,
        visiting: &mut std::collections::HashSet<CodeUnit>,
    ) -> Option<bool> {
        let scope = AnalyzerQueryScope::new(self.analyzer);
        let prepared = self.rust.prepared_syntax(scope.token(), unit.source())?;
        let source = prepared.source();
        let tree = prepared.tree();
        let item = self.workspace_item_node(unit, tree)?;
        if !Self::workspace_item_attributes_preserve_structure(item, source) {
            return None;
        }
        match item.kind() {
            "enum_item" | "union_item" => Some(true),
            "trait_item" => Some(false),
            "struct_item" => {
                let subst = Self::workspace_item_param_subst(item, source, arguments)?;
                let fields = Self::struct_field_type_nodes(item, source)?;
                let Some(last_field_ty) = fields.last() else {
                    return Some(true);
                };
                let lowered = self.source_bound_subject_type(
                    unit.source(),
                    source,
                    tree,
                    *last_field_ty,
                    &subst,
                    false,
                    depth,
                );
                self.evaluate_bound_subject_sized(&lowered, depth, visiting)
            }
            _ => None,
        }
    }

    fn evaluate_bound_subject_clone(
        &self,
        ty: &BoundSubjectType,
        depth: u8,
        visiting: &mut std::collections::HashSet<CodeUnit>,
    ) -> bool {
        if depth == 0 {
            return false;
        }
        match ty {
            BoundSubjectType::Unknown
            | BoundSubjectType::Slice(_)
            | BoundSubjectType::TraitObject => false,
            BoundSubjectType::InferredNumeric | BoundSubjectType::Pointer(_) => true,
            // In Rust, `&T: Clone` holds unconditionally for all `T: ?Sized`,
            // while `&mut T` is never `Clone`. Erased mutability (`None`) fails closed.
            BoundSubjectType::ByRef { mutable, .. } => *mutable == Some(false),
            BoundSubjectType::FixedArray(elem) => {
                self.evaluate_bound_subject_clone(elem, depth - 1, visiting)
            }
            BoundSubjectType::Tuple(elements) => {
                elements.len() <= 12
                    && elements
                        .iter()
                        .all(|elem| self.evaluate_bound_subject_clone(elem, depth - 1, visiting))
            }
            BoundSubjectType::Model(ty_ref) => {
                if Self::scalar_primitive_name(ty_ref).is_some_and(|name| name != "str") {
                    return true;
                }
                let Some(clone_sym) = self.clone_trait_symbol() else {
                    return false;
                };
                if let TypeRef::TypeParameter { name } = ty_ref {
                    return self.lexical_parameter_satisfies_trait(name, |s| s.id == clone_sym.id);
                }
                self.positive_trait_bound(ty_ref, &clone_sym, &[], &[], depth)
            }
            BoundSubjectType::ModelApplied { id, arguments } => {
                let Some(clone_sym) = self.clone_trait_symbol() else {
                    return false;
                };
                let Some(symbol) = self.overlay.symbols_with_id_in_family(id, "rust").unique()
                else {
                    return false;
                };
                let Some(declaration) = owner_declaration(self.active, &symbol) else {
                    return false;
                };
                if declaration.type_parameters.len() != arguments.len() {
                    return false;
                }
                declaration
                    .implemented_traits
                    .iter()
                    .filter(|fact| !fact.is_negative)
                    .any(|fact| {
                        let Some(implemented) = self.owner(&fact.trait_type) else {
                            return false;
                        };
                        if implemented.id != clone_sym.id {
                            return false;
                        }
                        let mut param_map: std::collections::HashMap<&str, &BoundSubjectType> =
                            std::collections::HashMap::new();
                        if let Some(pattern) = &fact.self_pattern {
                            let RustSelfPattern::Constructor {
                                owner: pat_owner,
                                arguments: pat_args,
                            } = pattern
                            else {
                                return false;
                            };
                            if self
                                .owner(pat_owner)
                                .is_none_or(|resolved| resolved.id != symbol.id)
                            {
                                return false;
                            }
                            if pat_args.len() != arguments.len() {
                                return false;
                            }
                            for (pat, arg) in pat_args.iter().zip(arguments) {
                                match pat {
                                    RustSelfPattern::Parameter { name } => {
                                        if param_map.insert(name.as_str(), arg).is_some() {
                                            // Reject repeated self-pattern parameters (e.g.
                                            // `impl<T: Clone> Clone for Pair<T, T>`) rather than
                                            // overwriting the earlier argument without proving
                                            // type equality.
                                            return false;
                                        }
                                    }
                                    RustSelfPattern::Constructor {
                                        owner,
                                        arguments: sub,
                                    } if sub.is_empty() => {
                                        let Some(arg_ref) = arg.to_type_ref() else {
                                            return false;
                                        };
                                        if self.same_type_head(&arg_ref, owner) != Some(true) {
                                            return false;
                                        }
                                    }
                                    _ => return false,
                                }
                            }
                        } else {
                            for (name, arg) in declaration.type_parameters.iter().zip(arguments) {
                                if param_map.insert(name.as_str(), arg).is_some() {
                                    return false;
                                }
                            }
                        }
                        fact.bounds.iter().filter(|b| !b.maybe).all(|bound| {
                            if !Self::is_plain_positive_trait_bound(bound) {
                                return false;
                            }
                            let TypeRef::TypeParameter { name } = &bound.subject else {
                                return false;
                            };
                            let Some(arg_subject) = param_map.get(name.as_str()) else {
                                return false;
                            };
                            if self.is_sized_trait_type(&bound.bound.trait_type) {
                                self.evaluate_bound_subject_sized(arg_subject, depth - 1, visiting)
                                    == Some(true)
                            } else if self.is_clone_trait_type(&bound.bound.trait_type) {
                                self.evaluate_bound_subject_clone(arg_subject, depth - 1, visiting)
                            } else {
                                let Some(arg_ref) = arg_subject.to_type_ref() else {
                                    return false;
                                };
                                let mut single = std::collections::HashMap::new();
                                single.insert(name.clone(), arg_ref);
                                self.evaluate_trait_bound(bound, &single, depth - 1) == Some(true)
                            }
                        })
                    })
            }
            BoundSubjectType::WorkspaceNominal { unit, arguments } => {
                if !visiting.insert(unit.clone()) {
                    return false;
                }
                let result = self.workspace_nominal_is_clone(unit, arguments, depth - 1, visiting);
                visiting.remove(unit);
                result
            }
        }
    }

    #[cfg(test)]
    pub(super) fn test_workspace_clone(&self, unit: &CodeUnit) -> bool {
        self.workspace_nominal_is_clone(unit, &[], 16, &mut Default::default())
    }

    fn workspace_nominal_is_clone(
        &self,
        unit: &CodeUnit,
        arguments: &[BoundSubjectType],
        depth: u8,
        visiting: &mut std::collections::HashSet<CodeUnit>,
    ) -> bool {
        if self.workspace_item_derives_builtin_clone(unit, arguments, depth, visiting) {
            return true;
        }
        if arguments.is_empty() && self.workspace_item_has_explicit_clone_impl(unit) {
            return true;
        }
        false
    }

    fn workspace_item_node<'tree>(
        &self,
        unit: &CodeUnit,
        tree: &'tree tree_sitter::Tree,
    ) -> Option<tree_sitter::Node<'tree>> {
        for range in self.rust.ranges_of(unit) {
            if let Some(mut node) = tree
                .root_node()
                .named_descendant_for_byte_range(range.start_byte, range.end_byte)
            {
                loop {
                    if matches!(
                        node.kind(),
                        "struct_item" | "enum_item" | "union_item" | "trait_item" | "type_item"
                    ) {
                        return Some(node);
                    }
                    let Some(parent) = node.parent() else {
                        break;
                    };
                    node = parent;
                }
            }
        }
        None
    }

    fn workspace_item_param_subst(
        item: tree_sitter::Node<'_>,
        source: &str,
        arguments: &[BoundSubjectType],
    ) -> Option<std::collections::HashMap<String, BoundSubjectType>> {
        let mut type_params = Vec::new();
        if let Some(parameters) = item.child_by_field_name("type_parameters") {
            let mut cursor = parameters.walk();
            for child in parameters.named_children(&mut cursor) {
                match child.kind() {
                    "lifetime" => {}
                    "type_parameter" => {
                        let name = child.child_by_field_name("name")?;
                        type_params.push(rust_node_text(name, source).to_owned());
                    }
                    "const_parameter" => return None,
                    _ => return None,
                }
            }
        }
        if type_params.len() != arguments.len() {
            return None;
        }
        Some(
            type_params
                .into_iter()
                .zip(arguments.iter().cloned())
                .collect(),
        )
    }

    /// True iff every outer attribute on `item` is either a known inert built-in
    /// attribute or an unconditional `#[derive(...)]` (so no attribute macro can
    /// rewrite fields or remove generated derives).
    fn workspace_item_attributes_preserve_structure(
        item: tree_sitter::Node<'_>,
        source: &str,
    ) -> bool {
        const INERT_ITEM_ATTRS: &[&str] = &[
            "doc",
            "allow",
            "warn",
            "deny",
            "forbid",
            "expect",
            "must_use",
            "repr",
            "deprecated",
            "non_exhaustive",
        ];
        brokk_bifrost_rust::syntax::outer_attributes(item).all(|outer| {
            let Some(attr) = outer.named_child(0) else {
                return false;
            };
            let Some(path) = attr
                .child_by_field_name("path")
                .or_else(|| attr.named_child(0))
            else {
                return false;
            };
            if path.kind() != "identifier" {
                return false;
            }
            let name = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                rust_node_text(path, source).trim(),
            );
            name == "derive" || INERT_ITEM_ATTRS.contains(&name)
        })
    }

    fn field_attributes_preserve_field(field: tree_sitter::Node<'_>, source: &str) -> bool {
        const INERT_FIELD_ATTRS: &[&str] = &[
            "doc",
            "allow",
            "warn",
            "deny",
            "forbid",
            "expect",
            "deprecated",
        ];
        brokk_bifrost_rust::syntax::outer_attributes(field).all(|outer| {
            let Some(attr) = outer.named_child(0) else {
                return false;
            };
            let Some(path) = attr
                .child_by_field_name("path")
                .or_else(|| attr.named_child(0))
            else {
                return false;
            };
            if path.kind() != "identifier" {
                return false;
            }
            let name = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                rust_node_text(path, source).trim(),
            );
            INERT_FIELD_ATTRS.contains(&name)
        })
    }

    fn struct_field_type_nodes<'tree>(
        item: tree_sitter::Node<'tree>,
        source: &str,
    ) -> Option<Vec<tree_sitter::Node<'tree>>> {
        let Some(body) = item.child_by_field_name("body") else {
            return Some(Vec::new());
        };
        Self::field_list_type_nodes(body, source)
    }

    fn field_list_type_nodes<'tree>(
        body: tree_sitter::Node<'tree>,
        source: &str,
    ) -> Option<Vec<tree_sitter::Node<'tree>>> {
        let mut fields = Vec::new();
        let mut cursor = body.walk();
        match body.kind() {
            "field_declaration_list" => {
                for child in body.named_children(&mut cursor) {
                    if child.kind() == "field_declaration" {
                        if !Self::field_attributes_preserve_field(child, source) {
                            return None;
                        }
                        fields.push(child.child_by_field_name("type")?);
                    }
                }
            }
            "ordered_field_declaration_list" => {
                for (field_ty, visibility) in
                    brokk_bifrost_rust::syntax::rust_positional_fields(body)
                {
                    let attr_owner = visibility.unwrap_or(field_ty);
                    if !Self::field_attributes_preserve_field(attr_owner, source) {
                        return None;
                    }
                    fields.push(field_ty);
                }
            }
            _ => return None,
        }
        Some(fields)
    }

    fn file_defines_textual_macro(root: tree_sitter::Node<'_>, source: &str, name: &str) -> bool {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.kind() == "macro_definition"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|n| rust_node_text(n, source) == name)
            {
                return true;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        false
    }

    fn workspace_item_derives_builtin_clone(
        &self,
        unit: &CodeUnit,
        arguments: &[BoundSubjectType],
        depth: u8,
        visiting: &mut std::collections::HashSet<CodeUnit>,
    ) -> bool {
        let scope = AnalyzerQueryScope::new(self.analyzer);
        let Some(prepared) = self.rust.prepared_syntax(scope.token(), unit.source()) else {
            return false;
        };
        let source = prepared.source();
        let tree = prepared.tree();
        let Some(item) = self.workspace_item_node(unit, tree) else {
            return false;
        };
        if !matches!(item.kind(), "struct_item" | "enum_item")
            || !Self::workspace_item_attributes_preserve_structure(item, source)
        {
            return false;
        }
        let mut derives_clone = false;
        for outer in brokk_bifrost_rust::syntax::outer_attributes(item) {
            if !brokk_bifrost_rust::syntax::attribute_item_has_path(outer, source, "derive") {
                continue;
            }
            let Some(args) = outer
                .named_child(0)
                .and_then(|attr| attr.child_by_field_name("arguments"))
                .filter(|args| args.kind() == "token_tree" && !args.has_error())
            else {
                continue;
            };
            let mut cursor = args.walk();
            let tokens: Vec<_> = args
                .children(&mut cursor)
                .filter(|token| {
                    !matches!(token.kind(), "(" | ")" | "line_comment" | "block_comment")
                })
                .collect();
            for path in tokens.split(|token| token.kind() == ",") {
                if let [name] = path
                    && name.kind() == "identifier"
                    && brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                        rust_node_text(*name, source),
                    ) == "Clone"
                {
                    if brokk_bifrost_rust::lexical_scope::visible_use_for_name_with(
                        self.rust.inner.adapter().lexical_caches(),
                        tree.root_node(),
                        source,
                        name.start_byte(),
                        "Clone",
                    ) != brokk_bifrost_rust::lexical_scope::RustVisibleUse::Unbound
                    {
                        continue;
                    }
                    if Self::file_defines_textual_macro(tree.root_node(), source, "Clone") {
                        continue;
                    }
                    if let Some(outcome) = resolve_source_definition(
                        self.analyzer,
                        unit.source(),
                        source,
                        tree,
                        *name,
                        self,
                    ) && super::std_types::prelude_item_of(&outcome, "macro").as_deref()
                        == Some("Clone")
                        && brokk_bifrost_rust::item_free::derive_name_is_builtin(
                            &brokk_bifrost_rust::lexical_scope::RustPlainScope::new(
                                &prepared,
                                self.rust.inner.adapter().lexical_caches(),
                            ),
                            item,
                            "Clone",
                        )
                        && self
                            .resolver
                            .builtin_derive_context(unit.source(), prepared.source_oid())
                    {
                        derives_clone = true;
                        break;
                    }
                }
            }
            if derives_clone {
                break;
            }
        }
        if !derives_clone {
            return false;
        }
        // Built-in `#[derive(Clone)]` adds `P: Clone` on every generic type
        // parameter `P` of the struct/enum, AND requires every field type to be `Clone`.
        let Some(subst) = Self::workspace_item_param_subst(item, source, arguments) else {
            return false;
        };
        if !arguments
            .iter()
            .all(|arg| self.evaluate_bound_subject_clone(arg, depth, visiting))
        {
            return false;
        }
        let field_nodes = match item.kind() {
            "struct_item" => match Self::struct_field_type_nodes(item, source) {
                Some(nodes) => nodes,
                None => return false,
            },
            "enum_item" => {
                let Some(body) = item.child_by_field_name("body") else {
                    return false;
                };
                let mut all = Vec::new();
                let mut cursor = body.walk();
                for variant in body.named_children(&mut cursor) {
                    if variant.kind() != "enum_variant" {
                        continue;
                    }
                    if !Self::field_attributes_preserve_field(variant, source) {
                        return false;
                    }
                    if let Some(vbody) = variant.child_by_field_name("body") {
                        match Self::field_list_type_nodes(vbody, source) {
                            Some(nodes) => all.extend(nodes),
                            None => return false,
                        }
                    }
                }
                all
            }
            _ => return false,
        };
        field_nodes.into_iter().all(|field_ty| {
            let lowered = self.source_bound_subject_type(
                unit.source(),
                source,
                tree,
                field_ty,
                &subst,
                false,
                depth,
            );
            self.evaluate_bound_subject_clone(&lowered, depth, visiting)
        })
    }

    fn workspace_item_has_explicit_clone_impl(&self, unit: &CodeUnit) -> bool {
        let Some(clone_sym) = self.clone_trait_symbol() else {
            return false;
        };
        let target_trait = TraitIdentity::Model(clone_sym.id.clone());
        let mut candidate_files = std::collections::BTreeSet::new();
        candidate_files.insert(unit.source().clone());
        if let Some(spellings) = workspace_trait_spellings(self.analyzer, self.rust, "Clone") {
            let live = self.rust.live_blobs();
            let mut ordered: Vec<_> = spellings.into_iter().collect();
            ordered.sort_unstable();
            for spelling in ordered {
                if let Some(rows) =
                    workspace_read(self.rust.rust_unresolved_trait_impl_files(&spelling))
                {
                    for row in rows {
                        candidate_files.extend(live.paths_for_oid(row.impl_blob));
                    }
                }
            }
        }
        let scope = AnalyzerQueryScope::new(self.analyzer);
        for file in candidate_files {
            let Some(prepared) = self.rust.prepared_syntax(scope.token(), &file) else {
                continue;
            };
            let source = prepared.source();
            let tree = prepared.tree();
            let mut pending = vec![tree.root_node()];
            while let Some(node) = pending.pop() {
                if node.kind() != "impl_item" {
                    let mut cursor = node.walk();
                    pending.extend(node.named_children(&mut cursor));
                    continue;
                }
                if !Self::field_attributes_preserve_field(node, source) {
                    continue;
                }
                let mut has_cfg_ancestor = false;
                let mut ancestor = node.parent();
                while let Some(parent) = ancestor {
                    if brokk_bifrost_rust::syntax::outer_attributes(parent).any(|attr| {
                        brokk_bifrost_rust::syntax::attribute_item_has_path(attr, source, "cfg")
                            || brokk_bifrost_rust::syntax::attribute_item_has_path(
                                attr, source, "cfg_attr",
                            )
                    }) {
                        has_cfg_ancestor = true;
                        break;
                    }
                    ancestor = parent.parent();
                }
                if has_cfg_ancestor {
                    continue;
                }
                if node.child_by_field_name("type_parameters").is_some() {
                    continue;
                }
                let mut cursor = node.walk();
                if node
                    .children(&mut cursor)
                    .any(|child| child.kind() == "!" || child.kind() == "where_clause")
                {
                    continue;
                }
                let Some(trait_node) = node.child_by_field_name("trait") else {
                    continue;
                };
                if trait_node.kind() == "generic_type" {
                    continue;
                }
                if resolve_trait(self.analyzer, &file, source, tree, trait_node, self).as_ref()
                    != Some(&target_trait)
                {
                    continue;
                }
                let Some(target) = node.child_by_field_name("type") else {
                    continue;
                };
                if !matches!(target.kind(), "type_identifier" | "scoped_type_identifier") {
                    continue;
                }
                if let Some(outcome) =
                    resolve_source_definition(self.analyzer, &file, source, tree, target, self)
                    && outcome.definitions.as_slice() == [unit.clone()]
                {
                    return true;
                }
            }
        }
        false
    }

    fn is_open_type_shape(ty: &TypeRef) -> bool {
        catalog_is_open_type_shape(ty)
    }

    fn fixed_array_lengths_match(left: &str, right: &str) -> Option<bool> {
        if !left.is_empty()
            && left.bytes().all(|byte| byte.is_ascii_digit())
            && !right.is_empty()
            && right.bytes().all(|byte| byte.is_ascii_digit())
        {
            Some(left.trim_start_matches('0') == right.trim_start_matches('0'))
        } else {
            None
        }
    }

    fn is_unresolved_alias(&self, ty: &TypeRef) -> bool {
        if Self::scalar_primitive_name(ty).is_some() {
            return false;
        }
        match ty {
            TypeRef::Declared { .. } | TypeRef::Named { .. } => match self.owner(ty) {
                Some(symbol) => {
                    symbol.kind
                        == crate::analyzer::semantic_model::SemanticModelSymbolKind::TypeAlias
                        && super::call_conversion::modeled_primitive(&symbol.qualified_name)
                            .is_none()
                }
                None => true,
            },
            _ => false,
        }
    }

    fn same_type_head(&self, left: &TypeRef, right: &TypeRef) -> Option<bool> {
        catalog_same_type_head(self.overlay, left, right)
    }

    fn merge_type_argument(&self, q_arg: &TypeRef, s_arg: &TypeRef) -> Option<TypeRef> {
        if *q_arg == TypeRef::Unknown {
            Some(s_arg.clone())
        } else if *s_arg == TypeRef::Unknown {
            Some(q_arg.clone())
        } else {
            match self.type_refs_match(q_arg, s_arg) {
                Some(false) => None,
                Some(true) => Some(q_arg.clone()),
                None => {
                    if q_arg.contains_unknown() && !s_arg.contains_unknown() {
                        Some(s_arg.clone())
                    } else if s_arg.contains_unknown() && !q_arg.contains_unknown() {
                        Some(q_arg.clone())
                    } else {
                        Some(TypeRef::Unknown)
                    }
                }
            }
        }
    }

    pub(super) fn merge_receiver_applications(
        &self,
        qualifier: &TypeRef,
        explicit_self: &TypeRef,
    ) -> Option<TypeRef> {
        let mut qual_refs = 0usize;
        let mut qual_nominal = qualifier;
        while let TypeRef::ByRef { element, .. } = qual_nominal {
            qual_refs += 1;
            qual_nominal = element;
        }
        let mut self_refs = 0usize;
        let mut self_nominal = explicit_self;
        while let TypeRef::ByRef { element, .. } = self_nominal {
            self_refs += 1;
            self_nominal = element;
        }
        if self.same_type_head(qual_nominal, self_nominal) != Some(true) {
            return None;
        }
        let qual_canon = self.canonicalize_builtin_shape(qual_nominal.clone());
        let self_canon = self.canonicalize_builtin_shape(self_nominal.clone());
        let mut out = match (&qual_canon, &self_canon) {
            (TypeRef::Slice { element: q_elem }, TypeRef::Slice { element: s_elem }) => {
                let merged_elem = self.merge_type_argument(q_elem, s_elem)?;
                TypeRef::Slice {
                    element: Box::new(merged_elem),
                }
            }
            (
                TypeRef::FixedArray {
                    element: q_elem,
                    length: q_len,
                },
                TypeRef::FixedArray {
                    element: s_elem,
                    length: s_len,
                },
            ) => {
                let merged_elem = self.merge_type_argument(q_elem, s_elem)?;
                let merged_len = match Self::fixed_array_lengths_match(q_len, s_len) {
                    Some(false) => return None,
                    Some(true) => s_len.clone(),
                    None if q_len == "_" => s_len.clone(),
                    None if s_len == "_" => q_len.clone(),
                    None => return None,
                };
                TypeRef::FixedArray {
                    element: Box::new(merged_elem),
                    length: merged_len,
                }
            }
            _ => {
                let qual_args = self.completed_nominal_arguments(qual_nominal)?;
                let self_args = self.completed_nominal_arguments(self_nominal)?;
                if qual_args.len() != self_args.len() {
                    return None;
                }
                let mut merged_args = Vec::with_capacity(qual_args.len());
                for (q_arg, s_arg) in qual_args.iter().zip(self_args.iter()) {
                    merged_args.push(self.merge_type_argument(q_arg, s_arg)?);
                }
                match self_nominal {
                    TypeRef::Declared { id, nullable, .. } => TypeRef::Declared {
                        id: id.clone(),
                        arguments: merged_args,
                        nullable: *nullable,
                    },
                    TypeRef::Named { name, nullable, .. } => TypeRef::Named {
                        name: name.clone(),
                        arguments: merged_args,
                        nullable: *nullable,
                    },
                    _ => self_nominal.clone(),
                }
            }
        };
        for _ in 0..self_refs.max(qual_refs) {
            out = TypeRef::ByRef {
                element: Box::new(out),
                reference_kind: crate::analyzer::semantic_model::TypeRefReferenceKind::Lvalue,
            };
        }
        Some(out)
    }

    fn scalar_primitive_name(ty: &TypeRef) -> Option<&str> {
        catalog_scalar_primitive_name(ty)
    }

    fn completed_nominal_arguments(&self, ty: &TypeRef) -> Option<Vec<TypeRef>> {
        match ty {
            TypeRef::Slice { element } => Some(vec![(**element).clone()]),
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                if Self::scalar_primitive_name(ty).is_some() && arguments.is_empty() {
                    return Some(Vec::new());
                }
                let symbol = self.owner(ty)?;
                let declaration = owner_declaration(self.active, &symbol)?;
                let mut completed = arguments.clone();
                complete_type_arguments(&declaration, &mut completed)?;
                Some(completed)
            }
            _ => None,
        }
    }

    fn canonicalize_builtin_shape(&self, ty: TypeRef) -> TypeRef {
        catalog_canonicalize_builtin_shape(self.overlay, ty)
    }

    fn type_refs_match(&self, left: &TypeRef, right: &TypeRef) -> Option<bool> {
        let mut pending = vec![(left.clone(), right.clone())];
        let mut unproven = false;
        while let Some((l, r)) = pending.pop() {
            let l = self.canonicalize_builtin_shape(l);
            let r = self.canonicalize_builtin_shape(r);
            if l == r && !l.contains_unknown() && !l.contains_erased_rust_type_equality() {
                continue;
            }
            match (&l, &r) {
                (TypeRef::TypeParameter { name: ln }, TypeRef::TypeParameter { name: rn }) => {
                    if ln != rn {
                        unproven = true;
                    }
                }
                (TypeRef::Tuple { elements: le }, TypeRef::Tuple { elements: re }) => {
                    if le.len() != re.len() {
                        return Some(false);
                    }
                    pending.extend(le.iter().cloned().zip(re.iter().cloned()));
                }
                (TypeRef::Slice { element: le }, TypeRef::Slice { element: re }) => {
                    pending.push(((**le).clone(), (**re).clone()));
                }
                (
                    TypeRef::FixedArray {
                        element: le,
                        length: ll,
                    },
                    TypeRef::FixedArray {
                        element: re,
                        length: rl,
                    },
                ) => {
                    match Self::fixed_array_lengths_match(ll, rl) {
                        Some(false) => return Some(false),
                        Some(true) => {}
                        None => unproven = true,
                    }
                    pending.push(((**le).clone(), (**re).clone()));
                }
                (
                    TypeRef::ByRef {
                        element: le,
                        reference_kind: lrk,
                    },
                    TypeRef::ByRef {
                        element: re,
                        reference_kind: rrk,
                    },
                ) => {
                    if lrk != rrk {
                        return Some(false);
                    }
                    unproven = true;
                    pending.push(((**le).clone(), (**re).clone()));
                }
                (TypeRef::Pointer { element: le }, TypeRef::Pointer { element: re }) => {
                    unproven = true;
                    pending.push(((**le).clone(), (**re).clone()));
                }
                (
                    TypeRef::Declared { .. } | TypeRef::Named { .. } | TypeRef::Slice { .. },
                    TypeRef::Declared { .. } | TypeRef::Named { .. } | TypeRef::Slice { .. },
                ) => {
                    match self.same_type_head(&l, &r) {
                        Some(false) => return Some(false),
                        None => {
                            unproven = true;
                            continue;
                        }
                        Some(true) => {}
                    }
                    let Some(la) = self.completed_nominal_arguments(&l) else {
                        unproven = true;
                        continue;
                    };
                    let Some(ra) = self.completed_nominal_arguments(&r) else {
                        unproven = true;
                        continue;
                    };
                    if la.len() != ra.len() {
                        return Some(false);
                    }
                    pending.extend(la.into_iter().zip(ra));
                }
                _ if Self::is_open_type_shape(&l)
                    || Self::is_open_type_shape(&r)
                    || self.is_unresolved_alias(&l)
                    || self.is_unresolved_alias(&r) =>
                {
                    unproven = true;
                }
                _ => return Some(false),
            }
        }
        (!unproven).then_some(true)
    }

    fn is_sized_trait_type(&self, trait_type: &TypeRef) -> bool {
        match trait_type {
            TypeRef::Named {
                name, arguments, ..
            } if arguments.is_empty()
                && matches!(name.as_str(), "core.marker.Sized" | "std.marker.Sized") =>
            {
                true
            }
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. }
                if arguments.is_empty() =>
            {
                self.owner(trait_type).is_some_and(|symbol| {
                    matches!(
                        symbol.qualified_name.as_str(),
                        "core.marker.Sized" | "std.marker.Sized"
                    ) || symbol.aliases.iter().any(|alias| {
                        matches!(alias.as_str(), "core.marker.Sized" | "std.marker.Sized")
                    })
                })
            }
            _ => false,
        }
    }

    fn owner_named(&self, ty: &TypeRef, names: &[&str]) -> bool {
        self.owner(ty).is_some_and(|symbol| {
            names.contains(&symbol.qualified_name.as_str())
                || symbol
                    .aliases
                    .iter()
                    .any(|alias| names.contains(&alias.as_str()))
        })
    }

    fn auto_trait_of(&self, trait_type: &TypeRef) -> Option<AutoTrait> {
        let (TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. }) = trait_type
        else {
            return None;
        };
        [
            (AutoTrait::Unpin, ["core.marker.Unpin", "std.marker.Unpin"]),
            (AutoTrait::Send, ["core.marker.Send", "std.marker.Send"]),
            (AutoTrait::Sync, ["core.marker.Sync", "std.marker.Sync"]),
        ]
        .into_iter()
        .find(|(_, names)| {
            arguments.is_empty()
                && (matches!(trait_type, TypeRef::Named { name, .. } if names.contains(&name.as_str()))
                    || self.owner_named(trait_type, names))
        })
        .map(|(auto_trait, _)| auto_trait)
    }

    /// Positive-only structural proof of `Unpin`/`Send`/`Sync`. `false` means
    /// unproved, never refuted. Only shapes no user impl can override: primitives,
    /// `()`, references, raw pointers and canonical `Box` (Unpin only).
    fn auto_trait_holds(
        &self,
        ty: &TypeRef,
        auto_trait: AutoTrait,
        depth: u8,
        budget: &mut usize,
    ) -> bool {
        if depth == 0 || *budget == 0 {
            return false;
        }
        *budget -= 1;
        let ty = self.canonicalize_builtin_shape(ty.clone());
        match &ty {
            TypeRef::Tuple { elements } => elements.is_empty(),
            TypeRef::Pointer { .. } => auto_trait == AutoTrait::Unpin,
            // `TypeRef::ByRef` erases `mut`: `&T: Send` needs `T: Sync` and
            // `&mut T: Send` needs `T: Send`, so require both.
            TypeRef::ByRef { element, .. } => match auto_trait {
                AutoTrait::Unpin => true,
                AutoTrait::Sync => self.auto_trait_holds(element, auto_trait, depth - 1, budget),
                AutoTrait::Send => [AutoTrait::Send, AutoTrait::Sync]
                    .into_iter()
                    .all(|needed| self.auto_trait_holds(element, needed, depth - 1, budget)),
            },
            TypeRef::Named {
                arguments,
                nullable: false,
                ..
            }
            | TypeRef::Declared {
                arguments,
                nullable: false,
                ..
            } if self.owner_named(&ty, &["alloc.boxed.Box", "std.boxed.Box"]) => {
                auto_trait == AutoTrait::Unpin
                    && match arguments.as_slice() {
                        [_] => true,
                        [_, allocator] => {
                            self.owner_named(allocator, &["alloc.alloc.Global", "std.alloc.Global"])
                        }
                        _ => false,
                    }
            }
            _ => Self::scalar_primitive_name(&ty).is_some(),
        }
    }

    fn evaluate_sized(&self, actual: &TypeRef, depth: u8) -> Option<bool> {
        if depth == 0 {
            return None;
        }
        let actual_canon = self.canonicalize_builtin_shape(actual.clone());
        let actual = &actual_canon;
        match actual {
            TypeRef::Unknown
            | TypeRef::Projection { .. }
            | TypeRef::Wildcard { .. }
            | TypeRef::Array { .. } => None,
            TypeRef::ByRef { .. } | TypeRef::Pointer { .. } => Some(true),
            TypeRef::Slice { .. } => Some(false),
            TypeRef::Tuple { elements } => elements
                .last()
                .map_or(Some(true), |last| self.evaluate_sized(last, depth - 1)),
            TypeRef::FixedArray { element, .. } => self.evaluate_sized(element, depth - 1),
            TypeRef::TypeParameter { name } => (self.sized_parameters.contains(name)
                || self.lexical_parameter_satisfies_trait(name, |symbol| {
                    matches!(
                        symbol.qualified_name.as_str(),
                        "core.marker.Sized" | "std.marker.Sized"
                    ) || symbol.aliases.iter().any(|alias| {
                        matches!(alias.as_str(), "core.marker.Sized" | "std.marker.Sized")
                    })
                }))
            .then_some(true),
            TypeRef::Named {
                name, arguments, ..
            } if arguments.is_empty()
                && matches!(
                    name.as_str(),
                    "str" | "core.primitive.str" | "std.primitive.str" | "core.primitive.slice"
                ) =>
            {
                Some(false)
            }
            ty if Self::scalar_primitive_name(ty).is_some() => Some(true),
            _ => {
                let receiver = self.owner(actual)?;
                if matches!(
                    receiver.qualified_name.as_str(),
                    "str"
                        | "core.primitive.str"
                        | "std.primitive.str"
                        | "core.primitive.slice"
                        | "std.primitive.slice"
                ) || receiver.aliases.iter().any(|alias| {
                    matches!(
                        alias.as_str(),
                        "core.primitive.str"
                            | "std.primitive.str"
                            | "core.primitive.slice"
                            | "std.primitive.slice"
                    )
                }) {
                    return Some(false);
                }
                let declaration = owner_declaration(self.active, &receiver)?;
                match declaration.type_kind {
                    crate::analyzer::semantic_model::TypeKind::Enum
                    | crate::analyzer::semantic_model::TypeKind::Union => Some(true),
                    crate::analyzer::semantic_model::TypeKind::Trait => Some(false),
                    crate::analyzer::semantic_model::TypeKind::Struct => {
                        let mut has_unresolved_negative_sized = false;
                        for fact in &declaration.implemented_traits {
                            if fact.is_negative
                                && (self.is_sized_trait_type(&fact.trait_type)
                                    || matches!(fact.trait_type, TypeRef::Unknown))
                            {
                                let mut bindings = std::collections::HashMap::new();
                                let pattern_match = match &fact.self_pattern {
                                    Some(pattern) => pattern.bind_type_arguments(
                                        actual,
                                        &mut bindings,
                                        |a, o| self.same_type_head(a, o),
                                    ),
                                    None => Some(true),
                                };
                                match pattern_match {
                                    Some(false) => {}
                                    None => has_unresolved_negative_sized = true,
                                    Some(true) => {
                                        if matches!(fact.trait_type, TypeRef::Unknown) {
                                            has_unresolved_negative_sized = true;
                                        } else {
                                            bindings.insert("Self".into(), actual.clone());
                                            let mut any_false = false;
                                            let mut all_true = true;
                                            for bound in fact.bounds.iter().filter(|b| !b.maybe) {
                                                match self.evaluate_trait_bound(
                                                    bound,
                                                    &bindings,
                                                    depth - 1,
                                                ) {
                                                    Some(true) => {}
                                                    Some(false) => {
                                                        any_false = true;
                                                        all_true = false;
                                                        break;
                                                    }
                                                    None => all_true = false,
                                                }
                                            }
                                            if all_true {
                                                return Some(false);
                                            }
                                            if !any_false {
                                                has_unresolved_negative_sized = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let sized_symbol = self
                            .overlay
                            .symbols_named_in_family(
                                "core.marker.Sized",
                                "rust",
                                SemanticModelNamespace::TypeOrModule,
                            )
                            .unique()
                            .or_else(|| {
                                self.overlay
                                    .symbols_named_in_family(
                                        "std.marker.Sized",
                                        "rust",
                                        SemanticModelNamespace::TypeOrModule,
                                    )
                                    .unique()
                            });
                        if let Some(sized) = &sized_symbol
                            && let Some(sized_decl) = owner_declaration(self.active, sized)
                        {
                            for rule in &sized_decl.generic_trait_impls {
                                if !rule.implementation.is_negative {
                                    continue;
                                }
                                let mut bindings = std::collections::HashMap::new();
                                match rule.self_pattern.bind_type_arguments(
                                    actual,
                                    &mut bindings,
                                    |a, o| self.same_type_head(a, o),
                                ) {
                                    Some(false) => {}
                                    None => has_unresolved_negative_sized = true,
                                    Some(true) => {
                                        bindings.insert("Self".into(), actual.clone());
                                        let mut any_false = false;
                                        let mut all_true = true;
                                        for bound in rule
                                            .bounds
                                            .iter()
                                            .chain(rule.implementation.bounds.iter())
                                            .filter(|b| !b.maybe)
                                        {
                                            match self.evaluate_trait_bound(
                                                bound,
                                                &bindings,
                                                depth - 1,
                                            ) {
                                                Some(true) => {}
                                                Some(false) => {
                                                    any_false = true;
                                                    all_true = false;
                                                    break;
                                                }
                                                None => all_true = false,
                                            }
                                        }
                                        if all_true {
                                            return Some(false);
                                        }
                                        if !any_false {
                                            has_unresolved_negative_sized = true;
                                        }
                                    }
                                }
                            }
                        }
                        if has_unresolved_negative_sized {
                            return None;
                        }
                        if let Some(sized) = sized_symbol
                            && self.positive_trait_bound(actual, &sized, &[], &[], depth)
                        {
                            return Some(true);
                        }
                        if receiver.provenance.extraction.is_some()
                            && receiver.provenance.producer == "bifrost-rustdoc-json"
                            && super::external::rustdoc_producer_retains_negative_sized(
                                &receiver.provenance.producer_version,
                            )
                            && !receiver.qualified_name.starts_with("core.primitive.")
                            && !receiver.qualified_name.starts_with("std.primitive.")
                            && self.owner_schema_version(&receiver).is_some_and(|schema| {
                                schema
                                    >= crate::analyzer::semantic_model::RUST_INHERENT_IMPL_BOUNDS_MIN_SCHEMA_VERSION
                            })
                            && declaration.implemented_traits_complete
                            && declaration.type_parameters.is_empty()
                        {
                            return Some(true);
                        }
                        None
                    }
                    _ => None,
                }
            }
        }
    }

    fn owner_schema_version(&self, symbol: &SemanticModelSymbol) -> Option<u32> {
        if symbol.provenance.ambiguous {
            return None;
        }
        let mut records = self.active.all_type_records_with_id(&symbol.id);
        if let Some(open) = records.open_for_language(&symbol.language) {
            let _cause = SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelOwnerDeclaration);
            return None;
        }
        records
            .rows
            .find(|record| record.shard.manifest.semantic_sha256 == symbol.provenance.pack_digest)
            .map(|record| record.shard.manifest.schema_version)
    }

    fn evaluate_trait_bound(
        &self,
        bound: &GenericTraitBound,
        bindings: &std::collections::HashMap<String, TypeRef>,
        depth: u8,
    ) -> Option<bool> {
        if depth == 0
            || bound.bound.is_negative
            || bound.bound.self_pattern.is_some()
            || !bound.bound.bounds.is_empty()
            || !bound.bound.type_parameters.is_empty()
        {
            return None;
        }
        let subject = substitute(&bound.subject, bindings, depth)?;
        if bound.bound.associated_types.is_empty()
            && self.is_sized_trait_type(&bound.bound.trait_type)
        {
            return self.evaluate_sized(&subject, depth);
        }
        // Positive-only: an unproved auto trait falls through to explicit facts.
        if Self::is_plain_positive_trait_bound(bound)
            && let Some(auto_trait) = self.auto_trait_of(&bound.bound.trait_type)
            && self.auto_trait_holds(&subject, auto_trait, 8, &mut 64)
        {
            return Some(true);
        }
        let trait_ = self.owner(&bound.bound.trait_type)?;
        let expected_trait_type = substitute(&bound.bound.trait_type, bindings, depth)?;
        let expected_trait_args = match &expected_trait_type {
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                let mut completed = arguments.clone();
                if let Some(trait_decl) = owner_declaration(self.active, &trait_)
                    && complete_type_arguments(&trait_decl, &mut completed).is_none()
                {
                    return None;
                }
                completed
            }
            _ => return None,
        };
        let mut expected_assocs = Vec::with_capacity(bound.bound.associated_types.len());
        for assoc in &bound.bound.associated_types {
            expected_assocs.push((
                assoc.name.as_str(),
                substitute(&assoc.r#type, bindings, depth)?,
            ));
        }
        if matches!(
            subject,
            TypeRef::Unknown
                | TypeRef::Projection { .. }
                | TypeRef::Wildcard { .. }
                | TypeRef::Array { .. }
        ) {
            return None;
        }
        if let TypeRef::TypeParameter { name } = &subject {
            if expected_trait_args.is_empty()
                && expected_assocs.is_empty()
                && self.lexical_parameter_satisfies_trait(name, |surface| surface.id == trait_.id)
            {
                return Some(true);
            }
            return None;
        }
        if !expected_trait_args.iter().any(TypeRef::contains_unknown)
            && !expected_assocs
                .iter()
                .any(|(_, assoc_ty)| assoc_ty.contains_unknown())
            && self.positive_trait_bound(
                &subject,
                &trait_,
                &expected_trait_args,
                &expected_assocs,
                depth,
            )
        {
            return Some(true);
        }
        if expected_trait_args.is_empty()
            && expected_assocs.is_empty()
            && let Some(subject_symbol) = self.owner(&subject)
            && owner_declaration(self.active, &trait_)
                .is_some_and(|trait_decl| trait_decl.type_parameters.is_empty())
            && self.additional_implementation_may_apply(&subject_symbol, &trait_, &subject, || {
                self.absent_for_bound(&subject_symbol, &trait_, depth)
            }) == Some(false)
        {
            return Some(false);
        }
        None
    }

    fn lexical_parameter_satisfies_trait(
        &self,
        name: &str,
        matches_target: impl Fn(&SemanticModelSymbol) -> bool,
    ) -> bool {
        let Some(roots) = self.lexical_parameter_bounds.get(name) else {
            return false;
        };
        if roots.iter().any(|root| matches_target(root)) {
            return true;
        }
        for root in roots {
            let ancestors = self.overlay.ancestors_of(root);
            if matches!(
                ancestors.disposition,
                crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
            ) {
                super::std_types::incomplete_proof("supertrait_hierarchy_open");
                continue;
            }
            if self
                .overlay
                .ancestry_answer(root)
                .records
                .iter()
                .filter(|ancestor| {
                    ancestor.kind == crate::analyzer::semantic_model::SemanticModelSymbolKind::Trait
                })
                .any(|ancestor| matches_target(ancestor))
            {
                return true;
            }
        }
        false
    }

    fn supertrait_may_satisfy_bound(
        &self,
        subject: &SemanticModelSymbol,
        trait_: &SemanticModelSymbol,
        depth: u8,
    ) -> bool {
        let Some(declaration) = owner_declaration(self.active, subject) else {
            return true;
        };
        declaration
            .implemented_traits
            .iter()
            .filter(|fact| !fact.is_negative)
            .any(|fact| {
                if fact
                    .self_pattern
                    .as_ref()
                    .is_some_and(|pattern| self.pattern(subject, pattern) == Some(false))
                {
                    return false;
                }
                let may_reach = match self.owner(&fact.trait_type) {
                    None => true,
                    Some(implemented) => {
                        implemented.id == trait_.id
                            || implemented.kind
                                != crate::analyzer::semantic_model::SemanticModelSymbolKind::Trait
                            || implemented.provenance.ambiguous
                            || {
                                let ancestors = self.overlay.ancestors_of(&implemented);
                                matches!(
                                    ancestors.disposition,
                                    crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
                                        | crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict
                                ) || !ancestors.defects.is_empty()
                                    || ancestors.records.iter().any(|ancestor| {
                                        ancestor.id == trait_.id
                                            || ancestor.kind
                                                != crate::analyzer::semantic_model::SemanticModelSymbolKind::Trait
                                            || ancestor.provenance.ambiguous
                                    })
                            }
                    }
                };
                may_reach && self.implementation(subject, fact, depth) != Some(false)
            })
    }

    fn positive_bounds(
        &self,
        bounds: &[GenericTraitBound],
        bindings: &std::collections::HashMap<String, TypeRef>,
        depth: u8,
    ) -> bool {
        bounds
            .iter()
            .filter(|bound| !bound.maybe)
            .all(|bound| self.evaluate_trait_bound(bound, bindings, depth) == Some(true))
    }

    fn positive_trait_bound(
        &self,
        actual: &TypeRef,
        trait_: &SemanticModelSymbol,
        expected_trait_args: &[TypeRef],
        expected_assocs: &[(&str, TypeRef)],
        depth: u8,
    ) -> bool {
        if depth == 0 {
            return false;
        }
        if let Some(receiver) = self.owner(actual)
            && let Some(declaration) = owner_declaration(self.active, &receiver)
        {
            for fact in declaration
                .implemented_traits
                .iter()
                .filter(|fact| !fact.is_negative)
            {
                let Some(implemented) = self.owner(&fact.trait_type) else {
                    continue;
                };
                let direct = implemented.id == trait_.id;
                let reaches = direct || {
                    if !expected_trait_args.is_empty() || !expected_assocs.is_empty() {
                        false
                    } else {
                        let ancestors = self.overlay.ancestors_of(&implemented);
                        // Ancestors read next to an open part are candidates, not
                        // proofs; ambiguous supertrait edges are not definite
                        // proofs either, so require ancestry_answer's definite set.
                        if matches!(
                            ancestors.disposition,
                            crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(
                                _
                            )
                        ) {
                            super::std_types::incomplete_proof("supertrait_hierarchy_open");
                            false
                        } else {
                            self.overlay
                                .ancestry_answer(&implemented)
                                .records
                                .iter()
                                .any(|ancestor| ancestor.id == trait_.id)
                        }
                    }
                };
                if !reaches {
                    continue;
                }
                let mut bindings = std::collections::HashMap::new();
                if let Some(pattern) = &fact.self_pattern
                    && self.bind_pattern(actual, pattern, &mut bindings).is_none()
                {
                    continue;
                }
                bindings.insert("Self".into(), actual.clone());
                if direct && !expected_trait_args.is_empty() {
                    let Some(substituted_trait) = substitute(&fact.trait_type, &bindings, depth)
                    else {
                        continue;
                    };
                    let mut actual_trait_args = match substituted_trait {
                        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                            arguments
                        }
                        _ => continue,
                    };
                    if let Some(trait_decl) = owner_declaration(self.active, trait_)
                        && complete_type_arguments(&trait_decl, &mut actual_trait_args).is_none()
                    {
                        continue;
                    }
                    if actual_trait_args.len() != expected_trait_args.len()
                        || !actual_trait_args
                            .iter()
                            .zip(expected_trait_args)
                            .all(|(a, e)| self.type_refs_match(a, e) == Some(true))
                    {
                        continue;
                    }
                }
                if direct && !expected_assocs.is_empty() {
                    let assocs_match = expected_assocs.iter().all(|(name, expected_ty)| {
                        fact.associated_types
                            .iter()
                            .find(|binding| binding.name == *name)
                            .and_then(|binding| substitute(&binding.r#type, &bindings, depth))
                            .is_some_and(|actual_ty| {
                                self.type_refs_match(&actual_ty, expected_ty) == Some(true)
                            })
                    });
                    if !assocs_match {
                        continue;
                    }
                }
                if self.positive_bounds(&fact.bounds, &bindings, depth - 1) {
                    return true;
                }
            }
        }
        if let Some(trait_decl) = owner_declaration(self.active, trait_) {
            for fact in trait_decl
                .generic_trait_impls
                .iter()
                .filter(|fact| !fact.implementation.is_negative)
            {
                let Some(implemented) = self.owner(&fact.implementation.trait_type) else {
                    continue;
                };
                if implemented.id != trait_.id {
                    continue;
                }
                let mut bindings = std::collections::HashMap::new();
                if self
                    .bind_pattern(actual, &fact.self_pattern, &mut bindings)
                    .is_none()
                {
                    continue;
                }
                bindings.insert("Self".into(), actual.clone());
                if !expected_trait_args.is_empty() {
                    let Some(substituted_trait) =
                        substitute(&fact.implementation.trait_type, &bindings, depth)
                    else {
                        continue;
                    };
                    let mut actual_trait_args = match substituted_trait {
                        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                            arguments
                        }
                        _ => continue,
                    };
                    if complete_type_arguments(&trait_decl, &mut actual_trait_args).is_none() {
                        continue;
                    }
                    if actual_trait_args.len() != expected_trait_args.len()
                        || !actual_trait_args
                            .iter()
                            .zip(expected_trait_args)
                            .all(|(a, e)| self.type_refs_match(a, e) == Some(true))
                    {
                        continue;
                    }
                }
                if !expected_assocs.is_empty() {
                    let assocs_match = expected_assocs.iter().all(|(name, expected_ty)| {
                        fact.implementation
                            .associated_types
                            .iter()
                            .find(|binding| binding.name == *name)
                            .and_then(|binding| substitute(&binding.r#type, &bindings, depth))
                            .is_some_and(|actual_ty| {
                                self.type_refs_match(&actual_ty, expected_ty) == Some(true)
                            })
                    });
                    if !assocs_match {
                        continue;
                    }
                }
                if self.positive_bounds(&fact.bounds, &bindings, depth - 1)
                    && self.positive_bounds(&fact.implementation.bounds, &bindings, depth - 1)
                {
                    return true;
                }
            }
        }
        false
    }
}

pub(super) fn workspace_trait_may_apply(
    analyzer: &dyn IAnalyzer,
    rust: &RustAnalyzer,
    trait_: &CodeUnit,
    receiver: &SemanticModelSymbol,
    model: &ModelApplicability<'_, '_>,
) -> Option<bool> {
    let mut spellings = workspace_trait_spellings(analyzer, rust, trait_.identifier())?
        .into_iter()
        .collect::<Vec<_>>();
    spellings.sort_unstable();
    // Outcome dominance across sorted spellings and candidate files:
    // a positive applicability hit (`Some(true)`) dominates unavailable/malformed
    // reads (`None`), which in turn dominate absence (`Some(false)`).
    let mut unavailable = false;
    for spelling in &spellings {
        match macro_may_name_trait(rust, spelling) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => unavailable = true,
        }
    }
    // Nominates bound impls, impls the relation could not bind and impls whose
    // subject has no nominal path, by every spelling.
    // The census above is complete (the caller bails otherwise).
    let files = workspace_read(
        brokk_bifrost_rust::graph_support::impl_files_of_trait_proof(
            rust,
            trait_,
            &brokk_bifrost_rust::header_evidence::SpellingSet::complete(spellings),
        ),
    )?;
    match workspace_impls_may_apply(
        analyzer,
        rust,
        &files.value,
        &TraitIdentity::Workspace(trait_.clone()),
        receiver,
        model,
    ) {
        Some(true) => Some(true),
        Some(false)
            if !unavailable
                && matches!(
                    files.completion,
                    brokk_bifrost_rust::graph_support::RustProofCompletion::Complete
                ) =>
        {
            Some(false)
        }
        _ => None,
    }
}

pub(super) fn external_workspace_impl_may_apply(
    analyzer: &dyn IAnalyzer,
    rust: &RustAnalyzer,
    trait_: &SemanticModelSymbol,
    receiver: &SemanticModelSymbol,
    model: &ModelApplicability<'_, '_>,
) -> Option<bool> {
    let live = rust.live_blobs();
    let mut spellings = workspace_trait_spellings(analyzer, rust, &trait_.name)?
        .into_iter()
        .collect::<Vec<_>>();
    spellings.sort_unstable();
    // Outcome dominance across sorted spellings and candidate files:
    // a positive applicability hit (`Some(true)`) dominates unavailable/malformed
    // reads (`None`), which in turn dominate absence (`Some(false)`).
    let mut unavailable = false;
    let mut files = std::collections::BTreeSet::new();
    for spelling in &spellings {
        // A macro may contribute an impl not present in the ordinary rows.
        // Trait arguments and fundamental receivers such as Box<Local> can
        // satisfy the orphan rule. Without that structured expansion, keep
        // applicability open even for a nongeneric foreign trait.
        match macro_may_name_trait(rust, spelling) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => unavailable = true,
        }
        match workspace_read(rust.rust_unresolved_trait_impl_files(spelling)) {
            Some(rows) => {
                for row in rows {
                    files.extend(live.paths_for_oid(row.impl_blob));
                }
            }
            None => unavailable = true,
        }
    }
    let files = files.into_iter().collect::<Vec<_>>();
    match workspace_impls_may_apply(
        analyzer,
        rust,
        &files,
        &TraitIdentity::Model(trait_.id.clone()),
        receiver,
        model,
    ) {
        Some(true) => Some(true),
        Some(false) if !unavailable => Some(false),
        _ => None,
    }
}

// Both source and modeled traits can be renamed before an impl header or an
// opaque macro mentions them. This worklist belongs to the current query.
pub(crate) fn workspace_trait_spellings(
    _analyzer: &dyn IAnalyzer,
    rust: &RustAnalyzer,
    name: &str,
) -> Option<std::collections::HashSet<String>> {
    workspace_trait_spellings_while(_analyzer, rust, name, &|| true)
}

pub(crate) fn workspace_trait_spellings_while(
    _analyzer: &dyn IAnalyzer,
    rust: &RustAnalyzer,
    name: &str,
    keep_going: &dyn Fn() -> bool,
) -> Option<std::collections::HashSet<String>> {
    match workspace_trait_spellings_partial_while(rust, name, keep_going) {
        Ok((spellings, None)) => Some(spellings),
        Ok((_, Some(_))) | Err(_) => None,
    }
}

/// Every name an impl header can write the trait as, read so far: the names
/// read before a failure are positive evidence, and the gap says the census is
/// partial. Spellings whose alias inventory could not be read, or whose blobs
/// no live path holds, contribute no further aliases; the others are still
/// read. Cancellation is an error, never a gap.
pub(crate) fn workspace_trait_spellings_partial_while(
    rust: &RustAnalyzer,
    name: &str,
    keep_going: &dyn Fn() -> bool,
) -> Result<
    (
        std::collections::HashSet<String>,
        Option<brokk_bifrost_rust::header_evidence::SpellingGap>,
    ),
    brokk_bifrost_rust::graph_support::RustCargoRouteError,
> {
    use brokk_bifrost_rust::graph_support::RustCargoRouteError;
    use brokk_bifrost_rust::header_evidence::SpellingGap;
    let live = rust.live_blobs();
    let mut spellings = std::collections::HashSet::new();
    let mut gap = None;
    let mut pending = vec![name.to_owned()];
    while let Some(spelling) = pending.pop() {
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        if !spellings.insert(spelling.clone()) {
            continue;
        }
        let (blobs, aliases) = match rust.rust_module_import_candidate_aliases(&spelling) {
            Ok(read) => read,
            Err(RustCargoRouteError::Cancelled) => return Err(RustCargoRouteError::Cancelled),
            Err(error) => {
                let _ = workspace_read::<()>(Err(error));
                gap.get_or_insert(SpellingGap::AliasesUnavailable);
                continue;
            }
        };
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        if blobs
            .iter()
            .any(|blob| live.paths_for_oid(*blob).is_empty())
        {
            gap.get_or_insert(SpellingGap::SourceRefused);
            continue;
        }
        pending.extend(aliases);
    }
    Ok((spellings, gap))
}

pub(super) fn workspace_impls_may_apply(
    analyzer: &dyn IAnalyzer,
    rust: &RustAnalyzer,
    files: &[ProjectFile],
    trait_identity: &TraitIdentity,
    receiver: &SemanticModelSymbol,
    model: &ModelApplicability<'_, '_>,
) -> Option<bool> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let mut ordered_files = files.iter().collect::<Vec<_>>();
    ordered_files.sort_unstable();
    ordered_files.dedup();
    let mut unavailable = false;
    for file in ordered_files {
        let Some(prepared) = rust.prepared_syntax(scope.token(), file) else {
            unavailable = true;
            continue;
        };
        let source = prepared.source();
        let mut pending = vec![prepared.tree().root_node()];
        while let Some(node) = pending.pop() {
            if node.kind() != "impl_item" {
                let mut cursor = node.walk();
                let children = node.named_children(&mut cursor).collect::<Vec<_>>();
                pending.extend(children.into_iter().rev());
                continue;
            }
            let Some(trait_node) = node.child_by_field_name("trait") else {
                continue;
            };
            let trait_head = if trait_node.kind() == "generic_type" {
                let Some(head) = trait_node.child_by_field_name("type") else {
                    unavailable = true;
                    continue;
                };
                head
            } else {
                trait_node
            };
            match trait_identity {
                // A workspace trait is asked of the native header, the one
                // answer every other consumer gives: `resolve_trait` can return
                // a different unit for a header that is open (a cfg-hidden
                // import, another mount, a same-named non-trait), and that is
                // not an exclusion. A gap may apply; only a proved other trait
                // excludes.
                TraitIdentity::Workspace(asked) => {
                    match super::impl_trait_header::header_of_impl_node(
                        rust,
                        model.resolver,
                        file,
                        &prepared,
                        node,
                        &mut model.header_mounts.borrow_mut(),
                    ) {
                        Ok(header) => {
                            model
                                .header_stops
                                .borrow_mut()
                                .record(rust, std::iter::once(&header));
                            match header.implements(asked) {
                                Implements::Proved => {}
                                Implements::Excluded => continue,
                                Implements::Gap(_) => return Some(true),
                            }
                        }
                        Err(_) => return None,
                    }
                }
                // Model identities (prelude and extern-crate traits) keep the
                // canonicalization ladder of `resolve_trait`. It and the
                // receiver reads below are path-level, so in a file mounted
                // more than once none of them can stand in for one mount: the
                // impl may apply, as a header gap does in the Workspace arm
                // (#20575).
                TraitIdentity::Model(_) => {
                    if model
                        .header_mounts
                        .borrow_mut()
                        .is_multi_mounted(rust, file)
                    {
                        return Some(true);
                    }
                    match resolve_trait(analyzer, file, source, prepared.tree(), trait_head, model)
                    {
                        Some(identity) if &identity != trait_identity => continue,
                        None => return Some(true),
                        _ => {}
                    }
                }
            }
            let Some(target) = node.child_by_field_name("type") else {
                unavailable = true;
                continue;
            };
            let generic_self =
                node.child_by_field_name("type_parameters")
                    .is_some_and(|parameters| {
                        let mut cursor = parameters.walk();
                        parameters.named_children(&mut cursor).any(|parameter| {
                            parameter.child_by_field_name("name").is_some_and(|name| {
                                target.kind() == "type_identifier"
                                    && rust_node_text(name, source)
                                        == rust_node_text(target, source)
                            })
                        })
                    });
            // A downstream blanket impl of a foreign trait for a bare type
            // parameter cannot satisfy coherence. In incomplete/invalid source,
            // keep it unknown without recursively solving workspace bounds.
            // Workspace-owned traits can have such blanket impls; their bound
            // checks below consult external rows, whose bare-parameter cases
            // stop here, so this call chain has a fixed depth of at most two.
            if generic_self && matches!(trait_identity, TraitIdentity::Model(_)) {
                return Some(true);
            }
            if generic_self {
                let self_name = rust_node_text(target, source);
                let mut bound_nodes = Vec::new();
                if let Some(parameters) = node.child_by_field_name("type_parameters") {
                    let mut cursor = parameters.walk();
                    for parameter in parameters.named_children(&mut cursor) {
                        if parameter
                            .child_by_field_name("name")
                            .is_some_and(|name| rust_node_text(name, source) == self_name)
                            && let Some(bounds) = parameter.child_by_field_name("bounds")
                        {
                            bound_nodes.push(bounds);
                        }
                    }
                }
                let mut cursor = node.walk();
                for clause in node
                    .named_children(&mut cursor)
                    .filter(|child| child.kind() == "where_clause")
                {
                    let mut cursor = clause.walk();
                    for predicate in clause.named_children(&mut cursor) {
                        if predicate
                            .child_by_field_name("left")
                            .is_some_and(|left| rust_node_text(left, source) == self_name)
                            && let Some(bounds) = predicate.child_by_field_name("bounds")
                        {
                            bound_nodes.push(bounds);
                        }
                    }
                }
                let mut impossible = false;
                let mut bound_unavailable = false;
                for bounds in bound_nodes {
                    let mut cursor = bounds.walk();
                    for bound in bounds.named_children(&mut cursor) {
                        if bound.kind() == "lifetime" || bound.kind() == "removed_trait_bound" {
                            continue;
                        }
                        if let Some(TraitIdentity::Model(id)) =
                            resolve_trait(analyzer, file, source, prepared.tree(), bound, model)
                            && let Some(trait_) = model
                                .overlay
                                .symbols_with_id_in_family(&id, "rust")
                                .unique()
                            && owner_declaration(model.active, &trait_)
                                .is_some_and(|fact| fact.type_parameters.is_empty())
                        {
                            match model.additional_implementation_may_apply(
                                receiver,
                                &trait_,
                                &model.abstract_receiver(receiver),
                                || model.provably_absent(receiver, &trait_),
                            ) {
                                Some(false) => impossible = true,
                                Some(true) => {}
                                None => bound_unavailable = true,
                            }
                        }
                    }
                }
                if !impossible {
                    if bound_unavailable {
                        unavailable = true;
                    } else {
                        return Some(true);
                    }
                }
            } else {
                let nominal = model
                    .resolver
                    .nominal_type_owner(file, source, target)
                    .map(|(owner, _)| owner);
                match nominal {
                    Some(owner) if owner != receiver.qualified_name => continue,
                    None => {
                        match resolve_trait(analyzer, file, source, prepared.tree(), target, model)
                        {
                            Some(TraitIdentity::Workspace(unit)) => {
                                match workspace_read(
                                brokk_bifrost_rust::graph_support::is_rust_type_alias_declaration(
                                    rust, &unit,
                                ),
                            ) {
                                Some(false) => continue,
                                Some(true) => return Some(true),
                                None => {
                                    unavailable = true;
                                    continue;
                                }
                            }
                            }
                            _ => return Some(true),
                        }
                    }
                    _ => return Some(true),
                }
            }
        }
    }
    if unavailable { None } else { Some(false) }
}

#[derive(PartialEq, Eq)]
pub(super) enum TraitIdentity {
    Workspace(CodeUnit),
    Model(String),
}

fn resolve_trait(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    node: tree_sitter::Node<'_>,
    model: &ModelApplicability<'_, '_>,
) -> Option<TraitIdentity> {
    let head = if node.kind() == "generic_type" {
        node.child_by_field_name("type")?
    } else {
        node
    };
    let value = resolve_source_definition(analyzer, file, source, tree, node, model)?;
    match value.definitions.as_slice() {
        [unit] => return Some(TraitIdentity::Workspace(unit.clone())),
        [] => {}
        _ => return None,
    }
    match value.modeled_definitions.as_slice() {
        [symbol] => return Some(TraitIdentity::Model(symbol.id.clone())),
        [] => {}
        _ => return None,
    }
    if let Some((crate_name, name)) = super::std_types::prelude_item_identity_of(&value, "type") {
        let module = brokk_bifrost_rust::prelude::rust_prelude_trait_module(&name)?;
        let symbol = model
            .overlay
            .symbols_named_in_family(
                &format!("{crate_name}.{module}.{name}"),
                "rust",
                SemanticModelNamespace::TypeOrModule,
            )
            .unique()?;
        return Some(TraitIdentity::Model(symbol.id.clone()));
    }
    let identity = crate::analyzer::rust::external_calls::external_type_path(
        analyzer,
        file,
        source,
        tree,
        head,
        &value,
        model.resolver,
    )?;
    let symbol = crate::analyzer::rust::crate_identity::RustOverlayCrates::new(Some(model.overlay))
        .declared_or_reexported_type(&identity)?;
    if symbol.provenance.ambiguous
        || !symbol.externally_visible()
        || symbol.kind != crate::analyzer::semantic_model::SemanticModelSymbolKind::Trait
    {
        return None;
    }
    Some(TraitIdentity::Model(symbol.id.clone()))
}

fn resolve_source_definition(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    node: tree_sitter::Node<'_>,
    model: &ModelApplicability<'_, '_>,
) -> Option<brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome> {
    use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;
    use brokk_bifrost_core::analyzer::model::Range;
    use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;
    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
    let head = if node.kind() == "generic_type" {
        node.child_by_field_name("type")?
    } else {
        node
    };
    let terminal = head.child_by_field_name("name").unwrap_or(head);
    let site = ResolvedReferenceSite {
        path: rust_node_text(head, source).into(),
        text: rust_node_text(terminal, source).into(),
        range: Range {
            start_byte: head.start_byte(),
            end_byte: head.end_byte(),
            start_line: head.start_position().row + 1,
            end_line: head.end_position().row + 1,
        },
        focus_start_byte: terminal.start_byte(),
        focus_end_byte: terminal.end_byte(),
    };
    let resolved =
        brokk_bifrost_analysis::analyzer::usages::get_definition::trace::without_recording(|| {
            model.resolver.resolve(BoundedReceiverQuery {
                analyzer,
                file,
                source,
                tree: Some(tree),
                site: &site,
                budget: super::std_types::native_proof_budget(),
                cancellation: model.resolver.cancellation(),
            })
        });
    super::std_types::observe_proof_resolution(&resolved);
    let BoundedResolution::Complete { value, .. } = resolved else {
        return None;
    };
    Some(value)
}

/// Bound surfaces of a resolver-selected lexical type parameter or one of its
/// associated projections. None means this is not a proven lexical receiver;
/// an unresolved bound prevents using any partial list as an exhaustive one.
pub(super) fn lexical_receiver_traits<'a>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    mut ty: tree_sitter::Node<'_>,
    model: &ModelApplicability<'a, '_>,
) -> Option<Vec<Arc<SemanticModelSymbol>>> {
    while ty.kind() == "reference_type" {
        ty = ty.child_by_field_name("type")?;
    }
    let segments = brokk_bifrost_rust::graph_support::rust_path_segments(ty)?;
    let root = *segments.first()?;
    let outcome = resolve_source_definition(analyzer, file, source, tree, root, model)?;
    let lexical = outcome.lexical_definition.as_ref()?;
    debug_assert!(
        lexical
            .source_file
            .as_ref()
            .is_none_or(|source_file| source_file == file)
    );
    let range = &lexical.declaration_range;
    let mut declaration = tree
        .root_node()
        .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
    while declaration.kind() != "type_parameter" {
        declaration = declaration.parent()?;
        if matches!(
            declaration.kind(),
            "function_item" | "impl_item" | "trait_item"
        ) {
            return None;
        }
    }
    let owner = declaration.parent()?.parent()?;
    let bounds = brokk_bifrost_rust::structural::rust_declared_type_bounds(
        owner,
        declaration.child_by_field_name("name")?,
        source,
    );
    let mut roots = modeled_bound_traits(analyzer, file, source, tree, bounds, model)?;
    // Associated type declarations retain their own bound hierarchy in packs.
    // Follow that hierarchy rather than parsing any projection spelling.
    for segment in segments.iter().skip(1) {
        let mut projected = Vec::new();
        for owner in lexical_bound_surfaces(&roots, model)? {
            if let Some(associated) = model
                .overlay
                .symbols_named_in_family(
                    &format!(
                        "{}.{}",
                        owner.qualified_name,
                        rust_node_text(*segment, source)
                    ),
                    "rust",
                    SemanticModelNamespace::TypeOrModule,
                )
                .unique()
                && !projected
                    .iter()
                    .any(|old: &Arc<SemanticModelSymbol>| old.id == associated.id)
            {
                projected.push(associated);
            }
        }
        // A written projection must name one associated declaration, even
        // when distinct ambiguous declarations would share a method bound.
        if projected.len() != 1 {
            return None;
        }
        roots = projected;
    }
    // Where bounds on projections add to, rather than replace, declared bounds.
    if segments.len() > 1 {
        let bounds = brokk_bifrost_rust::structural::rust_declared_type_bounds(owner, ty, source);
        roots.extend(modeled_bound_traits(
            analyzer, file, source, tree, bounds, model,
        )?);
    }
    Some(
        lexical_bound_surfaces(&roots, model)?
            .into_iter()
            .filter(|symbol| {
                symbol.kind == crate::analyzer::semantic_model::SemanticModelSymbolKind::Trait
            })
            .collect(),
    )
}

fn bounds_have_removed_trait_bound(bounds: &[tree_sitter::Node<'_>]) -> bool {
    let mut stack = bounds.to_vec();
    while let Some(bound) = stack.pop() {
        match bound.kind() {
            "trait_bounds" | "bounded_type" => {
                let mut cursor = bound.walk();
                stack.extend(bound.named_children(&mut cursor));
            }
            "removed_trait_bound" => return true,
            _ => {}
        }
    }
    false
}

fn positive_modeled_bound_roots<'a>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    mut bounds: Vec<tree_sitter::Node<'_>>,
    model: &ModelApplicability<'a, '_>,
) -> Vec<Arc<SemanticModelSymbol>> {
    let mut roots = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while let Some(bound) = bounds.pop() {
        match bound.kind() {
            "trait_bounds" | "bounded_type" => {
                let mut cursor = bound.walk();
                bounds.extend(bound.named_children(&mut cursor));
            }
            "lifetime" | "removed_trait_bound" | "higher_ranked_trait_bound" => {}
            _ => {
                if let Some(TraitIdentity::Model(id)) =
                    resolve_trait(analyzer, file, source, tree, bound, model)
                    && let Some(symbol) = model
                        .overlay
                        .symbols_with_id_in_family(&id, "rust")
                        .unique()
                    && symbol.kind
                        == crate::analyzer::semantic_model::SemanticModelSymbolKind::Trait
                    && seen.insert(symbol.id.clone())
                {
                    roots.push(symbol);
                }
            }
        }
    }
    roots
}

fn modeled_bound_traits<'a>(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    mut bounds: Vec<tree_sitter::Node<'_>>,
    model: &ModelApplicability<'a, '_>,
) -> Option<Vec<Arc<SemanticModelSymbol>>> {
    let mut roots = Vec::new();
    while let Some(bound) = bounds.pop() {
        match bound.kind() {
            "trait_bounds" | "bounded_type" => {
                let mut cursor = bound.walk();
                bounds.extend(bound.named_children(&mut cursor));
            }
            "lifetime" | "removed_trait_bound" => {}
            _ => match resolve_trait(analyzer, file, source, tree, bound, model)? {
                TraitIdentity::Model(id) => roots.push(
                    model
                        .overlay
                        .symbols_with_id_in_family(&id, "rust")
                        .unique()?,
                ),
                // An unresolved workspace bound may declare or inherit the
                // requested name. Do not certify a partial external surface.
                TraitIdentity::Workspace(_) => return None,
            },
        }
    }
    Some(roots)
}

fn lexical_bound_surfaces<'a>(
    roots: &[Arc<SemanticModelSymbol>],
    model: &ModelApplicability<'a, '_>,
) -> Option<Vec<Arc<SemanticModelSymbol>>> {
    let mut result = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for root in roots {
        let ancestors = model.overlay.ancestors_of(root);
        if !ancestors.defects.is_empty()
            || ancestors.disposition
                == crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Conflict
        {
            super::std_types::incomplete_proof("lexical_bound_hierarchy_unknown");
            return None;
        }
        for symbol in std::iter::once(Arc::clone(root)).chain(ancestors.records) {
            if seen.insert(symbol.id.clone()) {
                result.push(symbol);
            }
        }
    }
    Some(result)
}

/// Query-time parameter slots, including inferred arguments and excluding lifetimes.
pub(super) fn source_type_arguments(
    arguments: tree_sitter::Node<'_>,
) -> Vec<tree_sitter::Node<'_>> {
    debug_assert_eq!(arguments.kind(), "type_arguments");
    let mut cursor = arguments.walk();
    arguments
        .children(&mut cursor)
        // `_` is anonymous in tree-sitter-rust, but occupies a parameter slot.
        .filter(|argument| {
            (argument.is_named() || argument.kind() == "_")
                && !argument.is_extra()
                && argument.kind() != "lifetime"
        })
        .collect()
}

/// Shared node-expansion cap across formal default-argument completion and
/// tuple-field generic substitution (#12805).
pub(super) const MAX_BOUNDED_SUBSTITUTION_NODES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BoundedCompletionError {
    ArityMismatch,
    NodeLimitExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BoundedArgSize {
    Complete(usize),
    Incomplete(usize),
    LimitExceeded,
}

fn push_type_ref_children<'a>(reference: &'a TypeRef, pending: &mut Vec<&'a TypeRef>) {
    match reference {
        TypeRef::Projection {
            owner,
            trait_type,
            arguments,
            ..
        } => {
            pending.push(owner);
            pending.extend(trait_type.as_deref());
            pending.extend(arguments);
        }
        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
            pending.extend(arguments);
        }
        TypeRef::Array { element }
        | TypeRef::ByRef { element, .. }
        | TypeRef::Pointer { element }
        | TypeRef::Slice { element }
        | TypeRef::FixedArray { element, .. }
        | TypeRef::Channel { element, .. } => pending.push(element),
        TypeRef::Map { key, value } => {
            pending.push(key);
            pending.push(value);
        }
        TypeRef::Wildcard { bound, .. } => pending.extend(bound.as_deref()),
        TypeRef::Tuple { elements } => pending.extend(elements),
        TypeRef::Function { parameters, result } => {
            pending.extend(parameters.iter().map(|parameter| &parameter.r#type));
            pending.extend(result.as_deref());
        }
        TypeRef::TypeParameter { .. } | TypeRef::Unknown => {}
    }
}

/// Measure the exact node count and completeness of `ty`, stopping immediately
/// once the running node count exceeds `budget`. Never clones any `TypeRef`.
pub(super) fn bounded_type_node_size(ty: &TypeRef, budget: usize) -> BoundedArgSize {
    let mut pending = vec![ty];
    let mut count = 0usize;
    let mut incomplete = false;
    while let Some(current) = pending.pop() {
        count = count.saturating_add(1);
        if count > budget {
            return BoundedArgSize::LimitExceeded;
        }
        if matches!(current, TypeRef::TypeParameter { .. } | TypeRef::Unknown) {
            incomplete = true;
        }
        push_type_ref_children(current, &mut pending);
    }
    if incomplete {
        BoundedArgSize::Incomplete(count)
    } else {
        BoundedArgSize::Complete(count)
    }
}

/// Compute the exact post-substitution node count and completeness of `ty`
/// against `binding_sizes`, stopping immediately once the running count exceeds
/// `budget` or a referenced parameter is already `LimitExceeded`. Never clones.
pub(super) fn bounded_substituted_node_count(
    ty: &TypeRef,
    binding_sizes: &std::collections::HashMap<&str, BoundedArgSize>,
    budget: usize,
) -> Result<(usize, bool), ()> {
    let mut pending = vec![ty];
    let mut count = 0usize;
    let mut incomplete = false;
    while let Some(current) = pending.pop() {
        match current {
            TypeRef::TypeParameter { name } => match binding_sizes.get(name.as_str()).copied() {
                Some(BoundedArgSize::Complete(size)) => {
                    count = count.saturating_add(size);
                    if count > budget {
                        return Err(());
                    }
                }
                Some(BoundedArgSize::Incomplete(size)) => {
                    incomplete = true;
                    count = count.saturating_add(size);
                    if count > budget {
                        return Err(());
                    }
                }
                Some(BoundedArgSize::LimitExceeded) => return Err(()),
                None => {
                    incomplete = true;
                    count = count.saturating_add(1);
                    if count > budget {
                        return Err(());
                    }
                }
            },
            TypeRef::Unknown => {
                incomplete = true;
                count = count.saturating_add(1);
                if count > budget {
                    return Err(());
                }
            }
            _ => {
                count = count.saturating_add(1);
                if count > budget {
                    return Err(());
                }
                push_type_ref_children(current, &mut pending);
            }
        }
    }
    Ok((count, incomplete))
}

fn contains_wildcard_or_array(ty: &TypeRef) -> bool {
    let mut pending = vec![ty];
    while let Some(current) = pending.pop() {
        if matches!(current, TypeRef::Wildcard { .. } | TypeRef::Array { .. }) {
            return true;
        }
        push_type_ref_children(current, &mut pending);
    }
    false
}

/// True when `ty` contains a [`TypeRef`] shape that [`TypeRef::substitute`]
/// intentionally declines (`Projection`, `Map`, `Channel`, `Function`), as
/// opposed to exceeding the substitution depth limit.
pub(super) fn contains_unsupported_substitution_shape(ty: &TypeRef) -> bool {
    let mut pending = vec![ty];
    while let Some(current) = pending.pop() {
        match current {
            TypeRef::Projection { .. }
            | TypeRef::Map { .. }
            | TypeRef::Channel { .. }
            | TypeRef::Function { .. } => return true,
            TypeRef::Unknown
            | TypeRef::TypeParameter { .. }
            | TypeRef::Named { .. }
            | TypeRef::Declared { .. }
            | TypeRef::Array { .. }
            | TypeRef::ByRef { .. }
            | TypeRef::Pointer { .. }
            | TypeRef::Slice { .. }
            | TypeRef::FixedArray { .. }
            | TypeRef::Wildcard { .. }
            | TypeRef::Tuple { .. } => push_type_ref_children(current, &mut pending),
        }
    }
    false
}

/// Apply omitted trailing defaults while charging every expanded subtree
/// against `remaining_nodes` BEFORE cloning, so geometric default chains stop
/// early with [`BoundedCompletionError::NodeLimitExceeded`].
pub(super) fn complete_type_arguments_bounded(
    declaration: &crate::analyzer::semantic_model::TypeFact,
    arguments: &mut Vec<TypeRef>,
    remaining_nodes: &mut usize,
) -> Result<(), BoundedCompletionError> {
    if arguments.len() > declaration.type_parameters.len() {
        return Err(BoundedCompletionError::ArityMismatch);
    }
    if arguments.len() == declaration.type_parameters.len() {
        return Ok(());
    }
    let mut arg_sizes = std::collections::HashMap::with_capacity(declaration.type_parameters.len());
    let mut bindings = std::collections::HashMap::with_capacity(declaration.type_parameters.len());
    for (name, argument) in declaration.type_parameters.iter().zip(arguments.iter()) {
        let size = bounded_type_node_size(argument, *remaining_nodes);
        if arg_sizes.insert(name.as_str(), size).is_some() {
            return Err(BoundedCompletionError::ArityMismatch);
        }
        if size != BoundedArgSize::LimitExceeded {
            bindings.insert(name.clone(), argument.clone());
        }
    }
    for index in arguments.len()..declaration.type_parameters.len() {
        let param_name = &declaration.type_parameters[index];
        let (argument, arg_size) = match declaration
            .type_parameter_defaults
            .get(index)
            .and_then(Option::as_ref)
        {
            Some(crate::analyzer::semantic_model::GenericParameterDefault::Type { r#type }) => {
                let (expanded_nodes, incomplete) =
                    bounded_substituted_node_count(r#type, &arg_sizes, *remaining_nodes)
                        .map_err(|()| BoundedCompletionError::NodeLimitExceeded)?;
                if expanded_nodes > *remaining_nodes {
                    return Err(BoundedCompletionError::NodeLimitExceeded);
                }
                match substitute(r#type, &bindings, 16) {
                    Some(expanded) => {
                        *remaining_nodes -= expanded_nodes;
                        let size = if incomplete {
                            BoundedArgSize::Incomplete(expanded_nodes)
                        } else {
                            BoundedArgSize::Complete(expanded_nodes)
                        };
                        (expanded, size)
                    }
                    None if !contains_wildcard_or_array(r#type)
                        && !contains_unsupported_substitution_shape(r#type)
                        && !incomplete =>
                    {
                        return Err(BoundedCompletionError::NodeLimitExceeded);
                    }
                    None => {
                        if *remaining_nodes == 0 {
                            return Err(BoundedCompletionError::NodeLimitExceeded);
                        }
                        *remaining_nodes -= 1;
                        (TypeRef::Unknown, BoundedArgSize::Incomplete(1))
                    }
                }
            }
            _ => {
                if *remaining_nodes == 0 {
                    return Err(BoundedCompletionError::NodeLimitExceeded);
                }
                *remaining_nodes -= 1;
                (TypeRef::Unknown, BoundedArgSize::Incomplete(1))
            }
        };
        if arg_sizes.insert(param_name.as_str(), arg_size).is_some() {
            return Err(BoundedCompletionError::ArityMismatch);
        }
        bindings.insert(param_name.clone(), argument.clone());
        arguments.push(argument);
    }
    Ok(())
}

/// Apply omitted trailing defaults to source applications and modeled Self
/// results alike. Defaults may refer to an earlier owner parameter.
pub(super) fn complete_type_arguments(
    declaration: &crate::analyzer::semantic_model::TypeFact,
    arguments: &mut Vec<TypeRef>,
) -> Option<()> {
    let mut remaining_nodes = MAX_BOUNDED_SUBSTITUTION_NODES;
    match complete_type_arguments_bounded(declaration, arguments, &mut remaining_nodes) {
        Ok(()) => Some(()),
        Err(BoundedCompletionError::NodeLimitExceeded) => {
            super::std_types::incomplete_proof("depth_limit");
            None
        }
        Err(BoundedCompletionError::ArityMismatch) => None,
    }
}

// The substitution depth is bounded by the producer's type nesting contract;
// a deeper or unsupported projection remains unknown for this query.
pub(super) fn substitute(
    ty: &TypeRef,
    bindings: &std::collections::HashMap<String, TypeRef>,
    depth: u8,
) -> Option<TypeRef> {
    // Rust rustdoc uses Wildcard for uncertain types and Array for slices and
    // arrays. Trait applicability never substitutes through either input form.
    // Bound values are returned unchanged by the simultaneous substitution.
    let mut pending = vec![ty];
    while let Some(current) = pending.pop() {
        match current {
            TypeRef::Wildcard { .. } | TypeRef::Array { .. } => return None,
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments)
            }
            TypeRef::Tuple { elements } => pending.extend(elements),
            TypeRef::Slice { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::FixedArray { element, .. } => pending.push(element),
            _ => {}
        }
    }
    ty.substitute(bindings, depth)
}

#[cfg(test)]
fn substitute_oracle(
    ty: &TypeRef,
    bindings: &std::collections::HashMap<String, TypeRef>,
    depth: u8,
) -> Option<TypeRef> {
    if depth == 0 {
        return None;
    }
    Some(match ty {
        TypeRef::TypeParameter { name } => bindings.get(name)?.clone(),
        TypeRef::Named {
            name,
            arguments,
            nullable,
        } => TypeRef::Named {
            name: name.clone(),
            arguments: arguments
                .iter()
                .map(|argument| substitute_oracle(argument, bindings, depth - 1))
                .collect::<Option<_>>()?,
            nullable: *nullable,
        },
        TypeRef::Declared {
            id,
            arguments,
            nullable,
        } => TypeRef::Declared {
            id: id.clone(),
            arguments: arguments
                .iter()
                .map(|argument| substitute_oracle(argument, bindings, depth - 1))
                .collect::<Option<_>>()?,
            nullable: *nullable,
        },
        TypeRef::Slice { element } => TypeRef::Slice {
            element: Box::new(substitute_oracle(element, bindings, depth - 1)?),
        },
        TypeRef::ByRef {
            element,
            reference_kind,
        } => TypeRef::ByRef {
            element: Box::new(substitute_oracle(element, bindings, depth - 1)?),
            reference_kind: *reference_kind,
        },
        TypeRef::Pointer { element } => TypeRef::Pointer {
            element: Box::new(substitute_oracle(element, bindings, depth - 1)?),
        },
        TypeRef::FixedArray { element, length } => TypeRef::FixedArray {
            element: Box::new(substitute_oracle(element, bindings, depth - 1)?),
            length: length.clone(),
        },
        TypeRef::Tuple { elements } => TypeRef::Tuple {
            elements: elements
                .iter()
                .map(|element| substitute_oracle(element, bindings, depth - 1))
                .collect::<Option<_>>()?,
        },
        TypeRef::Unknown => TypeRef::Unknown,
        _ => return None,
    })
}

fn workspace_read<T>(
    result: Result<T, brokk_bifrost_rust::graph_support::RustCargoRouteError>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            eprintln!("reading Rust workspace implementation evidence: {error:?}");
            super::std_types::cargo_route_proof_stop(
                brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::WorkspaceImplInventoryUnavailable,
                &error,
            );
            None
        }
    }
}

pub(super) fn macro_may_name_trait(rust: &RustAnalyzer, name: &str) -> Option<bool> {
    Some(
        workspace_read(rust.rust_identifier_occurrence_blobs(name))?
            .iter()
            .any(|(_, context)| {
                context & brokk_bifrost_core::analyzer::rust_facts::RUST_OCCURRENCE_MACRO != 0
            }),
    )
}

#[cfg(feature = "test-support")]
pub fn legacy_deref_target_for_test(
    analyzer: &dyn IAnalyzer,
    overlay: &SemanticModelOverlay,
    active: &ResolvedActiveSemanticModels,
    receiver: &SemanticModelSymbol,
    actual: &TypeRef,
) -> Option<Option<TypeRef>> {
    super::std_types::legacy_deref_target_for_test(analyzer, overlay, active, receiver, actual)
}

#[cfg(test)]
mod substitution_properties {
    use super::{substitute, substitute_oracle};
    use brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRef;
    use proptest::prelude::*;
    use std::collections::HashMap;

    fn type_ref() -> impl Strategy<Value = TypeRef> {
        prop_oneof![
            Just(TypeRef::Unknown),
            Just(TypeRef::TypeParameter { name: "T".into() }),
            Just(TypeRef::named("java.lang.String")),
            Just(TypeRef::Wildcard {
                variance:
                    brokk_bifrost_semantic_model::analyzer::semantic_model::WildcardVariance::Any,
                bound: None
            }),
        ]
        .prop_recursive(6, 48, 4, |inner| {
            prop_oneof![
                inner.clone().prop_map(|element| TypeRef::Array {
                    element: Box::new(element)
                }),
                inner.clone().prop_map(|element| TypeRef::Slice {
                    element: Box::new(element)
                }),
                prop::collection::vec(inner, 0..3).prop_map(|arguments| TypeRef::Named {
                    name: "Vec".into(),
                    arguments,
                    nullable: false
                }),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn wrapper_matches_original(ty in type_ref(), bound in type_ref(), depth in 0u8..18) {
            let bindings = HashMap::from([("T".to_owned(), bound)]);
            prop_assert_eq!(substitute(&ty, &bindings, depth), substitute_oracle(&ty, &bindings, depth));
        }
    }
}

#[cfg(test)]
mod issue_19634_tests {
    use super::workspace_trait_spellings;
    use crate::analyzer::rust::test_support::certified_project;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn import_spelling_inventory_tracks_edits_and_deletes() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_rust::graph_support::RustFactSource;
        let initial = "use crate::Trait as OldAlias;";
        let project = crate::inline_project::InlineTestProject::with_language(
            brokk_bifrost_core::analyzer::model::Language::Rust,
        )
        .file(
            "Cargo.toml",
            "[package]\nname='alias-edit'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "pub trait Trait {}")
        .file("src/a.rs", initial)
        .build();
        let old_oid = git2::Oid::hash_object(git2::ObjectType::Blob, initial.as_bytes()).unwrap();
        let workspace = project.certified_workspace_analyzer(Default::default());
        let rust = resolve_analyzer::<crate::analyzer::RustAnalyzer>(workspace.analyzer()).unwrap();
        assert!(
            rust.rust_module_import_candidate_blobs("Trait")
                .unwrap()
                .contains(&old_oid)
        );
        assert!(
            workspace_trait_spellings(rust, rust, "Trait")
                .unwrap()
                .contains("OldAlias")
        );

        let file = project.file("src/a.rs");
        file.write("pub struct NoImport;").unwrap();
        let updated = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        let rust = resolve_analyzer::<crate::analyzer::RustAnalyzer>(updated.analyzer()).unwrap();
        assert!(
            !rust
                .rust_module_import_candidate_blobs("Trait")
                .unwrap()
                .contains(&old_oid)
        );
        let spellings =
            workspace_trait_spellings(rust, rust, "Trait").expect("edited inventory available");
        assert!(spellings.contains("Trait") && !spellings.contains("OldAlias"));

        std::fs::remove_file(file.abs_path()).unwrap();
        let deleted = updated.update(&std::collections::BTreeSet::from([file]));
        let rust = resolve_analyzer::<crate::analyzer::RustAnalyzer>(deleted.analyzer()).unwrap();
        assert!(
            !rust
                .rust_module_import_candidate_blobs("Trait")
                .unwrap()
                .contains(&old_oid)
        );
        let spellings =
            workspace_trait_spellings(rust, rust, "Trait").expect("deleted inventory available");
        assert!(spellings.contains("Trait") && !spellings.contains("OldAlias"));
    }

    #[test]
    fn missing_live_mount_fails_closed_for_selected_import_blob() {
        use brokk_bifrost_rust::graph_support::RustFactSource;
        let source = "pub trait Trait {} use crate::Trait as OldAlias;";
        let (_fixture, rust) = certified_project(&[("src/lib.rs", source)]);
        let file = crate::analyzer::rust::test_support::exact_analyzed_file(&rust, "src/lib.rs");
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        assert!(
            rust.rust_module_import_candidate_blobs("Trait")
                .unwrap()
                .contains(&oid)
        );
        assert!(
            workspace_trait_spellings(&rust, &rust, "Trait")
                .unwrap()
                .contains("OldAlias")
        );
        rust.inner.remove_live_source_mount_for_test(&file);
        assert!(
            rust.rust_module_import_candidate_blobs("Trait")
                .unwrap()
                .contains(&oid)
        );
        assert!(workspace_trait_spellings(&rust, &rust, "Trait").is_none());
    }

    #[test]
    fn module_self_alias_is_not_a_child_import_alias() {
        let source = r#"
            pub mod Trait { pub struct Child; }
            use crate::Trait::{self as ModuleAlias, Child as UnrelatedAlias};
            fn f() { use crate::Trait as LocalAlias; }
        "#;
        let (_fixture, rust) = certified_project(&[("src/lib.rs", source)]);
        let result = workspace_trait_spellings(&rust, &rust, "Trait").expect("inventory available");
        assert!(result.contains("Trait"));
        assert!(result.contains("ModuleAlias"), "{result:?}");
        assert!(result.contains("LocalAlias"), "{result:?}");
        assert!(!result.contains("UnrelatedAlias"), "{result:?}");
    }

    #[test]
    fn block_local_module_self_alias_is_a_trait_spelling() {
        let source = "pub mod Trait {} fn f() { use crate::Trait::{self as LocalAlias}; }";
        let (_fixture, rust) = certified_project(&[("src/lib.rs", source)]);
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        let facts = rust.rust_usage_facts_of_blob(oid).unwrap();
        assert!(
            facts.import_targets.iter().any(|target| {
                target.imported_name.as_deref() == Some("self")
                    && target.bound_name.as_deref() == Some("LocalAlias")
                    && target.source_import_id.is_some()
            }),
            "the local self import must retain its structured source link: {:?}",
            facts.import_targets
        );
        let spellings =
            workspace_trait_spellings(&rust, &rust, "Trait").expect("inventory available");
        assert!(spellings.contains("LocalAlias"), "{spellings:?}");
    }

    #[test]
    fn projected_aliases_match_hydration_and_missing_publications() {
        let source = r#"
            use crate::r#Trait as ModuleAlias;
            use crate::r#Trait as ModuleAlias;
            use crate::r#Trait as _;
            use crate::*;
            fn f() { use crate::r#Trait as LocalAlias; }
            mod nested { use crate::r#Trait as NestedAlias; }
        "#;
        let (_fixture, rust) = certified_project(&[("src/lib.rs", source)]);
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        let facts = rust.rust_usage_facts_of_blob(oid).unwrap();
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust");
        for spelling in ["Trait", "r#Trait", "*", "missing"] {
            let old = brokk_bifrost_core::analyzer::rust_facts::rust_trait_import_aliases(
                &facts, spelling,
            )
            .map(str::to_owned)
            .collect::<Vec<_>>();
            let new = rust
                .analyzer_store()
                .rust_trait_import_aliases(&key, spelling)
                .unwrap();
            assert_eq!(old, new, "{spelling}");
        }
        assert!(!facts.import_targets.is_empty());
        let missing =
            git2::Oid::hash_object(git2::ObjectType::Blob, b"missing publication 19763").unwrap();
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(missing, "rust");
        assert!(rust.rust_usage_facts_of_blob(missing).is_err());
        assert!(
            rust.analyzer_store()
                .rust_trait_import_aliases(&key, "Trait")
                .is_err()
        );
    }

    #[test]
    #[hardwon("#19634: block-local trait aliases were omitted from the spelling closure")]
    fn block_trait_alias_spellings() {
        let cases = [
            (
                "block",
                "fn setup() { use crate::other::Trait as Renamed; impl Renamed for Local {} }",
                "Trait",
            ),
            (
                "const",
                "const _: () = { use crate::other::Trait as Renamed; impl Renamed for Local {} };",
                "Trait",
            ),
            (
                "chained",
                "fn setup() { use crate::other::Trait as First; use First as Renamed; impl Renamed for Local {} }",
                "Trait",
            ),
            (
                "grouped",
                "fn setup() { use crate::other::{Trait as Renamed}; impl Renamed for Local {} }",
                "Trait",
            ),
            (
                "nested module",
                "fn setup() { mod inner { use crate::other::Trait as Renamed; impl Renamed for crate::Local {} } }",
                "Trait",
            ),
            (
                "std",
                "fn setup() { use std::fmt::Debug as Renamed; impl Renamed for Local {} }",
                "Debug",
            ),
            (
                "module",
                "use crate::other::Trait as Renamed; impl Renamed for Local {}",
                "Trait",
            ),
        ];
        let mut missing = Vec::new();
        for (label, case, seed) in cases {
            let src = format!("pub mod other {{ pub trait Trait {{}} }} pub struct Local; {case}");
            let (_fixture, rust) = certified_project(&[("src/lib.rs", src.as_str())]);
            let result =
                workspace_trait_spellings(&rust, &rust, seed).expect("inventory available");
            if !result.contains("Renamed") {
                missing.push(label);
            }
        }
        assert!(missing.is_empty(), "missing aliases: {missing:?}");
        // #19748: unresolved re-exports have the same pre-existing limitation
        // at module and block scope. Both inventories must actually run.
        for case in [
            "use unknown::X as Renamed; impl Renamed for Local {}",
            "fn setup() { use unknown::X as Renamed; impl Renamed for Local {} }",
        ] {
            let src = format!("pub trait Trait {{}} pub struct Local; {case}");
            let (_fixture, rust) = certified_project(&[("src/lib.rs", src.as_str())]);
            let result =
                workspace_trait_spellings(&rust, &rust, "Trait").expect("inventory available");
            assert!(result.contains("Trait"));
            assert!(!result.contains("Renamed"));
        }
        let src = "pub mod other { pub trait Trait {} } pub struct Local; fn setup() { use crate::other as o; impl o::Trait for Local {} }";
        let (_fixture, rust) = certified_project(&[("src/lib.rs", src)]);
        let result = workspace_trait_spellings(&rust, &rust, "Trait").expect("inventory available");
        assert!(result.contains("Trait"));
    }
}

#[cfg(test)]
mod issue_20575_tests {
    use super::*;
    use crate::analyzer::rust::std_types::RustTypeProof;
    use crate::analyzer::rust::test_support::{
        prepare_rust_workspace_for_test, ready_analyzer_fixture,
    };
    use brokk_bifrost_analysis::analyzer::i_analyzer::current_model_set_read_digest;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::{
        ChangedFacts, LookupMemo, LookupReplayLimits, NoSummaryAnswers, ReadKey, ReadLedger,
        ReadVerdict, verify_read_set,
    };
    use brokk_bifrost_analysis::test_support::{
        AnalyzerFixture, activate_rust_declaration_pack, read_ledger_test_inputs,
    };
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_test_macros::hardwon;
    use serde_json::json;

    const A: &str = r#"pub use std::fixture::Marker; #[path = "../shared.rs"] pub mod s;"#;
    const B: &str = r#"pub trait Marker {} #[path = "../shared.rs"] pub mod s;"#;
    const BOTH_PARENTS: &str = "pub mod a;\npub mod b;";
    const BOTH_PARENTS_REVERSED: &str = "pub mod b;\npub mod a;";

    const TARGET: &str =
        "use super::Marker; pub struct Anchor; impl Marker for std::fixture::Target {}";
    const OTHER: &str =
        "use super::Marker; pub struct Anchor; impl Marker for std::fixture::Other {}";

    fn activate(analyzer: &dyn IAnalyzer) {
        const ID: &str = "fixture.rust-mounted-trait";
        let types = [
            ("std", "module"),
            ("std.fixture", "module"),
            ("std.fixture.Marker", "trait"),
            ("std.fixture.Second", "trait"),
            ("std.fixture.Target", "struct"),
            ("std.fixture.Other", "struct"),
        ]
        .map(|(name, kind)| {
            json!({
                "id": name.to_ascii_lowercase(), "name": name, "type_kind": kind, "visibility": "public",
                "locator": {"kind": "artifact", "path": "std.rs", "symbol": name}
            })
        });
        activate_rust_declaration_pack(
            analyzer,
            ID,
            &json!({
                "schema_version": 45, "pack_id": ID, "version": "1.0.0",
                "producer": {"name": "test", "version": "1.0.0"},
                "language": "rust", "ecosystem": "cargo", "compatibility": {"toolchains": []},
                "provenance": {"source": "mounted trait test"}, "license": "NOASSERTION",
                "completeness": "complete",
                "safety": {"generated_code_only": false, "review_required": false},
                "shards": [{"id": "types", "activation": [{}],
                    "payload": {"kind": "declaration_facts", "types": types}}]
            }),
        );
    }

    fn fixture(lib: &str, a: Option<&str>, b: Option<&str>, shared: &str) -> AnalyzerFixture {
        let mut files = vec![
            (
                "Cargo.toml",
                "[workspace]\nmembers=['app','other']\nresolver='2'\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
            ),
            (
                "other/Cargo.toml",
                "[package]\nname='other'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("other/src/lib.rs", "pub struct Before;"),
            ("app/src/lib.rs", lib),
            // Anchor gives the shared file a declaration at each placement.
            ("app/src/shared.rs", shared),
        ];
        // A real file-module directory makes each `../shared.rs` mount a
        // proven leading-`..` edge (#16938).
        if let Some(a) = a {
            files.push(("app/src/a/mod.rs", a));
        }
        if let Some(b) = b {
            files.push(("app/src/b/mod.rs", b));
        }
        let fixture = ready_analyzer_fixture(&files);
        activate(fixture.analyzer.analyzer());
        fixture
    }

    fn scan(fixture: &AnalyzerFixture, expected: bool) -> [Vec<ReadKey>; 2] {
        let analyzer = fixture.analyzer.analyzer();
        let rust = resolve_analyzer::<RustAnalyzer>(analyzer).unwrap();
        let overlay = analyzer.semantic_model_overlay().unwrap();
        let active = analyzer.active_semantic_models().unwrap();
        let marker = overlay
            .symbols_named_for("std.fixture.Marker", "rust")
            .unique()
            .unwrap();
        let target = overlay
            .symbols_named_for("std.fixture.Target", "rust")
            .unique()
            .unwrap();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let identity = TraitIdentity::Model(marker.id.clone());
        let files = [ProjectFile::new(
            fixture.project_root(),
            "app/src/shared.rs",
        )];
        std::array::from_fn(|_| {
            let ledger = Arc::new(ReadLedger::new());
            let _reads = AnalyzerQueryScope::with_read_ledger(analyzer, ledger.clone());
            // A MountMemo hit would omit the placement read from this receipt.
            let proof = RustTypeProof::new(analyzer).unwrap();
            let model =
                ModelApplicability::new(analyzer, rust, &overlay, &active, proof.resolver());
            assert_eq!(
                workspace_impls_may_apply(analyzer, rust, &files, &identity, &target, &model),
                Some(expected)
            );
            assert_eq!(
                external_workspace_impl_may_apply(analyzer, rust, &marker, &target, &model),
                Some(expected)
            );
            let keys = ledger.keys();
            assert!(!keys.is_empty());
            assert!(!keys.contains(&rust.workspace_scope_read_key(&[Language::Rust])));
            keys
        })
    }

    #[test]
    #[hardwon(
        "#20575: Model trait scan excluded an impl in a file mounted under parents that bind the trait name differently"
    )]
    fn model_impl_scan_keeps_both_parent_bindings_in_either_mount_order() {
        for lib in [BOTH_PARENTS, BOTH_PARENTS_REVERSED] {
            scan(&fixture(lib, Some(A), Some(B), TARGET), true);
            scan(&fixture(lib, Some(A), Some(B), OTHER), true);
        }
        scan(&fixture("pub mod a;", Some(A), None, OTHER), false);
        scan(&fixture("pub mod b;", None, Some(B), TARGET), false);
    }

    #[test]
    fn model_impl_scan_keeps_parent_dependent_receivers_in_either_mount_order() {
        let a = r#"pub use std::fixture::{Marker, Target as Receiver}; #[path = "../shared.rs"] pub mod s;"#;
        let b = r#"pub trait Marker {} pub use std::fixture::Other as Receiver; #[path = "../shared.rs"] pub mod s;"#;
        let shared =
            "use super::{Marker, Receiver}; pub struct Anchor; impl Marker for Receiver {}";
        for lib in [BOTH_PARENTS, BOTH_PARENTS_REVERSED] {
            scan(&fixture(lib, Some(a), Some(b), shared), true);
        }
    }

    fn replay_after_edit(
        fixture: &AnalyzerFixture,
        receipts: [Vec<ReadKey>; 2],
        path: &str,
        source: &str,
    ) -> [ReadVerdict; 2] {
        let file = ProjectFile::new(fixture.project_root(), path);
        file.write(source).unwrap();
        let head = fixture
            .analyzer
            .update(&std::collections::BTreeSet::from([file]));
        prepare_rust_workspace_for_test(&head);
        activate(head.analyzer());
        let facts = ChangedFacts::between(&fixture.analyzer, &head);
        assert!(facts.is_complete(), "{:?}", facts.incompleteness());
        let mut inputs = read_ledger_test_inputs();
        inputs.models = current_model_set_read_digest(head.analyzer()).unwrap();
        receipts.map(|keys| {
            verify_read_set(
                &head,
                &facts,
                &inputs,
                &keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
        })
    }

    #[test]
    fn mounted_model_impl_scan_replays_after_an_unrelated_crate_edit() {
        let fixture = fixture(BOTH_PARENTS, Some(A), Some(B), TARGET);
        let receipts = scan(&fixture, true);
        for verdict in
            replay_after_edit(&fixture, receipts, "other/src/lib.rs", "pub struct After;")
        {
            assert_eq!(verdict, ReadVerdict::Unchanged);
        }
    }

    #[test]
    fn model_impl_scan_invalidates_when_another_parent_mounts_the_same_file() {
        let a_without_mount = r#"pub use std::fixture::Marker;"#;
        let fixture = fixture(BOTH_PARENTS, Some(a_without_mount), Some(B), TARGET);
        let receipts = scan(&fixture, false);
        for verdict in replay_after_edit(&fixture, receipts, "app/src/a/mod.rs", A) {
            assert_ne!(verdict, ReadVerdict::Unchanged);
        }
    }
}
