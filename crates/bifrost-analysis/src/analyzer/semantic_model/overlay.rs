// Preserve explicit engine visibility when an overlay shadows a public glob.
#![allow(hidden_glob_reexports)]

pub use crate::analyzer::store::model_provenance::{
    activated_record_provenance, model_location, origin, provenance, provenance_with_visits,
    source_kind,
};
use brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::JvmDependencyGap;

pub use brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::*;
// Root suites run this harness over the private golden corpus, which crate
// tests must not read.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod catalog_row_parity;
#[doc(hidden)]
pub mod composition;
pub use composition::SemanticModelCompositionDiagnostic;
#[doc(hidden)]
pub mod locations;
mod row_entry_points;
mod trait_owner_memo;
use locations::SemanticModelLocations;
#[doc(hidden)]
pub use trait_owner_memo::ModeledTraitOwnersMemo;
pub(crate) use trait_owner_memo::OverlayIdentity;
pub(crate) mod java_functional;
#[doc(hidden)]
pub mod java_hierarchy;
#[doc(hidden)]
pub mod python_model_hierarchy;
use crate::analyzer::dependency_support::dependency_locator_path as locator_path;
use crate::analyzer::semantic::{LengthDelimitedDigest, StableDigest};
use crate::analyzer::semantic_model::ActivePackExtractionGap;
use crate::analyzer::semantic_model::ActiveSemanticModelShard;
use crate::analyzer::semantic_model::CaptureBinding;
use crate::analyzer::semantic_model::CaptureProjection;
use crate::analyzer::semantic_model::CaptureSource;
use crate::analyzer::semantic_model::Completeness;
use crate::analyzer::semantic_model::EmittedDeclaration;
use crate::analyzer::semantic_model::GeneratorRule;
use crate::analyzer::semantic_model::HierarchyFact;
use crate::analyzer::semantic_model::HierarchyKind;
use crate::analyzer::semantic_model::ImplicitOperation;
use crate::analyzer::semantic_model::Locator;
use crate::analyzer::semantic_model::MemberFact;
use crate::analyzer::semantic_model::MemberKind;
use crate::analyzer::semantic_model::ParameterPassingMode;
use crate::analyzer::semantic_model::RelationFact;
use crate::analyzer::semantic_model::ResolvedActiveSemanticModels;
use crate::analyzer::semantic_model::RuleEmission;
use crate::analyzer::semantic_model::RuleTrigger;
use crate::analyzer::semantic_model::RuntimeGlobalExposure;
use crate::analyzer::semantic_model::SemanticModelMatch;
use crate::analyzer::semantic_model::SemanticModelMatchDisposition;
use crate::analyzer::semantic_model::TypeFact;
use crate::analyzer::semantic_model::TypeRef;
use crate::analyzer::semantic_model::Visibility;
use crate::analyzer::semantic_model::rust_qualified_path::RustQualifiedPath;
use crate::analyzer::semantic_model::{
    ArtifactExtractionKind, RustExternalReexport, RustSelectedCargoGraph,
};
use crate::analyzer::semantic_model::{AssemblyReference, CatalogError};
use crate::analyzer::store::active_models::resolve_records;
use crate::analyzer::structural::{FileFacts, NormalizedKind, Role, StructuralFactProvider};
use crate::analyzer::{AnalyzerQueryScope, QueryScope};
use crate::analyzer::{CodeUnit, IAnalyzer, Language, ProjectFile};
use crate::hash::{HashMap, HashSet};
use brokk_bifrost_core::budgeted_value_cache::{BudgetedValueAcquisition, BudgetedValueCache};
use brokk_bifrost_core::retention_budget::{RetainedBytes, RetentionBudget};
use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::type_forwards::{
    AssemblyProvider, AssemblyTypeTarget, resolve_assembly_type_with_reader,
};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Describe distinct pack-local IDs for one canonical selected type.
pub fn model_type_id_conflict(
    overlay: &SemanticModelOverlay,
    language: &str,
    name: &str,
    selection: &ModelProviderSelection,
    owners: &[ModelSymbolRef],
    cancellation: &crate::CancellationToken,
) -> Result<Option<String>, SemanticModelOverlayBuildError> {
    let ids: HashSet<_> = owners.iter().map(|owner| &owner.symbol_id).collect();
    let providers: HashSet<_> = owners.iter().map(|owner| &owner.provider).collect();
    if ids.len() < 2 || providers.len() < 2 {
        return Ok(None);
    }
    let nominal = TypeRef::Named {
        name: name.to_owned(),
        arguments: Vec::new(),
        nullable: false,
    };
    let groups = overlay.model_selected_groups(language, &nominal, selection, cancellation)?;
    let symbols = groups.iter().flatten().collect::<Vec<_>>();
    let mut canonical_name = None;
    for owner in owners {
        let Some(symbol) = symbols.iter().find(|symbol| {
            symbol.owner_id.is_none()
                && SemanticModelOverlay::model_symbol_resolves_ref(symbol, owner)
        }) else {
            return Ok(None);
        };
        if canonical_name.is_some_and(|name| name != symbol.qualified_name) {
            return Ok(None);
        }
        canonical_name = Some(symbol.qualified_name.as_str());
    }
    let mut declarations = owners
        .iter()
        .map(|owner| {
            format!(
                "{}@{}: {}",
                owner.provider.pack_id, owner.provider.pack_version, owner.symbol_id
            )
        })
        .collect::<Vec<_>>();
    declarations.sort();
    declarations.dedup();
    Ok(Some(format!(
        "type {name} has conflicting declaration IDs across active packs: {declarations:?}; packs merge a type only when their declaration IDs match"
    )))
}

pub fn runtime_slot_family_id(records: &[Arc<SemanticModelSymbol>]) -> Option<String> {
    let first = records.first()?;
    if records.len() < 2
        || first.owner_id.is_none()
        || records.iter().any(|record| {
            record.composed_identity().ambiguous
                || !record
                    .provenance
                    .extraction
                    .as_ref()
                    .is_some_and(|extraction| extraction.kind == ArtifactExtractionKind::PythonStub)
        })
        || !Language::from_config_label(&first.language)
            .and_then(crate::analyzer::languages::language_support)
            .is_some_and(|support| support.member_name_is_one_runtime_callable())
    {
        return None;
    }
    // The possible-family validator proves one owner, provider and call shape.
    // Its identity is suitable for the runtime slot even if the signatures are
    // incomplete; unlike Java-like overloads these declarations name one callee.
    let possible = semantic_model_possible_callable_family_id(records)?;
    semantic_model_callable_family_id(records).or(Some(possible))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustReexportMissingEvidence {
    SelectedCargoGraph,
    SelectedPackage,
    ExactArtifactTuple,
    ResolveEdge,
    AmbiguousEdge,
    ShadowedGlob,
    UnresolvedGlob,
    DefiningDeclaration,
    Cycle,
    DepthLimit,
    RowRead(Box<str>),
    Cancelled,
}

/// Why a generic inherent member cannot be selected independently of its
/// receiver arguments. This evidence gate is shared with declaration selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustInherentMemberArgumentRefusal {
    /// A same-named inherent member does not record its declaring impl block.
    MissingImplFacts,
    /// A same-named inherent member does not record its impl-header bounds.
    MissingImplBounds,
    /// A same-named inherent member is declared on an impl block that fixes
    /// or repeats an owner argument, so it applies to some instantiations only.
    SpecializedImpl,
    /// A same-named inherent member's impl block declares a non-`maybe` trait
    /// bound, so applicability depends on proving that bound.
    BoundedImpl,
    /// The model does not claim every same-named callable of the owner.
    OpenFamily,
}

/// Require structural authority before selecting an inherent member on opaque
/// arguments. A unique, complete member family is not that authority: it may
/// be the erased declaration of `impl Owner<u8>` or `impl<T: Bound> Owner<T>`.
///
/// `owner` is the selected declaration of the receiver's type and `family` is
/// every inherent member of it with the selected name, each
/// with its composed symbol and its authored fact. The members are argument
/// independent when the model claims the whole family, every member records an
/// impl block whose self type applies the owner to pairwise distinct impl
/// parameters (`MemberFact::inherent_impl_self_arguments`), and every member
/// records `MemberFact::inherent_impl_bounds` with no non-`maybe` predicates.
///
/// The caller still owns the competition this gate does not see: a trait or
/// inherent candidate at another autoref/autoderef step (including smart
/// pointers). Keep the rule here for both receiver selection and generic
/// declaration selectors; never substitute owner/member spelling or an empty
/// erased inventory.
pub fn rust_inherent_member_argument_independence<'a>(
    owner: &crate::analyzer::semantic_model::TypeFact,
    family: impl IntoIterator<
        Item = (
            &'a SemanticModelSymbol,
            &'a crate::analyzer::semantic_model::MemberFact,
        ),
    >,
) -> Result<(), RustInherentMemberArgumentRefusal> {
    use crate::analyzer::semantic_model::TypeRef;
    let mut members = 0usize;
    for (symbol, fact) in family {
        members += 1;
        if !symbol.callable_family_complete {
            return Err(RustInherentMemberArgumentRefusal::OpenFamily);
        }
        let Some(arguments) = fact.inherent_impl_self_arguments.as_ref() else {
            return Err(RustInherentMemberArgumentRefusal::MissingImplFacts);
        };
        let mut parameters = HashSet::default();
        if arguments.len() != owner.type_parameters.len()
            || !arguments.iter().all(|argument| {
                matches!(argument, TypeRef::TypeParameter { name } if parameters.insert(name.as_str()))
            })
        {
            return Err(RustInherentMemberArgumentRefusal::SpecializedImpl);
        }
        let Some(bounds) = fact.inherent_impl_bounds.as_ref() else {
            return Err(RustInherentMemberArgumentRefusal::MissingImplBounds);
        };
        if bounds.iter().any(|bound| !bound.maybe) {
            return Err(RustInherentMemberArgumentRefusal::BoundedImpl);
        }
    }
    if members == 0 {
        return Err(RustInherentMemberArgumentRefusal::MissingImplFacts);
    }
    Ok(())
}

/// Rust reexport routes share the overlay's namespace selection.
pub type RustReexportNamespace = SemanticModelNamespace;

fn folded_type_symbol(symbol: &SemanticModelSymbol) -> bool {
    use brokk_bifrost_core::analyzer::model::{
        DeclarationNameKind, declaration_name_folds_ascii_case,
    };
    if !SemanticModelNamespace::TypeOrModule.accepts(symbol.kind) {
        return false;
    }
    let kind = if symbol.kind == SemanticModelSymbolKind::Module {
        DeclarationNameKind::Namespace
    } else {
        DeclarationNameKind::Type
    };
    declaration_name_folds_ascii_case(&symbol.language, kind)
}

#[derive(Debug)]
pub enum RustReexportLookup {
    Absent,
    MissingEvidence(RustReexportMissingEvidence),
    Bound { symbol: Arc<SemanticModelSymbol> },
}

fn rust_reexport_target_path(edge: &RustExternalReexport, path: &str) -> Option<String> {
    match edge {
        RustExternalReexport::ExplicitUse {
            facade_path,
            target,
            ..
        } => path.strip_prefix(facade_path).and_then(|suffix| {
            (suffix.is_empty() || suffix.starts_with('.'))
                .then(|| format!("{}{}", target.path.join("."), suffix))
        }),
        RustExternalReexport::InlinedItem {
            facade_path,
            original,
            ..
        } => path.strip_prefix(facade_path).and_then(|suffix| {
            (suffix.is_empty() || suffix.starts_with('.'))
                .then(|| format!("{}{}", original.path.join("."), suffix))
        }),
        RustExternalReexport::GlobUse {
            facade_module_path,
            target_module,
            ..
        } => {
            let suffix = path.strip_prefix(facade_module_path)?.strip_prefix('.')?;
            (!suffix.is_empty()).then(|| format!("{}.{}", target_module.path.join("."), suffix))
        }
    }
}

fn first_glob_imported_name<'a>(facade_module_path: &str, path: &'a str) -> Option<&'a str> {
    path.strip_prefix(facade_module_path)?
        .strip_prefix('.')?
        .split('.')
        .next()
}

fn rust_route_before_root_lookup<E>(
    edges: &[RustExternalReexport],
    canonical: String,
    lookup_root: impl FnOnce() -> Result<bool, E>,
) -> Result<Option<String>, E> {
    if !edges
        .iter()
        .any(|edge| rust_reexport_target_path(edge, &canonical).is_some())
    {
        return Ok(None);
    }
    lookup_root().map(|published| published.then_some(canonical))
}

fn truncated_facade_root_matches<E>(
    source_root: &str,
    rustdoc_root: &str,
    published_roots: Option<&HashSet<String>>,
    lookup_root: impl FnOnce() -> Result<bool, E>,
) -> Result<bool, E> {
    if source_root == rustdoc_root {
        return Ok(true);
    }
    if published_roots.is_some_and(|names| !names.contains(source_root)) {
        return Ok(false);
    }
    lookup_root()
}

fn rust_reexport_roots(active: &ResolvedActiveSemanticModels) -> HashMap<String, Option<String>> {
    let mut roots = HashMap::default();
    for shard in active.shards() {
        let mut root = None;
        for edge in &shard.manifest.rust_external_reexports {
            let path = match edge {
                RustExternalReexport::ExplicitUse { facade_path, .. }
                | RustExternalReexport::InlinedItem { facade_path, .. } => facade_path,
                RustExternalReexport::GlobUse {
                    facade_module_path, ..
                } => facade_module_path,
            };
            let candidate = RustQualifiedPath::parse(path).map_or("", |path| path.root());
            match root.as_deref() {
                None => root = Some(candidate.to_owned()),
                Some(prior) if prior == candidate => {}
                Some(_) => {
                    root = None;
                    break;
                }
            }
        }
        if (shard.manifest.rust_external_reexports_truncated
            || shard.manifest.rust_external_reexports_glob_incomplete)
            && root.is_none()
        {
            root = shard
                .matched_evidence
                .module
                .as_ref()
                .map(|module| module.name.clone());
        }
        if !shard.manifest.rust_external_reexports.is_empty()
            || shard.manifest.rust_external_reexports_truncated
            || shard.manifest.rust_external_reexports_glob_incomplete
        {
            roots.insert(shard.manifest.semantic_sha256.clone(), root);
        }
    }
    roots
}

fn unique_rust_reexport_packs<'a>(
    shards: impl IntoIterator<Item = &'a Arc<ActiveSemanticModelShard>>,
) -> Vec<&'a Arc<ActiveSemanticModelShard>> {
    unique_by_pack_digest(shards, |shard| &shard.manifest.semantic_sha256)
}

fn unique_by_pack_digest<'a, T>(
    items: impl IntoIterator<Item = &'a T>,
    digest: impl Fn(&T) -> &str,
) -> Vec<&'a T> {
    let mut unique = items.into_iter().collect::<Vec<_>>();
    unique.sort_by(|a, b| digest(a).cmp(digest(b)));
    unique.dedup_by(|a, b| digest(a) == digest(b));
    unique
}

/// A call match and the identities of its full, unfiltered declaration group.
/// Overload filtering must not change an endpoint's family identity.
#[derive(Debug)]
pub struct SelectedModelCallable {
    /// Visible receiver attribution for a selected hierarchy-only JVM owner.
    /// The matched symbol retains its declaring owner for internal matching.
    pub visible_receiver_type_id: Option<String>,
    pub matched: SemanticModelCallableMatch,
    pub family_id: Option<String>,
    pub possible_family_id: Option<String>,
}

/// The owners of a callable that [`SemanticModelOverlay::certified_callable_provider`]
/// assigned to one pack: one record per owner ID, preferring the certifying
/// pack's own record. Owner records several packs publish for one ID are one
/// owner; only the members differ by pack.
fn owners_for_certified_provider(
    mut owners: Vec<Arc<SemanticModelSymbol>>,
    provider: &str,
) -> Vec<Arc<SemanticModelSymbol>> {
    owners.sort_by(|left, right| {
        (&left.id, left.provenance.pack_digest != provider)
            .cmp(&(&right.id, right.provenance.pack_digest != provider))
    });
    owners.dedup_by(|right, left| left.id == right.id);
    owners
}

/// A selected declaration chooses a group. Without a selection the whole key
/// must name one known group, independently of the written argument count.
fn callable_group_members(
    records: &[Arc<SemanticModelSymbol>],
    selected: Option<SemanticModelCallableGroup>,
) -> Option<Vec<Arc<SemanticModelSymbol>>> {
    let group = selected.or_else(|| records.first().map(|record| record.callable_group))?;
    if group == SemanticModelCallableGroup::UnknownTrait
        || (matches!(group, SemanticModelCallableGroup::Trait(_))
            && records
                .iter()
                .any(|record| record.callable_group == SemanticModelCallableGroup::UnknownTrait))
        || (selected.is_none() && records.iter().any(|record| record.callable_group != group))
    {
        return None;
    }
    Some(
        records
            .iter()
            .filter(|record| record.callable_group == group)
            .cloned()
            .collect(),
    )
}

/// Match a resolver-owned callable and its selected external record, if any.
pub fn selected_model_callable(
    analyzer: &dyn IAnalyzer,
    overlay: &SemanticModelOverlay,
    key: SemanticModelCallableKey<'_>,
    selected_descriptor: Option<&crate::analyzer::resolution::ExternalMemberIdentity>,
    application: &SemanticModelCallApplication,
) -> Option<SelectedModelCallable> {
    if let Some(selected) = selected_descriptor.filter(|s| s.hidden_owner_record_id.is_some()) {
        let snapshot = analyzer.active_semantic_model_snapshot()?;
        return selected_hidden_model_callable(
            snapshot.active_models(),
            overlay,
            key,
            selected,
            application,
        );
    }
    let selected_record = match selected_descriptor {
        Some(selected) => {
            let snapshot = analyzer.active_semantic_model_snapshot()?;
            // A selection that cannot be translated, or whose read is open,
            // refuses the lookup instead of matching by key alone.
            Some(
                crate::analyzer::store::active_models::selected_external_descriptor(
                    snapshot.active_models(),
                    selected,
                    key.language,
                )
                .ok()
                .flatten()?,
            )
        }
        None => None,
    };
    Some(
        overlay.callable_for_selected_application_with_family(
            key,
            application,
            selected_record
                .as_ref()
                .map(|(provider, record)| (provider.as_str(), record.as_str())),
        ),
    )
}

/// Bind only the selected provider's hidden owner, without adding it to overlay indexes.
fn selected_hidden_model_callable(
    active: &ResolvedActiveSemanticModels,
    overlay: &SemanticModelOverlay,
    key: SemanticModelCallableKey<'_>,
    selected: &crate::analyzer::resolution::ExternalMemberIdentity,
    application: &SemanticModelCallApplication,
) -> Option<SelectedModelCallable> {
    let selected_record = crate::analyzer::store::active_models::selected_external_descriptor(
        active,
        selected,
        key.language,
    )
    .ok()??;
    let owners = crate::analyzer::store::active_models::hierarchy_only_owners(
        active,
        &selected.owner.provider_id,
        selected.hidden_owner_record_id.as_deref()?,
        key.language,
    )
    .ok()?;
    let [owner] = owners.as_slice() else {
        return None;
    };
    let visible = selected.hidden_visible_lookup.as_ref()?;
    if key.owner != visible.receiver_owner.as_ref()
        || key.member != visible.member.as_ref()
        || key.parameter_count != visible.parameter_count
        || !key.has_receiver
        || key.language != owner.shard.manifest.language
    {
        return None;
    }
    // Resolve the witnessed visible name through the ordinary type namespace.
    // Missing, open, aliased, or ambiguous declarations cannot supply an ID.
    let receiver = overlay
        .symbols_named_in_family(
            &visible.receiver_owner,
            key.language,
            SemanticModelNamespace::TypeOrModule,
        )
        .unique()?;
    if receiver.language != key.language
        || receiver.owner_id.is_some()
        || receiver.qualified_name != visible.receiver_owner.as_ref()
        || receiver.id != visible.receiver_record_id.as_ref()
        || receiver.provenance.pack_digest != visible.receiver_pack_digest.as_ref()
        || !matches!(
            receiver.kind,
            SemanticModelSymbolKind::Class
                | SemanticModelSymbolKind::Interface
                | SemanticModelSymbolKind::Enum
                | SemanticModelSymbolKind::Annotation
                | SemanticModelSymbolKind::Record
        )
        || receiver.id == owner.record.id
    {
        return None;
    }
    let visible_receiver_type_id = Some(receiver.id.clone());
    let members =
        crate::analyzer::store::active_models::owner_provider_members(active, owner).ok()?;
    let location = locations::CarriedSourceLocations;
    let owner_symbol = Arc::new(type_symbol(
        &location,
        active,
        &owner.shard,
        &owner.record,
        false,
    ));
    let members = members
        .iter()
        .filter(|member| member.name == key.member)
        .map(|member| {
            Arc::new(member_symbol(
                &location,
                active,
                &owner.shard,
                member,
                Some(&owner.record.name),
                false,
            ))
        })
        .collect::<Vec<_>>();
    let matched = overlay.callable_candidates_with_members(
        key,
        application,
        Some((&selected_record.0, &selected_record.1)),
        vec![owner_symbol],
        |_| Ok(members.clone()),
    );
    Some(match matched {
        Ok(candidates) => {
            let family_id = candidates
                .group_is_known
                .then(|| {
                    semantic_model_callable_family_id(&candidates.family)
                        .or_else(|| runtime_slot_family_id(&candidates.family))
                })
                .flatten();
            let possible_family_id = candidates
                .group_is_known
                .then(|| semantic_model_possible_callable_family_id(&candidates.family))
                .flatten();
            SelectedModelCallable {
                visible_receiver_type_id: visible_receiver_type_id.clone(),
                matched: overlay.callable_match_for_candidates(key, candidates, application),
                family_id,
                possible_family_id,
            }
        }
        Err(matched) => SelectedModelCallable {
            visible_receiver_type_id: visible_receiver_type_id.clone(),
            matched,
            family_id: None,
            possible_family_id: None,
        },
    })
}

/// The members of one callable family whose signatures accept a call
/// application, collected before `SemanticModelOverlay` classifies them.
struct CallableCandidates {
    family: Vec<Arc<SemanticModelSymbol>>,
    certified_provider: Option<String>,
    group_is_known: bool,
    owners: Vec<Arc<SemanticModelSymbol>>,
    /// The resolver selected one provider record, which disambiguates
    /// cross-pack collisions.
    record_selected: bool,
    owner_model_is_ambiguous: bool,
    owner_model_is_partial: bool,
    exact: Vec<Arc<SemanticModelSymbol>>,
    spread: Vec<Arc<SemanticModelSymbol>>,
    application_mismatches: bool,
    has_spread: bool,
}

fn declares_parameter_count(candidate: &SemanticModelSymbol, count: u32) -> bool {
    candidate
        .structured_signature
        .as_ref()
        .is_some_and(|signature| u32::try_from(signature.parameters.len()).ok() == Some(count))
}

impl CallableCandidates {
    fn prefer_declared_parameter_count(&mut self, count: u32) {
        if self
            .exact
            .iter()
            .any(|candidate| declares_parameter_count(candidate, count))
        {
            self.exact
                .retain(|candidate| declares_parameter_count(candidate, count));
        }
    }
}

// Request-local edge evidence, aligned with the legacy direct-record order.
struct ModelAncestryStep {
    flattened: SemanticModelAncestry,
    boundaries: Vec<Option<usize>>,
    alternatives: Vec<Vec<Arc<SemanticModelSymbol>>>,
    missing: Vec<String>,
}
/// One entry per language: the JVM reader binding it was read through (none
/// for activation-owned rows), the fixed vocabulary, and the declarations. A
/// new binding replaces the entry, so the memo stays one entry per language.
type DeclaredTypeNames = HashMap<
    String,
    (
        Option<brokk_bifrost_store_api::model_catalog::ReaderBinding>,
        Vec<String>,
        Arc<std::collections::HashSet<(String, String)>>,
    ),
>;

#[derive(Debug)]
enum EagerCompositionSidecar {
    Diagnostic(Arc<SemanticModelCompositionDiagnostic>),
    JoinedOwner(Box<crate::analyzer::store::semantic_composition::JoinedOwnerSidecar>),
}

/// One owner's answer in a member lookup that walks an owner surface. See
/// [`SemanticModelOverlay::closed_member_step`].
#[doc(hidden)]
#[derive(Debug)]
pub enum SemanticModelMemberStep {
    /// The owner's member read is not certified complete.
    Open,
    /// The selected records, in read order.
    Records(Vec<Arc<SemanticModelSymbol>>),
}

#[derive(Debug)]
pub struct SemanticModelOverlay {
    identity: trait_owner_memo::OverlayIdentity,
    // Eager declaration shards also publish normalized rows. Keep their
    // existing active-set reader available to request-time forward queries.
    active_models: Option<Arc<ResolvedActiveSemanticModels>>,
    rust_cargo_graph: Option<crate::analyzer::semantic_model::RustSelectedCargoGraph>,
    rust_reexport_roots: HashMap<String, Option<String>>,
    rust_reexport_shards: Vec<Arc<ActiveSemanticModelShard>>,
    rust_reexport_published_roots: HashMap<String, Option<HashSet<String>>>,
    row_source: Option<Arc<row_entry_points::RowOverlay>>,
    selected_source: Option<Arc<row_entry_points::RowOverlay>>,
    generated_carry: GeneratedCarryInputs,
    active_model_set_hash: String,
    // Active-set lifetime; only declarations matching the fixed caller vocabulary
    // survive the query (normally zero), never the full declaration inventory.
    declared_type_names: std::sync::Mutex<DeclaredTypeNames>,

    // Per-request results only, never an index of the selected model set.
    model_member_cache:
        BudgetedValueCache<ModelDeclarationRequest, ModelCacheValue<Option<ModelOwnerAnswer>>>,
    model_result_cache:
        BudgetedValueCache<ModelDeclarationRequest, ModelCacheValue<Option<Vec<Option<TypeRef>>>>>,
    composition_sidecar: Vec<EagerCompositionSidecar>,
    /// Charged once the overlay is published in an analyzer's snapshot.
    pub(crate) charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    extraction_gaps: Vec<Arc<ActivePackExtractionGap>>,
    extraction_gap_by_declaration: HashMap<String, usize>,
    /// See `ResolvedActiveSemanticModels::packs_naming_every_loss`.
    packs_naming_every_loss: HashSet<String>,
    packs_requiring_loss_receipt: HashSet<String>,
    /// The manifest languages of the active shards that carry declaration
    /// facts, deduplicated. An overlay can be built entirely from
    /// generator-rule packs (e.g. `bifrost.scala.case-class`), and such an
    /// overlay declares no API surface at all: its existence must not license
    /// an absence proof (#2678). Only a language listed here has a published
    /// declaration surface to prove a miss against.
    declaration_surface_languages: Vec<String>,
    symbols: Vec<Arc<SemanticModelSymbol>>,
    generated_function_languages: HashSet<String>,
    relations: Vec<Arc<SemanticModelRelation>>,
    symbols_by_id: HashMap<String, Vec<usize>>,
    symbols_by_name: HashMap<String, Vec<usize>>,
    symbols_by_folded_type_name: HashMap<String, Vec<usize>>,
    symbols_by_uri: HashMap<String, Vec<usize>>,
    symbols_by_authored_path: HashMap<String, Vec<usize>>,
    symbols_by_owner: HashMap<String, Vec<usize>>,
    relations_from: HashMap<String, Vec<usize>>,
    relations_to: HashMap<String, Vec<usize>>,
    runtime_values: Vec<Arc<RuntimeValueContracts>>,
    collection_flows: Vec<Arc<CollectionFlowContract>>,
    collection_flows_by_callable: HashMap<String, Vec<usize>>,
    conditional_type_refinements: Vec<Arc<ConditionalTypeRefinementContract>>,
    conditional_types_by_callable: HashMap<String, Vec<usize>>,
    deferred_yields: Vec<Arc<DeferredYieldContract>>,
    deferred_yields_by_scope: HashMap<(String, String, String), Vec<usize>>,
    /// Owners whose member reads answer open, so adapter tests can drive a
    /// member walk through an incomplete read. Set only by
    /// `test_support::with_open_member_owners`.
    #[cfg(any(test, feature = "test-support"))]
    open_member_owners: HashSet<String>,
}

/// A pack-local contract filed under one declaration ID. Agreeing contracts
/// from different providers collapse to one answer; effective completeness
/// is part of agreement so the kept representative cannot change it.
trait ProviderScopedContract {
    fn scope(&self) -> &str;
    fn provenance(&self) -> &SemanticModelProvenance;
    fn agrees_with(&self, other: &Self) -> bool;
}

impl ProviderScopedContract for CollectionFlowContract {
    fn scope(&self) -> &str {
        &self.callable
    }

    fn provenance(&self) -> &SemanticModelProvenance {
        &self.provenance
    }

    fn agrees_with(&self, other: &Self) -> bool {
        self.payload == other.payload
            && self.coverage == other.coverage
            && self.is_complete() == other.is_complete()
    }
}

impl ProviderScopedContract for DeferredYieldContract {
    fn scope(&self) -> &str {
        &self.factory
    }

    fn provenance(&self) -> &SemanticModelProvenance {
        &self.provenance
    }

    fn agrees_with(&self, other: &Self) -> bool {
        self.payload == other.payload
            && self.coverage == other.coverage
            && self.is_complete() == other.is_complete()
    }
}

/// Preserve ranked curated selection, but include every active extraction
/// contributor before structural composition (#6542). An installed or embedded
/// artifact does not lose authority to an ephemeral curated stub's source rank.
fn with_artifact_declarations<T: PartialEq>(
    mut matched: SemanticModelMatch<T>,
    records: impl Iterator<Item = crate::analyzer::semantic_model::ActivatedSemanticModelRecord<T>>,
) -> SemanticModelMatch<T> {
    for record in records.filter(|r| r.shard.extraction().is_some()) {
        if matched.records.iter().any(|existing| {
            Arc::ptr_eq(&existing.record, &record.record)
                && Arc::ptr_eq(&existing.shard, &record.shard)
        }) {
            continue;
        }
        if matched.records.iter().any(|existing| {
            brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                &existing.shard.manifest.language,
            ) == brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                &record.shard.manifest.language,
            ) && existing.record != record.record
        }) {
            matched.disposition = SemanticModelMatchDisposition::Conflict;
        }
        matched.records.push(record);
    }
    matched
}

/// Qualification uses the ranked, guarded owner surface, including extraction
/// contributors. Ambiguity leaves the member's raw owner ID as its spelling.
fn qualified_owner_name(matched: &SemanticModelMatch<TypeFact>) -> Option<&str> {
    (!type_declaration_records_conflict(matched))
        .then(|| matched.records.last().map(|r| r.record.name.as_str()))
        .flatten()
}

/// #6542: structural facts belong to the selected declaration's pack, not
/// every raw record sharing its local ID. Contributor records retain semantic
/// provenance but cannot reintroduce sparse type parameters or hierarchy.
pub fn owner_declaration(
    active: &ResolvedActiveSemanticModels,
    symbol: &SemanticModelSymbol,
) -> Option<Arc<TypeFact>> {
    (!symbol.composed_identity().ambiguous)
        .then(|| select_owner_declaration(active.all_type_records_with_id(&symbol.id), symbol))
        .flatten()
}

fn select_owner_declaration(
    mut records: crate::analyzer::store::active_models::FamilyRows<
        impl Iterator<
            Item = crate::analyzer::store::active_models::ActivatedSemanticModelRecord<TypeFact>,
        >,
    >,
    symbol: &SemanticModelSymbol,
) -> Option<Arc<TypeFact>> {
    if let Some(open) = records.open_for_language(&symbol.language) {
        let _cause = SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelOwnerDeclaration);
        return None;
    }
    records
        .rows
        .find(|record| record.shard.manifest.semantic_sha256 == symbol.provenance.pack_digest)
        .map(|record| record.into_record())
}

/// #20838: E0592 forbids duplicate inherent names only within one cfg
/// configuration, so a Rust inherent-uniqueness rescue reads an owner only
/// when every record its pack publishes under the owner's ID holds in every
/// activation. A guard the activation does not prove applicable may stand for
/// one cfg variant of several, so such an owner answers `None`, as an
/// ambiguous owner or an open read does. Otherwise this is the declaration
/// [`owner_declaration`] selects.
pub fn rust_unconditional_owner_declaration(
    active: &ResolvedActiveSemanticModels,
    owner: &SemanticModelSymbol,
) -> Option<Arc<TypeFact>> {
    if owner.composed_identity().ambiguous {
        return None;
    }
    let records = active.all_type_records_with_id(&owner.id);
    if let Some(open) = records.open_for_language(&owner.language) {
        let _cause = SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelOwnerDeclaration);
        return None;
    }
    let mut first = None;
    for row in records
        .rows
        .filter(|row| row.shard.manifest.semantic_sha256 == owner.provenance.pack_digest)
    {
        if !row.shard.guard_proves_applicable(row.record.guard.as_ref()) {
            return None;
        }
        if first.is_none() {
            first = Some(row.into_record());
        }
    }
    first
}

/// Whether the member's pack publishes a record under its ID that `matches`,
/// under the rule of [`rust_unconditional_owner_declaration`]: `false` when
/// any record that pack publishes under the ID has a guard the activation
/// does not prove applicable, when the member is ambiguous, or when the read
/// is open.
pub fn rust_has_unconditional_member_record(
    active: &ResolvedActiveSemanticModels,
    member: &SemanticModelSymbol,
    matches: impl Fn(&MemberFact) -> bool,
) -> bool {
    if member.composed_identity().ambiguous {
        return false;
    }
    let records = active.all_member_records_with_id(&member.id);
    if let Some(open) = records.open_for_language("rust") {
        let _cause = SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelCallableFamilyDeclaration);
        return false;
    }
    let mut found = false;
    for row in records
        .rows
        .filter(|row| row.shard.manifest.semantic_sha256 == member.provenance.pack_digest)
    {
        if !row.shard.guard_proves_applicable(row.record.guard.as_ref()) {
            return false;
        }
        found |= matches(&row.record);
    }
    found
}

/// Request identity includes both the activation and the compilation selection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ModelDeclarationRequest {
    /// The JVM reader binding the answer was read through, when the symbol's
    /// pack is owned by a real request owner.
    jvm_binding: Option<brokk_bifrost_store_api::model_catalog::ReaderBinding>,
    active_model_set_hash: String,
    schema_version: u32,
    selection_digest: [u8; 32],
    symbol: ModelSymbolRef,
}

impl RetainedBytes for ModelDeclarationRequest {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            + allocation_size(self.active_model_set_hash.capacity())
            + allocation_size(self.symbol.symbol_id.capacity())
            + allocation_size(self.symbol.provider.pack_id.capacity())
            + allocation_size(self.symbol.provider.pack_version.capacity())
            + allocation_size(self.symbol.provider.pack_digest.capacity())
    }
}

struct ModelCacheValue<T>(T);
impl RetainedBytes for ModelCacheValue<Option<ModelOwnerAnswer>> {
    fn retained_bytes(&self) -> usize {
        use crate::analyzer::store::semantic_composition::charge_symbol;
        use brokk_bifrost_store_api::cache_budget::RetainedHeap;
        let mut heap = RetainedHeap::allocated();
        heap.add(std::mem::size_of_val(self));
        let symbol_ref = |reference: &ModelSymbolRef, heap: &mut RetainedHeap| {
            for value in [
                &reference.symbol_id,
                &reference.provider.pack_id,
                &reference.provider.pack_version,
                &reference.provider.pack_digest,
            ] {
                heap.add_allocation(value.capacity());
            }
        };
        match &self.0 {
            Some(ModelOwnerAnswer::Declared(owner)) => {
                symbol_ref(&owner.owner, &mut heap);
                charge_symbol(&owner.declaration, &mut heap);
                heap.vec(&owner.members);
                for member in &owner.members {
                    symbol_ref(&member.member, &mut heap);
                    charge_symbol(&member.declaration, &mut heap);
                }
            }
            Some(ModelOwnerAnswer::UnresolvedForward {
                forward,
                declaration,
                ..
            }) => {
                symbol_ref(forward, &mut heap);
                charge_symbol(declaration, &mut heap);
            }
            Some(ModelOwnerAnswer::Conflict(conflict)) => {
                if let Some(member) = &conflict.member {
                    heap.add_allocation(member.capacity());
                }
                heap.vec(&conflict.declarations);
                for declaration in &conflict.declarations {
                    symbol_ref(declaration, &mut heap);
                }
            }
            None => {}
        }
        heap.total()
    }
}
impl RetainedBytes for ModelCacheValue<Option<Vec<Option<TypeRef>>>> {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_store_api::cache_budget::RetainedHeap;
        let mut heap = RetainedHeap::allocated();
        heap.add(std::mem::size_of_val(self));
        if let Some(types) = &self.0 {
            heap.vec(types);
            crate::analyzer::store::semantic_composition::charge_type_refs(
                types.iter().flatten().collect(),
                &mut heap,
            );
        }
        heap.total()
    }
}

/// One selected callable result slot. Missing signature, missing ordinal and
/// unknown type are distinct because none proves an absent result.
#[derive(Debug, Clone)]
pub enum SelectedModelResult {
    SignatureUnavailable,
    OrdinalMissing,
    Unknown,
    Typed(TypeRef),
}

/// Reads the serialized C# owner and callable-family fences after projection.
/// Both decoded and row-backed groups project through type_symbol/member_symbol.
struct CsharpPackFences<'a> {
    owner: &'a SemanticModelSymbol,
}

impl<'a> CsharpPackFences<'a> {
    fn new(owner: &'a SemanticModelSymbol) -> Self {
        Self { owner }
    }

    fn state(&self) -> Completeness {
        if self.owner.language
            == brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::CSHARP_SEMANTIC_PACK_LANGUAGE
            && self.owner.source_completeness == Completeness::Fenced
        {
            Completeness::Fenced
        } else if self.owner.source_completeness == Completeness::Partial
            || self.owner.provenance.completeness == SemanticModelCompleteness::Partial
        {
            Completeness::Partial
        } else {
            Completeness::Complete
        }
    }

    fn owner_surface_complete(&self) -> bool {
        match self.state() {
            Completeness::Complete => true,
            Completeness::Partial => false,
            Completeness::Fenced => self.owner.callable_surface_complete,
        }
    }

    fn supertypes_complete(&self) -> bool {
        match self.state() {
            Completeness::Complete => true,
            Completeness::Partial => false,
            Completeness::Fenced => self.owner.supertypes_complete,
        }
    }

    fn member_family_complete(&self, members: &[Arc<SemanticModelSymbol>]) -> bool {
        let callable = |member: &&Arc<SemanticModelSymbol>| {
            matches!(
                member.kind,
                SemanticModelSymbolKind::Constructor
                    | SemanticModelSymbolKind::Method
                    | SemanticModelSymbolKind::Function
            )
        };
        let callables_flagged = members
            .iter()
            .filter(callable)
            .all(|member| member.callable_family_complete);
        match self.state() {
            Completeness::Complete => true,
            // A partial pack keeps its record-level rule: a family of
            // callables is complete when every record says so, and any other
            // family is open.
            Completeness::Partial => {
                !members.is_empty()
                    && members.iter().all(|member| callable(&member))
                    && callables_flagged
            }
            // .NET metadata lets a method and a field, property or event share
            // a name on one type (C# source does not), so a fenced name family
            // needs both sides: the callable records' family flags, or the
            // owner's callable surface when it has none, and the owner's value
            // inventory. A constructor name belongs to constructors alone.
            Completeness::Fenced => {
                let callables_complete = if members.iter().any(|member| callable(&member)) {
                    callables_flagged
                } else {
                    self.owner.callable_surface_complete
                };
                let constructors = members
                    .iter()
                    .any(|member| member.kind == SemanticModelSymbolKind::Constructor);
                callables_complete && (constructors || self.owner.values_complete)
            }
        }
    }

    fn open(
        &self,
        reason: &'static str,
    ) -> Option<brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen> {
        (self.owner.language
            == brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::CSHARP_SEMANTIC_PACK_LANGUAGE
            && self.state() == Completeness::Fenced)
            .then_some(brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::content(
                reason,
                brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::CSHARP_SEMANTIC_PACK_LANGUAGES,
            ))
    }

    fn owner_surface_open(
        &self,
    ) -> Option<brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen> {
        (!self.owner_surface_complete())
            .then(|| self.open("csharp callable_surface_complete fence is open"))
            .flatten()
    }

    /// The owner's whole member inventory, callables and values alike.
    fn members_open(
        &self,
    ) -> Option<brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen> {
        self.owner_surface_open().or_else(|| {
            (!self.owner.values_complete)
                .then(|| self.open("csharp jvm_inventory.values_complete fence is open"))
                .flatten()
        })
    }

    fn supertypes_open(
        &self,
    ) -> Option<brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen> {
        (!self.supertypes_complete())
            .then(|| self.open("csharp jvm_inventory.supertypes_complete fence is open"))
            .flatten()
    }

    fn member_family_open(
        &self,
        members: &[Arc<SemanticModelSymbol>],
    ) -> Option<brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen> {
        if self.member_family_complete(members) {
            None
        } else if members.iter().any(|member| {
            matches!(
                member.kind,
                SemanticModelSymbolKind::Constructor
                    | SemanticModelSymbolKind::Method
                    | SemanticModelSymbolKind::Function
            ) && !member.callable_family_complete
        }) {
            self.open("csharp callable_family_complete fence is open")
        } else {
            self.open("csharp callable or value inventory fence is open")
        }
    }
}

// Cached composition owns values; decoded and demand-hydrated inputs already
// own shared symbols. Keep that distinction until selecting returned records.
pub(super) enum SearchSymbolRef<'a> {
    Shared(&'a Arc<SemanticModelSymbol>),
    Borrowed(&'a SemanticModelSymbol),
}

impl std::ops::Deref for SearchSymbolRef<'_> {
    type Target = SemanticModelSymbol;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Shared(symbol) => symbol,
            Self::Borrowed(symbol) => symbol,
        }
    }
}

impl SearchSymbolRef<'_> {
    fn to_shared(&self) -> Arc<SemanticModelSymbol> {
        match self {
            Self::Shared(symbol) => Arc::clone(symbol),
            Self::Borrowed(symbol) => {
                #[cfg(test)]
                SEARCH_RESULT_CLONES.with(|count| count.set(count.get() + 1));
                Arc::new((*symbol).clone())
            }
        }
    }
}

/// Whether a search was cancelled: by its own token, or by the enclosing
/// operation's, which the JVM reader also observes. A cancelled search is
/// reported as cancellation, not as an open semantic-model inventory.
pub fn search_cancelled(cancellation: Option<&crate::CancellationToken>) -> bool {
    cancellation.is_some_and(crate::CancellationToken::is_cancelled)
        || crate::analyzer::i_analyzer::current_query_cancellation()
            .is_some_and(|operation| operation.is_cancelled())
}

impl SemanticModelOverlay {
    /// Whether a `Fenced` C# pack may declare the owner. An owner read that
    /// could not finish counts, so the caller stays open.
    pub fn fenced_csharp_owner_exists(&self, owner_fqn: &str) -> bool {
        let owners = self.symbols_named_for(owner_fqn, brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::CSHARP_SEMANTIC_PACK_LANGUAGE);
        matches!(owners.disposition, SemanticModelOverlayDisposition::Open(_))
            || owners.records.into_iter().any(|owner| {
                owner.owner_id.is_none()
                    && owner.qualified_name == owner_fqn
                    && CsharpPackFences::new(&owner).state() == Completeness::Fenced
            })
    }
    /// True while any active C# semantic pack is `Fenced`. Namespace-visible extension lookup
    /// is open then, because no index answers which static classes of a namespace have an open
    /// surface (#10291 restores precision). Decided from the active shard manifests, without SQL.
    pub fn fenced_csharp_pack_active(&self) -> bool {
        self.active_models.as_ref().is_some_and(|active| {
            active.shards().iter().any(|shard| {
                shard.manifest.language == brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::CSHARP_SEMANTIC_PACK_LANGUAGE
                    && shard.completeness() == Completeness::Fenced
            })
        })
    }

    /// Return the C# pack fence reason for an exact owner FQN and optional family.
    pub fn csharp_pack_open_reason(
        &self,
        owner_fqn: &str,
        member: Option<&str>,
    ) -> Option<&'static str> {
        let owners = self.symbols_named_for(
            owner_fqn,
            brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::CSHARP_SEMANTIC_PACK_LANGUAGE,
        );
        // An owner read that could not finish leaves every fence undecided.
        if let SemanticModelOverlayDisposition::Open(open) = owners.disposition {
            return Some(open.reason);
        }
        let owners = owners
            .records
            .into_iter()
            .filter(|owner| owner.owner_id.is_none() && owner.qualified_name == owner_fqn)
            .collect::<Vec<_>>();
        if owners.is_empty() {
            return None;
        }
        if owners.len() != 1 {
            return owners
                .iter()
                .any(|owner| CsharpPackFences::new(owner).state() == Completeness::Fenced)
                .then_some("csharp pack owner is not unique");
        }
        let owner = &owners[0];
        let fences = CsharpPackFences::new(owner);
        if fences.state() != Completeness::Fenced {
            return None;
        }
        if let Some(name) = member {
            let members = self.members_named_for(&owner.id, name, &owner.language);
            if let SemanticModelOverlayDisposition::Open(open) = members.disposition {
                return Some(open.reason);
            }
            return None;
        }
        fences
            .owner_surface_open()
            .or_else(|| fences.supertypes_open())
            .map(|open| open.reason)
    }

    pub fn model_declared_types_named(
        &self,
        language: &str,
        names: &[&str],
    ) -> Result<Arc<std::collections::HashSet<(String, String)>>, SemanticModelOverlayBuildError>
    {
        let binding = self.request_owner_binding(
            brokk_bifrost_core::analyzer::model::JVM_SEMANTIC_PACK_LANGUAGES.contains(&language)
                && self.has_real_request_owner(),
        )?;
        let mut memo = self
            .declared_type_names
            .lock()
            .expect("declaration memo poisoned");
        if let Some((_, vocabulary, declarations)) = memo
            .get(language)
            .filter(|(entry_binding, _, _)| *entry_binding == binding)
        {
            assert!(
                vocabulary
                    .iter()
                    .map(String::as_str)
                    .eq(names.iter().copied()),
                "active-set vocabulary is fixed"
            );
            return Ok(Arc::clone(declarations));
        }
        let hook = model_composition_language(language);
        let declarations = if let Some(source) = &self.selected_source {
            source.declaration_type_names(language)?
        } else {
            self.symbols
                .iter()
                .filter(|symbol| hook.is_type_owner_kind(symbol.kind))
                .map(|symbol| (symbol.language.clone(), symbol.qualified_name.clone()))
                .collect()
        };
        let result = Arc::new(
            declarations
                .into_iter()
                .filter(|(lang, _)| lang == language)
                .filter_map(|(_, name)| {
                    hook.declaration_type_name_parts(&name)
                        .filter(|(_, simple)| names.contains(simple))
                        .map(|(package, simple)| (package.to_owned(), simple.to_owned()))
                })
                .collect(),
        );
        memo.insert(
            language.to_owned(),
            (
                binding,
                names.iter().map(|n| (*n).to_owned()).collect(),
                Arc::clone(&result),
            ),
        );
        Ok(result)
    }

    fn has_real_request_owner(&self) -> bool {
        self.active_models.as_ref().is_some_and(|active| {
            active
                .request_source()
                .is_some_and(|source| !source.reads_through_activation())
        })
    }

    /// Whether a cached answer about one of `provider`'s symbols stands for a
    /// read through a real JVM request owner. Composing a JVM symbol's group
    /// asks every JVM owner, the request owner included, whichever shard
    /// defines the symbol, so every JVM-realm provider counts: one with only
    /// activation-owned shards (generator rules, workspace-produced packs) as
    /// much as one with request-owned shards, as for the declared-type-name
    /// memo. The language is the pack's, so one shard decides. A provider the
    /// activation does not hold is one the request selected.
    fn provider_reads_request_owner(&self, provider: &ModelProvider) -> bool {
        let Some(active) = self.active_models.as_ref() else {
            return false;
        };
        self.has_real_request_owner()
            && active
                .shards
                .iter()
                .find(|shard| shard.manifest.semantic_sha256 == provider.pack_digest)
                .is_none_or(|shard| {
                    brokk_bifrost_core::analyzer::model::JVM_SEMANTIC_PACK_LANGUAGES
                        .contains(&shard.manifest.language.as_str())
                })
    }

    /// Dependency gaps from the same request owner that binds JVM row questions.
    pub fn jvm_dependency_gaps(
        &self,
    ) -> Result<Vec<JvmDependencyGap>, crate::analyzer::semantic_model::FamilyOpen> {
        let Some(active) = &self.active_models else {
            return Ok(Vec::new());
        };
        active_jvm_dependency_gaps(active)
    }

    /// The JVM reader binding a cross-request memo entry must carry, or Open
    /// when the request owner cannot answer. A hit stands for a read through
    /// the request owner, whose bind records certified selection keys or refuses
    /// reuse, exactly as a fresh read does (#9559).
    fn request_owner_binding(
        &self,
        reads_request_owner: bool,
    ) -> Result<
        Option<brokk_bifrost_store_api::model_catalog::ReaderBinding>,
        SemanticModelOverlayBuildError,
    > {
        if !reads_request_owner {
            return Ok(None);
        }
        let owners = self
            .selected_source
            .as_ref()
            .map(|source| source.active())
            .or(self.active_models.as_ref())
            .expect("a request owner belongs to an activation")
            .question_row_owners(Some("jvm"));
        match owners.jvm_open {
            Some(open) => Err(open.into()),
            None => Ok(owners.jvm_binding),
        }
    }

    fn model_declaration_request(
        &self,
        symbol: &ModelSymbolRef,
        selection: &ModelProviderSelection,
    ) -> Result<ModelDeclarationRequest, SemanticModelOverlayBuildError> {
        // Both model caches answer from this overlay alone, so a hit is covered
        // by the Models key that semantic_model_overlay() records when it hands
        // the overlay to a capture.
        if let Some(ledger) = crate::analyzer::i_analyzer::innermost_read_ledger() {
            debug_assert!(
                ledger.keys().contains(&crate::analyzer::ReadKey::Models(
                    crate::analyzer::semantic::StableDigest::sha256(&self.active_model_set_hash),
                )),
                "model declaration cache hits require the selected model publication key"
            );
        }
        Ok(ModelDeclarationRequest {
            jvm_binding: self
                .request_owner_binding(self.provider_reads_request_owner(&symbol.provider))?,
            active_model_set_hash: self.active_model_set_hash.clone(),
            schema_version: crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
            selection_digest: selection.digest(),
            symbol: symbol.clone(),
        })
    }

    /// Whether a selected symbol is the declaration a ref names, either as
    /// its own provider or as a proven contributor removed by composition.
    fn model_symbol_resolves_ref(symbol: &SemanticModelSymbol, reference: &ModelSymbolRef) -> bool {
        symbol.id == reference.symbol_id
            && (ModelProvider::from(&symbol.provenance) == reference.provider
                || symbol.semantic_contributors.iter().any(|provenance| {
                    provenance.record_id == reference.symbol_id
                        && ModelProvider::from(provenance) == reference.provider
                }))
    }

    fn selected_model_symbols(
        &self,
        symbol: &ModelSymbolRef,
        selection: &ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<Vec<SemanticModelSymbol>, SemanticModelOverlayBuildError> {
        if let Some(source) = &self.selected_source {
            return source.selected_symbols(symbol, selection, cancellation);
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(declaration) = self
            .symbols
            .iter()
            .find(|candidate| Self::model_symbol_resolves_ref(candidate, symbol))
        {
            // A contributor ref has no own symbol, so derive the language
            // from the composed representative that carries its provenance.
            let language = declaration.language.clone();
            return Ok(self
                .model_selected_groups(
                    &language,
                    &TypeRef::Declared {
                        id: symbol.symbol_id.clone(),
                        arguments: Vec::new(),
                        nullable: false,
                    },
                    selection,
                    cancellation,
                )?
                .into_iter()
                .flatten()
                .collect());
        }
        Ok(Vec::new())
    }

    fn selected_model_symbol(
        &self,
        symbol: &ModelSymbolRef,
        selection: &ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<Option<SemanticModelSymbol>, SemanticModelOverlayBuildError> {
        if !selection.contains(&symbol.provider) {
            return Ok(None);
        }
        Ok(self
            .selected_model_symbols(symbol, selection, cancellation)?
            .into_iter()
            .find(|declaration| Self::model_symbol_resolves_ref(declaration, symbol)))
    }

    /// Additional inventory proof for an authored joined owner. Ordinary
    /// owners keep their caller's baseline completeness rules and read cost.
    pub fn joined_member_inventory_complete(&self, owner: &SemanticModelSymbol) -> bool {
        if !owner.is_authored_joined_owner() {
            return true;
        }
        let Some(active) = self.active_models() else {
            return false;
        };
        let cancellation =
            crate::analyzer::i_analyzer::current_query_cancellation().unwrap_or_default();
        matches!(self.model_member_declarations(
            &ModelSymbolRef { symbol_id: owner.id.clone(), provider: ModelProvider::from(&owner.provenance) },
            &active.model_provider_selection(), &cancellation,
        ), Ok(Some(ModelOwnerAnswer::Declared(answer))) if answer.joined_member_inventory_complete())
    }

    /// Recover the selected representative of an exact contributor. This
    /// mapping is not a proof that an owner or member is otherwise unique;
    /// those questions still use the selected owner/member authority.
    pub fn model_canonical_ref(
        &self,
        contributor: &ModelSymbolRef,
        selection: &ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<ModelRefMapping, SemanticModelOverlayBuildError> {
        if !selection.contains(&contributor.provider) {
            return Ok(ModelRefMapping::Unmapped(ModelRefMappingGap::NotSelected));
        }
        let symbols = self.selected_model_symbols(contributor, selection, cancellation)?;
        let mut matches = symbols
            .iter()
            .filter(|symbol| Self::model_symbol_resolves_ref(symbol, contributor));
        let Some(symbol) = matches.next().cloned() else {
            return Ok(ModelRefMapping::Unmapped(
                ModelRefMappingGap::ContributorUnavailable,
            ));
        };
        if symbol.composed_identity().ambiguous {
            let mut declarations = vec![ModelSymbolRef {
                symbol_id: symbol.id.clone(),
                provider: ModelProvider::from(&symbol.provenance),
            }];
            declarations.extend(symbol.semantic_contributors.iter().map(|provenance| {
                ModelSymbolRef {
                    symbol_id: provenance.record_id.clone(),
                    provider: ModelProvider::from(provenance),
                }
            }));
            return Ok(ModelRefMapping::Conflict(ModelIdentityConflict {
                kind: ModelIdentityConflictKind::AmbiguousProvenance,
                member: symbol.owner_id.as_ref().map(|_| symbol.name.clone()),
                declarations,
            }));
        }
        if let Some(other) = matches.next() {
            let declarations = std::iter::once(&symbol)
                .chain(std::iter::once(other))
                .chain(matches)
                .map(|record| ModelSymbolRef {
                    symbol_id: record.id.clone(),
                    provider: ModelProvider::from(&record.provenance),
                })
                .collect();
            return Ok(ModelRefMapping::Conflict(ModelIdentityConflict {
                kind: ModelIdentityConflictKind::UnreconciledContributors,
                member: symbol.owner_id.as_ref().map(|_| symbol.name.clone()),
                declarations,
            }));
        }
        Ok(ModelRefMapping::Mapped(ModelSymbolRef {
            symbol_id: symbol.id,
            provider: ModelProvider::from(&symbol.provenance),
        }))
    }

    /// Selected composed alias groups for a structured owner name or declaration
    /// ID. Every defining provider remains a separate facet within its group.
    /// Cancellation and bounded composition failures remain distinct errors.
    pub fn model_selected_groups(
        &self,
        language: &str,
        reference: &TypeRef,
        selection: &ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<Vec<Vec<SemanticModelSymbol>>, SemanticModelOverlayBuildError> {
        if cancellation.is_cancelled() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        if let Some(source) = &self.selected_source {
            return Ok(source
                .selected_groups(language, reference, selection, cancellation)?
                .iter()
                .map(|group| group.symbols.clone())
                .collect());
        }
        if let Some(open) = self
            .active_models
            .as_ref()
            .and_then(|active| active.request_jvm_open(language))
        {
            return Err(open.into());
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            test_support::selected_fixture_groups(
                &self.symbols,
                language,
                reference,
                selection,
                cancellation,
            )
        }
        #[cfg(not(any(test, feature = "test-support")))]
        Ok(Vec::new())
    }

    /// The owner a nominal type reference names among the selected providers.
    /// Each defining provider stays a separate candidate, so the same owner
    /// declared by two selected providers is Ambiguous. No alias, underlying or
    /// forward traversal; a field or embedded reference searches the whole
    /// selection.
    pub fn model_type_owner(
        &self,
        language: &str,
        nominal: &TypeRef,
        selection: &ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<ModelTypeOwnerAnswer<SemanticModelSymbol>, SemanticModelOverlayBuildError> {
        if let Some(source) = &self.selected_source {
            let groups = source.selected_groups(language, nominal, selection, cancellation)?;
            let candidates = groups
                .iter()
                .flat_map(|group| &group.symbols)
                .filter(|symbol| match nominal {
                    TypeRef::Named { name, .. } => {
                        symbol.qualified_name == *name || symbol.aliases.contains(name)
                    }
                    TypeRef::Declared { id, .. } => symbol.id == *id,
                    _ => false,
                });
            let hook = model_composition_language(language);
            return Ok(
                classify_model_type_owner(candidates, |kind| hook.is_type_owner_kind(kind))
                    .map_declaration(Clone::clone),
            );
        }
        let groups = self.model_selected_groups(language, nominal, selection, cancellation)?;
        let candidates = groups.iter().flatten().filter(|symbol| match nominal {
            TypeRef::Named { name, .. } => {
                symbol.qualified_name == *name || symbol.aliases.contains(name)
            }
            TypeRef::Declared { id, .. } => symbol.id == *id,
            _ => false,
        });
        let hook = model_composition_language(language);
        Ok(
            classify_model_type_owner(candidates, |kind| hook.is_type_owner_kind(kind))
                .map_declaration(Clone::clone),
        )
    }

    /// Composed declarations grouped by (owner id, defining provider), excluding
    /// identified Go promotion copies. Consult members_state before treating
    /// every remaining member as a direct declaration.
    /// Ok(None) means the owner is outside the selected active model set.
    pub fn model_member_declarations(
        &self,
        owner: &ModelSymbolRef,
        selection: &ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<Option<ModelOwnerAnswer>, SemanticModelOverlayBuildError> {
        if cancellation.is_cancelled() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        if !selection.contains(&owner.provider) {
            return Ok(None);
        }
        let key = self.model_declaration_request(owner, selection)?;
        let (acquisition, _) = self.model_member_cache.acquire(&key, cancellation);
        match acquisition {
            BudgetedValueAcquisition::Cached { value } => Ok(value.0.clone()),
            BudgetedValueAcquisition::Leader { permit } => {
                let answer = (|| {
                    let symbols = self.selected_model_symbols(owner, selection, cancellation)?;
                    let Some(declaration) = symbols
                        .iter()
                        .find(|candidate| Self::model_symbol_resolves_ref(candidate, owner))
                        .cloned()
                    else {
                        return Ok(None);
                    };
                    let declaration_provider = ModelProvider::from(&declaration.provenance);
                    // The overlay currently has no forward records. C# M7 owns their walk.
                    // A joined owner keeps members declared by its proved
                    // contributors: the member ref carries that provider, and
                    // the owner query is still the representative's. The
                    // single-provider path has no contributors and keeps the
                    // original comparison.
                    let contributors = declaration
                        .semantic_contributors
                        .iter()
                        // Only a same-ID owner contributor can supply direct
                        // members for this declaration. Folded annotations with
                        // another owner ID cannot borrow the provider's scope.
                        .filter(|provenance| provenance.record_id == declaration.id)
                        .map(ModelProvider::from)
                        .collect::<Vec<_>>();
                    let members: Vec<ModelMemberDeclaration> = symbols
                        .into_iter()
                        .filter(|member| {
                            member.promoted_from.is_none()
                                && member.owner_id.as_deref() == Some(declaration.id.as_str())
                                && member_matches_owner_declaration(
                                    declaration.is_authored_joined_owner(),
                                    &declaration_provider,
                                    &contributors,
                                    &ModelProvider::from(&member.provenance),
                                )
                        })
                        .map(|member| ModelMemberDeclaration {
                            member: ModelSymbolRef {
                                symbol_id: member.id.clone(),
                                provider: ModelProvider::from(&member.provenance),
                            },
                            declaration: member,
                        })
                        .collect();
                    // The joined inventory is the union of every same-ID
                    // owner provider's inventory. Partial inventories list real
                    // members but may omit some; a complete one lists them all.
                    // The union proves absence iff some owner provider is
                    // complete and every member is listed by every complete owner
                    // provider. Disagreeing complete claims fail closed. Both the owner and a folded member choose their
                    // representative by provider order, so every same-ID
                    // provider of each counts, never just the representative.
                    let complete_inventory = |symbol: &SemanticModelSymbol| {
                        let fences = CsharpPackFences::new(symbol);
                        match fences.state() {
                            Completeness::Complete => true,
                            Completeness::Partial => false,
                            Completeness::Fenced => {
                                fences.owner_surface_complete() && symbol.values_complete
                            }
                        }
                    };
                    let mut provider_complete = HashMap::<ModelProvider, bool>::default();
                    provider_complete.insert(
                        declaration_provider.clone(),
                        complete_inventory(&declaration),
                    );
                    let mut owner_provider_complete = |provider: &ModelProvider| -> Result<
                        bool,
                        SemanticModelOverlayBuildError,
                    > {
                        if let Some(complete) = provider_complete.get(provider) {
                            return Ok(*complete);
                        }
                        let single = ModelProviderSelection::new([provider.clone()]);
                        let groups = self.model_selected_groups(
                            &declaration.language,
                            &TypeRef::Declared {
                                id: declaration.id.clone(),
                                arguments: Vec::new(),
                                nullable: false,
                            },
                            &single,
                            cancellation,
                        )?;
                        let candidates = groups
                            .iter()
                            .flatten()
                            .filter(|symbol| {
                                symbol.id == declaration.id && symbol.owner_id.is_none()
                            })
                            .collect::<Vec<_>>();
                        let complete = matches!(candidates.as_slice(), [contributor] if !contributor.composed_identity().ambiguous && complete_inventory(contributor));
                        provider_complete.insert(provider.clone(), complete);
                        Ok(complete)
                    };
                    let mut owner_providers = std::iter::once(declaration_provider.clone())
                        .chain(contributors.iter().cloned())
                        .collect::<Vec<_>>();
                    owner_providers.sort();
                    owner_providers.dedup();
                    let mut complete_providers = Vec::new();
                    for provider in &owner_providers {
                        if owner_provider_complete(provider)? {
                            complete_providers.push(provider);
                        }
                    }
                    let members_covered = !complete_providers.is_empty()
                        && members.iter().all(|member| {
                            let providers = std::iter::once(member.member.provider.clone())
                                .chain(
                                    member
                                        .declaration
                                        .semantic_contributors
                                        .iter()
                                        .filter(|provenance| {
                                            provenance.record_id == member.declaration.id
                                        })
                                        .map(ModelProvider::from),
                                )
                                .collect::<Vec<_>>();
                            complete_providers
                                .iter()
                                .all(|provider| providers.contains(provider))
                        });
                    Ok(Some(ModelOwnerAnswer::Declared(ModelOwnerDeclarations {
                        owner: ModelSymbolRef {
                            symbol_id: declaration.id.clone(),
                            provider: declaration_provider,
                        },
                        members_state: declaration.members_state,
                        inventory: if members_covered {
                            ModelInventoryState::Complete
                        } else {
                            ModelInventoryState::Incomplete(ModelInventoryGap::NoCompleteInventory)
                        },
                        declaration,
                        members,
                    })))
                })();
                match answer {
                    Ok(value) => Ok(permit.publish_complete(ModelCacheValue(value)).0.clone()),
                    Err(error) => {
                        permit.publish_rejected();
                        Err(error)
                    }
                }
            }
            BudgetedValueAcquisition::Cancelled => Err(SemanticModelOverlayBuildError::Cancelled),
            BudgetedValueAcquisition::Rejected => {
                self.model_member_declarations(owner, selection, cancellation)
            }
        }
    }

    /// Query-local projection of an already selected callable; never selects
    /// another callable from a rendered name.
    pub fn selected_callable_result(
        &self,
        callable: &ModelSymbolRef,
        selection: &ModelProviderSelection,
        ordinal: usize,
        cancellation: &crate::CancellationToken,
    ) -> Result<SelectedModelResult, SemanticModelOverlayBuildError> {
        Ok(
            match self.model_callable_results(callable, selection, cancellation)? {
                None => SelectedModelResult::SignatureUnavailable,
                Some(results) => match results.into_iter().nth(ordinal) {
                    None => SelectedModelResult::OrdinalMissing,
                    Some(None) => SelectedModelResult::Unknown,
                    Some(Some(result)) => SelectedModelResult::Typed(result),
                },
            },
        )
    }

    /// Declared results by ordinal, from structured_signature.returns only.
    /// An unknown result retains its ordinal as None.
    /// None is also returned for a selected callable without a structured
    /// signature, and for `returns: None` from a producer that does not
    /// conform to the returns contract (#7570); it does not mean the symbol
    /// is not a model callable.
    pub fn model_callable_results(
        &self,
        callable: &ModelSymbolRef,
        selection: &ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<Option<Vec<Option<TypeRef>>>, SemanticModelOverlayBuildError> {
        if cancellation.is_cancelled() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        let key = self.model_declaration_request(callable, selection)?;
        let (acquisition, _) = self.model_result_cache.acquire(&key, cancellation);
        match acquisition {
            BudgetedValueAcquisition::Cached { value } => Ok(value.0.clone()),
            BudgetedValueAcquisition::Leader { permit } => {
                let answer = (|| {
                    let Some(declaration) =
                        self.selected_model_symbol(callable, selection, cancellation)?
                    else {
                        return Ok(None);
                    };
                    if declaration.composed_identity().ambiguous {
                        return Ok(None);
                    }
                    let Some(signature) = declaration.structured_signature else {
                        return Ok(None);
                    };
                    let results = match signature.returns {
                        Some(TypeRef::Tuple { elements }) => elements,
                        Some(result) => vec![result],
                        // Only these producers write None solely for "declares no
                        // results"; the others also use it for an inferred or
                        // undecodable result (#7570). Every other language stays
                        // unknown rather than claiming no results.
                        None => match declaration.language.as_str() {
                            "go" | "java" | "csharp" | "rust" => Vec::new(),
                            _ => return Ok(None),
                        },
                    };
                    Ok(Some(
                        results
                            .into_iter()
                            .map(|result| (result != TypeRef::Unknown).then_some(result))
                            .collect(),
                    ))
                })();
                match answer {
                    Ok(value) => Ok(permit.publish_complete(ModelCacheValue(value)).0.clone()),
                    Err(error) => {
                        permit.publish_rejected();
                        Err(error)
                    }
                }
            }
            BudgetedValueAcquisition::Cancelled => Err(SemanticModelOverlayBuildError::Cancelled),
            BudgetedValueAcquisition::Rejected => {
                self.model_callable_results(callable, selection, cancellation)
            }
        }
    }

    /// Warm the generation-scoped search inputs for the default and JVM search
    /// realms. A fill whose receipt cannot serve a later request is published
    /// request-owned, and this prefill's own request is dropped below, so such
    /// a fill is skipped instead of composing the publication's whole search
    /// inventory for nothing (#17037).
    pub fn prefill_search_inputs(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: &crate::CancellationToken,
    ) -> Result<(), SemanticModelOverlayBuildError> {
        let Some(rows) = self.row_source.as_ref() else {
            return Ok(());
        };
        if self.active_models.as_ref().is_none_or(|active| {
            active
                .request_source()
                .is_none_or(|source| source.reads_through_activation())
        }) {
            return Ok(());
        }
        // The empty attribution frame keeps internal prefill receipts out of
        // any enclosing activation/request ledger. The fill still captures its
        // own receipt, which is the only dependency evidence retained.
        let _attribution = crate::analyzer::ReadAttribution::for_receipt_verification().install();
        // Activation can run inside a caller's request. Its prefill binding must
        // neither reuse nor populate that caller's reader resources.
        let scope = crate::analyzer::AnalyzerQueryScope::with_new_outer_request_and_cancellation(
            analyzer,
            cancellation,
        );
        // A fill that may only be published request-owned cannot warm a later
        // request, so do not compose it: the publisher's admission rule decides
        // before the fill runs, and every activation repeats the same skip.
        // Probing binds the reader the fill would use, so it adds no work.
        if !rows.prefill_search_inputs_serve_later_requests(Some(cancellation)) {
            if cancellation.is_cancelled() {
                return Err(SemanticModelOverlayBuildError::Cancelled);
            }
            return Ok(());
        }
        // Composition is pattern independent. An empty batch avoids materializing
        // matching results, while exercising the normal acquire and receipt path.
        let patterns = crate::analyzer::SearchSymbolPatternBatch::compile(
            Vec::new(),
            false,
            Some(cancellation),
        );
        // Ordinary tools search uses the unconstrained default realm; warm it
        // before the JVM-family realm used by filtered RQL searches.
        for realm in [None, Some("jvm")] {
            let complete =
                rows.with_search_symbols(&patterns, Some(cancellation), realm, |_, complete| {
                    complete
                });
            if !complete && !cancellation.is_cancelled() {
                let message = format!(
                    "JVM activation search prefill {realm:?}: row-backed search inputs are open"
                );
                if std::env::var_os("BIFROST_TIMING").is_some() {
                    eprintln!("{message}");
                }
                crate::profiling::note_with(|| message.clone());
            }
        }
        drop(scope);
        if cancellation.is_cancelled() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn build(
        analyzer: &dyn IAnalyzer,
        active: &Arc<ResolvedActiveSemanticModels>,
        cancellation: &crate::CancellationToken,
        max_combined_retained_bytes: u64,
        budget: &RetentionBudget,
    ) -> Result<Self, SemanticModelOverlayBuildError> {
        Self::build_with_rust_graph(
            analyzer,
            active,
            None,
            cancellation,
            max_combined_retained_bytes,
            budget,
        )
    }

    pub fn build_with_rust_graph(
        analyzer: &dyn IAnalyzer,
        active: &Arc<ResolvedActiveSemanticModels>,
        rust_cargo_graph: Option<&crate::analyzer::semantic_model::RustSelectedCargoGraph>,
        cancellation: &crate::CancellationToken,
        max_combined_retained_bytes: u64,
        budget: &RetentionBudget,
    ) -> Result<Self, SemanticModelOverlayBuildError> {
        crate::analyzer::i_analyzer::run_with_rust_placement_retry(
            analyzer,
            Some(cancellation),
            || {
                Self::build_with_rust_graph_once(
                    analyzer,
                    active,
                    rust_cargo_graph,
                    cancellation,
                    max_combined_retained_bytes,
                    budget,
                )
            },
            || {
                analyzer.ensure_resolution_for_languages_for_tool(
                    &[Language::Rust],
                    cancellation,
                    cancellation,
                )
            },
            |outcome, _| {
                let cancelled = cancellation.is_cancelled()
                    || matches!(
                        outcome,
                        crate::analyzer::i_analyzer::RustPlacementRetryUnready::Ensure(Ok(
                            crate::analyzer::ResolutionEnsureOutcome::Cancelled
                        ))
                    );
                (
                    Err(if cancelled {
                        SemanticModelOverlayBuildError::Cancelled
                    } else {
                        SemanticModelOverlayBuildError::ReadIncomplete(
                            "semantic_evidence_unavailable",
                        )
                    }),
                    false,
                )
            },
        )
    }

    fn build_with_rust_graph_once(
        analyzer: &dyn IAnalyzer,
        active: &Arc<ResolvedActiveSemanticModels>,
        rust_cargo_graph: Option<&crate::analyzer::semantic_model::RustSelectedCargoGraph>,
        cancellation: &crate::CancellationToken,
        max_combined_retained_bytes: u64,
        budget: &RetentionBudget,
    ) -> Result<Self, SemanticModelOverlayBuildError> {
        let rust_reexport_roots = rust_reexport_roots(active);
        let rust_reexport_shards = active
            .shards()
            .into_iter()
            .filter(|shard| rust_reexport_roots.contains_key(&shard.manifest.semantic_sha256))
            .collect::<Vec<_>>();
        // A repository can match no configured semantic-model shard. Do not
        // traverse a large analyzer to derive facts for an empty model set.
        if active.shards().is_empty() {
            return Ok(Self {
                identity: trait_owner_memo::OverlayIdentity::new(),
                active_models: Some(Arc::clone(active)),
                rust_cargo_graph: rust_cargo_graph.cloned(),
                rust_reexport_roots,
                rust_reexport_shards,
                rust_reexport_published_roots: HashMap::default(),
                row_source: None,
                selected_source: None,
                generated_carry: GeneratedCarryInputs::default(),
                declared_type_names: Default::default(),
                active_model_set_hash: active.active_model_set_hash().to_string(),
                model_member_cache: BudgetedValueCache::new(
                    budget.region("analysis.model_member", Some(128)),
                ),
                model_result_cache: BudgetedValueCache::new(
                    budget.region("analysis.model_result", Some(128)),
                ),
                composition_sidecar: Vec::new(),
                charge: Default::default(),
                extraction_gaps: active.extraction_gaps().to_vec(),
                extraction_gap_by_declaration: extraction_gap_index(&active.extraction_gaps()),
                packs_naming_every_loss: active.packs_naming_every_loss.clone(),
                packs_requiring_loss_receipt: active.packs_requiring_loss_receipt.clone(),
                declaration_surface_languages: Vec::new(),
                symbols: Vec::new(),
                generated_function_languages: HashSet::default(),
                relations: Vec::new(),
                symbols_by_id: HashMap::default(),
                symbols_by_name: HashMap::default(),
                symbols_by_folded_type_name: HashMap::default(),
                symbols_by_uri: HashMap::default(),
                symbols_by_authored_path: HashMap::default(),
                symbols_by_owner: HashMap::default(),
                relations_from: HashMap::default(),
                relations_to: HashMap::default(),
                runtime_values: Vec::new(),
                collection_flows: Vec::new(),
                collection_flows_by_callable: HashMap::default(),
                conditional_type_refinements: Vec::new(),
                conditional_types_by_callable: HashMap::default(),
                deferred_yields: Vec::new(),
                deferred_yields_by_scope: HashMap::default(),
                #[cfg(any(test, feature = "test-support"))]
                open_member_owners: HashSet::default(),
            });
        }
        let mut type_ids = Vec::new();
        let mut member_ids = Vec::new();
        let mut relation_ids = Vec::new();
        let mut runtime_values = Vec::new();
        let mut collection_flows = Vec::new();
        let mut conditional_type_refinements = Vec::new();
        let mut deferred_yields = Vec::new();
        let mut declaration_surface_languages: Vec<String> = Vec::new();
        for shard in &active.shards() {
            if cancellation.is_cancelled() {
                return Err(SemanticModelOverlayBuildError::Cancelled);
            }
            if shard.descriptor.payload_kind == super::PayloadKind::DeclarationFacts
                && !declaration_surface_languages.contains(&shard.manifest.language)
            {
                declaration_surface_languages.push(shard.manifest.language.clone());
            }
            if shard.decoded.is_none() {
                continue;
            }
            if let Some(payload) = shard.decoded().runtime_values() {
                runtime_values.push(RuntimeValueContracts {
                    provenance: Arc::new(provenance(
                        active,
                        shard,
                        "runtime-values",
                        &model_location(shard, "runtime-values", "runtime-values"),
                        None,
                        false,
                    )),
                    payload: payload.clone(),
                });
            }
            if let Some(payload) = shard.decoded().collection_flows() {
                for flow in &payload.flows {
                    collection_flows.push(CollectionFlowContract {
                        provenance: provenance(
                            active,
                            shard,
                            &flow.callable,
                            &model_location(shard, "collection-flow", &flow.callable),
                            None,
                            false,
                        ),
                        callable: flow.callable.clone(),
                        payload: flow.payload.clone(),
                        coverage: flow.coverage,
                    });
                }
            }
            if let Some(payload) = shard.decoded().conditional_type_refinements() {
                for fact in &payload.refinements {
                    conditional_type_refinements.push(ConditionalTypeRefinementContract {
                        provenance: provenance(
                            active,
                            shard,
                            &fact.payload.callable,
                            &model_location(
                                shard,
                                "conditional-type-refinement",
                                &fact.payload.callable,
                            ),
                            None,
                            false,
                        ),
                        payload: fact.payload.clone(),
                        coverage: fact.coverage,
                    });
                }
            }
            if let Some(payload) = shard.decoded().deferred_yields() {
                for contract in &payload.yields {
                    deferred_yields.push(DeferredYieldContract {
                        provenance: provenance(
                            active,
                            shard,
                            &contract.factory,
                            &model_location(shard, "deferred-yield", &contract.factory),
                            None,
                            false,
                        ),
                        factory: contract.factory.clone(),
                        resume: contract.resume.clone(),
                        handle_type: contract.handle_type.clone(),
                        payload: contract.payload.clone(),
                        coverage: contract.coverage,
                    });
                }
            }
            if let Some((types, members, relations)) = shard.decoded().payload().declaration_facts()
            {
                // A guarded record the pinned activation coordinates exclude
                // is not in the matcher indexes, so collecting its identity
                // here would only resolve to nothing (#1899).
                type_ids.extend(
                    types
                        .iter()
                        .filter(|record| !shard.guard_excludes(record.guard.as_ref()))
                        .map(|record| record.id.clone()),
                );
                member_ids.extend(
                    members
                        .iter()
                        .filter(|record| !shard.guard_excludes(record.guard.as_ref()))
                        .map(|record| record.id.clone()),
                );
                relation_ids.extend(relations.iter().map(|record| record.id.clone()));
            }
        }
        type_ids.sort_unstable();
        type_ids.dedup();
        member_ids.sort_unstable();
        member_ids.dedup();
        relation_ids.sort_unstable();
        relation_ids.dedup();

        // compose() removes folded curated owners and members and rewrites
        // generated relation endpoints, and an authored anchor lives in the
        // removed symbol's location, not its provenance; a narrower selection
        // needs those originals, so the copies stay and are charged.
        let (
            ActivationDeclarations {
                mut symbols,
                mut relations,
                carry: generated_carry,
            },
            selected_source,
        ) = declarations_with_complete_reads(
            analyzer,
            active,
            cancellation,
            type_ids,
            member_ids,
            relation_ids,
            |declarations| {
                let generated = declarations
                    .symbols
                    .iter()
                    .filter(|s| s.provenance.rule_id.is_some())
                    .cloned()
                    .collect();
                let generated_relations = declarations
                    .relations
                    .iter()
                    .filter(|r| r.provenance.rule_id.is_some())
                    .cloned()
                    .collect();
                // Row-backed packs bind their source locators here, through
                // `activation_source_anchors` and the live analyzer (B2).
                Some(Arc::new(row_entry_points::RowOverlay::new(
                    analyzer,
                    active,
                    generated,
                    generated_relations,
                    analyzer
                        .snapshot_caches()
                        .and_then(|c| c.semantic_models().native_inventory_store())
                        .map(|store| store.preparation_cache().composition_cache().clone()),
                    &declarations.symbols,
                )))
            },
        )?;
        let row_source = active
            .shards
            .iter()
            .any(|shard| shard.decoded.is_none())
            .then(|| {
                Arc::clone(
                    selected_source
                        .as_ref()
                        .expect("row-backed active set has its reader"),
                )
            });
        if let Some(rows) = &row_source {
            // Only the symbols that remain are marked: a symbol of a row
            // language is dropped, and the other contributors of its ID are
            // read from the rows whether or not it is in `symbols`.
            symbols.retain(|symbol| !rows.row_language(&symbol.language));
            rows.mark_identity_conflicts(&mut symbols);
            relations.retain(|relation| {
                !active.shards.iter().any(|shard| {
                    shard.decoded.is_none()
                        && shard.manifest.semantic_sha256 == relation.provenance.pack_digest
                })
            });
        }
        let composition_sidecar =
            composition::compose_eager(&mut symbols, &mut relations, active, cancellation)?;
        let mut collection_flows_by_callable = HashMap::default();
        for (index, flow) in collection_flows.iter().enumerate() {
            collection_flows_by_callable
                .entry(flow.callable.clone())
                .or_insert_with(Vec::new)
                .push(index);
        }
        let mut conditional_types_by_callable = HashMap::default();
        for (index, fact) in conditional_type_refinements.iter().enumerate() {
            conditional_types_by_callable
                .entry(fact.payload.callable.clone())
                .or_insert_with(Vec::new)
                .push(index);
        }
        let mut deferred_yields_by_scope = HashMap::default();
        for (index, contract) in deferred_yields.iter().enumerate() {
            deferred_yields_by_scope
                .entry((
                    contract.factory.clone(),
                    contract.resume.clone(),
                    contract.handle_type.clone(),
                ))
                .or_insert_with(Vec::new)
                .push(index);
        }
        let mut overlay = Self {
            identity: trait_owner_memo::OverlayIdentity::new(),
            active_models: Some(Arc::clone(active)),
            rust_cargo_graph: rust_cargo_graph.cloned(),
            rust_reexport_roots,
            rust_reexport_shards,
            rust_reexport_published_roots: HashMap::default(),
            row_source,
            selected_source,
            generated_carry,
            declared_type_names: Default::default(),
            active_model_set_hash: active.active_model_set_hash().to_string(),
            model_member_cache: BudgetedValueCache::new(
                budget.region("analysis.model_member", Some(128)),
            ),
            model_result_cache: BudgetedValueCache::new(
                budget.region("analysis.model_result", Some(128)),
            ),
            composition_sidecar: composition_sidecar
                .into_iter()
                .map(|entry| match entry {
                    composition::GroupSidecar::Diagnostic(diagnostic) => {
                        EagerCompositionSidecar::Diagnostic(Arc::new(diagnostic))
                    }
                    composition::GroupSidecar::JoinedOwner(owner) => {
                        EagerCompositionSidecar::JoinedOwner(owner)
                    }
                })
                .collect(),
            charge: Default::default(),
            extraction_gaps: active.extraction_gaps().to_vec(),
            extraction_gap_by_declaration: extraction_gap_index(&active.extraction_gaps()),
            packs_naming_every_loss: active.packs_naming_every_loss.clone(),
            packs_requiring_loss_receipt: active.packs_requiring_loss_receipt.clone(),
            declaration_surface_languages,
            generated_function_languages: symbols
                .iter()
                .filter(|s| s.is_rule_generated_function())
                .map(|s| s.language.clone())
                .collect(),
            symbols: symbols.into_iter().map(Arc::new).collect(),
            relations: relations.into_iter().map(Arc::new).collect(),
            symbols_by_id: HashMap::default(),
            symbols_by_name: HashMap::default(),
            symbols_by_folded_type_name: HashMap::default(),
            symbols_by_uri: HashMap::default(),
            symbols_by_authored_path: HashMap::default(),
            symbols_by_owner: HashMap::default(),
            relations_from: HashMap::default(),
            relations_to: HashMap::default(),
            runtime_values: runtime_values.into_iter().map(Arc::new).collect(),
            collection_flows: collection_flows.into_iter().map(Arc::new).collect(),
            collection_flows_by_callable,
            conditional_type_refinements: conditional_type_refinements
                .into_iter()
                .map(Arc::new)
                .collect(),
            conditional_types_by_callable,
            deferred_yields: deferred_yields.into_iter().map(Arc::new).collect(),
            deferred_yields_by_scope,
            #[cfg(any(test, feature = "test-support"))]
            open_member_owners: HashSet::default(),
        };
        overlay.rebuild_indexes(cancellation)?;
        for (digest, root) in &overlay.rust_reexport_roots {
            let candidates = root.iter().cloned();
            let mut names = HashSet::default();
            for candidate in candidates {
                let Ok(symbols) = overlay.rust_reexport_selected_symbols(&candidate, digest) else {
                    continue;
                };
                if let [symbol] = symbols.as_slice()
                    && symbol.owner_id.is_none()
                    && Self::symbol_is_visible_public(symbol, "rust")
                {
                    names.insert(candidate);
                    names.extend(symbol.aliases.iter().cloned());
                }
            }
            let names = (!names.is_empty()).then_some(names);
            overlay
                .rust_reexport_published_roots
                .insert(digest.clone(), names);
        }
        if active
            .retained_bytes()
            .saturating_add(overlay.retained_bytes_lower_bound())
            > max_combined_retained_bytes
        {
            return Err(SemanticModelOverlayBuildError::RetainedBytesExceeded(
                crate::analyzer::semantic_model::SemanticModelOverlayBudgetExceeded {
                    loaded_records: active.activation_report().loaded_records,
                    models_retained_bytes: active.retained_bytes(),
                    overlay_working_bytes: overlay.retained_bytes_lower_bound(),
                    combined_budget_bytes: max_combined_retained_bytes,
                },
            ));
        }
        Ok(overlay)
    }

    /// Follow only providers selected by the caller. A facade's complete-pack
    /// absence proof consults forwards before it can return AbsentOnProvider.
    pub fn assembly_type_target(
        &self,
        selected: &[AssemblyProvider],
        provider: &AssemblyProvider,
        name: &str,
    ) -> Result<AssemblyTypeTarget, CatalogError> {
        let Some(reader) = self
            .active_models
            .as_ref()
            .and_then(|active| active.activation_reader())
        else {
            return Ok(AssemblyTypeTarget::OpenBoundary {
                reason: format!(
                    "forwarder {provider:?}: assembly row reader unavailable for {name}"
                ),
                trace: Vec::new(),
            });
        };
        resolve_assembly_type_with_reader(&AssemblyRows(reader), selected, provider, name)
    }

    /// Legacy C# has one provider set until per-compilation selection lands.
    /// This method annotates misses only; successful legacy lookups keep their
    /// existing full-name result. Native callers use assembly_type_target with
    /// the narrower compilation's providers instead.
    pub fn type_forward_boundaries(&self, name: &str) -> Vec<String> {
        // The forward targets are read through the activation reader.
        crate::analyzer::store::model_catalog::semantic_catalog_question(
            "ASSEMBLY_TYPE_TARGET", name, self.type_forward_targets(name),
        )
        .unwrap_or_else(|open| panic!("ASSEMBLY_TYPE_TARGET: unselected overlay reads run on the activation owner, which owns no JVM-family shards (#9559): {open:?}"))
        .unwrap_or_default()
        .into_iter()
        .filter_map(|target| match target {
            AssemblyTypeTarget::OpenBoundary { reason, .. } => Some(reason),
            _ => None,
        })
        .collect()
    }

    /// After a retained TypeDef miss, every forward remains an open diagnostic
    /// boundary, even if another catalog surface knows its defining owner.
    /// None means no activated row reader, never a complete empty answer.
    pub fn type_forward_miss_boundaries(
        &self,
        name: &str,
    ) -> Result<Option<Vec<String>>, CatalogError> {
        let Some(targets) = self.type_forward_targets(name)? else {
            return Ok(None);
        };
        let reasons = targets
            .into_iter()
            .map(|target| match target {
                AssemblyTypeTarget::OpenBoundary { reason, .. } => reason,
                other => format!("forwarded {name} is unreadable in retained TypeDefs: {other:?}"),
            })
            .collect();
        Ok(Some(reasons))
    }

    fn type_forward_targets(
        &self,
        name: &str,
    ) -> Result<Option<Vec<AssemblyTypeTarget>>, CatalogError> {
        let Some(active) = &self.active_models else {
            return Ok(None);
        };
        let Some(reader) = active.activation_reader() else {
            return Ok(None);
        };
        let selected: Vec<_> = active
            .shards
            .iter()
            .filter(|shard| shard.manifest.language == brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::CSHARP_SEMANTIC_PACK_LANGUAGE)
            .map(|shard| AssemblyProvider {
                manifest_digest: shard.manifest.content_sha256.clone(),
                shard_id: shard.descriptor.shard_id.clone(),
                complete: shard.completeness() == Completeness::Complete,
            })
            .collect();
        let providers = (reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
            .scalar_question(
            statements::TYPE_FORWARD_PROVIDERS_BY_NAME,
            brokk_bifrost_store_api::catalog_params! {":name":name},
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?;
        let mut targets = Vec::new();
        for (manifest, shard) in providers {
            if let Some(provider) = selected
                .iter()
                .find(|provider| provider.manifest_digest == manifest && provider.shard_id == shard)
            {
                targets.push(resolve_assembly_type_with_reader(
                    &AssemblyRows(reader),
                    &selected,
                    provider,
                    name,
                )?);
            }
        }
        Ok(Some(targets))
    }

    /// A readable row source must cover every forwarding assembly the retained
    /// index read. Merely having some activated reader cannot close a miss.
    pub fn type_forward_sources_complete(
        &self,
        identities: &[AssemblyReference],
    ) -> Result<Option<bool>, CatalogError> {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        // None means no activated row reader, never a complete empty answer.
        let Some(active) = self
            .active_models
            .as_ref()
            .filter(|active| active.activation_reader().is_some())
        else {
            return Ok(None);
        };
        // Type forwards are .NET rows, which only the activation owner holds.
        // These scalar questions carry no shard attribution, so they read that
        // owner alone and never bind the request-owned JVM part.
        let reader = active
            .activation_reader()
            .expect("filtered to an activation with a row reader");
        let mut rows = Vec::new();
        rows.extend(
            (reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
                .scalar_question(statements::TYPE_FORWARD_SOURCES_COMPLETE, &[], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                })?,
        );
        let available = rows.into_iter().collect::<HashSet<_>>();
        Ok(Some(identities.iter().all(|identity| {
            available.contains(&(
                identity.name.clone(),
                identity.version.clone(),
                identity.culture.clone(),
                identity.public_key_token.clone(),
            ))
        })))
    }

    /// Namespace-range seek over structured export namespaces; no resolution or
    /// retained prefix map. The complete, distinct assembly pairs are
    /// sorted by SQL for diagnostic rendering.
    pub fn namespace_type_forward_boundaries(
        &self,
        namespace: &str,
    ) -> Result<Option<Vec<(String, String)>>, CatalogError> {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        // None means no activated row reader, never a complete empty answer.
        let Some(active) = self
            .active_models
            .as_ref()
            .filter(|active| active.activation_reader().is_some())
        else {
            return Ok(None);
        };
        // Type forwards are .NET rows, which only the activation owner holds.
        // These scalar questions carry no shard attribution, so they read that
        // owner alone and never bind the request-owned JVM part.
        let reader = active
            .activation_reader()
            .expect("filtered to an activation with a row reader");
        let upper = format!("{namespace}/");
        let mut pairs = Vec::new();
        pairs.extend(
            (reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
                .scalar_question(
                    statements::TYPE_FORWARD_PAIRS_BY_NAMESPACE,
                    brokk_bifrost_store_api::catalog_params! {":ns":namespace, ":ns_upper":upper},
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?,
        );
        pairs.sort();
        pairs.dedup();
        Ok(Some(pairs))
    }

    pub fn composition_diagnostics(&self) -> Vec<Arc<SemanticModelCompositionDiagnostic>> {
        let mut diagnostics = self
            .composition_sidecar
            .iter()
            .filter_map(|entry| match entry {
                EagerCompositionSidecar::Diagnostic(diagnostic) => Some(Arc::clone(diagnostic)),
                EagerCompositionSidecar::JoinedOwner(_) => None,
            })
            .collect::<Vec<_>>();
        if let Some(rows) = &self.row_source {
            diagnostics.extend(rows.diagnostics());
            composition::normalize_diagnostics(&mut diagnostics);
        }
        diagnostics
    }

    /// Whether activation selected declaration facts for this exact package coordinate.
    pub fn package_active(&self, language: &str, ecosystem: &str, package: &str) -> bool {
        self.active_models.as_ref().is_some_and(|active| {
            active.shards.iter().any(|shard| {
                // Only declarations establish this boundary (#2678). Preserve
                // partial declaration admission pending the trust decision #11537.
                shard.descriptor.payload_kind == super::PayloadKind::DeclarationFacts
                    && std::iter::once(&shard.matched_evidence)
                        .chain(&shard.matching_evidence)
                        .any(|evidence| {
                            evidence.language == language
                                && evidence.ecosystem == ecosystem
                                && evidence.package.as_ref().is_some_and(|p| p.name == package)
                        })
            })
        })
    }

    pub fn active_model_set_hash(&self) -> &str {
        &self.active_model_set_hash
    }

    /// The selected active set this overlay was composed from, when it has one.
    /// Request-time callers use it to ask the shared hierarchy provider for the
    /// same ancestry the overlay was composed with.
    #[doc(hidden)]
    pub fn active_models(&self) -> Option<&Arc<ResolvedActiveSemanticModels>> {
        self.active_models.as_ref()
    }

    pub(crate) fn overlay_identity(&self) -> OverlayIdentity {
        self.identity
    }

    pub(crate) fn generated_output_digest(&self) -> Option<StableDigest> {
        self.generated_carry.output_digest
    }

    /// Whether any active shard publishes declaration facts for `language`.
    ///
    /// An overlay built only from generator-rule packs declares no API
    /// surface, so nothing can be proved absent against it (#2678). Absence
    /// gates must ask this instead of treating the overlay's existence as a
    /// published surface.
    pub fn publishes_declaration_surface_for(&self, language: &str) -> bool {
        self.declaration_surface_languages
            .iter()
            .any(|surface| surface == language)
    }

    /// Whether release-approximate std withdrew absence authority. An empty
    /// std-name lookup cannot certify cleanup absence in this view.
    pub fn stdlib_absence_authority_withdrawn(&self) -> bool {
        self.active_models.as_ref().is_some_and(|active| {
            active
                .shards
                .iter()
                .any(|shard| shard.stdlib_release_inventory_incomplete())
        })
    }

    pub fn gapped(&self, declaration: &str) -> Option<Arc<ActivePackExtractionGap>> {
        self.extraction_gap_by_declaration
            .get(declaration)
            .map(|index| Arc::clone(&self.extraction_gaps[*index]))
    }

    /// Whether the active pack with this manifest `semantic_sha256` names
    /// every loss as an extraction gap, so a declaration [`Self::gapped`] does
    /// not name lost nothing.
    pub fn pack_names_every_loss(&self, pack_digest: &str) -> bool {
        self.packs_naming_every_loss.contains(pack_digest)
    }

    /// Whether generated provenance requires an exhaustive receipt for completeness.
    pub fn pack_requires_loss_receipt(&self, pack_digest: &str) -> bool {
        self.packs_requiring_loss_receipt.contains(pack_digest)
    }

    /// Whether a required extraction receipt leaves its pack's losses open.
    pub fn pack_loss_receipt_open(&self, pack_digest: &str) -> bool {
        self.pack_requires_loss_receipt(pack_digest) && !self.pack_names_every_loss(pack_digest)
    }

    pub fn gapped_member_surface(
        &self,
        owner: &str,
        member: &str,
    ) -> Option<Arc<ActivePackExtractionGap>> {
        let declaration = format!("{owner}.{member}");
        self.gapped(&declaration).or_else(|| self.gapped(owner))
    }

    #[doc(hidden)]
    pub fn has_generated_functions(&self, language: &str) -> bool {
        self.generated_function_languages.contains(language)
            || self
                .row_source
                .as_ref()
                .is_some_and(|rows| rows.has_generated_functions(language))
    }

    /// Enumerate symbols and report whether every owner answered completely.
    pub fn symbols(&self) -> (Vec<Arc<SemanticModelSymbol>>, bool) {
        match &self.row_source {
            Some(rows) => {
                let (records, complete) = rows.symbols(None);
                (
                    crate::analyzer::store::active_models::merge_ordered_semantic_results(
                        self.symbols.clone(),
                        records,
                        |a, b| composition::symbol_source_order(a, b),
                    ),
                    complete,
                )
            }
            None => (self.symbols.clone(), true),
        }
    }

    pub fn relations(&self) -> Vec<Arc<SemanticModelRelation>> {
        let (relations, complete) = self.enumerate_relations();
        assert!(
            complete,
            "whole-overlay relation enumeration requires complete owners"
        );
        relations
    }

    fn enumerate_relations(&self) -> (Vec<Arc<SemanticModelRelation>>, bool) {
        match &self.row_source {
            Some(rows) => {
                let (relations, complete) = rows.relations();
                (
                    crate::analyzer::store::active_models::merge_ordered_semantic_results(
                        self.relations.clone(),
                        relations,
                        |a, b| composition::relation_source_order(a, b),
                    ),
                    complete,
                )
            }
            None => (self.relations.clone(), true),
        }
    }

    /// Runtime-value contracts retained from the same immutable active-model
    /// publication as declaration symbols. Callers must inspect each record's
    /// typed coverage and activation evidence before claiming an exact read.
    pub fn runtime_value_contracts(&self) -> Vec<Arc<RuntimeValueContracts>> {
        match &self.row_source {
            Some(rows) => {
                rows.merge_contracts(self.runtime_values.clone(), rows.runtime_values(), |r| {
                    &r.provenance
                })
            }
            None => self.runtime_values.clone(),
        }
    }

    pub fn collection_flow_contracts(&self) -> Vec<Arc<CollectionFlowContract>> {
        match &self.row_source {
            Some(rows) => rows.merge_contracts(self.collection_flows.clone(),rows.collection_flows("ALL_COLLECTION_FLOWS",brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements::ALL_COLLECTION_FLOWS,&[]),|r|&r.provenance),
            None => self.collection_flows.clone(),
        }
    }

    /// Whether a complete collection-flow contract may be active. A
    /// row-backed overlay keeps its contracts in the store, so an empty eager
    /// vector is not proof of absence. This conservative predicate avoids the
    /// whole-overlay enumeration, which panics while one model part is open
    /// (#11092); the closed-container proof uses it to skip a procedure when
    /// no contract can bind.
    pub fn may_have_complete_collection_flow_contracts(&self) -> bool {
        !self.collection_flows.is_empty() || self.row_source.is_some()
    }

    fn semantic_contract_providers(
        symbol: &SemanticModelSymbol,
    ) -> impl Iterator<Item = &SemanticModelProvenance> {
        // Authored peers include the representative; extracted declarations
        // retain curated contributors as their semantic authority.
        symbol
            .provenance
            .extraction
            .is_none()
            .then_some(&symbol.provenance)
            .filter(|_| !symbol.semantic_contributors.is_empty())
            .into_iter()
            .chain(&symbol.semantic_contributors)
    }

    /// A pack-local ID names one declaration across every active shard of
    /// its pack, as for owner and member references (`ModelProvider`): a pack
    /// may place a declaration and its contract in sibling shards whose
    /// activation evidence differs.
    fn same_provider(
        contract: &SemanticModelProvenance,
        provider: &SemanticModelProvenance,
    ) -> bool {
        contract.pack_digest == provider.pack_digest
            && contract.pack_id == provider.pack_id
            && contract.pack_version == provider.pack_version
    }

    fn contract_ids(symbol: &SemanticModelSymbol) -> Vec<String> {
        let mut ids = Self::semantic_contract_providers(symbol)
            .map(|p| p.record_id.clone())
            .collect::<Vec<_>>();
        ids.push(symbol.id.clone());
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// The contracts the selected declaration's own providers publish: its
    /// semantic contributors first, else the contracts its provider files
    /// under its ID. Model IDs are pack-local, so a contract another provider
    /// files under the same ID never applies (#17764).
    fn provider_contracts<T: ProviderScopedContract>(
        symbol: &SemanticModelSymbol,
        facts: &[Arc<T>],
    ) -> Vec<Arc<T>> {
        let published = |id: &str, provider: &SemanticModelProvenance| {
            facts
                .iter()
                .filter(|contract| {
                    contract.scope() == id && Self::same_provider(contract.provenance(), provider)
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let selected = Self::semantic_contract_providers(symbol)
            .flat_map(|provider| published(&provider.record_id, provider))
            .collect::<Vec<_>>();
        if selected.is_empty() {
            published(&symbol.id, &symbol.provenance)
        } else {
            selected
        }
    }

    fn classify_contracts<T: ProviderScopedContract>(
        mut records: Vec<Arc<T>>,
    ) -> SemanticModelOverlayMatch<T> {
        let disposition = match records.first() {
            None => SemanticModelOverlayDisposition::Empty,
            Some(first)
                if records
                    .iter()
                    .all(|record| !record.provenance().ambiguous && first.agrees_with(record)) =>
            {
                records.truncate(1);
                SemanticModelOverlayDisposition::Unique
            }
            Some(_) => SemanticModelOverlayDisposition::Conflict,
        };
        SemanticModelOverlayMatch {
            records,
            disposition,
        }
    }

    pub fn collection_flows_for(
        &self,
        symbol: &SemanticModelSymbol,
    ) -> SemanticModelOverlayMatch<CollectionFlowContract> {
        let ids = Self::contract_ids(symbol);
        let facts = if let Some(rows) = &self.row_source {
            if let SemanticModelOverlayDisposition::Open(open) =
                self.symbols_with_id(&symbol.id).disposition
            {
                return SemanticModelOverlayMatch {
                    records: Vec::new(),
                    disposition: SemanticModelOverlayDisposition::Open(open),
                };
            }
            rows.merge_contracts(self.collection_flows.iter().filter(|f| ids.contains(&f.callable)).cloned().collect(), rows.collection_flows("COLLECTION_FLOWS", brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements::COLLECTION_FLOWS, brokk_bifrost_store_api::catalog_params! { ":callable_ids":serde_json::to_string(&ids).expect("IDs serialize") }), |r| &r.provenance)
        } else {
            ids.iter()
                .flat_map(|id| {
                    self.collection_flows_by_callable
                        .get(id)
                        .into_iter()
                        .flatten()
                        .map(|index| Arc::clone(&self.collection_flows[*index]))
                })
                .collect()
        };
        Self::classify_contracts(Self::provider_contracts(symbol, &facts))
    }

    #[doc(hidden)]
    pub fn unique_complete_collection_flow(
        &self,
        callable: &SemanticModelSymbol,
    ) -> Option<Arc<CollectionFlowContract>> {
        let flows = self.collection_flows_for(callable);
        if flows.disposition != SemanticModelOverlayDisposition::Unique {
            return None;
        }
        let [flow] = flows.records.as_slice() else {
            return None;
        };
        flow.is_complete().then(|| Arc::clone(flow))
    }

    /// Local declaration IDs are meaningful only within the publishing pack.
    pub fn conditional_type_refinements_for<'a>(
        &'a self,
        callable: &'a SemanticModelSymbol,
    ) -> impl Iterator<Item = Arc<ConditionalTypeRefinementContract>> + 'a {
        let row_records = self.row_source.as_ref().map(|rows| {
            let contributors = std::iter::once(&callable.provenance)
                .chain(&callable.semantic_contributors)
                .collect::<Vec<_>>();
            let mut ids = contributors
                .iter()
                .map(|c| c.record_id.clone())
                .collect::<Vec<_>>();
            ids.sort_unstable();
            ids.dedup();
            let facts = rows.merge_contracts(
                self.conditional_type_refinements
                    .iter()
                    .filter(|f| ids.contains(&f.payload.callable))
                    .cloned()
                    .collect(),
                rows.refinements(&ids),
                |r| &r.provenance,
            );
            contributors
                .into_iter()
                .flat_map(|c| {
                    facts
                        .iter()
                        .filter(move |f| {
                            f.payload.callable == c.record_id
                                && f.provenance.pack_digest == c.pack_digest
                                && f.provenance.pack_id == c.pack_id
                                && f.provenance.activation == c.activation
                        })
                        .cloned()
                })
                .collect::<Vec<_>>()
        });
        crate::analyzer::store::active_models::query_or_posting(
            row_records,
            std::iter::once(&callable.provenance)
                .chain(&callable.semantic_contributors)
                .flat_map(move |contributor| {
                    self.conditional_types_by_callable
                        .get(&contributor.record_id)
                        .into_iter()
                        .flatten()
                        .map(|index| Arc::clone(&self.conditional_type_refinements[*index]))
                        .filter(move |fact| {
                            fact.provenance.pack_digest == contributor.pack_digest
                                && fact.provenance.pack_id == contributor.pack_id
                                && fact.provenance.activation == contributor.activation
                        })
                }),
        )
    }

    pub fn deferred_yield_contracts(&self) -> Vec<Arc<DeferredYieldContract>> {
        match &self.row_source {
            Some(rows) => rows.merge_contracts(self.deferred_yields.clone(),rows.deferred_yields("ALL_DEFERRED_YIELDS",brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements::ALL_DEFERRED_YIELDS,&[]),|r|&r.provenance),
            None => self.deferred_yields.clone(),
        }
    }

    pub fn deferred_yields_for(
        &self,
        symbol: &SemanticModelSymbol,
        resume: &str,
        handle_type: &str,
    ) -> SemanticModelOverlayMatch<DeferredYieldContract> {
        let ids = Self::contract_ids(symbol);
        let facts = if let Some(rows) = &self.row_source {
            if let SemanticModelOverlayDisposition::Open(open) =
                self.symbols_with_id(&symbol.id).disposition
            {
                return SemanticModelOverlayMatch {
                    records: Vec::new(),
                    disposition: SemanticModelOverlayDisposition::Open(open),
                };
            }
            rows.merge_contracts(self.deferred_yields.iter().filter(|f| ids.contains(&f.factory) && f.resume == resume && f.handle_type == handle_type).cloned().collect(), rows.deferred_yields("DEFERRED_YIELDS", brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements::DEFERRED_YIELDS, brokk_bifrost_store_api::catalog_params! { ":factory_ids":serde_json::to_string(&ids).expect("IDs serialize"), ":resume":resume, ":handle_type":handle_type }), |r| &r.provenance)
        } else {
            ids.iter()
                .flat_map(|id| {
                    self.deferred_yields_by_scope
                        .get(&(id.clone(), resume.to_owned(), handle_type.to_owned()))
                        .into_iter()
                        .flatten()
                        .map(|index| Arc::clone(&self.deferred_yields[*index]))
                })
                .collect()
        };
        Self::classify_contracts(Self::provider_contracts(symbol, &facts))
    }

    pub fn deferred_yields_for_factory(
        &self,
        symbol: &SemanticModelSymbol,
    ) -> SemanticModelOverlayMatch<DeferredYieldContract> {
        let ids = Self::contract_ids(symbol);
        let facts = if let Some(rows) = &self.row_source {
            if let SemanticModelOverlayDisposition::Open(open) =
                self.symbols_with_id(&symbol.id).disposition
            {
                return SemanticModelOverlayMatch {
                    records: Vec::new(),
                    disposition: SemanticModelOverlayDisposition::Open(open),
                };
            }
            rows.merge_contracts(self.deferred_yields.iter().filter(|f| ids.contains(&f.factory)).cloned().collect(), rows.deferred_yields("DEFERRED_YIELDS_BY_FACTORY", brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements::DEFERRED_YIELDS_BY_FACTORY, brokk_bifrost_store_api::catalog_params! { ":factory_ids":serde_json::to_string(&ids).expect("IDs serialize") }), |r| &r.provenance)
        } else {
            self.deferred_yields.clone()
        };
        let mut selected = Self::provider_contracts(symbol, &facts);
        selected.sort_by(|a, b| (&a.resume, &a.handle_type).cmp(&(&b.resume, &b.handle_type)));
        let mut records = Vec::new();
        let mut groups = 0;
        let mut unique = true;
        for group in
            selected.chunk_by(|a, b| a.resume == b.resume && a.handle_type == b.handle_type)
        {
            groups += 1;
            let matched = Self::classify_contracts(group.to_vec());
            unique &= matched.disposition == SemanticModelOverlayDisposition::Unique;
            records.extend(matched.records);
        }
        let disposition = if groups == 0 {
            SemanticModelOverlayDisposition::Empty
        } else if groups == 1 && unique {
            SemanticModelOverlayDisposition::Unique
        } else {
            SemanticModelOverlayDisposition::Conflict
        };
        SemanticModelOverlayMatch {
            records,
            disposition,
        }
    }

    pub fn runtime_exposures(
        &self,
        binding_name: &str,
        language: &str,
    ) -> Vec<(Arc<RuntimeGlobalExposure>, Arc<SemanticModelProvenance>)> {
        let decoded = self
            .runtime_values
            .iter()
            .flat_map(|contracts| {
                contracts
                    .exposures()
                    .iter()
                    .filter(move |exposure| {
                        exposure.binding_name == binding_name
                            && exposure
                                .languages
                                .iter()
                                .any(|candidate| candidate == language)
                    })
                    .map(move |exposure| (Arc::clone(exposure), Arc::clone(&contracts.provenance)))
            })
            .collect::<Vec<_>>();
        match &self.row_source {
            None => decoded,
            Some(rows) => rows
                .merge_contracts(
                    decoded.into_iter().map(Arc::new).collect(),
                    rows.runtime_exposures(binding_name, language)
                        .into_iter()
                        .map(Arc::new)
                        .collect(),
                    |r| &r.1,
                )
                .into_iter()
                .map(Arc::unwrap_or_clone)
                .collect(),
        }
    }

    /// The shared incompleteness cause for an Open semantic-model read.
    pub fn open_read_incompleteness(
        open: crate::analyzer::semantic_model::FamilyOpen,
    ) -> crate::analyzer::QueryReadIncomplete {
        if open.is_cancellation() {
            crate::analyzer::QueryReadIncomplete::Cancelled
        } else if open.is_execution_dependent() {
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                format!("semantic-model lookup is open: {}", open.reason).into(),
            )
        } else {
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                format!("semantic-model lookup is open: {}", open.reason).into(),
            )
        }
    }

    /// Consume incomplete model evidence without completing an enclosing proof.
    /// Content fences retain stable evidence; operational failures remain local
    /// to this attempt even when a caller consumes the value as None or false.
    pub fn record_open_proof(
        open: crate::analyzer::semantic_model::FamilyOpen,
        context: brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop,
    ) -> Option<crate::analyzer::read_ledger::DerivationExecutionCause> {
        let original = Self::open_read_incompleteness(open);
        let cause = original.execution_cause();
        crate::analyzer::i_analyzer::record_current_query_incomplete(original);
        crate::analyzer::i_analyzer::record_proof_incomplete_on_current_contexts(
            crate::analyzer::QueryReadIncomplete::ProofStopped {
                stop: match cause {
                    Some(cause) => {
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(
                            context, cause,
                        )
                    }
                    None => {
                        brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                            "semantic_model_content_open",
                        )
                    }
                },
                scope: crate::analyzer::QueryReadIncomplete::GLOBAL_STOP,
            },
        );
        cause
    }

    fn reported<T>(matched: SemanticModelOverlayMatch<T>) -> SemanticModelOverlayMatch<T> {
        if let SemanticModelOverlayDisposition::Open(open) = matched.disposition {
            let _cause = Self::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::SemanticModelLookupOpen);
        }
        matched
    }

    /// Resolve a symbol reference before attributing an inventory miss.
    pub fn symbols_for_reference(
        &self,
        reference: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        self.reported_symbol_lookup(self.symbol_reference_match(reference))
    }

    /// A workspace-file probe does not establish absence in dependency inventories.
    pub fn symbols_for_reference_in_file(
        &self,
        reference: &str,
        path: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let mut matched = self.symbol_reference_match(reference);
        matched.records.retain(|model| {
            matches!(&model.location, SemanticModelLocation::Authored(anchor) if anchor.path == path)
        });
        Self::reported(matched)
    }

    fn symbol_reference_match(
        &self,
        reference: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let mut matched = if reference.starts_with("bifrost-model://") {
            self.symbols_at_uri(reference)
        } else {
            self.row_symbols_with_id(reference)
        };
        if matched.records.is_empty()
            && !matches!(
                matched.disposition,
                SemanticModelOverlayDisposition::Open(_)
            )
        {
            matched = self.row_symbols_named(reference);
        }
        matched
    }

    /// A symbol miss cannot prove absence across incomplete JVM inventories.
    /// Keep positive and extraction-gap answers on their existing paths.
    fn reported_symbol_lookup(
        &self,
        matched: SemanticModelOverlayMatch<SemanticModelSymbol>,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        if matches!(matched.disposition, SemanticModelOverlayDisposition::Empty) {
            match self.jvm_dependency_gaps() {
                Ok(gaps) => {
                    for gap in gaps {
                        crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(
                            crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                                gap.message().into(),
                            ),
                        );
                    }
                }
                Err(open) => {
                    let _cause = Self::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::SemanticModelLookupOpen);
                }
            }
        }
        Self::reported(matched)
    }

    fn row_symbols_with_id(&self, id: &str) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let decoded = self.symbol_match(self.symbols_by_id.get(id));
        match &self.row_source {
            Some(rows) => Self::merge_symbol_answers(decoded, rows.symbols_with_id(id)),
            None => decoded,
        }
    }

    pub fn symbols_with_id(&self, id: &str) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        Self::reported(self.row_symbols_with_id(id))
    }

    /// [`Self::symbols_with_id`] reading only the owners of `language`'s
    /// family: Java, Kotlin and Scala records stay together.
    pub fn symbols_with_id_in_family(
        &self,
        id: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        Self::reported(self.row_owners_in_family(id, language))
    }

    /// [`Self::symbols_with_id`] keeping only `language`'s records.
    pub fn symbols_with_id_for(
        &self,
        id: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        Self::reported(
            self.symbols_with_id_in_family(id, language)
                .for_language(language),
        )
    }

    fn row_symbols_named(&self, name: &str) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let decoded = self.symbol_match(self.symbols_by_name.get(name));
        let matched = match &self.row_source {
            Some(rows) => Self::merge_symbol_answers(decoded, rows.symbols_named(name)),
            None => decoded,
        };
        Self::filter_ruby_named_member_domain(name, matched)
    }

    fn filter_ruby_named_member_domain(
        name: &str,
        mut matched: SemanticModelOverlayMatch<SemanticModelSymbol>,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let Some((_, _, is_static)) = crate::analyzer::semantic::split_ruby_member_domain(name)
        else {
            return matched;
        };
        // Only callable members have Ruby's #/:: domain grammar. Keep types
        // and other languages, where :: may be an ordinary namespace spelling.
        matched.records.retain(|symbol| {
            symbol.language != "ruby"
                || !matches!(
                    symbol.kind,
                    SemanticModelSymbolKind::Method | SemanticModelSymbolKind::Constructor
                )
                || symbol.is_static == is_static
        });
        if !matches!(
            matched.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            matched.disposition =
                disposition(&matched.records, |symbol| symbol.provenance.ambiguous);
        }
        matched
    }

    pub fn symbols_named(&self, name: &str) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        Self::reported(self.row_symbols_named(name))
    }

    /// [`Self::symbols_named`] keeping only the selected language family and namespace.
    /// Unknown includes every namespace; uniqueness is computed after selection.
    pub fn symbols_named_in_family(
        &self,
        name: &str,
        language: &str,
        namespace: SemanticModelNamespace,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let decoded = self.symbol_match(self.symbols_by_name.get(name));
        let matched = match &self.row_source {
            Some(rows) => Self::merge_symbol_answers(
                decoded,
                rows.symbols_named_scoped(
                    name,
                    Some(brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                        language,
                    )),
                ),
            ),
            None => decoded,
        };
        Self::reported(
            Self::filter_ruby_named_member_domain(name, matched)
                .for_family(language)
                .in_namespace(namespace),
        )
    }

    /// Keeps only the exact language's records after reading its family.
    pub fn symbols_named_for(
        &self,
        name: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        self.symbols_named_in_family(name, language, SemanticModelNamespace::Unknown)
            .for_language(language)
    }

    /// Type and namespace declarations named by the language's binding rule.
    pub fn type_symbols_named_for(
        &self,
        name: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        use brokk_bifrost_core::analyzer::model::{
            DeclarationNameKind, declaration_name_folds_ascii_case,
        };
        if !declaration_name_folds_ascii_case(language, DeclarationNameKind::Type) {
            return self
                .symbols_named_in_family(name, language, SemanticModelNamespace::TypeOrModule)
                .for_language(language);
        }
        let decoded = self.symbol_match(
            self.symbols_by_folded_type_name
                .get(&name.to_ascii_lowercase()),
        );
        let matched = match &self.row_source {
            Some(rows) => {
                Self::merge_symbol_answers(decoded, rows.folded_type_symbols_named(name, language))
            }
            None => decoded,
        };
        Self::reported(
            matched
                .for_family(language)
                .in_namespace(SemanticModelNamespace::TypeOrModule)
                .for_language(language),
        )
    }

    /// The Python records named `name`, read as Python binds the name. A model
    /// may declare a top-level class together with a module-level function of
    /// the same qualified name that returns exactly that class (#12071). A
    /// module attribute has one runtime binding, so the two records cannot
    /// describe two objects: the class declaration says the name is bound to
    /// the class, and the function can only describe calling it. That pair
    /// answers as the class alone, whose construction applies `__new__`. A
    /// factory that is a distinct object binds a different qualified name and
    /// is unaffected. Every other conflict is returned unchanged.
    pub fn python_symbols_named(
        &self,
        name: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let matched = self.symbols_named_for(name, "python");
        if matched.disposition != SemanticModelOverlayDisposition::Conflict {
            return matched;
        }
        let [first, second] = matched.records.as_slice() else {
            return matched;
        };
        let (class, function) = match (first.kind, second.kind) {
            (SemanticModelSymbolKind::Class, SemanticModelSymbolKind::Function) => (first, second),
            (SemanticModelSymbolKind::Function, SemanticModelSymbolKind::Class) => (second, first),
            _ => return matched,
        };
        let returns_class = match function.exact_return_classes.as_slice() {
            [
                TypeRef::Named {
                    name,
                    arguments,
                    nullable: false,
                },
            ] => name == &class.qualified_name && arguments.is_empty(),
            [
                TypeRef::Declared {
                    id,
                    arguments,
                    nullable: false,
                },
            ] => id == &class.id && arguments.is_empty(),
            _ => false,
        };
        let one_binding = returns_class
            && class.owner_id.is_none()
            && function.owner_id.is_some()
            && !function.has_receiver()
            && function.qualified_name == class.qualified_name
            && !class.provenance.ambiguous
            && !function.provenance.ambiguous
            && function.provenance.pack_id == class.provenance.pack_id
            && function.provenance.pack_digest == class.provenance.pack_digest
            && function.provenance.activation == class.provenance.activation;
        if !one_binding {
            return matched;
        }
        SemanticModelOverlayMatch {
            records: vec![class.clone()],
            disposition: SemanticModelOverlayDisposition::Unique,
        }
    }

    /// Resolve one public Rustdoc cross-package route against the selected
    /// Cargo graph. The returned symbol is the defining pack's own symbol;
    /// no facade declaration copy or spelling alias is installed in indexes.
    pub fn rust_reexport_lookup_recording(
        &self,
        path: &str,
        namespace: RustReexportNamespace,
    ) -> RustReexportLookup {
        self.rust_reexport_lookup_recording_with_cancellation(path, namespace, None)
    }

    pub fn rust_reexport_lookup_recording_with_cancellation(
        &self,
        path: &str,
        namespace: RustReexportNamespace,
        cancellation: Option<&crate::CancellationToken>,
    ) -> RustReexportLookup {
        let lookup = self.rust_reexport_lookup_with_cancellation(path, namespace, cancellation);
        if let RustReexportLookup::MissingEvidence(reason) = &lookup {
            let incomplete = if matches!(reason, RustReexportMissingEvidence::Cancelled) {
                crate::analyzer::QueryReadIncomplete::Cancelled
            } else {
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                    format!("Rust facade route {path}: {reason:?}")
                        .into_boxed_str()
                        .into(),
                )
            };
            crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(incomplete);
        }
        lookup
    }

    fn rust_reexport_facade_path(
        &self,
        shard: &ActiveSemanticModelShard,
        source_path: &str,
        namespace: RustReexportNamespace,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Result<Option<String>, RustReexportMissingEvidence> {
        let Some(source) = RustQualifiedPath::parse(source_path) else {
            return Ok(None);
        };
        let source_root = source.root();
        if source.tail().is_empty() {
            return Ok(None);
        }
        let suffix = format!(".{}", source.tail().join("."));
        let root = self
            .rust_reexport_roots
            .get(&shard.manifest.semantic_sha256)
            .and_then(|root| root.as_deref());
        let published_roots = self
            .rust_reexport_published_roots
            .get(&shard.manifest.semantic_sha256)
            .and_then(Option::as_ref);
        let Some(rustdoc_root) = root else {
            return Ok(None);
        };
        if source_root != rustdoc_root
            && published_roots.is_some_and(|names| !names.contains(source_root))
        {
            return Ok(None);
        }
        let canonical = format!("{rustdoc_root}{suffix}");
        if !shard.manifest.rust_external_reexports_truncated
            && !shard.manifest.rust_external_reexports_glob_incomplete
            && !shard
                .manifest
                .rust_external_reexports
                .iter()
                .any(|edge| rust_reexport_target_path(edge, &canonical).is_some())
        {
            return Ok(None);
        }
        // Local declarations are exact even when routes from this same pack
        // are incomplete.
        let direct = self.rust_reexport_selected_symbols_with_cancellation(
            &canonical,
            &shard.manifest.semantic_sha256,
            cancellation,
        )?;
        if direct.iter().any(|symbol| {
            Self::symbol_is_visible_public(symbol, "rust") && namespace.accepts(symbol.kind)
        }) && self.rust_reexport_defining_path_is_public(
            &canonical,
            rustdoc_root,
            &shard.manifest.semantic_sha256,
            cancellation,
        )? {
            return Ok(None);
        }
        // Do not open the row catalog for a spelling with no carrier route.
        let route = rust_route_before_root_lookup(
            &shard.manifest.rust_external_reexports,
            canonical.clone(),
            || {
                self.rust_reexport_selected_symbols_with_cancellation(
                    source_root,
                    &shard.manifest.semantic_sha256,
                    cancellation,
                )
                .map(|roots| {
                    matches!(roots.as_slice(), [root] if root.owner_id.is_none()
                        && Self::symbol_is_visible_public(root, "rust"))
                })
            },
        )?;
        if route.is_none()
            && (shard.manifest.rust_external_reexports_truncated
                || shard.manifest.rust_external_reexports_glob_incomplete)
            && truncated_facade_root_matches(source_root, rustdoc_root, published_roots, || {
                self.rust_reexport_selected_symbols_with_cancellation(
                    source_root,
                    &shard.manifest.semantic_sha256,
                    cancellation,
                )
                .map(|roots| {
                    matches!(roots.as_slice(), [root] if root.owner_id.is_none()
                        && Self::symbol_is_visible_public(root, "rust"))
                })
            })?
        {
            return Err(RustReexportMissingEvidence::DefiningDeclaration);
        }
        Ok(route)
    }

    pub fn rust_reexport_lookup(
        &self,
        alias_path: &str,
        namespace: RustReexportNamespace,
    ) -> RustReexportLookup {
        self.rust_reexport_lookup_with_cancellation(alias_path, namespace, None)
    }

    fn rust_reexport_lookup_with_cancellation(
        &self,
        alias_path: &str,
        namespace: RustReexportNamespace,
        cancellation: Option<&crate::CancellationToken>,
    ) -> RustReexportLookup {
        if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
            return RustReexportLookup::MissingEvidence(RustReexportMissingEvidence::Cancelled);
        }
        if self.rust_reexport_shards.is_empty() {
            return RustReexportLookup::Absent;
        }
        let Some(active) = &self.active_models else {
            return RustReexportLookup::Absent;
        };
        let mut starts = Vec::new();
        for shard in unique_rust_reexport_packs(&self.rust_reexport_shards) {
            match self.rust_reexport_facade_path(shard, alias_path, namespace, cancellation) {
                Ok(Some(path)) => starts.push((shard, path)),
                Ok(None) => {}
                Err(reason) => return RustReexportLookup::MissingEvidence(reason),
            }
        }
        if starts.is_empty() {
            return RustReexportLookup::Absent;
        }
        let shards = active.shards();
        let Some(graph) = &self.rust_cargo_graph else {
            return RustReexportLookup::MissingEvidence(
                RustReexportMissingEvidence::SelectedCargoGraph,
            );
        };
        let mut possible_starts = Vec::new();
        for (shard, facade_path) in starts {
            for evidence in std::iter::once(&shard.matched_evidence).chain(&shard.matching_evidence)
            {
                if let Some(package) = graph.package_for_evidence(evidence) {
                    possible_starts.push((package.clone(), facade_path.clone()));
                }
            }
        }
        possible_starts.sort();
        possible_starts.dedup();
        let [(package, current_path)] = possible_starts.as_slice() else {
            return RustReexportLookup::MissingEvidence(if possible_starts.is_empty() {
                RustReexportMissingEvidence::SelectedPackage
            } else {
                RustReexportMissingEvidence::AmbiguousEdge
            });
        };
        let mut package = package.clone();
        let mut current_path = current_path.clone();
        let mut visited = HashSet::default();
        for depth in 0..16 {
            if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
                return RustReexportLookup::MissingEvidence(RustReexportMissingEvidence::Cancelled);
            }
            if !visited.insert((package.as_str().to_owned(), current_path.clone())) {
                return RustReexportLookup::MissingEvidence(RustReexportMissingEvidence::Cycle);
            }
            let Some(tuple) = graph.artifact_tuple(&package) else {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::ExactArtifactTuple,
                );
            };
            let selected = shards
                .iter()
                .filter(|shard| {
                    shard.manifest.language == "rust"
                        && std::iter::once(&shard.matched_evidence)
                            .chain(&shard.matching_evidence)
                            .any(|evidence| {
                                graph.package_for_evidence(evidence) == Some(&package)
                                    && evidence.target.as_deref() == Some(tuple.target.as_str())
                                    && evidence
                                        .package
                                        .as_ref()
                                        .and_then(|p| p.version.as_ref())
                                        .is_some_and(|version| version.to_string() == tuple.version)
                            })
                        && !shard.approximate()
                        && tuple.exact
                        && tuple.format_version == 61
                        && tuple.resolved_features == tuple.artifact_features
                        && shard
                            .manifest
                            .extraction
                            .as_ref()
                            .is_some_and(|extraction| {
                                extraction.kind == ArtifactExtractionKind::RustdocJson
                                    && extraction.digest() == tuple.sha256
                            })
                })
                .collect::<Vec<_>>();
            if selected.is_empty() {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::ExactArtifactTuple,
                );
            }
            let selected_packs = unique_rust_reexport_packs(selected.iter().copied());
            if selected_packs.len() != 1 {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::AmbiguousEdge,
                );
            }
            let selected_digest = selected_packs[0].manifest.semantic_sha256.as_str();
            let Some(parsed_path) = RustQualifiedPath::parse(&current_path) else {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::DefiningDeclaration,
                );
            };
            let rustdoc_root = parsed_path.root();
            if parsed_path.tail().is_empty() {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::DefiningDeclaration,
                );
            }
            let mut candidate_roots = graph
                .incoming_dependency_names(&package)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            candidate_roots.push(rustdoc_root.to_owned());
            candidate_roots.sort();
            candidate_roots.dedup();
            let mut published_roots = Vec::new();
            for root in candidate_roots {
                let symbols = match self.rust_reexport_selected_symbols_with_cancellation(
                    &root,
                    selected_digest,
                    cancellation,
                ) {
                    Ok(symbols) => symbols,
                    Err(reason) => return RustReexportLookup::MissingEvidence(reason),
                };
                if let [symbol] = symbols.as_slice()
                    && symbol.owner_id.is_none()
                    && Self::symbol_is_visible_public(symbol, "rust")
                {
                    published_roots.push((root, symbol.id.clone()));
                }
            }
            let Some((_, first_id)) = published_roots.first() else {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::DefiningDeclaration,
                );
            };
            if published_roots.iter().any(|(_, id)| id != first_id) {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::AmbiguousEdge,
                );
            }
            let requested_root =
                RustQualifiedPath::parse(alias_path).map_or("", |path| path.root());
            let published_root = published_roots
                .iter()
                .find(|(root, _)| depth == 0 && root == requested_root)
                .or_else(|| {
                    published_roots
                        .iter()
                        .find(|(root, _)| root == rustdoc_root)
                })
                .unwrap_or(&published_roots[0])
                .0
                .as_str();
            // The selected root uses the consumer's Cargo spelling. The
            // defining pack's descendants retain their rustdoc paths, which
            // are the identities carried by the reexport evidence.
            let direct = match self.rust_reexport_selected_symbols_with_cancellation(
                &current_path,
                selected_digest,
                cancellation,
            ) {
                Ok(direct) => direct,
                Err(reason) => return RustReexportLookup::MissingEvidence(reason),
            };
            let direct = direct
                .into_iter()
                .filter(|symbol| Self::symbol_is_visible_public(symbol, "rust"))
                .collect::<Vec<_>>();
            let matching = direct
                .iter()
                .filter(|symbol| namespace.accepts(symbol.kind))
                .collect::<Vec<_>>();
            if matching.len() > 1 {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::AmbiguousEdge,
                );
            }
            if let [symbol] = matching.as_slice() {
                return if depth == 0 {
                    RustReexportLookup::Absent
                } else {
                    match self.rust_reexport_defining_path_is_public(
                        &current_path,
                        published_root,
                        selected_digest,
                        cancellation,
                    ) {
                        Ok(true) => RustReexportLookup::Bound {
                            symbol: Arc::clone(symbol),
                        },
                        Ok(false) => RustReexportLookup::MissingEvidence(
                            RustReexportMissingEvidence::DefiningDeclaration,
                        ),
                        Err(reason) => RustReexportLookup::MissingEvidence(reason),
                    }
                };
            }
            if selected
                .iter()
                .any(|shard| shard.manifest.rust_external_reexports_truncated)
            {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::DefiningDeclaration,
                );
            }
            let mut edges = selected
                .iter()
                .flat_map(|shard| &shard.manifest.rust_external_reexports)
                .filter_map(|edge| {
                    rust_reexport_target_path(edge, &current_path)
                        .map(|target_path| (edge, target_path))
                })
                .collect::<Vec<_>>();
            // A Rust named import can carry several namespaces although
            // rustdoc links one target ID. Ask the exact selected defining
            // package about the requested namespace before pruning globs.
            let has_glob = edges
                .iter()
                .any(|(edge, _)| matches!(edge, RustExternalReexport::GlobUse { .. }))
                || selected
                    .iter()
                    .any(|shard| shard.manifest.rust_external_reexports_glob_incomplete);
            let had_named = edges
                .iter()
                .any(|(edge, _)| !matches!(edge, RustExternalReexport::GlobUse { .. }));
            if has_glob {
                if namespace == RustReexportNamespace::Unknown
                    && edges
                        .iter()
                        .any(|(edge, _)| !matches!(edge, RustExternalReexport::GlobUse { .. }))
                {
                    return RustReexportLookup::MissingEvidence(
                        RustReexportMissingEvidence::AmbiguousEdge,
                    );
                }
                let mut named_covers = HashSet::default();
                for (index, (edge, target_path)) in edges.iter().enumerate() {
                    if matches!(edge, RustExternalReexport::GlobUse { .. }) {
                        continue;
                    }
                    let covers = match self.rust_named_edge_covers_namespace(
                        graph,
                        &shards,
                        &package,
                        (edge, target_path),
                        namespace,
                        cancellation,
                    ) {
                        Ok(covers) => covers,
                        Err(reason) => return RustReexportLookup::MissingEvidence(reason),
                    };
                    if covers {
                        named_covers.insert(index);
                    }
                }
                let has_named = !named_covers.is_empty();
                edges = edges
                    .into_iter()
                    .enumerate()
                    .filter_map(|(index, edge)| {
                        if if has_named {
                            named_covers.contains(&index)
                        } else {
                            matches!(edge.0, RustExternalReexport::GlobUse { .. })
                        } {
                            Some(edge)
                        } else {
                            None
                        }
                    })
                    .collect();
            }
            if selected
                .iter()
                .any(|shard| shard.manifest.rust_external_reexports_glob_incomplete)
                && (edges.is_empty()
                    || edges
                        .iter()
                        .any(|(edge, _)| matches!(edge, RustExternalReexport::GlobUse { .. })))
            {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::UnresolvedGlob,
                );
            }
            edges.sort_by(|(a, ap), (b, bp)| {
                ap.cmp(bp).then(a.target().item_id.cmp(&b.target().item_id))
            });
            edges.dedup_by(|(a, ap), (b, bp)| ap == bp && a == b);
            let [(edge, target_path)] = edges.as_slice() else {
                return if edges.is_empty()
                    && !direct.is_empty()
                    && selected
                        .iter()
                        .all(|shard| shard.completeness() == Completeness::Complete)
                {
                    RustReexportLookup::Absent
                } else {
                    RustReexportLookup::MissingEvidence(if edges.is_empty() {
                        RustReexportMissingEvidence::DefiningDeclaration
                    } else {
                        RustReexportMissingEvidence::AmbiguousEdge
                    })
                };
            };
            if let RustExternalReexport::GlobUse {
                facade_module_path,
                explicit_competitors,
                glob_competitors,
                unresolved_glob_competitor,
                ..
            } = edge
            {
                // Direct declarations and named routes were checked above in
                // the requested namespace; text-only competitors cannot
                // prove cross-namespace shadowing.
                let member = first_glob_imported_name(facade_module_path, &current_path);
                if had_named
                    || !direct.is_empty()
                    || member
                        .is_none_or(|name| explicit_competitors.iter().any(|item| item == name))
                    || *unresolved_glob_competitor
                {
                    return RustReexportLookup::MissingEvidence(
                        RustReexportMissingEvidence::UnresolvedGlob,
                    );
                }
                // A second glob can supply the same name. Until both target
                // modules prove disjoint exports, no exact alias is selected.
                if !glob_competitors.is_empty() {
                    return RustReexportLookup::MissingEvidence(
                        RustReexportMissingEvidence::AmbiguousEdge,
                    );
                }
            }
            let target = edge.target();
            if target.path.first() != Some(&target.external_crate_name) {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::ResolveEdge,
                );
            }
            let Ok(next_package) =
                graph.defining_package_for_crate(&package, &target.external_crate_name)
            else {
                return RustReexportLookup::MissingEvidence(
                    RustReexportMissingEvidence::ResolveEdge,
                );
            };
            package = next_package.clone();
            current_path = target_path.clone();
        }
        RustReexportLookup::MissingEvidence(RustReexportMissingEvidence::DepthLimit)
    }

    fn rust_named_edge_covers_namespace(
        &self,
        graph: &RustSelectedCargoGraph,
        shards: &[Arc<ActiveSemanticModelShard>],
        package: &crate::analyzer::semantic_model::rust_cargo_graph::CargoSelectedPackageIdentity,
        route: (&RustExternalReexport, &str),
        namespace: RustReexportNamespace,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Result<bool, RustReexportMissingEvidence> {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::model::RustReexportTargetNamespace as TargetNamespace;
        let (edge, target_path) = route;
        let target = edge.target();
        let Some(proven) = target.namespace else {
            return Err(RustReexportMissingEvidence::AmbiguousEdge);
        };
        let next_package = graph
            .defining_package_for_crate(package, &target.external_crate_name)
            .map_err(|_| RustReexportMissingEvidence::ResolveEdge)?;
        let tuple = graph
            .artifact_tuple(next_package)
            .ok_or(RustReexportMissingEvidence::ExactArtifactTuple)?;
        let selected = shards
            .iter()
            .filter(|shard| {
                shard.manifest.language == "rust"
                    && !shard.approximate()
                    && tuple.exact
                    && tuple.format_version == 61
                    && tuple.resolved_features == tuple.artifact_features
                    && shard
                        .manifest
                        .extraction
                        .as_ref()
                        .is_some_and(|extraction| {
                            extraction.kind == ArtifactExtractionKind::RustdocJson
                                && extraction.digest() == tuple.sha256
                        })
                    && std::iter::once(&shard.matched_evidence)
                        .chain(&shard.matching_evidence)
                        .any(|evidence| {
                            graph.package_for_evidence(evidence) == Some(next_package)
                                && evidence.target.as_deref() == Some(tuple.target.as_str())
                                && evidence
                                    .package
                                    .as_ref()
                                    .and_then(|p| p.version.as_ref())
                                    .is_some_and(|version| version.to_string() == tuple.version)
                        })
            })
            .collect::<Vec<_>>();
        let packs = unique_rust_reexport_packs(selected.iter().copied());
        let [shard] = packs.as_slice() else {
            return Err(if selected.is_empty() {
                RustReexportMissingEvidence::ExactArtifactTuple
            } else {
                RustReexportMissingEvidence::AmbiguousEdge
            });
        };
        if shard.manifest.rust_external_reexports_truncated {
            return Err(RustReexportMissingEvidence::DefiningDeclaration);
        }
        if matches!(
            (namespace, proven),
            (
                RustReexportNamespace::Value,
                TargetNamespace::Value | TargetNamespace::Both
            ) | (
                RustReexportNamespace::TypeOrModule,
                TargetNamespace::TypeOrModule | TargetNamespace::Both
            )
        ) {
            return Ok(true);
        }
        let direct = self.rust_reexport_selected_symbols_with_cancellation(
            target_path,
            &shard.manifest.semantic_sha256,
            cancellation,
        )?;
        let matching = direct
            .iter()
            .filter(|symbol| {
                Self::symbol_is_visible_public(symbol, "rust") && namespace.accepts(symbol.kind)
            })
            .count();
        if matching > 1 {
            return Err(RustReexportMissingEvidence::AmbiguousEdge);
        }
        if matching == 1 {
            return Ok(true);
        }
        if shard.manifest.rust_external_reexports_glob_incomplete {
            return Err(RustReexportMissingEvidence::UnresolvedGlob);
        }
        if shard
            .manifest
            .rust_external_reexports
            .iter()
            .any(|route| rust_reexport_target_path(route, target_path).is_some())
        {
            return Err(RustReexportMissingEvidence::DefiningDeclaration);
        }
        Ok(false)
    }

    /// Selection precedes composition: two versions of one crate can have the
    /// same Rust path, while only the Cargo-selected pack proves this alias.
    fn rust_reexport_selected_symbols(
        &self,
        path: &str,
        pack_digest: &str,
    ) -> Result<Vec<Arc<SemanticModelSymbol>>, RustReexportMissingEvidence> {
        self.rust_reexport_selected_symbols_with_cancellation(path, pack_digest, None)
    }

    fn rust_reexport_selected_symbols_with_cancellation(
        &self,
        path: &str,
        pack_digest: &str,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Result<Vec<Arc<SemanticModelSymbol>>, RustReexportMissingEvidence> {
        if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
            return Err(RustReexportMissingEvidence::Cancelled);
        }
        if let Some(rows) = &self.row_source {
            let active = self
                .active_models
                .as_ref()
                .ok_or(RustReexportMissingEvidence::DefiningDeclaration)?;
            let shards = active.shards();
            let shard = shards
                .iter()
                .find(|shard| shard.manifest.semantic_sha256 == pack_digest)
                .ok_or(RustReexportMissingEvidence::DefiningDeclaration)?;
            let provider = ModelProvider {
                pack_id: shard.manifest.pack_id.clone(),
                pack_version: shard.manifest.version.clone(),
                pack_digest: pack_digest.to_owned(),
            };
            return Ok(rows
                .selected_rust_symbols_named(path, &provider, cancellation)
                .map_err(|error| match error {
                    SemanticModelOverlayBuildError::Cancelled => {
                        RustReexportMissingEvidence::Cancelled
                    }
                    other => RustReexportMissingEvidence::RowRead(format!("{other:?}").into()),
                })?
                .into_iter()
                .map(Arc::new)
                .collect());
        }
        Ok(self
            .symbols_named(path)
            .records
            .into_iter()
            .filter(|symbol| {
                (symbol.qualified_name == path || symbol.aliases.iter().any(|alias| alias == path))
                    && symbol.provenance.pack_digest == pack_digest
            })
            .collect())
    }

    /// Every prefix on a defining path must be a public declaration in the
    /// same selected pack. A public function inside a private module is not a
    /// public reexport target even when its own visibility says `public`.
    fn rust_reexport_defining_path_is_public(
        &self,
        path: &str,
        published_root: &str,
        pack_digest: &str,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Result<bool, RustReexportMissingEvidence> {
        let mut prefix = String::new();
        let Some(parsed) = RustQualifiedPath::parse(path) else {
            return Ok(false);
        };
        let mut segments = parsed.segments().iter().copied().peekable();
        while let Some(segment) = segments.next() {
            if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
                return Err(RustReexportMissingEvidence::Cancelled);
            }
            if segments.peek().is_none() {
                break;
            }
            if !prefix.is_empty() {
                prefix.push('.');
            }
            prefix.push_str(segment);
            let lookup = if prefix.contains('.') {
                prefix.as_str()
            } else {
                published_root
            };
            let symbols = self.rust_reexport_selected_symbols_with_cancellation(
                lookup,
                pack_digest,
                cancellation,
            )?;
            let mut declarations = symbols.into_iter().filter(|s| {
                Self::symbol_is_visible_public(s, "rust") && s.kind.is_type_declaration()
            });
            if declarations.next().is_none() || declarations.next().is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Decoded answers are always complete; an open part of the row lookup
    /// makes the merged answer Open, with every record a possible candidate.
    fn merge_symbol_answers(
        decoded: SemanticModelOverlayMatch<SemanticModelSymbol>,
        (rows, open): row_entry_points::LookupRows,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let records = crate::analyzer::store::active_models::merge_ordered_semantic_results(
            decoded.records,
            rows,
            |a, b| composition::symbol_source_order(a, b),
        );
        SemanticModelOverlayMatch {
            disposition: match open {
                Some(open) => SemanticModelOverlayDisposition::Open(open),
                None => disposition(&records, |record| record.provenance.ambiguous),
            },
            records,
        }
    }

    /// Trait owners with a direct callable member of this exact name, in
    /// overlay symbol order. Aliases and inherited members do not qualify.
    pub fn trait_owners_with_callable_member(
        &self,
        name: &str,
    ) -> Result<
        Vec<Arc<SemanticModelSymbol>>,
        brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen,
    > {
        if let Some(rows) = &self.row_source {
            let decoded = self.symbol_match(self.symbols_by_name.get(name));
            let candidates = rows.rust_trait_candidates(name, |id| {
                self.symbols_by_id.get(id).is_some_and(|indices| {
                    indices.iter().any(|&index| {
                        let owner = &self.symbols[index];
                        owner.id == id
                            && owner.language == "rust"
                            && owner.kind == SemanticModelSymbolKind::Trait
                    })
                })
            });
            let members = Self::reported(
                Self::merge_symbol_answers(decoded, candidates)
                    .for_family("rust")
                    .in_namespace(SemanticModelNamespace::Unknown),
            );
            return Self::trait_owners_from_rows(name, members, |owner| {
                self.symbols_with_id_in_family(owner, "rust")
            });
        }
        let mut owners = Vec::new();
        for member in self.symbol_candidates_named(name) {
            if member.language != "rust"
                || member.name != name
                || !symbol_kind_is_callable(member.kind)
            {
                continue;
            }
            let Some(owner_id) = member.owner_id.as_deref() else {
                continue;
            };
            if let Some(indices) = self.symbols_by_id.get(owner_id) {
                owners.extend(indices.iter().copied().filter(|index| {
                    let owner = &self.symbols[*index];
                    owner.language == "rust"
                        && owner.id == owner_id
                        && owner.kind == SemanticModelSymbolKind::Trait
                }));
            }
        }
        owners.sort_unstable();
        owners.dedup();
        Ok(owners
            .into_iter()
            .map(|index| Arc::clone(&self.symbols[index]))
            .collect())
    }

    fn trait_owners_from_rows(
        name: &str,
        members: SemanticModelOverlayMatch<SemanticModelSymbol>,
        mut owner_lookup: impl FnMut(&str) -> SemanticModelOverlayMatch<SemanticModelSymbol>,
    ) -> Result<
        Vec<Arc<SemanticModelSymbol>>,
        brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen,
    > {
        let mut owners = Vec::new();
        if let SemanticModelOverlayDisposition::Open(open) = members.disposition {
            return Err(open);
        }
        for member in members.records {
            if member.language != "rust"
                || member.name != name
                || !symbol_kind_is_callable(member.kind)
            {
                continue;
            }
            if let Some(owner) = &member.owner_id {
                let matched = owner_lookup(owner);
                if let SemanticModelOverlayDisposition::Open(open) = matched.disposition {
                    return Err(open);
                }
                owners.extend(matched.records.into_iter().filter(|s| {
                    s.language == "rust"
                        && s.id == *owner
                        && s.kind == SemanticModelSymbolKind::Trait
                }));
            }
        }
        owners.sort_by(|a, b| composition::symbol_source_order(a, b));
        owners.dedup_by(|a, b| a == b);
        Ok(owners)
    }

    /// Streaming access to existing unique postings. Callers with a query
    /// ledger charge each candidate before retaining or selecting it.
    pub(crate) fn symbol_candidates_named(
        &self,
        name: &str,
    ) -> impl Iterator<Item = Arc<SemanticModelSymbol>> {
        let rows = self
            .row_source
            .as_ref()
            .map(|_| self.symbols_named(name).records);
        crate::analyzer::store::active_models::query_or_posting(
            rows,
            self.symbols_by_name
                .get(name)
                .into_iter()
                .flatten()
                .map(move |index| Arc::clone(&self.symbols[*index])),
        )
    }

    #[doc(hidden)]
    pub fn symbol_candidates_with_id(
        &self,
        id: &str,
    ) -> impl Iterator<Item = Arc<SemanticModelSymbol>> {
        let rows = self
            .row_source
            .as_ref()
            .map(|_| self.symbols_with_id(id).records);
        crate::analyzer::store::active_models::query_or_posting(
            rows,
            self.symbols_by_id
                .get(id)
                .into_iter()
                .flatten()
                .map(move |index| Arc::clone(&self.symbols[*index])),
        )
    }

    #[doc(hidden)]
    pub fn visible_public_symbol(
        &self,
        qualified_name: &str,
        language: &str,
    ) -> Option<Arc<SemanticModelSymbol>> {
        let matched = self.symbols_named_for(qualified_name, language);
        let symbol = (matched.disposition == SemanticModelOverlayDisposition::Unique)
            .then(|| matched.records.first().cloned())
            .flatten()?;
        Self::symbol_is_visible_public(&symbol, language).then_some(symbol)
    }

    #[doc(hidden)]
    pub fn symbol_is_visible_public(symbol: &SemanticModelSymbol, language: &str) -> bool {
        symbol.language == language && symbol.visibility == Visibility::Public
    }

    pub fn symbols_at_uri(&self, uri: &str) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let decoded = self.symbol_match(self.symbols_by_uri.get(uri));
        Self::reported(match &self.row_source {
            Some(rows) => Self::merge_symbol_answers(decoded, rows.symbols_at_uri(uri)),
            None => decoded,
        })
    }

    pub fn symbols_at_authored_path(
        &self,
        path: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let decoded = self.symbol_match(self.symbols_by_authored_path.get(path));
        Self::reported(match &self.row_source {
            Some(rows) => Self::merge_symbol_answers(decoded, rows.symbols_at_authored_path(path)),
            None => decoded,
        })
    }

    /// Compare source-locator bindings against the next workspace. Candidate
    /// discovery belongs to the source-input owner, including fallen-back
    /// locators; the final-symbol path index is only a query rendering view.
    pub(crate) fn source_bindings_unchanged(
        &self,
        analyzer: &dyn IAnalyzer,
        changed: &brokk_bifrost_core::analyzer::changed_paths::ChangedPaths,
    ) -> bool {
        let cancellation =
            crate::analyzer::i_analyzer::current_query_cancellation().unwrap_or_default();
        crate::analyzer::i_analyzer::run_with_rust_placement_retry(
            analyzer,
            Some(&cancellation),
            || {
                self.selected_source.as_ref().is_none_or(|source| {
                    source.source_bindings_unchanged(
                        analyzer,
                        changed,
                        &self.generated_carry.cross_file_anchors,
                    )
                })
            },
            || {
                analyzer.ensure_resolution_for_languages_for_tool(
                    &[Language::Rust],
                    &cancellation,
                    &cancellation,
                )
            },
            |_, _| (false, false),
        )
    }

    pub(crate) fn generated_facts_unchanged(
        &self,
        previous_analyzer: &dyn IAnalyzer,
        analyzer: &dyn IAnalyzer,
        changed: &BTreeSet<ProjectFile>,
        uncertain_languages: &BTreeMap<
            Language,
            crate::analyzer::read_verification::UpdateUncertainty,
        >,
        cancellation: &crate::CancellationToken,
    ) -> bool {
        crate::analyzer::i_analyzer::run_with_rust_placement_retry(
            analyzer,
            Some(cancellation),
            || {
                self.generated_facts_unchanged_once(
                    previous_analyzer,
                    analyzer,
                    changed,
                    uncertain_languages,
                    cancellation,
                )
            },
            || {
                analyzer.ensure_resolution_for_languages_for_tool(
                    &[Language::Rust],
                    cancellation,
                    cancellation,
                )
            },
            |_, _| (false, false),
        )
    }

    fn generated_facts_unchanged_once(
        &self,
        previous_analyzer: &dyn IAnalyzer,
        analyzer: &dyn IAnalyzer,
        changed: &BTreeSet<ProjectFile>,
        uncertain_languages: &BTreeMap<
            Language,
            crate::analyzer::read_verification::UpdateUncertainty,
        >,
        cancellation: &crate::CancellationToken,
    ) -> bool {
        if self.generated_carry.rule_languages.is_empty() {
            return true;
        }
        let providers = analyzer.structural_fact_providers();
        let claim_languages = crate::analyzer::languages::claim_inferring_languages();
        let mut affected_languages = BTreeSet::new();
        for &GeneratorLanguageInputs {
            language,
            reads_workspace_declarations,
        } in &self.generated_carry.rule_languages
        {
            let uncertainty = uncertain_languages.get(&language).copied();
            if matches!(
                uncertainty,
                Some(crate::analyzer::read_verification::UpdateUncertainty::SourcePaths)
            ) {
                crate::profiling::note_with(|| {
                    format!(
                        r#"semantic_pack.carry_refused {{reason: "generator_sources_unbounded", language: "{language:?}"}}"#,
                    )
                });
                return false;
            }
            if reads_workspace_declarations
                && (uncertainty.is_some() || changed.iter().any(|file| file.language() == language))
            {
                // Owning-type captures and Rust field captures can read
                // declarations that live outside the trigger file, including
                // an owner or associated constant first added by this edit.
                crate::profiling::note_with(|| {
                    format!(
                        r#"semantic_pack.carry_refused {{reason: "generator_declaration_dependencies_changed", language: "{language:?}"}}"#,
                    )
                });
                return false;
            }
            if claim_languages.contains(&language) && uncertainty.is_some() {
                crate::profiling::note_with(|| {
                    format!(
                        r#"semantic_pack.carry_refused {{reason: "generator_claims_unbounded", language: "{language:?}"}}"#,
                    )
                });
                return false;
            }
            if language.uses_configured_parse_variants() {
                // A different selected configuration can change the syntax of
                // an unchanged generator input, even with the same blob OID.
                let old_provider = previous_analyzer
                    .structural_fact_providers()
                    .into_iter()
                    .find(|provider| provider.structural_language() == language);
                let provider = providers
                    .iter()
                    .copied()
                    .find(|provider| provider.structural_language() == language);
                let unchanged = match (old_provider, provider) {
                    (None, None) => true,
                    (Some(old), Some(new)) => {
                        old.structural_selection_authority()
                            .is_some_and(|authority| {
                                new.structural_selection_authority() == Some(authority)
                            })
                    }
                    _ => false,
                };
                if !unchanged {
                    crate::profiling::note_with(|| {
                        format!(
                            r#"semantic_pack.carry_refused {{reason: "generator_parse_selection_changed", language: "{language:?}"}}"#,
                        )
                    });
                    return false;
                }
            }
            let previous = self.generated_carry.digests.get(&language);
            if changed.iter().any(|file| {
                file.language() == language
                    || (claim_languages.contains(&language)
                        && file.has_unclaimed_extension()
                        && (previous.is_some_and(|digests| digests.contains_key(file.rel_path()))
                            || analyzer.indexed_blob_oid(file).is_some()))
            }) {
                affected_languages.insert(language);
            }
        }
        if affected_languages.is_empty() {
            return true;
        }
        let active = self
            .active_models
            .as_ref()
            .expect("generator rules belong to an active set");
        let active_rules = match read_unique_active_rules(active, |label| {
            affected_languages
                .iter()
                .any(|language| language.config_label() == label)
        }) {
            Ok(rules) => rules,
            Err(error) => {
                crate::profiling::note_with(|| {
                    format!(
                        r#"semantic_pack.carry_refused {{reason: "generator_rules_unavailable", error: {error:?}}}"#,
                    )
                });
                return false;
            }
        };
        let matcher = GeneratedFileMatcher {
            analyzer,
            active,
            cancellation,
        };
        let listing = analyzer.generation_membership().listing();
        for language in affected_languages {
            let rules = generator_rules_for_language(&active_rules, language);
            let provider = providers
                .iter()
                .copied()
                .find(|p| p.structural_language() == language);
            let previous = self.generated_carry.digests.get(&language);
            for file in changed {
                if file.language() != language
                    && !(claim_languages.contains(&language) && file.has_unclaimed_extension())
                {
                    continue;
                }
                let old = previous
                    .and_then(|digests| digests.get(file.rel_path()))
                    .copied();
                let new = if analyzer.indexed_blob_oid(file).is_some() {
                    crate::analyzer::i_analyzer::complete_independent_answer(analyzer, || {
                        let provider = provider?;
                        let facts = provider.structural_facts(file)?;
                        // Some providers can read today's working tree.
                        // The bytes consumed must belong to this generation.
                        if !analyzer.indexed_source_matches(file, facts.source()) {
                            return None;
                        }
                        matcher
                            .generated_file_facts(provider, file, &rules, &facts)
                            .ok()
                            .map(|generated| generated_file_digest(&generated))
                    })
                    .ok()
                    .and_then(Result::ok)
                    .flatten()
                } else if listing.as_ref().is_ok_and(|listing| {
                    file.language() != language || !listing.files().contains(file)
                }) {
                    // The removed or otherwise unselected path emits nothing.
                    Some(None)
                } else {
                    // A listed input without its indexed blob cannot prove emptiness.
                    None
                };
                if new != Some(old) || cancellation.is_cancelled() {
                    crate::profiling::note_with(|| {
                        format!(
                            r#"semantic_pack.carry_refused {{reason: "generated_facts_changed", path: {:?}}}"#,
                            file.rel_path()
                        )
                    });
                    return false;
                }
            }
        }
        true
    }

    /// Whether `touches` accepts any workspace path this overlay was authored
    /// from, row-backed anchors included. The scan covers every authored path
    /// and never stops at a count; when a row-backed read cannot be completed
    /// it answers `true`, so the carry proof built on it fails closed.
    pub fn any_authored_path(&self, mut touches: impl FnMut(&str) -> bool) -> bool {
        self.symbols_by_authored_path
            .keys()
            .any(|path| touches(path))
            || self
                .row_source
                .as_ref()
                .is_some_and(|rows| rows.any_authored_path(&mut touches))
    }

    fn row_members_of(&self, owner_id: &str) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let decoded = self.symbol_match(self.symbols_by_owner.get(owner_id));
        let matched = match &self.row_source {
            Some(rows) => Self::merge_symbol_answers(decoded, rows.members_of(owner_id)),
            None => decoded,
        };
        #[cfg(any(test, feature = "test-support"))]
        let matched = self.apply_test_open_member(owner_id, matched);
        matched
    }

    /// Answer `owner_id`'s member read open when a test asked for it.
    #[cfg(any(test, feature = "test-support"))]
    fn apply_test_open_member(
        &self,
        owner_id: &str,
        mut matched: SemanticModelOverlayMatch<SemanticModelSymbol>,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        if self.open_member_owners.contains(owner_id) {
            let language = self
                .symbols_by_id
                .get(owner_id)
                .and_then(|positions| positions.first())
                .map_or("", |&position| self.symbols[position].language.as_str());
            matched.disposition = SemanticModelOverlayDisposition::Open(
                brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::content_for_realm(
                    "test-support open member read",
                    language,
                ),
            );
        }
        matched
    }

    /// The owner's member rows read from `language`'s family only, before any
    /// fence or report.
    fn row_members_in_family(
        &self,
        owner_id: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let decoded = self.symbol_match(self.symbols_by_owner.get(owner_id));
        let matched = match &self.row_source {
            Some(rows) => Self::merge_symbol_answers(
                decoded,
                rows.members_of_scoped(
                    owner_id,
                    Some(brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                        language,
                    )),
                ),
            ),
            None => decoded,
        };
        let matched = matched.for_family(language);
        #[cfg(any(test, feature = "test-support"))]
        let matched = self.apply_test_open_member(owner_id, matched);
        matched
    }

    /// The owner records with `owner_id` read from `language`'s family only,
    /// before any report: the records whose C# fences judge that owner.
    fn row_owners_in_family(
        &self,
        owner_id: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let decoded = self.symbol_match(self.symbols_by_id.get(owner_id));
        let matched = match &self.row_source {
            Some(rows) => Self::merge_symbol_answers(
                decoded,
                rows.symbols_with_id_scoped(
                    owner_id,
                    Some(brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                        language,
                    )),
                ),
            ),
            None => decoded,
        };
        matched.for_family(language)
    }

    /// A whole member inventory read beside its owner records. An owner read
    /// that could not finish leaves the inventory undecided, and several packs
    /// can share an owner ID: every member is listed only if every owner
    /// record's callable and value fences are closed.
    fn fence_member_inventory(
        mut members: SemanticModelOverlayMatch<SemanticModelSymbol>,
        owners: SemanticModelOverlayMatch<SemanticModelSymbol>,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        if matches!(
            members.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return members;
        }
        if let SemanticModelOverlayDisposition::Open(open) = owners.disposition {
            members.disposition = SemanticModelOverlayDisposition::Open(open);
        } else if let Some(open) = owners
            .records
            .iter()
            .find_map(|owner| CsharpPackFences::new(owner).members_open())
        {
            members.disposition = SemanticModelOverlayDisposition::Open(open);
        }
        members
    }

    /// One name family read beside its owner records. An owner read that could
    /// not finish leaves every fence undecided. The family is open if any
    /// owner record's fence is, and each fence is judged against its own
    /// pack's members, because another pack's complete family cannot certify
    /// a family this pack omitted.
    fn fence_name_family(
        mut named: SemanticModelOverlayMatch<SemanticModelSymbol>,
        owners: SemanticModelOverlayMatch<SemanticModelSymbol>,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        if matches!(named.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return named;
        }
        if let SemanticModelOverlayDisposition::Open(open) = owners.disposition {
            named.disposition = SemanticModelOverlayDisposition::Open(open);
        } else if let Some(open) = owners.records.iter().find_map(|owner| {
            let own_members = named
                .records
                .iter()
                .filter(|member| member.provenance.pack_digest == owner.provenance.pack_digest)
                .cloned()
                .collect::<Vec<_>>();
            CsharpPackFences::new(owner).member_family_open(&own_members)
        }) {
            named.disposition = SemanticModelOverlayDisposition::Open(open);
        }
        named
    }

    pub fn members_of(&self, owner_id: &str) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        Self::reported(Self::fence_member_inventory(
            self.row_members_of(owner_id),
            self.row_symbols_with_id(owner_id),
        ))
    }

    /// [`Self::members_of`] reading only the owners of `language`'s family.
    pub fn members_of_in_family(
        &self,
        owner_id: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        Self::reported(Self::fence_member_inventory(
            self.row_members_in_family(owner_id, language),
            self.row_owners_in_family(owner_id, language),
        ))
    }

    /// Keeps only the exact language's records after reading its family.
    pub fn members_of_for(
        &self,
        owner_id: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        self.members_of_in_family(owner_id, language)
            .for_language(language)
    }

    /// Return owner members with this exact symbol name and their disposition.
    pub fn members_named(
        &self,
        owner_id: &str,
        name: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        Self::reported(Self::fence_name_family(
            Self::named_members(self.row_members_of(owner_id), name),
            self.row_symbols_with_id(owner_id),
        ))
    }

    /// [`Self::members_named`] reading only the owners of `language`'s
    /// family, as [`Self::members_of_in_family`] does.
    pub fn members_named_in_family(
        &self,
        owner_id: &str,
        name: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        Self::reported(self.row_members_named_in_family(owner_id, name, language, None))
    }

    /// [`Self::members_named_in_family`] keeping only `language`'s records.
    pub fn members_named_for(
        &self,
        owner_id: &str,
        name: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        self.members_named_in_family(owner_id, name, language)
            .for_language(language)
    }

    /// Named members restricted to the selected pack before evaluating owner fences.
    pub fn members_named_for_provider(
        &self,
        owner_id: &str,
        name: &str,
        language: &str,
        pack_digest: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        Self::reported(
            self.row_members_named_in_family(owner_id, name, language, Some(pack_digest))
                .for_language(language),
        )
    }

    fn row_members_named_in_family(
        &self,
        owner_id: &str,
        name: &str,
        language: &str,
        pack_digest: Option<&str>,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let mut members = self.row_members_in_family(owner_id, language);
        let mut owners = self.row_owners_in_family(owner_id, language);
        if let Some(digest) = pack_digest {
            members
                .records
                .retain(|member| member.provenance.pack_digest == digest);
            owners
                .records
                .retain(|owner| owner.provenance.pack_digest == digest);
        }
        Self::fence_name_family(Self::named_members(members, name), owners)
    }

    fn named_members(
        members: SemanticModelOverlayMatch<SemanticModelSymbol>,
        name: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let open = match members.disposition {
            SemanticModelOverlayDisposition::Open(open) => Some(open),
            _ => None,
        };
        let records = members
            .records
            .into_iter()
            .filter(|symbol| symbol.name == name)
            .collect::<Vec<_>>();
        let disposition = if let Some(open) = open {
            SemanticModelOverlayDisposition::Open(open)
        } else if records.is_empty() {
            SemanticModelOverlayDisposition::Empty
        } else if records.len() == 1 && !records[0].provenance.ambiguous {
            SemanticModelOverlayDisposition::Unique
        } else {
            SemanticModelOverlayDisposition::Conflict
        };
        SemanticModelOverlayMatch {
            records,
            disposition,
        }
    }

    /// The owner's `language` constructors under every spelling, each judged by its
    /// own family fence. Metadata-decoded packs name a constructor `.ctor`, authored
    /// packs name it after the owner, so the names come from the constructor records
    /// rather than from one spelling. With no constructor record, the `.ctor` family's
    /// fence decides whether the absence is proven. Another family's open fence on the
    /// same owner does not hide the constructors.
    pub fn constructors_for(
        &self,
        owner_id: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let members = self
            .row_members_in_family(owner_id, language)
            .for_language(language);
        if matches!(
            members.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return Self::reported(members);
        }
        let mut names = members
            .records
            .iter()
            .filter(|member| member.kind == SemanticModelSymbolKind::Constructor)
            .map(|member| member.name.as_str())
            .collect::<Vec<_>>();
        names.sort_unstable();
        names.dedup();
        if names.is_empty() {
            names.push(".ctor");
        }
        let mut records = Vec::new();
        for name in names {
            let family = self
                .row_members_named_in_family(owner_id, name, language, None)
                .for_language(language);
            if matches!(family.disposition, SemanticModelOverlayDisposition::Open(_)) {
                return Self::reported(family);
            }
            records.extend(
                family
                    .records
                    .into_iter()
                    .filter(|member| member.kind == SemanticModelSymbolKind::Constructor),
            );
        }
        SemanticModelOverlayMatch {
            disposition: disposition(&records, |record| record.provenance.ambiguous),
            records,
        }
    }

    /// One step of a member lookup that walks an owner surface: the owner's
    /// member read, keeping the records `keep` selects. An open read proves
    /// neither a member nor its absence on that owner, so the walk must stop
    /// as incomplete instead of moving on to a same-named member of a base
    /// (#16866). Records that share an id stay: two packs publishing one id
    /// are competing evidence the caller must judge.
    #[doc(hidden)]
    pub fn closed_member_step(
        members: SemanticModelOverlayMatch<SemanticModelSymbol>,
        keep: impl Fn(&SemanticModelSymbol) -> bool,
    ) -> SemanticModelMemberStep {
        if matches!(
            members.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return SemanticModelMemberStep::Open;
        }
        SemanticModelMemberStep::Records(
            members
                .records
                .into_iter()
                .filter(|symbol| keep(symbol))
                .collect(),
        )
    }

    /// Resolve a static member through one exact modeled owner identity.
    ///
    /// This deliberately does not use the name index for `Owner.member`: that
    /// index also admits aliases and simple-name postings. The exact owner ID,
    /// its typed inherited surface, and each member's exact `owner_id` keep the
    /// result tied to the active model record that justified the receiver.
    pub fn member_target_on_owner(
        &self,
        owner_id: &str,
        member_name: &str,
    ) -> SemanticModelMemberTargetMatch {
        self.member_target_on_owner_matching(owner_id, member_name, |_| true)
    }

    /// Select a member domain before deciding uniqueness, while retaining the
    /// same owner, completeness, and inheritance checks as ordinary lookup.
    pub fn member_target_on_owner_matching(
        &self,
        owner_id: &str,
        member_name: &str,
        matches_domain: impl Fn(&SemanticModelSymbol) -> bool,
    ) -> SemanticModelMemberTargetMatch {
        let owners = self.symbols_with_id(owner_id);
        // A partial owner lookup can prove neither a target nor an absence.
        if matches!(owners.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return SemanticModelMemberTargetMatch {
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }
        if owners.disposition == SemanticModelOverlayDisposition::Conflict
            || owners.records.len() > 1
        {
            return SemanticModelMemberTargetMatch {
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Conflict,
            };
        }
        let [owner] = owners.records.as_slice() else {
            return SemanticModelMemberTargetMatch {
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        };
        if owner.provenance.ambiguous
            || CsharpPackFences::new(owner).state() == Completeness::Partial
        {
            return SemanticModelMemberTargetMatch {
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }

        let surface = self.owner_surface(owner);
        let surface_complete = surface.proves_absence()
            && self
                .gapped_member_surface(&owner.qualified_name, member_name)
                .is_none();
        for (ordinal, surface_owner) in surface.closure.into_iter().enumerate() {
            let members =
                self.members_named_for(&surface_owner.id, member_name, &surface_owner.language);
            let SemanticModelMemberStep::Records(mut records) =
                Self::closed_member_step(members, |symbol| {
                    symbol.owner_id.as_deref() == Some(surface_owner.id.as_str())
                        && symbol.name == member_name
                        && symbol.language == owner.language
                        && matches_domain(symbol)
                })
            else {
                return SemanticModelMemberTargetMatch {
                    records: Vec::new(),
                    disposition: SemanticModelMemberTargetDisposition::Incomplete,
                };
            };
            records.sort_by(|left, right| left.id.cmp(&right.id));
            records.dedup_by(|left, right| left.id == right.id);
            if records.is_empty() {
                continue;
            }
            if records.len() > 1 || records.iter().any(|symbol| symbol.provenance.ambiguous) {
                return SemanticModelMemberTargetMatch {
                    records,
                    disposition: SemanticModelMemberTargetDisposition::Conflict,
                };
            }
            let complete_record = (records[0].provenance.completeness
                == SemanticModelCompleteness::Complete
                || (surface_owner.source_completeness == Completeness::Fenced
                    && records[0].source_completeness == Completeness::Fenced
                    && CsharpPackFences::new(&surface_owner).member_family_complete(&records)))
                && self
                    .gapped_member_surface(&surface_owner.qualified_name, member_name)
                    .is_none();
            let complete_path = ordinal == 0 || surface_complete;
            return SemanticModelMemberTargetMatch {
                records,
                disposition: if complete_record && complete_path {
                    SemanticModelMemberTargetDisposition::Unique
                } else {
                    SemanticModelMemberTargetDisposition::Incomplete
                },
            };
        }

        SemanticModelMemberTargetMatch {
            records: Vec::new(),
            disposition: if surface_complete {
                SemanticModelMemberTargetDisposition::Absent
            } else {
                SemanticModelMemberTargetDisposition::Incomplete
            },
        }
    }

    /// Whether one exact modeled owner surface proves that a member exists.
    ///
    /// A unique complete record proves presence directly. Multiple records do
    /// so only when they form one complete callable family; competing fields,
    /// partial overloads, and incomplete owner surfaces remain unknown.
    pub fn member_present_on_owner(&self, owner_id: &str, member_name: &str) -> bool {
        let matched = self.member_target_on_owner(owner_id, member_name);
        match matched.disposition {
            SemanticModelMemberTargetDisposition::Unique => true,
            SemanticModelMemberTargetDisposition::Conflict => {
                semantic_model_callable_family_id(&matched.records).is_some()
            }
            SemanticModelMemberTargetDisposition::Absent
            | SemanticModelMemberTargetDisposition::Incomplete => false,
        }
    }

    /// Resolve one implicit special member through one exact modeled owner
    /// identity and one exact operation role.
    ///
    /// An operation role is not an absence claim: a complete owner with no
    /// matching role still returns `Incomplete`, because the active model may
    /// simply omit the role. The returned records remain the model's exact
    /// member records so callers can retain their declaration identity and
    /// provenance while treating partial or competing evidence as unusable.
    /// This lookup is deliberately direct-owner-only; implicit operations do
    /// not inherit through the owner's member surface.
    pub fn implicit_member_target_on_owner(
        &self,
        owner_id: &str,
        operation: &ImplicitOperation,
    ) -> SemanticModelMemberTargetMatch {
        self.role_member_target_on_owner(owner_id, &|member: &SemanticModelSymbol| {
            member.implicit_operation.as_ref() == Some(operation)
        })
    }

    /// Resolve the value operation an exact modeled owner performs for one
    /// member name written with one argument count.
    ///
    /// Because the call site spells the member, what has to be unique is the
    /// *operation*, not the declaration: `append(const string&)` and
    /// `append(const char*)` are two declarations of one operation, and a
    /// consumer that required a single record would decline a name the model
    /// answers completely. Every member of the owner with this name and
    /// argument count must therefore carry the same reviewed role. One that
    /// carries a different role, or none at all, leaves the operation
    /// undecided and the answer `Incomplete`.
    ///
    /// The rest of the disposition contract is the implicit lookup's: a
    /// complete owner that publishes no such member is `Incomplete` rather
    /// than an absence claim, ambiguous provenance is a `Conflict`, and
    /// partial provenance is never promoted.
    pub fn explicit_member_target_on_owner(
        &self,
        owner_id: &str,
        name: &str,
        argument_count: usize,
    ) -> SemanticModelExplicitOperationMatch {
        let owners = self.symbols_with_id(owner_id);
        // A partial owner lookup can prove neither a target nor an absence.
        if matches!(owners.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }
        if owners.disposition == SemanticModelOverlayDisposition::Conflict
            || owners.records.len() > 1
        {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Conflict,
            };
        }
        let [owner] = owners.records.as_slice() else {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        };
        if owner.owner_id.is_some() {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }

        let members = self.members_named_for(owner_id, name, &owner.language);
        if matches!(
            members.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }
        let mut records = members
            .records
            .into_iter()
            .filter(|member| {
                member.owner_id.as_deref() == Some(owner_id)
                    && member.name == name
                    && member
                        .structured_signature
                        .as_ref()
                        .is_some_and(|signature| signature.parameters.len() == argument_count)
            })
            .collect::<Vec<_>>();
        records.sort_by(|left, right| left.id.cmp(&right.id));

        let [first, rest @ ..] = records.as_slice() else {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records,
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        };
        let Some(operation) = first.explicit_operation else {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records,
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        };
        if rest
            .iter()
            .any(|member| member.explicit_operation != Some(operation))
        {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records,
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }
        if records.iter().any(|member| member.provenance.ambiguous) {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records,
                disposition: SemanticModelMemberTargetDisposition::Conflict,
            };
        }
        if CsharpPackFences::new(owner).state() == Completeness::Partial
            || records.iter().any(|member| {
                member.provenance.completeness != SemanticModelCompleteness::Complete
                    && !(member.source_completeness == Completeness::Fenced
                        && CsharpPackFences::new(owner).member_family_complete(&records))
            })
        {
            return SemanticModelExplicitOperationMatch {
                operation: None,
                records,
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }
        SemanticModelExplicitOperationMatch {
            operation: Some(operation),
            records,
            disposition: SemanticModelMemberTargetDisposition::Unique,
        }
    }

    fn role_member_target_on_owner(
        &self,
        owner_id: &str,
        selects: &dyn Fn(&SemanticModelSymbol) -> bool,
    ) -> SemanticModelMemberTargetMatch {
        let owners = self.symbols_with_id(owner_id);
        // A partial owner lookup can prove neither a target nor an absence.
        if matches!(owners.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return SemanticModelMemberTargetMatch {
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }
        if owners.disposition == SemanticModelOverlayDisposition::Conflict
            || owners.records.len() > 1
        {
            return SemanticModelMemberTargetMatch {
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Conflict,
            };
        }
        let [owner] = owners.records.as_slice() else {
            return SemanticModelMemberTargetMatch {
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        };
        if owner.owner_id.is_some() {
            return SemanticModelMemberTargetMatch {
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }

        let members = self.members_of(owner_id);
        if matches!(
            members.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return SemanticModelMemberTargetMatch {
                records: Vec::new(),
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }
        // `members_of` reports `Conflict` for a multi-member posting, even
        // when each member has a distinct role. Only carry that disposition
        // into this role-specific lookup when it also reflects an explicitly
        // ambiguous member; the operation filter below is what decides whether
        // this exact role has competing records.
        let member_surface_has_ambiguous_record = members.disposition
            == SemanticModelOverlayDisposition::Conflict
            && members
                .records
                .iter()
                .any(|member| member.provenance.ambiguous);
        let mut records = members
            .records
            .into_iter()
            .filter(|member| member.owner_id.as_deref() == Some(owner_id) && selects(member))
            .collect::<Vec<_>>();
        records.sort_by(|left, right| left.id.cmp(&right.id));

        if records.is_empty() {
            return SemanticModelMemberTargetMatch {
                records,
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }
        if records.len() > 1
            || member_surface_has_ambiguous_record
            || records.iter().any(|member| member.provenance.ambiguous)
        {
            return SemanticModelMemberTargetMatch {
                records,
                disposition: SemanticModelMemberTargetDisposition::Conflict,
            };
        }
        if CsharpPackFences::new(owner).state() == Completeness::Partial
            || (records[0].provenance.completeness != SemanticModelCompleteness::Complete
                && !(CsharpPackFences::new(owner).state() == Completeness::Fenced
                    && CsharpPackFences::new(owner).member_family_complete(&records)))
        {
            return SemanticModelMemberTargetMatch {
                records,
                disposition: SemanticModelMemberTargetDisposition::Incomplete,
            };
        }

        SemanticModelMemberTargetMatch {
            records,
            disposition: SemanticModelMemberTargetDisposition::Unique,
        }
    }

    /// Resolve a TypeScript ambient global value's member through its
    /// structured declaration-model type.
    ///
    /// TypeScript's standard library spells `Array.isArray` as a global value
    /// `Array` typed as `ArrayConstructor`; the member is therefore published
    /// on `ArrayConstructor`, not on the `Array` interface. Keep this lookup
    /// bounded to one value-to-type hop and require one complete, unambiguous
    /// model record so a missing or competing pack cannot become a clean
    /// resolution.
    pub fn typescript_global_member_target(
        &self,
        receiver: &str,
        member: &str,
    ) -> Option<Arc<SemanticModelSymbol>> {
        let reference = format!("{receiver}.{member}");
        let mut direct = self
            .symbols_named(&reference)
            .records
            .into_iter()
            .filter(|symbol| {
                symbol.language == "typescript"
                    && symbol.owner_id.is_some()
                    && symbol.name == member
                    && !symbol.provenance.ambiguous
                    && symbol.provenance.completeness == SemanticModelCompleteness::Complete
            })
            .collect::<Vec<_>>();
        direct.sort_by(|left, right| left.id.cmp(&right.id));
        direct.dedup_by(|left, right| left.id == right.id);
        if let [symbol] = direct.as_slice() {
            return Some(Arc::clone(symbol));
        }
        if !direct.is_empty() {
            return None;
        }

        let mut receiver_type_ids = HashSet::default();
        let mut receiver_values = 0usize;
        for value in self
            .symbols_named(receiver)
            .records
            .into_iter()
            .filter(|symbol| {
                symbol.language == "typescript"
                    && symbol.owner_id.is_some()
                    && symbol.name == receiver
                    && !symbol.provenance.ambiguous
                    && symbol.provenance.completeness == SemanticModelCompleteness::Complete
            })
        {
            receiver_values += 1;
            let Some(signature) = value.structured_signature.as_ref() else {
                continue;
            };
            let Some(return_type) = signature.returns.as_ref() else {
                continue;
            };
            match return_type {
                TypeRef::Declared { id, .. } => {
                    receiver_type_ids.insert(id.clone());
                }
                TypeRef::Named { name, .. } => {
                    let owners = self
                        .symbols_named(name)
                        .records
                        .into_iter()
                        .filter(|owner| {
                            owner.owner_id.is_none()
                                && owner.qualified_name == *name
                                && owner.language == "typescript"
                                && !owner.provenance.ambiguous
                                && owner.provenance.completeness
                                    == SemanticModelCompleteness::Complete
                        });
                    receiver_type_ids.extend(owners.map(|owner| owner.id.clone()));
                }
                _ => {}
            }
        }
        if receiver_values != 1 || receiver_type_ids.len() != 1 {
            return None;
        }

        let mut members = receiver_type_ids
            .into_iter()
            .flat_map(|owner_id| self.members_of(&owner_id).records)
            .filter(|symbol| {
                symbol.language == "typescript"
                    && symbol.name == member
                    && !symbol.provenance.ambiguous
                    && symbol.provenance.completeness == SemanticModelCompleteness::Complete
            })
            .collect::<Vec<_>>();
        members.sort_by(|left, right| left.id.cmp(&right.id));
        members.dedup_by(|left, right| left.id == right.id);
        match members.as_slice() {
            [symbol] => Some(Arc::clone(symbol)),
            _ => None,
        }
    }

    /// Resolve a target whose declared arity is already known.
    ///
    /// This compatibility entry point is used by source-declaration consumers.
    /// External call sites should use [`Self::callable_for_application`] so
    /// defaults and named actuals participate in selection.
    pub fn callable_for_target(
        &self,
        key: SemanticModelCallableKey<'_>,
    ) -> SemanticModelCallableMatch {
        let application = SemanticModelCallApplication::positional(key.parameter_count);
        let mut candidates = match self.callable_candidates(key, &application, None) {
            Ok(candidates) => candidates,
            Err(answered) => return answered,
        };
        // A certifier can accept the synthetic application through defaults
        // while another provider declares the source's actual parameter count.
        // Do not attach that certifier's family identity to either declaration.
        if candidates
            .exact
            .iter()
            .chain(&candidates.spread)
            .next()
            .is_some()
            && !candidates
                .exact
                .iter()
                .any(|candidate| declares_parameter_count(candidate, key.parameter_count))
            && let Some(certified) = &candidates.certified_provider
        {
            let all =
                match self.callable_candidates_from_provider(key, &application, None, None, None) {
                    Ok(all) => all,
                    Err(answered) => return answered,
                };
            if all.family.iter().any(|candidate| {
                candidate.provenance.pack_digest != *certified
                    && declares_parameter_count(candidate, key.parameter_count)
            }) {
                let mut records = all.family;
                records.sort_by(|a, b| {
                    (&a.id, &a.provenance.pack_digest).cmp(&(&b.id, &b.provenance.pack_digest))
                });
                records.dedup_by(|a, b| {
                    a.id == b.id && a.provenance.pack_digest == b.provenance.pack_digest
                });
                return SemanticModelCallableMatch {
                    records,
                    possible: None,
                    disposition: SemanticModelCallableDisposition::Conflict,
                };
            }
        }
        // Here the key names the declaration's parameter count. That is
        // stronger evidence than "this variadic declaration accepts that many
        // actuals" when a fixed-prefix overload has the same count as another
        // overload's expanded varargs, as with PrintWriter.format(String,
        // Object...) and format(Locale, String, Object...). A call site's
        // written actual count is not such evidence (#10812), so only this
        // entry point applies the preference.
        candidates.prefer_declared_parameter_count(key.parameter_count);
        self.callable_match_for_candidates(key, candidates, &application)
    }

    /// Resolve the stable identity of the whole declared callable family.
    ///
    /// Application filtering may select one overload or a compatible subset;
    /// policy endpoint identity must still remain the same family identity in
    /// either case. This lookup therefore uses the exact resolver-owned key but
    /// deliberately does not apply written arguments.
    pub fn callable_family_id_for_target(
        &self,
        key: SemanticModelCallableKey<'_>,
    ) -> Option<String> {
        let members = self.callable_family_members_for_target(key)?;
        semantic_model_callable_family_id(&members).or_else(|| runtime_slot_family_id(&members))
    }

    /// Resolve the possible identity of the known members of the declared
    /// callable family when no model certifies that family complete (#10761).
    /// The identity differs from a certified family identity; the runtime-slot
    /// fallback for uncertified Python stubs can also select this identity.
    pub fn callable_possible_family_id_for_target(
        &self,
        key: SemanticModelCallableKey<'_>,
    ) -> Option<String> {
        semantic_model_possible_callable_family_id(&self.callable_family_members_for_target(key)?)
    }

    /// Return the owner/member family before application filtering. A caller
    /// still has to validate its provenance and language-specific convention.
    #[doc(hidden)]
    pub fn callable_family_members_for_target(
        &self,
        key: SemanticModelCallableKey<'_>,
    ) -> Option<Vec<Arc<SemanticModelSymbol>>> {
        if key.language == "ruby" && key.ruby_is_static.is_none() {
            return None;
        }
        // A partial candidate set cannot prove the one family.
        let provider = self.certified_callable_provider(key);
        let owners = self.callable_owner_candidates(key, None).ok()?;
        let owners = match &provider {
            Some(provider) => owners_for_certified_provider(owners, provider),
            None => owners,
        };
        let [owner] = owners.as_slice() else {
            return None;
        };
        let mut members =
            self.callable_family_members(&owner.id, key.language, key.member, key.has_receiver)?;
        members.retain(|member| key.admits_member(member));
        if let Some(provider) = &provider {
            members.retain(|member| member.provenance.pack_digest == *provider);
        }
        callable_group_members(&members, None)
    }

    /// Resolve the stable family identity containing one exact model record.
    ///
    /// Stable record IDs remain valid authored locators, but exact call rows
    /// publish family identity so overload selection cannot change endpoint
    /// identity. Expand the record through its structured owner/member shape
    /// before deriving that identity.
    pub fn callable_family_id_for_symbol(&self, symbol: &SemanticModelSymbol) -> Option<String> {
        let members = self.callable_family_members_for_symbol(symbol)?;
        semantic_model_callable_family_id(&members).or_else(|| runtime_slot_family_id(&members))
    }

    /// The possible-family counterpart of [`Self::callable_family_id_for_symbol`].
    pub fn callable_possible_family_id_for_symbol(
        &self,
        symbol: &SemanticModelSymbol,
    ) -> Option<String> {
        semantic_model_possible_callable_family_id(
            &self.callable_family_members_for_symbol(symbol)?,
        )
    }

    fn callable_family_members_for_symbol(
        &self,
        symbol: &SemanticModelSymbol,
    ) -> Option<Vec<Arc<SemanticModelSymbol>>> {
        callable_group_members(
            &self.callable_key_members_for_symbol(symbol)?,
            Some(symbol.callable_group),
        )
    }

    /// Identity for the records a qualified locator names. Default owner-only
    /// keys retain their existing alias-subset semantics. Partitioned keys
    /// require one language-nominated or uniformly named full group.
    pub fn callable_family_id_for_locator_records(
        &self,
        records: &[Arc<SemanticModelSymbol>],
    ) -> Option<String> {
        let members = self.callable_locator_family_members(records)?;
        semantic_model_callable_family_id(&members).or_else(|| runtime_slot_family_id(&members))
    }

    pub fn callable_possible_family_id_for_locator_records(
        &self,
        records: &[Arc<SemanticModelSymbol>],
    ) -> Option<String> {
        semantic_model_possible_callable_family_id(&self.callable_locator_family_members(records)?)
    }

    fn callable_locator_family_members(
        &self,
        records: &[Arc<SemanticModelSymbol>],
    ) -> Option<Vec<Arc<SemanticModelSymbol>>> {
        uniform_callable_key_record_ids(records)?;
        let first = records.first()?;
        // Ownerless generated functions have no trait-implementation input.
        if first.owner_id.is_none() {
            return records
                .iter()
                .all(|record| record.callable_group == SemanticModelCallableGroup::Owner)
                .then(|| records.to_vec());
        }
        let full = self.callable_key_members_for_symbol(first)?;
        full.first()?;
        if runtime_slot_family_id(&full).is_some() {
            return Some(full);
        }
        if full
            .iter()
            .all(|record| record.callable_group == SemanticModelCallableGroup::Owner)
        {
            return Some(records.to_vec());
        }
        let owners = self.symbols_with_id_in_family(first.owner_id.as_deref()?, &first.language);
        if matches!(owners.disposition, SemanticModelOverlayDisposition::Open(_)) {
            return None;
        }
        let mut owners = owners
            .records
            .into_iter()
            .filter(|owner| {
                owner.language == first.language
                    && owner.provenance.pack_digest == first.provenance.pack_digest
            })
            .collect::<Vec<_>>();
        if owners.is_empty() {
            let active = self.active_models()?;
            let cancellation =
                crate::analyzer::i_analyzer::current_query_cancellation().unwrap_or_default();
            let reference = ModelSymbolRef {
                symbol_id: first.owner_id.clone()?,
                provider: ModelProvider::from(&first.provenance),
            };
            let ModelRefMapping::Mapped(reference) = self
                .model_canonical_ref(
                    &reference,
                    &active.model_provider_selection(),
                    &cancellation,
                )
                .ok()?
            else {
                return None;
            };
            let mapped = self.symbols_with_id_in_family(&reference.symbol_id, &first.language);
            if matches!(mapped.disposition, SemanticModelOverlayDisposition::Open(_)) {
                return None;
            }
            owners = mapped
                .records
                .into_iter()
                .filter(|owner| ModelProvider::from(&owner.provenance) == reference.provider)
                .collect();
        }
        let [owner] = owners.as_slice() else {
            return None;
        };
        let nominated = Language::from_config_label(&first.language)
            .and_then(|language| {
                crate::analyzer::languages::language_support_for_hook(
                    language,
                    "model_callable_locator_group",
                )
            })
            .and_then(|support| support.model_callable_locator_group(owner, records));
        let group = match nominated {
            Some(group) => {
                assert!(
                    records.iter().any(|record| record.callable_group == group),
                    "a locator group nomination must name a matched declaration"
                );
                group
            }
            None => {
                let group = first.callable_group;
                if records.iter().any(|record| record.callable_group != group) {
                    return None;
                }
                group
            }
        };
        callable_group_members(&full, Some(group))
    }

    fn callable_key_members_for_symbol(
        &self,
        symbol: &SemanticModelSymbol,
    ) -> Option<Vec<Arc<SemanticModelSymbol>>> {
        let owner_id = symbol.owner_id.as_deref()?;
        let mut members = self.callable_family_members(
            owner_id,
            &symbol.language,
            &symbol.name,
            member_has_receiver(symbol),
        )?;
        if symbol.language == "ruby" {
            members.retain(|member| member.is_static == symbol.is_static);
        }
        members.retain(|member| member.provenance.pack_digest == symbol.provenance.pack_digest);
        Some(members)
    }

    fn callable_family_members(
        &self,
        owner_id: &str,
        language: &str,
        member_name: &str,
        has_receiver: bool,
    ) -> Option<Vec<Arc<SemanticModelSymbol>>> {
        let members = self.members_named_for(owner_id, member_name, language);
        if matches!(
            members.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        Some(
            members
                .records
                .into_iter()
                .filter(|member| {
                    member.language == language
                        && member.name == member_name
                        && member_is_callable(member)
                        && member_has_receiver(member) == has_receiver
                })
                .collect(),
        )
    }

    /// Collect declaring owners without imposing a language's selection policy.
    /// The ordinary surface supplies edge resolution and completeness checks;
    /// original declaration facts retain generic arguments erased by name edges.
    /// Rust ranks all visible traits, whereas JVM consumers retain first match.
    #[doc(hidden)]
    pub fn callable_owners_on_surface(
        &self,
        active: &ResolvedActiveSemanticModels,
        owner: &Arc<SemanticModelSymbol>,
        member: &str,
    ) -> Option<Vec<SemanticModelCallableOwner>> {
        let surface = self.owner_surface(owner);
        if surface.gaps.iter().any(|gap| {
            matches!(
                gap,
                SemanticModelSurfaceGap::UnresolvedEdge(_)
                    | SemanticModelSurfaceGap::AmbiguousType { .. }
            )
        }) {
            return None;
        }
        // Partial inventories retain positive typed implementation paths. The
        // callable matcher, not whole-pack absence, certifies a complete family.
        let mut candidates: Vec<SemanticModelCallableOwner> = Vec::new();
        let mut pending = vec![(Arc::clone(owner), Vec::<HierarchyFact>::new())];
        let mut expanded = HashSet::default();
        while let Some((declaring, path)) = pending.pop() {
            // Expand an instantiated owner once. Retaining every route through
            // a diamond would grow exponentially even though it adds no member.
            if !expanded.insert((
                declaring.id.clone(),
                path.last().map(|edge| edge.target.clone()),
            )) {
                continue;
            }
            let members = self.members_named_for(&declaring.id, member, &declaring.language);
            if matches!(
                members.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ) {
                return None;
            }
            if members
                .records
                .iter()
                .any(|symbol| symbol.name == member && member_is_callable(symbol))
                && !candidates.iter().any(|candidate| {
                    candidate.owner.id == declaring.id
                        && candidate.hierarchy.last().map(|edge| &edge.target)
                            == path.last().map(|edge| &edge.target)
                })
            {
                candidates.push(SemanticModelCallableOwner {
                    owner: Arc::clone(&declaring),
                    hierarchy: path.clone(),
                });
            }
            let ancestors = self.direct_ancestors_of(&declaring);
            if matches!(
                ancestors.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ) {
                return None;
            }
            let declaration = owner_declaration(active, &declaring)?;
            for edge in &declaration.hierarchy {
                let target = match &edge.target {
                    TypeRef::Named { name, .. } => name,
                    TypeRef::Declared { id, .. } => id,
                    _ => return None,
                };
                let resolved = self.resolve_edge_target(
                    target,
                    &declaring.language,
                    HierarchyTargetShape::Type,
                );
                if resolved.defect.is_some() {
                    return None;
                }
                for ancestor in resolved.records {
                    if !ancestors
                        .records
                        .iter()
                        .any(|allowed| allowed.id == ancestor.id)
                    {
                        continue;
                    }
                    let mut hierarchy = path.clone();
                    hierarchy.push(edge.clone());
                    pending.push((ancestor, hierarchy));
                }
            }
        }
        Some(candidates)
    }

    /// Resolve one oracle-owned external callable identity against the active
    /// declaration model and one structured call application.
    ///
    /// Owner lookup is exact on the model's qualified declaration field and
    /// member lookup is exact on its owner identity and member field. The
    /// rendered signature is never consulted. A missing or partial record is
    /// retained as an explicit incomplete result so a model gap cannot become
    /// an empty, clean answer. Multiple applicable overloads may share one
    /// exact binding layout, but they never become one selected overload.
    pub fn callable_for_application(
        &self,
        key: SemanticModelCallableKey<'_>,
        application: &SemanticModelCallApplication,
    ) -> SemanticModelCallableMatch {
        self.callable_for_selected_application(key, application, None)
    }

    /// Bind the resolver's selected declaration before considering overload layouts.
    /// Calls without an exact descriptor retain ordinary family matching.
    pub fn callable_for_selected_application(
        &self,
        key: SemanticModelCallableKey<'_>,
        application: &SemanticModelCallApplication,
        selected_record: Option<(&str, &str)>,
    ) -> SemanticModelCallableMatch {
        match self.callable_candidates(key, application, selected_record) {
            Ok(candidates) => self.callable_match_for_candidates(key, candidates, application),
            Err(answered) => answered,
        }
    }

    fn callable_for_selected_application_with_family(
        &self,
        key: SemanticModelCallableKey<'_>,
        application: &SemanticModelCallApplication,
        selected_record: Option<(&str, &str)>,
    ) -> SelectedModelCallable {
        match self.callable_candidates(key, application, selected_record) {
            Ok(candidates) => {
                let family_id = candidates
                    .group_is_known
                    .then(|| {
                        semantic_model_callable_family_id(&candidates.family)
                            .or_else(|| runtime_slot_family_id(&candidates.family))
                    })
                    .flatten();
                let possible_family_id = candidates
                    .group_is_known
                    .then(|| semantic_model_possible_callable_family_id(&candidates.family))
                    .flatten();
                SelectedModelCallable {
                    visible_receiver_type_id: None,
                    matched: self.callable_match_for_candidates(key, candidates, application),
                    family_id,
                    possible_family_id,
                }
            }
            Err(matched) => SelectedModelCallable {
                visible_receiver_type_id: None,
                matched,
                family_id: None,
                possible_family_id: None,
            },
        }
    }

    /// Collect the family members whose signatures accept `application`.
    /// `Err` is a finished answer: the lookup was open, empty, or met a
    /// signature-less member that keeps the family incomplete.
    fn callable_candidates(
        &self,
        key: SemanticModelCallableKey<'_>,
        application: &SemanticModelCallApplication,
        selected_record: Option<(&str, &str)>,
    ) -> Result<CallableCandidates, SemanticModelCallableMatch> {
        if key.language == "ruby" && key.ruby_is_static.is_none() {
            return Err(Self::callable_input_unavailable());
        }
        if application.written().is_none() {
            return Err(Self::callable_application_unavailable());
        }
        // A selected record can have been absorbed into a same-ID member of
        // a joined authored owner. Map only that proved contributor; ordinary
        // selected records retain their pack-scoped family identity (#13916).
        let mut mapped_selection = None;
        if let Some((provider, record)) = selected_record {
            let symbols = self.symbols_with_id_for(record, key.language);
            if !matches!(
                symbols.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ) {
                let mut contributors = symbols.records.iter().flat_map(|symbol| {
                    symbol
                        .semantic_contributors
                        .iter()
                        .filter_map(move |provenance| {
                            (symbol.id == record
                                && provenance.record_id == record
                                && provenance.pack_digest == provider)
                                .then_some((symbol, provenance))
                        })
                });
                if let Some((symbol, provenance)) = contributors.next() {
                    if contributors.next().is_some() {
                        return Err(Self::callable_input_unavailable());
                    }
                    if let Some(owner_id) = symbol.owner_id.as_deref() {
                        let owners = self.symbols_with_id_in_family(owner_id, key.language);
                        if matches!(owners.disposition, SemanticModelOverlayDisposition::Open(_)) {
                            return Err(Self::callable_input_unavailable());
                        }
                        let contributor = ModelProvider::from(provenance);
                        let joined = owners.records.iter().any(|owner| {
                            owner.is_authored_joined_owner()
                                && (ModelProvider::from(&owner.provenance) == contributor
                                    || owner
                                        .semantic_contributors
                                        .iter()
                                        .any(|p| ModelProvider::from(p) == contributor))
                        });
                        if joined {
                            let active = self
                                .active_models()
                                .ok_or_else(Self::callable_input_unavailable)?;
                            let cancellation =
                                crate::analyzer::i_analyzer::current_query_cancellation()
                                    .unwrap_or_default();
                            let reference = ModelSymbolRef {
                                symbol_id: record.to_owned(),
                                provider: contributor,
                            };
                            let mapping = self.model_canonical_ref(
                                &reference,
                                &active.model_provider_selection(),
                                &cancellation,
                            );
                            if cancellation.is_cancelled() {
                                crate::analyzer::i_analyzer::record_current_query_incomplete(
                                    crate::analyzer::QueryReadIncomplete::Cancelled,
                                );
                            }
                            let Ok(ModelRefMapping::Mapped(mapped)) = mapping else {
                                return Err(Self::callable_input_unavailable());
                            };
                            if mapped != symbol.composed_identity().representative {
                                return Err(Self::callable_input_unavailable());
                            }
                            mapped_selection = Some((
                                mapped.provider.pack_digest,
                                symbol.provenance.record_id.clone(),
                            ));
                        }
                    }
                }
            }
        }
        let selected_record = mapped_selection
            .as_ref()
            .map(|(provider, record)| (provider.as_str(), record.as_str()))
            .or(selected_record);
        let certified = self.certified_callable_provider(key);
        let selected_provider = selected_record.map(|(provider, _)| provider);
        // While a pack certifies this callable, a qualified locator names that
        // pack's identity, so no call binds exactly to another pack's. A
        // resolver selection from another pack is not overridden either: the
        // selected declarations and the certifying pack's conflict.
        if let (Some(certified), Some(selected)) = (&certified, selected_provider)
            && certified != selected
        {
            let candidates = self.callable_candidates_from_provider(
                key,
                application,
                selected_record,
                selected_provider,
                None,
            )?;
            return Err(SemanticModelCallableMatch {
                records: candidates.family,
                possible: None,
                disposition: SemanticModelCallableDisposition::Conflict,
            });
        }
        // The certifying pack answers only a call its certified declarations
        // accept. Otherwise another pack's declaration may be the one that
        // accepts it, so every pack's declarations keep competing.
        if selected_record.is_none()
            && let Some(certified) = &certified
            && let Ok(mut candidates) = self.callable_candidates_from_provider(
                key,
                application,
                None,
                Some(certified),
                Some(certified),
            )
            && !(candidates.exact.is_empty() && candidates.spread.is_empty())
            && candidates
                .exact
                .iter()
                .chain(&candidates.spread)
                .all(|candidate| {
                    candidates
                        .owners
                        .iter()
                        .any(|owner| !self.callable_declaration_is_uncertified(owner, candidate))
                })
        {
            candidates.certified_provider = Some(certified.clone());
            return Ok(candidates);
        }
        self.callable_candidates_from_provider(
            key,
            application,
            selected_record,
            selected_provider,
            None,
        )
    }

    /// Candidates whose members come from `provider` when one is given;
    /// `certified` is the pack [`Self::certified_callable_provider`] chose,
    /// whose owner record stands for owners several packs publish.
    fn callable_candidates_from_provider(
        &self,
        key: SemanticModelCallableKey<'_>,
        application: &SemanticModelCallApplication,
        selected_record: Option<(&str, &str)>,
        provider: Option<&str>,
        certified: Option<&str>,
    ) -> Result<CallableCandidates, SemanticModelCallableMatch> {
        let selected_provider = selected_record.map(|(provider, _)| provider);
        let Ok(owners) = self.callable_owner_candidates(key, selected_provider) else {
            return Err(SemanticModelCallableMatch {
                records: Vec::new(),
                possible: None,
                disposition: SemanticModelCallableDisposition::Incomplete(
                    SemanticModelCallableIncompleteReason::InputUnavailable,
                ),
            });
        };
        let owners = match certified {
            Some(certified) => owners_for_certified_provider(owners, certified),
            None => owners,
        };
        if selected_record.is_some() && owners.is_empty() {
            return Err(Self::callable_input_unavailable());
        }
        self.callable_candidates_with_members(
            key,
            application,
            selected_record,
            owners,
            |owner_id| {
                let members = match provider {
                    Some(provider) => self.members_named_for_provider(
                        owner_id,
                        key.member,
                        key.language,
                        provider,
                    ),
                    None => self.members_named_for(owner_id, key.member, key.language),
                };
                if matches!(
                    members.disposition,
                    SemanticModelOverlayDisposition::Open(_)
                ) {
                    Err(())
                } else {
                    Ok(members.records)
                }
            },
        )
    }

    fn callable_candidates_with_members(
        &self,
        key: SemanticModelCallableKey<'_>,
        application: &SemanticModelCallApplication,
        selected_record: Option<(&str, &str)>,
        owners: Vec<Arc<SemanticModelSymbol>>,
        mut members_for: impl FnMut(&str) -> Result<Vec<Arc<SemanticModelSymbol>>, ()>,
    ) -> Result<CallableCandidates, SemanticModelCallableMatch> {
        let Some((_, _, has_spread)) = application.written() else {
            return Err(Self::callable_application_unavailable());
        };
        if owners.is_empty() {
            return Err(SemanticModelCallableMatch {
                records: Vec::new(),
                possible: None,
                disposition: SemanticModelCallableDisposition::Empty,
            });
        }

        // Exact provider selection disambiguates cross-pack owner collisions.
        let owner_model_is_ambiguous =
            selected_record.is_none() && owners.iter().any(|owner| owner.provenance.ambiguous);
        let owner_model_is_partial = owners.iter().any(|owner| {
            CsharpPackFences::new(owner).state() == Completeness::Partial
                || !self.joined_member_inventory_complete(owner)
        });
        let owner_ids = owners
            .iter()
            .map(|owner| owner.id.as_str())
            .collect::<HashSet<_>>();
        let mut family = Vec::new();
        let mut exact_candidates = Vec::new();
        let mut spread_candidates = Vec::new();
        let mut application_mismatches = false;
        let mut missing_signatures = Vec::new();

        for owner_id in owner_ids {
            let members = members_for(owner_id).map_err(|_| Self::callable_input_unavailable())?;
            for member in members {
                if member.language != key.language
                    || member.name != key.member
                    || (selected_record.is_some() && member.owner_id.as_deref() != Some(owner_id))
                    || !member_is_callable(&member)
                    || member_has_receiver(&member) != key.has_receiver
                    || !key.admits_member(&member)
                {
                    continue;
                }
                family.push(member);
            }
        }
        let selected_group = selected_record.and_then(|(provider, record)| {
            family
                .iter()
                .find(|member| {
                    member.provenance.pack_digest == provider
                        && member.provenance.record_id == record
                })
                .map(|member| member.callable_group)
        });
        let grouped = if selected_record.is_some() && selected_group.is_none() {
            None
        } else {
            callable_group_members(&family, selected_group)
        };
        let group_is_known = grouped.is_some();
        if let Some(grouped) = grouped {
            family = grouped;
        }
        for member in &family {
            if selected_record.is_some_and(|(provider, record)| {
                member.provenance.pack_digest != provider || member.provenance.record_id != record
            }) {
                continue;
            }
            let Some(signature) = member.structured_signature.as_ref() else {
                missing_signatures.push(Arc::clone(member));
                continue;
            };
            match bind_semantic_model_arguments(signature, application) {
                SemanticModelArgumentBinding::Exact { .. } => {
                    exact_candidates.push(Arc::clone(member))
                }
                SemanticModelArgumentBinding::PossibleSpread => {
                    spread_candidates.push(Arc::clone(member))
                }
                SemanticModelArgumentBinding::Mismatch => application_mismatches = true,
            }
        }

        // A signature-less member of the same callable family may accept this
        // application. A modeled sibling cannot make that unknown overload
        // disappear, so retain the family as incomplete before selecting any
        // known candidate.
        if !missing_signatures.is_empty() {
            return Err(SemanticModelCallableMatch {
                records: missing_signatures,
                possible: None,
                disposition: SemanticModelCallableDisposition::Incomplete(
                    SemanticModelCallableIncompleteReason::MissingSignature,
                ),
            });
        }

        Ok(CallableCandidates {
            family,
            certified_provider: None,
            group_is_known,
            owners,
            record_selected: selected_record.is_some(),
            owner_model_is_ambiguous,
            owner_model_is_partial,
            exact: exact_candidates,
            spread: spread_candidates,
            application_mismatches,
            has_spread,
        })
    }

    /// Declaration inventory only: E0592 forbids duplicate inherent names on a
    /// non-type-parameterized Rust owner. This does not select a call target;
    /// modeled_members must still check in-scope trait rivals before closing it.
    fn callable_declaration_is_uncertified(
        &self,
        owner: &SemanticModelSymbol,
        member: &SemanticModelSymbol,
    ) -> bool {
        if member.callable_family_complete
            && symbol_exhaustion_allowed(member)
            && symbol_exhaustion_allowed(owner)
        {
            return false;
        }
        let inherent_is_unique = || {
            if member.language != "rust"
                || !matches!(
                    owner.kind,
                    SemanticModelSymbolKind::Class
                        | SemanticModelSymbolKind::Struct
                        | SemanticModelSymbolKind::Enum
                        | SemanticModelSymbolKind::Union
                        | SemanticModelSymbolKind::TypeAlias
                )
                || member.owner_id.as_deref() != Some(owner.id.as_str())
                // An authored partial pack can omit both generic parameters
                // and implemented_trait. Rustdoc extraction enumerates these
                // structural facts; serde defaults in arbitrary packs do not.
                || !owner.provenance.extraction.as_ref().is_some_and(|extraction| {
                    extraction.kind == crate::analyzer::semantic_model::ArtifactExtractionKind::RustdocJsonSet
                        && member.provenance.extraction.as_ref() == Some(extraction)
                })
            {
                return false;
            }
            let Some(active) = self.active_models.as_ref() else {
                return false;
            };
            let Some(declaration) = rust_unconditional_owner_declaration(active, owner) else {
                return false;
            };
            // rustdoc's generic_names includes type and const parameters but
            // excludes lifetimes, so this also admits lifetime-only owners.
            if !declaration.type_parameters.is_empty() {
                return false;
            }
            rust_has_unconditional_member_record(active, member, |record| {
                record.owner == owner.id
                    && record.member_kind == MemberKind::Method
                    && record.implemented_trait.is_none()
            })
        };
        !inherent_is_unique()
    }

    /// Python's complete callable-shape evidence describes one exact
    /// declaration: one candidate with complete shape evidence, and the only
    /// callable of that name and receiver kind under its single owner. Call
    /// binding and external identity admission both use this rule for a
    /// singleton, so an uncertified family never admits a second reading.
    /// The name lookup under the owner must be complete: an open lookup
    /// cannot rule out a competing declaration, so the answer is `false`.
    pub fn python_single_declaration_has_shape(
        &self,
        language: &str,
        member: &str,
        has_receiver: bool,
        candidates: &[Arc<SemanticModelSymbol>],
        owners: &[Arc<SemanticModelSymbol>],
    ) -> bool {
        if language != "python"
            || candidates.len() != 1
            || !candidates[0].has_complete_callable_shape_evidence()
            || owners.len() != 1
        {
            return false;
        }
        let same_named = self.members_named_for(&owners[0].id, member, language);
        if matches!(
            same_named.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ) {
            return false;
        }
        same_named
            .records
            .into_iter()
            .filter(|candidate| {
                candidate.language == language
                    && candidate.name == member
                    && member_is_callable(candidate)
                    && member_has_receiver(candidate) == has_receiver
            })
            .eq(candidates.iter().cloned())
    }

    /// Classify collected candidates as one answer: unique, a shared binding
    /// layout, a conflict, or a typed incomplete reason.
    fn callable_match_for_candidates(
        &self,
        key: SemanticModelCallableKey<'_>,
        candidates: CallableCandidates,
        application: &SemanticModelCallApplication,
    ) -> SemanticModelCallableMatch {
        let CallableCandidates {
            family,
            certified_provider: _,
            group_is_known,
            owners,
            record_selected,
            owner_model_is_ambiguous,
            owner_model_is_partial,
            exact: exact_candidates,
            spread: spread_candidates,
            application_mismatches,
            has_spread,
        } = candidates;

        // A spread's actual cardinality is unknown, so even a compatible
        // variadic declaration can produce formal rows only after expansion.
        // Keep the candidate visible in the incomplete match rather than
        // promoting its structured signature to exact binding rows.
        let candidates = if exact_candidates.is_empty() {
            spread_candidates
        } else {
            exact_candidates
        };

        if candidates.is_empty() {
            return SemanticModelCallableMatch {
                records: Vec::new(),
                possible: None,
                disposition: if application_mismatches || owner_model_is_partial || record_selected
                {
                    SemanticModelCallableDisposition::Incomplete(if application_mismatches {
                        SemanticModelCallableIncompleteReason::ApplicationMismatch
                    } else if record_selected {
                        SemanticModelCallableIncompleteReason::InputUnavailable
                    } else {
                        SemanticModelCallableIncompleteReason::PartialModel
                    })
                } else {
                    SemanticModelCallableDisposition::Empty
                },
            };
        }

        if owners.len() != 1 {
            return SemanticModelCallableMatch {
                records: candidates,
                possible: None,
                disposition: SemanticModelCallableDisposition::Conflict,
            };
        }

        let joined_owner = owners.iter().any(|owner| owner.is_authored_joined_owner());
        let candidate_model_is_ambiguous = (!record_selected || joined_owner)
            && candidates
                .iter()
                .any(|candidate| candidate.composed_identity().ambiguous);
        let uncertified = |candidate: &Arc<SemanticModelSymbol>| {
            self.callable_declaration_is_uncertified(&owners[0], candidate)
        };
        let candidate_model_is_partial = family.iter().any(|candidate| {
            candidate.provenance.completeness == SemanticModelCompleteness::Partial
                && uncertified(candidate)
        });
        let callable_family_is_complete = !family.iter().any(uncertified);
        // Python's complete callable-shape evidence describes one exact
        // declaration. It can bind that declaration without claiming that
        // the partial pack enumerates its overload family.
        let python_single_declaration_has_shape = self.python_single_declaration_has_shape(
            key.language,
            key.member,
            key.has_receiver,
            &candidates,
            &owners,
        );
        // Rust trait declarations enumerate their own methods even in a partial
        // artifact pack. This closes declaration binding, never implementation dispatch.
        let rust_trait_declaration_is_closed = key.language == "rust"
            && owners.len() == 1
            && owners[0].kind == SemanticModelSymbolKind::Trait
            && candidates.len() == 1;
        // Preserve all answers the existing family rules can certify. The
        // runtime slot is only an alternative to their incomplete result.
        let family_is_uncertified = !python_single_declaration_has_shape
            && !rust_trait_declaration_is_closed
            && ((owner_model_is_partial && !callable_family_is_complete)
                || candidate_model_is_partial);
        // Stub extraction enumerates declarations without certifying their
        // overload family. Authored families retain the existing rules.
        let stub_slot_family =
            !callable_family_is_complete && runtime_slot_family_id(&family).is_some();
        if stub_slot_family
            && application
                .written()
                .is_some_and(|(_, named, spread)| !named.is_empty() || spread)
        {
            return SemanticModelCallableMatch {
                records: candidates,
                possible: None,
                disposition: SemanticModelCallableDisposition::Incomplete(
                    SemanticModelCallableIncompleteReason::PartialModel,
                ),
            };
        }
        // #10761 leaves uncertified overload families possible because in
        // many languages overloads are different callees. A language hook can
        // instead prove that one namespace slot holds one runtime callable;
        // the signatures remain individually unselected and uncertified. Only
        // written positional actuals can use this identity: a missing overload
        // may change names, defaults, and keyword or spread applicability.
        if stub_slot_family
            && !record_selected
            && group_is_known
            && !owner_model_is_ambiguous
            && !candidate_model_is_ambiguous
            && !has_spread
            && application
                .written()
                .is_some_and(|(_, named, spread)| named.is_empty() && !spread)
            && candidates.len() == family.len()
            && family
                .iter()
                .all(|member| !member.composed_identity().ambiguous)
        {
            let named = self.members_named_for(&owners[0].id, key.member, key.language);
            let same_members =
                !matches!(named.disposition, SemanticModelOverlayDisposition::Open(_))
                    && named.records.len() == family.len()
                    && named.records.iter().all(|member| {
                        member_is_callable(member)
                            && family.iter().any(|candidate| {
                                candidate.id == member.id
                                    && candidate.provenance.pack_digest
                                        == member.provenance.pack_digest
                            })
                    });
            let signatures = family
                .iter()
                .filter_map(|member| member.structured_signature.as_ref())
                .collect::<Vec<_>>();
            if same_members
                && signatures.len() == family.len()
                && signatures.iter().all(|signature| {
                    signature
                        .parameters
                        .iter()
                        .all(|parameter| !parameter.variadic)
                })
                && signatures.iter().all(|signature| {
                    binding_layouts_match(signatures[0], signature)
                        && signature
                            .parameters
                            .iter()
                            .zip(&signatures[0].parameters)
                            .all(|(left, right)| left.name == right.name)
                })
                && signatures[0].parameters.iter().all(|parameter| {
                    parameter.name.is_some()
                        || parameter.passing_mode == ParameterPassingMode::PositionalOnly
                })
            {
                return SemanticModelCallableMatch {
                    records: family,
                    possible: None,
                    disposition: SemanticModelCallableDisposition::RuntimeSlotLayout,
                };
            }
        }
        let structural = || {
            let signatures = candidates
                .iter()
                .map(|candidate| {
                    candidate
                        .structured_signature
                        .as_ref()
                        .expect("candidate filtering requires a signature")
                })
                .collect::<Vec<_>>();
            if let Some((ordinal, _)) = signatures.iter().find_map(|signature| {
                signature
                    .parameters
                    .iter()
                    .enumerate()
                    .find(|(_, parameter)| {
                        parameter.name.is_none()
                            && parameter.passing_mode != ParameterPassingMode::PositionalOnly
                    })
            }) {
                SemanticModelCallableDisposition::Incomplete(
                    SemanticModelCallableIncompleteReason::MissingFormalName { ordinal },
                )
            } else if candidates.len() == 1 {
                SemanticModelCallableDisposition::Unique
            } else if signatures[1..]
                .iter()
                .all(|signature| binding_layouts_match(signatures[0], signature))
            {
                SemanticModelCallableDisposition::CompatibleLayout
            } else {
                SemanticModelCallableDisposition::Conflict
            }
        };
        let mut possible = None;
        let disposition =
            if !group_is_known || owner_model_is_ambiguous || candidate_model_is_ambiguous {
                SemanticModelCallableDisposition::Incomplete(
                    SemanticModelCallableIncompleteReason::AmbiguousModel,
                )
            } else if family_is_uncertified || stub_slot_family {
                // The known members still answer the application; only the
                // family's completeness is unproven, so offer that answer as a
                // possible one (#10761). A spread or an unnamed formal leaves
                // even the known members undecided.
                if !has_spread {
                    possible = Some(structural()).filter(|answer| {
                        matches!(
                            answer,
                            SemanticModelCallableDisposition::Unique
                                | SemanticModelCallableDisposition::CompatibleLayout
                                | SemanticModelCallableDisposition::Conflict
                        )
                    });
                }
                SemanticModelCallableDisposition::Incomplete(
                    SemanticModelCallableIncompleteReason::PartialModel,
                )
            } else if has_spread {
                SemanticModelCallableDisposition::Incomplete(
                    SemanticModelCallableIncompleteReason::UnexpandedSpread,
                )
            } else {
                structural()
            };

        SemanticModelCallableMatch {
            records: candidates,
            disposition,
            possible,
        }
    }

    /// Only a proven schema-29 Rust facade route needs selected defining-pack
    /// row lookup. Ordinary selected calls retain owner-ID member matching.
    pub fn callable_for_selected_rust_reexport_application(
        &self,
        key: SemanticModelCallableKey<'_>,
        application: &SemanticModelCallApplication,
        selected_record: (&str, &str),
        cancellation: Option<&crate::CancellationToken>,
    ) -> SemanticModelCallableMatch {
        if application.written().is_none() {
            return Self::callable_application_unavailable();
        }
        let provider = selected_record.0;
        let owners = match self.rust_reexport_selected_symbols_with_cancellation(
            key.owner,
            provider,
            cancellation,
        ) {
            Ok(owners) => owners
                .into_iter()
                .filter(|owner| owner.owner_id.is_none())
                .collect(),
            Err(_) => return Self::callable_input_unavailable(),
        };
        self.callable_for_selected_application_with_members(
            key,
            application,
            Some(selected_record),
            owners,
            |_owner_id| {
                let path = format!("{}.{}", key.owner, key.member);
                self.rust_reexport_selected_symbols(&path, provider)
                    .map_err(|_| ())
            },
        )
    }

    /// Match members of the exact owner selected through a facade type route.
    pub fn callable_for_rust_reexported_owner_application(
        &self,
        key: SemanticModelCallableKey<'_>,
        application: &SemanticModelCallApplication,
        owner: Arc<SemanticModelSymbol>,
    ) -> SemanticModelCallableMatch {
        let digest = owner.provenance.pack_digest.clone();
        self.callable_for_selected_application_with_members(
            key,
            application,
            None,
            vec![owner],
            |owner_id| {
                let members = self.members_of_for(owner_id, "rust");
                if matches!(
                    members.disposition,
                    SemanticModelOverlayDisposition::Open(_)
                ) {
                    Err(())
                } else {
                    Ok(members
                        .records
                        .into_iter()
                        .filter(|member| member.provenance.pack_digest == digest)
                        .collect())
                }
            },
        )
    }

    fn callable_application_unavailable() -> SemanticModelCallableMatch {
        SemanticModelCallableMatch {
            records: Vec::new(),
            possible: None,
            disposition: SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::ApplicationUnavailable,
            ),
        }
    }

    fn callable_input_unavailable() -> SemanticModelCallableMatch {
        SemanticModelCallableMatch {
            records: Vec::new(),
            possible: None,
            disposition: SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::InputUnavailable,
            ),
        }
    }

    fn callable_for_selected_application_with_members(
        &self,
        key: SemanticModelCallableKey<'_>,
        application: &SemanticModelCallApplication,
        selected_record: Option<(&str, &str)>,
        owners: Vec<Arc<SemanticModelSymbol>>,
        members_for: impl FnMut(&str) -> Result<Vec<Arc<SemanticModelSymbol>>, ()>,
    ) -> SemanticModelCallableMatch {
        let mut candidates = match self.callable_candidates_with_members(
            key,
            application,
            selected_record,
            owners,
            members_for,
        ) {
            Ok(candidates) => candidates,
            Err(answered) => return answered,
        };
        candidates.prefer_declared_parameter_count(key.parameter_count);
        let mut matched = self.callable_match_for_candidates(key, candidates, application);
        // This facade route provides only exact declaration binding.
        matched.possible = None;
        matched
    }

    /// The one pack that answers a callable several active packs declare.
    ///
    /// A generated typeshed stub and a reviewed declaration pack may both
    /// declare one Python standard-library function or method (#14548). The
    /// overlay gives both the same owner, so their records would compete as
    /// one conflicting family. When exactly one pack certifies the member's
    /// callable family complete and every other pack's records for it are
    /// uncertified, the certifying pack answers: an uncertified record neither
    /// binds nor blocks a certified one (the rule #12534 states). `None` when
    /// one pack declares the callable, when no pack or more than one pack
    /// certifies it, or when a read is open; callers then keep their own
    /// disposition.
    ///
    /// Certification is the one call binding uses to close a family
    /// ([`Self::callable_declaration_is_uncertified`], as in
    /// `callable_match_for_candidates`): the member's explicit
    /// `callable_family_complete`, or Rust's inherent uniqueness. A pack's
    /// `complete` provenance claims its declared surface, not each callable's
    /// overload set, so it does not certify here; a generated typeshed pack is
    /// `complete` while its overloads stay an open family.
    pub fn certified_callable_provider(&self, key: SemanticModelCallableKey<'_>) -> Option<String> {
        // `callable_family_complete` certifies one declared arity. Only where a
        // member name is one runtime callable do the other packs' records of
        // other arities describe the certified callable, not a distinct one.
        // A language without a registered support answers the hook's default.
        if !Language::from_config_label(key.language)
            .and_then(crate::analyzer::languages::language_support)
            .is_some_and(|support| support.member_name_is_one_runtime_callable())
        {
            return None;
        }
        let owners = self.callable_owner_candidates(key, None).ok()?;
        // Distinct owners sharing a name or alias are not one runtime callable.
        if owners.iter().any(|owner| owner.id != owners[0].id) {
            return None;
        }
        // Pack digest -> whether any record that pack declares certifies. A
        // pack that certifies one arity competes with every other certifying
        // pack, whatever else it declares.
        let mut packs = HashMap::<String, bool>::default();
        for owner in &owners {
            let members = self.members_named_for(&owner.id, key.member, key.language);
            if matches!(
                members.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ) {
                return None;
            }
            for member in members.records {
                if member.name != key.member
                    || !member_is_callable(&member)
                    || member_has_receiver(&member) != key.has_receiver
                    || !key.admits_member(&member)
                {
                    continue;
                }
                let certified = !self.callable_declaration_is_uncertified(owner, &member);
                *packs
                    .entry(member.provenance.pack_digest.clone())
                    .or_insert(false) |= certified;
            }
        }
        if packs.len() < 2 {
            return None;
        }
        let mut certified = packs
            .into_iter()
            .filter_map(|(pack, certified)| certified.then_some(pack));
        let pack = certified.next()?;
        certified.next().is_none().then_some(pack)
    }

    /// The records a qualified callable locator selects, narrowed to the pack
    /// [`Self::certified_callable_provider`] selects for call binding, so the
    /// locator names the declaration calls bind to. `None` leaves the records
    /// as they are, when no pack certifies the callable. `Some` of no records
    /// means the name reaches the callable only through another pack's
    /// records, such as an alias only that pack declares: calls bind to the
    /// certifying pack, so no identity of the name matches them, and the
    /// caller reports the locator ambiguous.
    pub fn certified_callable_locator_records(
        &self,
        records: &[Arc<SemanticModelSymbol>],
    ) -> Option<Vec<Arc<SemanticModelSymbol>>> {
        let first = records.first()?;
        let owner_id = first.owner_id.as_deref()?;
        if !records.iter().all(|record| {
            member_is_callable(record)
                && record.owner_id.as_deref() == Some(owner_id)
                && record.language == first.language
                && record.name == first.name
                && member_has_receiver(record) == member_has_receiver(first)
                && (first.language != "ruby" || record.is_static == first.is_static)
        }) {
            return None;
        }
        let owner = self
            .symbols_with_id_in_family(owner_id, &first.language)
            .records
            .into_iter()
            .next()?;
        let provider = self.certified_callable_provider(
            SemanticModelCallableKey::new(
                &first.language,
                &owner.qualified_name,
                &first.name,
                member_has_receiver(first),
                0,
            )
            .with_ruby_member_domain((first.language == "ruby").then_some(first.is_static)),
        )?;
        Some(
            records
                .iter()
                .filter(|record| record.provenance.pack_digest == provider)
                .cloned()
                .collect(),
        )
    }

    /// Owners with the requested callable member are the only owners that can
    /// make a callable lookup ambiguous. A generated C header module and a
    /// typedef or class may deliberately share a qualified name (for example
    /// `sqlite3`); the unrelated type must not conflict with the module's
    /// file-scope function declarations. If no owner publishes that member,
    /// retain the exact owners so their partial coverage cannot become an
    /// empty, complete callable result.
    /// `Err` means an owner or member lookup for the key's language was open,
    /// so the candidate set may be partial.
    fn callable_owner_candidates(
        &self,
        key: SemanticModelCallableKey<'_>,
        selected_provider: Option<&str>,
    ) -> Result<
        Vec<Arc<SemanticModelSymbol>>,
        brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen,
    > {
        let named = self.symbols_named_for(key.owner, key.language);
        if let SemanticModelOverlayDisposition::Open(open) = named.disposition {
            return Err(open);
        }
        // A selected provider restricts the owners before any family check, so an unrelated
        // pack's open family cannot block a callable already selected from another pack.
        let mut owners = Vec::new();
        for owner in named.records {
            if owner.owner_id.is_some()
                || (owner.qualified_name != key.owner
                    && !owner.aliases.iter().any(|alias| alias == key.owner))
            {
                continue;
            }
            if let Some(provider) = selected_provider
                && owner.provenance.pack_digest != provider
            {
                let Some(contributor) = owner
                    .semantic_contributors
                    .iter()
                    .find(|p| p.pack_digest == provider && p.record_id == owner.id)
                else {
                    continue;
                };
                if !owner.is_authored_joined_owner() {
                    continue;
                }
                let unavailable = || {
                    brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::content_for_realm("selected callable owner mapping unavailable", key.language)
                };
                let active = self.active_models().ok_or_else(unavailable)?;
                let cancellation =
                    crate::analyzer::i_analyzer::current_query_cancellation().unwrap_or_default();
                let reference = ModelSymbolRef {
                    symbol_id: owner.id.clone(),
                    provider: ModelProvider::from(contributor),
                };
                let mapping = self.model_canonical_ref(
                    &reference,
                    &active.model_provider_selection(),
                    &cancellation,
                );
                if cancellation.is_cancelled() {
                    crate::analyzer::i_analyzer::record_current_query_incomplete(
                        crate::analyzer::QueryReadIncomplete::Cancelled,
                    );
                }
                if !matches!(mapping, Ok(ModelRefMapping::Mapped(ref mapped)) if *mapped == owner.composed_identity().representative)
                {
                    return Err(unavailable());
                }
            }
            owners.push(owner);
        }
        let mut matching = Vec::new();
        for owner in &owners {
            let members = match selected_provider {
                Some(provider) => {
                    self.members_named_for_provider(&owner.id, key.member, key.language, provider)
                }
                None => self.members_named_for(&owner.id, key.member, key.language),
            };
            if let SemanticModelOverlayDisposition::Open(open) = members.disposition {
                return Err(open);
            }
            if members.records.into_iter().any(|member| {
                member.name == key.member
                    && member_is_callable(&member)
                    && member_has_receiver(&member) == key.has_receiver
                    && key.admits_member(&member)
            }) {
                matching.push(Arc::clone(owner));
            }
        }
        Ok(if matching.is_empty() {
            owners
        } else {
            matching
        })
    }

    pub fn search(
        &self,
        patterns: &crate::analyzer::SearchSymbolPatternBatch,
    ) -> Vec<Arc<SemanticModelSymbol>> {
        self.search_with_limit(patterns, usize::MAX, None).0
    }

    pub fn search_with_limit(
        &self,
        patterns: &crate::analyzer::SearchSymbolPatternBatch,
        limit: usize,
        cancellation: Option<&crate::CancellationToken>,
    ) -> (Vec<Arc<SemanticModelSymbol>>, usize, bool) {
        self.search_with_limit_filter(patterns, limit, cancellation, |_| true)
    }

    pub fn search_with_limit_filter(
        &self,
        patterns: &crate::analyzer::SearchSymbolPatternBatch,
        limit: usize,
        cancellation: Option<&crate::CancellationToken>,
        include: impl Fn(&SemanticModelSymbol) -> bool,
    ) -> (Vec<Arc<SemanticModelSymbol>>, usize, bool) {
        self.search_with_limit_filter_scoped(patterns, limit, cancellation, None, include)
    }

    pub fn search_with_limit_filter_in_family(
        &self,
        patterns: &crate::analyzer::SearchSymbolPatternBatch,
        limit: usize,
        cancellation: Option<&crate::CancellationToken>,
        language: &str,
        include: impl Fn(&SemanticModelSymbol) -> bool,
    ) -> (Vec<Arc<SemanticModelSymbol>>, usize, bool) {
        self.search_with_limit_filter_scoped(
            patterns,
            limit,
            cancellation,
            Some(brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                language,
            )),
            include,
        )
    }

    /// Select augmentation roots, stopping at the cap in stable source order.
    /// Unlike counted search, this surface does not compute an uncapped total.
    pub fn augmentation_symbols(
        &self,
        patterns: &crate::analyzer::SearchSymbolPatternBatch,
        limit: usize,
        language: Option<&str>,
        include: impl Fn(&SemanticModelSymbol) -> bool,
    ) -> (Vec<Arc<SemanticModelSymbol>>, bool) {
        let realm = language.map(brokk_bifrost_core::analyzer::model::semantic_pack_realm);
        let Some(value) = self
            .row_source
            .as_ref()
            .and_then(|rows| rows.indexed_inputs(realm))
        else {
            let (records, _, complete) =
                self.search_with_limit_filter_scoped(patterns, limit, None, realm, include);
            return (records, complete);
        };
        if search_cancelled(None) {
            return (Vec::new(), false);
        }
        let decoded = self.symbols.iter().map(SearchSymbolRef::Shared);
        let mut last_row = None;
        let resident = value
            .ordered_symbols()
            .filter(|symbol| {
                let distinct = last_row != Some(*symbol);
                last_row = Some(*symbol);
                distinct
            })
            .map(SearchSymbolRef::Borrowed)
            .peekable();
        let mut candidates = crate::analyzer::store::active_models::ordered_semantic_results(
            decoded,
            resident,
            |a, b| composition::symbol_source_order(a, b),
        );
        let mut result = Vec::new();
        while result.len() < limit {
            if search_cancelled(None) {
                return (result, false);
            }
            let Some(symbol) = candidates.next() else {
                break;
            };
            let matched = realm.is_none_or(|realm| {
                brokk_bifrost_core::analyzer::model::semantic_pack_realm(&symbol.language) == realm
            }) && symbol.externally_visible()
                && (patterns.is_match(&symbol.name)
                    || patterns.is_match(&symbol.qualified_name)
                    || symbol.aliases.iter().any(|alias| patterns.is_match(alias)))
                && include(&symbol);
            if matched {
                result.push(symbol.to_shared());
            }
        }
        (result, true)
    }

    fn search_with_limit_filter_scoped(
        &self,
        patterns: &crate::analyzer::SearchSymbolPatternBatch,
        limit: usize,
        cancellation: Option<&crate::CancellationToken>,
        realm: Option<&str>,
        include: impl Fn(&SemanticModelSymbol) -> bool,
    ) -> (Vec<Arc<SemanticModelSymbol>>, usize, bool) {
        let consume = |rows: Vec<SearchSymbolRef<'_>>, complete: bool| {
            let mut records = Vec::new();
            let mut total = 0usize;
            // A cancelled search, by its own token or the enclosing operation's, is
            // reported by the cancellation itself; an incomplete row answer without
            // one means the JVM part was open.
            if !complete && !search_cancelled(cancellation) {
                crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(
                    crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                        "semantic-model search is open: row-backed candidates are missing".into(),
                    ),
                );
            }
            let candidates = crate::analyzer::store::active_models::merge_ordered_semantic_results(
                self.symbols.iter().map(SearchSymbolRef::Shared),
                rows,
                |a, b| composition::symbol_source_order(a, b),
            );
            for symbol in &candidates {
                if realm.is_some_and(|realm| {
                    brokk_bifrost_core::analyzer::model::semantic_pack_realm(&symbol.language)
                        != realm
                }) {
                    continue;
                }
                if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
                    return (records, total, false);
                }
                let matched = patterns.is_match(&symbol.name)
                    || patterns.is_match(&symbol.qualified_name)
                    || symbol.aliases.iter().any(|alias| patterns.is_match(alias));
                if matched && symbol.externally_visible() && include(symbol) {
                    total = total.saturating_add(1);
                    if records.len() < limit {
                        records.push(symbol.to_shared());
                    }
                }
            }
            (records, total, complete)
        };
        match &self.row_source {
            Some(rows) => rows.with_search_symbols(patterns, cancellation, realm, consume),
            None => consume(Vec::new(), true),
        }
    }

    pub fn relations_from(&self, id: &str) -> SemanticModelOverlayMatch<SemanticModelRelation> {
        let decoded = self.relation_match(self.relations_from.get(id));
        Self::reported(match &self.row_source {
            Some(rows) => Self::merge_relation_answers(decoded, rows.relations_from(id)),
            None => decoded,
        })
    }

    pub fn relations_to(&self, id: &str) -> SemanticModelOverlayMatch<SemanticModelRelation> {
        let decoded = self.relation_match(self.relations_to.get(id));
        Self::reported(match &self.row_source {
            Some(rows) => Self::merge_relation_answers(decoded, rows.relations_to(id)),
            None => decoded,
        })
    }

    pub fn relations_from_for(
        &self,
        id: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelRelation> {
        self.relations_from_many_for(&[id.to_owned()], language)
            .pop()
            .expect("one ID, one answer")
    }

    /// `relations_from_for` of each ID, in order. The row part reads the IDs
    /// together, so a level of a hierarchy walk costs a few set reads and not
    /// one lookup per ID.
    pub fn relations_from_many_for(
        &self,
        ids: &[String],
        language: &str,
    ) -> Vec<SemanticModelOverlayMatch<SemanticModelRelation>> {
        let rows = self.row_source.as_ref().map(|rows| {
            rows.relations_from_many(
                ids,
                Some(brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    language,
                )),
            )
        });
        let mut rows = rows.map(Vec::into_iter);
        ids.iter()
            .map(|id| {
                let decoded = self.relation_match_in_family(self.relations_from.get(id), language);
                Self::reported(match rows.as_mut() {
                    Some(rows) => Self::merge_relation_answers(
                        decoded,
                        rows.next().expect("one answer per ID"),
                    ),
                    None => decoded,
                })
            })
            .collect()
    }

    /// Incoming packs are realm-separated; cross-language acceptance stays within JVM.
    pub fn relations_to_for(
        &self,
        id: &str,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelRelation> {
        let decoded = self.relation_match_in_family(self.relations_to.get(id), language);
        Self::reported(match &self.row_source {
            Some(rows) => Self::merge_relation_answers(
                decoded,
                rows.relations_to_scoped(
                    id,
                    Some(brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                        language,
                    )),
                ),
            ),
            None => decoded,
        })
    }

    fn merge_relation_answers(
        decoded: SemanticModelOverlayMatch<SemanticModelRelation>,
        (rows, open): (
            Vec<Arc<SemanticModelRelation>>,
            Option<brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen>,
        ),
    ) -> SemanticModelOverlayMatch<SemanticModelRelation> {
        let records = crate::analyzer::store::active_models::merge_ordered_semantic_results(
            decoded.records,
            rows,
            |a, b| composition::relation_source_order(a, b),
        );
        let disposition = if let Some(open) = open {
            SemanticModelOverlayDisposition::Open(open)
        } else if records.is_empty() {
            SemanticModelOverlayDisposition::Empty
        } else if records.iter().any(|r| r.provenance.ambiguous) {
            SemanticModelOverlayDisposition::Conflict
        } else {
            SemanticModelOverlayDisposition::Unique
        };
        SemanticModelOverlayMatch {
            records,
            disposition,
        }
    }

    /// Resolve a model type's transitive ancestors without materializing
    /// universal-root edges for every declaration in the overlay.
    pub fn ancestors_of(&self, symbol: &SemanticModelSymbol) -> SemanticModelAncestry {
        self.walk_ancestry(symbol).0
    }

    /// Project definite records and uncertainty without changing legacy readers.
    pub fn ancestry_answer(&self, symbol: &SemanticModelSymbol) -> SemanticModelAncestryAnswer {
        self.walk_ancestry(symbol).1
    }

    fn walk_ancestry(
        &self,
        symbol: &SemanticModelSymbol,
    ) -> (SemanticModelAncestry, SemanticModelAncestryAnswer) {
        const REDACTED_HIERARCHY: &str = "JVM hierarchy evidence is incomplete";
        const UNACCOUNTED_EXTRACTION: &str = "JVM extraction evidence is incomplete";
        let mut records = Vec::new();
        let mut defects = Vec::new();
        let mut answer = SemanticModelAncestryAnswer::default();
        let mut queue = VecDeque::from([(None, None)]);
        let mut seen = HashSet::from_iter([symbol.id.clone()]);
        let mut definite = HashSet::from_iter([symbol.id.clone()]);
        let mut projected = HashSet::default();
        let mut conflict = symbol.provenance.ambiguous;
        let mut fence_open = None;
        let mut open = None;
        let mut redacted_hierarchy = false;
        let mut extraction_open = false;
        // Request-local evidence lets a later definite diamond path promote
        // a previously ambiguous record without resolving its edges again.
        // The first expansion alone contributes to the legacy projection.
        let mut steps: HashMap<String, ModelAncestryStep> = HashMap::default();
        let mut expanded: HashSet<String> = HashSet::default();
        while !queue.is_empty() {
            // One level at a time: the direct relations of every unit of the
            // level are read together, then the level is expanded in queue order.
            let mut pending = Vec::new();
            for (unit, _) in &queue {
                let unit: &SemanticModelSymbol = unit.as_deref().unwrap_or(symbol);
                if !steps.contains_key(&unit.id)
                    && !pending
                        .iter()
                        .any(|p: &&SemanticModelSymbol| p.id == unit.id)
                {
                    pending.push(unit);
                }
            }
            let fetched = self.direct_ancestry_steps(&pending);
            let fetched = pending
                .iter()
                .map(|unit| unit.id.clone())
                .zip(fetched)
                .collect::<Vec<_>>();
            steps.extend(fetched);
            for _ in 0..queue.len() {
                let (unit, inherited_boundary) = queue.pop_front().expect("level entry");
                let unit: &SemanticModelSymbol = unit.as_deref().unwrap_or(symbol);
                let first = expanded.insert(unit.id.clone());
                let step = &steps[&unit.id];
                if fence_open.is_none() {
                    fence_open = CsharpPackFences::new(unit).supertypes_open();
                }
                if first {
                    if !extraction_open && self.pack_loss_receipt_open(&unit.provenance.pack_digest)
                    {
                        extraction_open = true;
                        answer.missing.push(UNACCOUNTED_EXTRACTION.to_owned());
                    }
                    if self.jvm_hierarchy_projection_open(unit) {
                        redacted_hierarchy = true;
                        defects.push(SemanticModelUnresolvedEdge {
                            from: unit.qualified_name.clone(),
                            to: String::new(),
                            defect: SemanticModelEdgeDefect::RelationsOpen,
                        });
                        answer.missing.push(REDACTED_HIERARCHY.to_owned());
                    }
                    conflict |=
                        step.flattened.disposition == SemanticModelOverlayDisposition::Conflict;
                    if let SemanticModelOverlayDisposition::Open(step_open) =
                        &step.flattened.disposition
                    {
                        open.get_or_insert(*step_open);
                    }
                    defects.extend(step.flattened.defects.iter().cloned());
                }
                let clean = inherited_boundary.is_none() || definite.contains(&unit.id);
                let project = clean && projected.insert(unit.id.clone());
                let offset = answer.alternatives.len();
                if project {
                    answer
                        .alternatives
                        .extend(step.alternatives.iter().cloned());
                    answer.missing.extend(step.missing.iter().cloned());
                }
                for (ancestor, boundary) in step.flattened.records.iter().zip(&step.boundaries) {
                    let fresh = first && seen.insert(ancestor.id.clone());
                    if fresh {
                        records.push(Arc::clone(ancestor));
                        let boundary = if clean {
                            boundary.map(|index| offset + index)
                        } else {
                            inherited_boundary
                        };
                        queue.push_back((Some(Arc::clone(ancestor)), boundary));
                    }
                    if project
                        && boundary.is_none()
                        && definite.insert(ancestor.id.clone())
                        && !fresh
                        && expanded.contains(&ancestor.id)
                    {
                        queue.push_back((Some(Arc::clone(ancestor)), None));
                    }
                }
            }
        }
        answer.records = records
            .iter()
            .filter(|record| definite.contains(&record.id))
            .cloned()
            .collect();
        let disposition = if let Some(open) = open {
            SemanticModelOverlayDisposition::Open(open)
        } else if conflict {
            SemanticModelOverlayDisposition::Conflict
        } else if let Some(open) = fence_open {
            crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("semantic-model ancestry is open: {}", open.reason).into(),
                ),
            );
            SemanticModelOverlayDisposition::Open(open)
        } else if redacted_hierarchy || extraction_open {
            SemanticModelOverlayDisposition::Open(
                brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::jvm(
                    if redacted_hierarchy {
                        REDACTED_HIERARCHY
                    } else {
                        UNACCOUNTED_EXTRACTION
                    },
                ),
            )
        } else if records.is_empty() {
            SemanticModelOverlayDisposition::Empty
        } else {
            SemanticModelOverlayDisposition::Unique
        };
        if let Some(open) = fence_open {
            answer
                .missing
                .push(format!("semantic-model ancestry is open: {}", open.reason));
        }
        (
            SemanticModelAncestry {
                records,
                disposition,
                defects,
            },
            answer,
        )
    }

    // Whole-pack completeness cannot certify an edge removed from the ordinary
    // projection. Compare only the selected provider's public and private owner;
    // no private target name is exposed through the resulting open reason.
    fn jvm_hierarchy_projection_open(&self, owner: &SemanticModelSymbol) -> bool {
        if !matches!(owner.language.as_str(), "java" | "kotlin" | "scala")
            || owner.supertypes_complete
        {
            return false;
        }
        let Some(active) = self.active_models() else {
            return false;
        };
        let mut found = false;
        let mut modern = false;
        let mut no_private_facts = true;
        for shard in active.shards.iter().filter(|shard| {
            shard.manifest.semantic_sha256 == owner.provenance.pack_digest
                && shard.manifest.language == owner.language
        }) {
            found = true;
            modern |= shard.manifest.schema_version >= 48;
            no_private_facts &= shard
                .hidden_ids
                .as_ref()
                .is_some_and(|hidden| hidden.ids.is_empty() && hidden.fqns.is_empty());
        }
        if !found {
            return true;
        }
        if !modern || no_private_facts {
            return false;
        }
        let answers = active.all_type_records_with_id(&owner.id);
        if answers.jvm_open.is_some() {
            return true;
        }
        let mut matches = answers
            .rows
            .filter(|record| record.shard.manifest.semantic_sha256 == owner.provenance.pack_digest);
        let Some(public) = matches.next() else {
            return true;
        };
        if matches.next().is_some() {
            return true;
        }
        let provider = public.shard.inventory_provider_id();
        let Ok(originals) = brokk_bifrost_resolution_api::active_models::provider_hierarchy_owners(
            active,
            &provider,
            &owner.id,
            &owner.language,
        ) else {
            return true;
        };
        let [original] = originals.as_slice() else {
            return true;
        };
        public.record.hierarchy != original.record.hierarchy
            || public
                .record
                .jvm_inventory
                .as_ref()
                .map(|inventory| &inventory.supertypes)
                != original
                    .record
                    .jvm_inventory
                    .as_ref()
                    .map(|inventory| &inventory.supertypes)
    }

    /// One type's whole inherited surface, gated on the three conditions a
    /// member-absence proof needs.
    ///
    /// The owner leads the closure because its own members are part of the
    /// surface, and its own provenance is subject to the same gate as every
    /// ancestor's.
    pub fn owner_surface(&self, owner: &Arc<SemanticModelSymbol>) -> SemanticModelOwnerSurface {
        let ancestry = self.ancestors_of(owner);
        let mut closure = Vec::with_capacity(ancestry.records.len().saturating_add(1));
        closure.push(Arc::clone(owner));
        closure.extend(ancestry.records);
        // Edges first: a base nothing published is the most specific reason a
        // surface is short, and the one a suppression detail should name.
        let mut gaps = ancestry
            .defects
            .into_iter()
            .map(SemanticModelSurfaceGap::UnresolvedEdge)
            .collect::<Vec<_>>();
        for record in &closure {
            if record.provenance.ambiguous {
                gaps.push(SemanticModelSurfaceGap::AmbiguousType {
                    qualified_name: record.qualified_name.clone(),
                });
            }
            // A producer that could not enumerate a type's whole surface marks
            // its pack partial, which also covers every edge it never
            // recorded: an unrecorded base cannot show up as a defect.
            let fences = CsharpPackFences::new(record);
            // A v48 extracted JVM pack can claim Complete while its receipt
            // fails to account for all losses. Its missing declarations or
            // edges remain unknown even if this visible owner is complete.
            let receipt_open = self.pack_loss_receipt_open(&record.provenance.pack_digest);
            if receipt_open
                || !fences.owner_surface_complete()
                || !fences.supertypes_complete()
                || !self.joined_member_inventory_complete(record)
            {
                gaps.push(SemanticModelSurfaceGap::PartialType {
                    qualified_name: record.qualified_name.clone(),
                });
            }
        }
        SemanticModelOwnerSurface { closure, gaps }
    }

    /// Return the active universal root for a language that has one, when it is
    /// uniquely present. The name indexes are already retained by the overlay,
    /// so this lazy lookup is cheaper than another per-type cache or authored
    /// edge.
    pub fn universal_root_for_language(
        &self,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let Some(root) = universal_root_name_for_language(language) else {
            return self.symbol_match(None);
        };
        self.symbols_named_for(root, language)
    }

    fn direct_ancestors_of(&self, symbol: &SemanticModelSymbol) -> SemanticModelAncestry {
        self.direct_ancestry_steps(&[symbol])
            .pop()
            .expect("one symbol, one step")
            .flattened
    }

    /// The direct step of each symbol, in order. The symbols' relations are read
    /// together, one batch per language.
    fn direct_ancestry_steps(&self, symbols: &[&SemanticModelSymbol]) -> Vec<ModelAncestryStep> {
        let mut languages: Vec<&str> = symbols.iter().map(|s| s.language.as_str()).collect();
        languages.sort_unstable();
        languages.dedup();
        let mut relations: Vec<Option<SemanticModelOverlayMatch<SemanticModelRelation>>> =
            symbols.iter().map(|_| None).collect();
        for language in languages {
            let positions = (0..symbols.len())
                .filter(|&p| symbols[p].language == language)
                .collect::<Vec<_>>();
            let ids = positions
                .iter()
                .map(|&p| symbols[p].id.clone())
                .collect::<Vec<_>>();
            for (position, answer) in positions
                .into_iter()
                .zip(self.relations_from_many_for(&ids, language))
            {
                relations[position] = Some(answer);
            }
        }
        symbols
            .iter()
            .zip(relations)
            .map(|(symbol, relations)| {
                self.direct_ancestry_step(symbol, relations.expect("every language is read"))
            })
            .collect()
    }

    fn direct_ancestry_step(
        &self,
        symbol: &SemanticModelSymbol,
        relations: SemanticModelOverlayMatch<SemanticModelRelation>,
    ) -> ModelAncestryStep {
        let relations_open = match &relations.disposition {
            SemanticModelOverlayDisposition::Open(open) => Some(*open),
            _ => None,
        };
        let hierarchy = relations
            .records
            .into_iter()
            .filter(|relation| {
                matches!(
                    relation.kind.as_str(),
                    "extends" | "implements" | "uses_trait" | "mixin_include" | "mixin_prepend"
                )
            })
            .collect::<Vec<_>>();
        let has_class_parent = hierarchy.iter().any(|relation| relation.kind == "extends");
        let mut records = Vec::new();
        let mut defects = Vec::new();
        let mut boundaries = Vec::new();
        let mut alternatives = Vec::new();
        let mut missing = Vec::new();
        // An open relation read proves neither a base nor its absence: bases
        // the JVM part would have declared are unread, so the step is a gap
        // and not a clean bottom, whatever the readable relations resolve to.
        // The readable bases are candidates only: an unread contributor could
        // change their composition or make them conflict.
        if relations_open.is_some() {
            defects.push(SemanticModelUnresolvedEdge {
                from: symbol.qualified_name.clone(),
                to: String::new(),
                defect: SemanticModelEdgeDefect::RelationsOpen,
            });
            missing.push(format!("{} (hierarchy relations)", symbol.qualified_name));
        }
        let mut conflict = hierarchy
            .iter()
            .any(|relation| relation.provenance.ambiguous);
        let mut step_open = relations_open;
        // Returns whether the resolved records are verified ancestors. A base
        // read next to an open relation read, or one whose own lookup is open,
        // is only a candidate: it is reported as an alternative and never enters
        // the flattened ancestors, which readers take as proven.
        let mut observe = |target: &str,
                           resolved: &ResolvedEdgeTarget,
                           relation: Option<&SemanticModelRelation>| {
            // The universal root has no ancestors even without a model record,
            // unless its lookup was open: then the root may exist unread.
            // Keep the legacy flattened defects for member-surface readers.
            if resolved.records.is_empty()
                && (resolved.open.is_some() || Some(target) != universal_root_name(symbol))
            {
                missing.push(target.to_string());
            }
            if relations_open.is_some() || resolved.open.is_some() {
                step_open = step_open.or(resolved.open);
                if !resolved.records.is_empty() {
                    alternatives.push(resolved.records.clone());
                }
                return false;
            }
            let boundary = (!resolved.records.is_empty()
                && (resolved.records.len() > 1
                    || resolved.defect == Some(SemanticModelEdgeDefect::Ambiguous)
                    || relation.is_some_and(|relation| relation.provenance.ambiguous)))
            .then(|| {
                let index = alternatives.len();
                alternatives.push(resolved.records.clone());
                index
            });
            boundaries.extend(std::iter::repeat_n(boundary, resolved.records.len()));
            true
        };
        for relation in hierarchy {
            let target = self.ancestry_target_name(symbol, &relation.to);
            // Declaration IDs are not module-relative names.
            // The whole family: a Java type may name a Kotlin or Scala base by
            // its declaration ID.
            let target =
                if Self::reported(self.symbols_with_id_in_family(&relation.to, &symbol.language))
                    .records
                    .is_empty()
                {
                    target.as_ref()
                } else {
                    &relation.to
                };
            // The label does not name the target's kind. A pack records a
            // supertype by name, and each producer labels its own way: the JVM
            // external packs call a trait or interface supertype `extends`, and
            // Rust calls a trait implementation `implements`. The target is a
            // type either way, so ask for that and let the language's own kind
            // decide the rest.
            let target_name = target;
            let resolved =
                self.resolve_edge_target(target, &symbol.language, HierarchyTargetShape::Type);
            conflict |= resolved.defect == Some(SemanticModelEdgeDefect::Ambiguous);
            if let Some(defect) = resolved.defect {
                defects.push(SemanticModelUnresolvedEdge {
                    from: symbol.qualified_name.clone(),
                    to: relation.to.clone(),
                    defect,
                });
            }
            if observe(target_name, &resolved, Some(&relation)) {
                records.extend(resolved.records);
            }
        }
        // A declaration that names no class parent still inherits the
        // language's universal root, and that root's members are part of its
        // surface. An unpublished root is therefore a hole in the surface, not
        // a clean bottom.
        if !has_class_parent
            && let Some(root_name) =
                universal_root_name(symbol).filter(|root| *root != symbol.qualified_name)
        {
            let target_name = root_name;
            let resolved =
                self.resolve_edge_target(root_name, &symbol.language, HierarchyTargetShape::Type);
            conflict |= resolved.defect == Some(SemanticModelEdgeDefect::Ambiguous);
            if let Some(defect) = resolved.defect {
                defects.push(SemanticModelUnresolvedEdge {
                    from: symbol.qualified_name.clone(),
                    to: root_name.to_string(),
                    defect,
                });
            }
            if observe(target_name, &resolved, None) {
                records.extend(resolved.records);
            }
        }
        let mut seen = HashSet::default();
        let mut kept_boundaries = Vec::new();
        let mut index = 0;
        records.retain(|record| {
            let keep = seen.insert(record.id.clone());
            if keep {
                kept_boundaries.push(boundaries[index]);
            }
            index += 1;
            keep
        });
        debug_assert_eq!(records.len(), kept_boundaries.len());
        ModelAncestryStep {
            boundaries: kept_boundaries,
            alternatives,
            missing,
            flattened: SemanticModelAncestry {
                disposition: if let Some(open) = step_open {
                    SemanticModelOverlayDisposition::Open(open)
                } else if conflict {
                    SemanticModelOverlayDisposition::Conflict
                } else if records.is_empty() {
                    SemanticModelOverlayDisposition::Empty
                } else {
                    SemanticModelOverlayDisposition::Unique
                },
                records,
                defects,
            },
        }
    }

    /// Same-qualified-name class records describe one class. Prefer a complete
    /// surface, then the smallest ID, as in external class identity (#4942).
    pub(crate) fn class_representative(
        &self,
        records: impl IntoIterator<Item = Arc<SemanticModelSymbol>>,
    ) -> Option<Arc<SemanticModelSymbol>> {
        records.into_iter().min_by(|left, right| {
            (
                left.provenance.completeness != SemanticModelCompleteness::Complete,
                &left.id,
            )
                .cmp(&(
                    right.provenance.completeness != SemanticModelCompleteness::Complete,
                    &right.id,
                ))
        })
    }

    /// Qualify a bare hierarchy-edge target through the declaring language's
    /// own rule. A legacy Python pack records `class Child(Base)` as `Base`,
    /// which means the `Base` in the declaring class's own module; every other
    /// language's producer records a target that is already complete.
    #[doc(hidden)]
    pub fn ancestry_target_name<'a>(
        &self,
        class: &SemanticModelSymbol,
        target: &'a str,
    ) -> std::borrow::Cow<'a, str> {
        let qualified = Language::from_config_label(&class.language)
            .and_then(|language| {
                crate::analyzer::languages::language_support_for_hook(
                    language,
                    "qualified_hierarchy_target",
                )
            })
            .and_then(|support| {
                support.qualified_hierarchy_target(
                    class.locator_path.as_deref(),
                    &class.qualified_name,
                    target,
                )
            });
        match qualified {
            Some(qualified) => std::borrow::Cow::Owned(qualified),
            None => target.into(),
        }
    }

    /// Resolve one hierarchy edge target to the declarations it names, and say
    /// whether that resolution is clean enough to carry a proof.
    ///
    /// A pack records a target either as a declaration identity or as a name,
    /// and the name it records ranges from a fully qualified one (PHP resolves
    /// its `extends` clause through the file's `use` aliases) to the bare
    /// source spelling (Python records `class Child(Base)` as `Base`). Matching
    /// a bare spelling against the overlay's simple-name postings is a guess:
    /// two indexed packages can each declare a `Base`. The records still carry
    /// the guess, because navigation wants the candidate, but the defect says a
    /// proof must not treat it as a crossed edge.
    ///
    /// A producer records a re-export as an exact alias of the declaring
    /// record, so `collections.abc.MutableSet` is an alias of
    /// `typing.MutableSet` and names that declaration as surely as its own
    /// qualified name does (#2958). Aliases also carry bare export spellings,
    /// which another language's pack can hold by coincidence, so an alias match
    /// counts only for the language that spelled the edge.
    fn resolve_edge_target(
        &self,
        target: &str,
        language: &str,
        shape: HierarchyTargetShape,
    ) -> ResolvedEdgeTarget {
        // Both lookups keep only the edge's language; an Open lookup for a
        // JVM-family language proves neither a target nor its absence.
        let mut by_id = self.symbols_with_id_for(target, language);
        let id_open = match &by_id.disposition {
            SemanticModelOverlayDisposition::Open(open) => Some(*open),
            _ => None,
        };
        by_id
            .records
            .retain(|record| shape.admits(record) && record.owner_id.is_none());
        if !by_id.records.is_empty() || id_open.is_some() {
            return ResolvedEdgeTarget {
                defect: if id_open.is_some() {
                    Some(SemanticModelEdgeDefect::Open)
                } else {
                    (by_id.disposition == SemanticModelOverlayDisposition::Conflict)
                        .then_some(SemanticModelEdgeDefect::Ambiguous)
                },
                records: by_id.records,
                open: id_open,
            };
        }
        let mut by_name = self.symbols_named_for(target, language);
        if let SemanticModelOverlayDisposition::Open(open) = by_name.disposition {
            by_name
                .records
                .retain(|record| shape.admits(record) && record.owner_id.is_none());
            return ResolvedEdgeTarget {
                records: by_name.records,
                defect: Some(SemanticModelEdgeDefect::Open),
                open: Some(open),
            };
        }
        by_name
            .records
            .retain(|record| shape.admits(record) && record.owner_id.is_none());
        if by_name.records.is_empty() {
            return ResolvedEdgeTarget {
                records: Vec::new(),
                defect: Some(SemanticModelEdgeDefect::Unpublished),
                open: None,
            };
        }
        let exact = by_name
            .records
            .iter()
            .filter(|&record| {
                record.qualified_name == target
                    || (record.language == language
                        && record.aliases.iter().any(|alias| alias == target))
            })
            .cloned()
            .collect::<Vec<_>>();
        // Same-qualified-name class records describe one class (#4942), so a
        // class base that several packs publish resolves to one representative
        // instead of reading as ambiguous. The rule is about the group being
        // class records, not about the edge's shape, because the generic pack
        // path asks for any type and cannot say "class" on the caller's behalf.
        if !exact.is_empty()
            && exact
                .iter()
                .all(|record| record.kind == SemanticModelSymbolKind::Class)
            && exact.iter().all(|record| {
                !record.provenance.ambiguous
                    && record.qualified_name == exact[0].qualified_name
                    && record.language == language
            })
        {
            return ResolvedEdgeTarget {
                records: vec![
                    self.class_representative(exact)
                        .expect("exact class group is nonempty"),
                ],
                defect: None,
                open: None,
            };
        }
        match exact.as_slice() {
            [] => ResolvedEdgeTarget {
                records: by_name.records,
                defect: Some(SemanticModelEdgeDefect::NameResolved),
                open: None,
            },
            [record] if !record.provenance.ambiguous => ResolvedEdgeTarget {
                records: exact,
                defect: None,
                open: None,
            },
            _ => ResolvedEdgeTarget {
                records: exact,
                defect: Some(SemanticModelEdgeDefect::Ambiguous),
                open: None,
            },
        }
    }

    fn rebuild_indexes(
        &mut self,
        cancellation: &crate::CancellationToken,
    ) -> Result<(), SemanticModelOverlayBuildError> {
        for (index, symbol) in self.symbols.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Err(SemanticModelOverlayBuildError::Cancelled);
            }
            push_unique_posting(&mut self.symbols_by_id, &symbol.id, index);
            push_unique_posting(&mut self.symbols_by_name, &symbol.name, index);
            push_unique_posting(&mut self.symbols_by_name, &symbol.qualified_name, index);
            for contributor in &symbol.semantic_contributors {
                push_unique_posting(&mut self.symbols_by_id, &contributor.record_id, index);
            }
            for alias in &symbol.aliases {
                push_unique_posting(&mut self.symbols_by_name, alias, index);
            }
            if folded_type_symbol(symbol) {
                for name in std::iter::once(&symbol.name)
                    .chain(std::iter::once(&symbol.qualified_name))
                    .chain(symbol.aliases.iter())
                {
                    push_unique_posting(
                        &mut self.symbols_by_folded_type_name,
                        &name.to_ascii_lowercase(),
                        index,
                    );
                }
            }
            if let Some(owner) = &symbol.owner_id {
                self.symbols_by_owner
                    .entry(owner.clone())
                    .or_default()
                    .push(index);
            }
            match &symbol.location {
                SemanticModelLocation::Authored(anchor) => {
                    self.symbols_by_authored_path
                        .entry(anchor.path.clone())
                        .or_default()
                        .push(index);
                }
                SemanticModelLocation::Model(location) => {
                    self.symbols_by_uri
                        .entry(location.uri.clone())
                        .or_default()
                        .push(index);
                }
            }
        }
        for (index, relation) in self.relations.iter().enumerate() {
            if cancellation.is_cancelled() {
                return Err(SemanticModelOverlayBuildError::Cancelled);
            }
            self.relations_from
                .entry(relation.from.clone())
                .or_default()
                .push(index);
            self.relations_to
                .entry(relation.to.clone())
                .or_default()
                .push(index);
        }
        Ok(())
    }

    pub(crate) fn retained_bytes_lower_bound(&self) -> u64 {
        let symbol_bytes = self
            .symbols
            .iter()
            .map(|symbol| symbol_retained_bytes(symbol))
            .sum::<usize>();
        let relation_bytes = self
            .relations
            .iter()
            .map(|relation| relation_retained_bytes(relation))
            .sum::<usize>();
        // row_source and selected_source usually share one allocation. Charge
        // its retained original inputs once, including for decoded-only sets.
        let source_bytes = self
            .selected_source
            .iter()
            .chain(self.row_source.iter().filter(|row| {
                self.selected_source
                    .as_ref()
                    .is_none_or(|selected| !Arc::ptr_eq(row, selected))
            }))
            .flat_map(|source| source.retained_owned_input_bytes())
            .fold(0usize, usize::saturating_add);
        let rust_graph_bytes = self
            .rust_cargo_graph
            .as_ref()
            .map_or(0, RustSelectedCargoGraph::retained_bytes_lower_bound);
        let mut index_bytes = 0usize;
        for (digest, root) in &self.rust_reexport_roots {
            index_bytes = index_bytes
                .saturating_add(std::mem::size_of::<(String, Option<String>)>())
                .saturating_add(digest.capacity())
                .saturating_add(root.as_ref().map_or(0, String::capacity));
        }
        for (digest, names) in &self.rust_reexport_published_roots {
            index_bytes = index_bytes
                .saturating_add(std::mem::size_of::<(String, Option<HashSet<String>>)>())
                .saturating_add(digest.capacity());
            if let Some(names) = names {
                index_bytes = index_bytes.saturating_add(
                    names
                        .capacity()
                        .saturating_mul(std::mem::size_of::<String>()),
                );
                for name in names {
                    index_bytes = index_bytes.saturating_add(name.capacity());
                }
            }
        }
        for map in [
            &self.symbols_by_id,
            &self.symbols_by_name,
            &self.symbols_by_folded_type_name,
            &self.symbols_by_uri,
            &self.symbols_by_authored_path,
            &self.symbols_by_owner,
            &self.relations_from,
            &self.relations_to,
            &self.conditional_types_by_callable,
        ] {
            for (key, posting) in map {
                index_bytes = index_bytes.saturating_add(key.capacity()).saturating_add(
                    posting
                        .capacity()
                        .saturating_mul(std::mem::size_of::<usize>()),
                );
            }
        }
        let conditional_bytes =
            self.conditional_type_refinements
                .iter()
                .fold(0usize, |bytes, fact| {
                    bytes
                        .saturating_add(std::mem::size_of::<ConditionalTypeRefinementContract>())
                        .saturating_add(fact.payload.callable.capacity())
                        .saturating_add(fact.provenance.retained_string_bytes())
                });
        let deferred_bytes = self.deferred_yields.iter().fold(0usize, |bytes, contract| {
            bytes
                .saturating_add(std::mem::size_of::<DeferredYieldContract>())
                .saturating_add(contract.factory.capacity())
                .saturating_add(contract.resume.capacity())
                .saturating_add(contract.handle_type.capacity())
                .saturating_add(contract.provenance.retained_string_bytes())
        });
        for ((factory, resume, handle_type), posting) in &self.deferred_yields_by_scope {
            index_bytes = index_bytes
                .saturating_add(factory.capacity())
                .saturating_add(resume.capacity())
                .saturating_add(handle_type.capacity())
                .saturating_add(
                    posting
                        .capacity()
                        .saturating_mul(std::mem::size_of::<usize>()),
                );
        }
        u64::try_from(
            std::mem::size_of::<Self>()
                .saturating_add(
                    self.rust_reexport_shards
                        .capacity()
                        .saturating_mul(std::mem::size_of::<Arc<ActiveSemanticModelShard>>()),
                )
                .saturating_add(
                    self.composition_sidecar
                        .capacity()
                        .saturating_mul(std::mem::size_of::<EagerCompositionSidecar>()),
                )
                .saturating_add(
                    self.composition_sidecar
                        .iter()
                        .map(|entry| match entry {
                            EagerCompositionSidecar::Diagnostic(diagnostic) => {
                                std::mem::size_of::<SemanticModelCompositionDiagnostic>()
                                    + diagnostic.pack_id.capacity()
                                    + diagnostic.declaration_id.capacity()
                                    + diagnostic.artifact_id.capacity()
                                    + diagnostic
                                        .conflicting_artifact_id
                                        .as_ref()
                                        .map_or(0, String::capacity)
                            }
                            EagerCompositionSidecar::JoinedOwner(owner) => {
                                brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                                    owner.as_ref(),
                                )
                            }
                        })
                        .sum::<usize>(),
                )
                .saturating_add(source_bytes)
                .saturating_add(self.generated_carry.retained_bytes())
                .saturating_add(rust_graph_bytes)
                .saturating_add(symbol_bytes)
                .saturating_add(relation_bytes)
                .saturating_add(deferred_bytes)
                .saturating_add(conditional_bytes)
                .saturating_add(index_bytes),
        )
        .unwrap_or(u64::MAX)
    }

    /// Builds only decoded candidates; callers must merge row lookup results
    /// to retain any Open from the row-backed half.
    fn symbol_match(
        &self,
        posting: Option<&Vec<usize>>,
    ) -> SemanticModelOverlayMatch<SemanticModelSymbol> {
        let records = posting
            .into_iter()
            .flatten()
            .map(|index| Arc::clone(&self.symbols[*index]))
            .collect::<Vec<_>>();
        SemanticModelOverlayMatch {
            disposition: disposition(&records, |record| record.provenance.ambiguous),
            records,
        }
    }

    fn relation_match(
        &self,
        posting: Option<&Vec<usize>>,
    ) -> SemanticModelOverlayMatch<SemanticModelRelation> {
        self.relation_match_where(posting, |_| true)
    }

    /// The decoded relations of `posting` from packs of `language`'s family,
    /// so a scoped lookup's decoded half obeys the same scope as its rows. A
    /// relation whose pack is not an active shard (a generated one) stays.
    fn relation_match_in_family(
        &self,
        posting: Option<&Vec<usize>>,
        language: &str,
    ) -> SemanticModelOverlayMatch<SemanticModelRelation> {
        let realm = brokk_bifrost_core::analyzer::model::semantic_pack_realm(language);
        self.relation_match_where(posting, |relation| {
            self.active_models
                .as_ref()
                .and_then(|active| {
                    active.shards.iter().find(|shard| {
                        shard.manifest.semantic_sha256 == relation.provenance.pack_digest
                    })
                })
                .is_none_or(|shard| {
                    brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                        &shard.manifest.language,
                    ) == realm
                })
        })
    }

    fn relation_match_where(
        &self,
        posting: Option<&Vec<usize>>,
        keep: impl Fn(&SemanticModelRelation) -> bool,
    ) -> SemanticModelOverlayMatch<SemanticModelRelation> {
        let records = posting
            .into_iter()
            .flatten()
            .map(|index| Arc::clone(&self.relations[*index]))
            .filter(|relation| keep(relation))
            .collect::<Vec<_>>();
        SemanticModelOverlayMatch {
            disposition: if records.is_empty() {
                SemanticModelOverlayDisposition::Empty
            } else if records.iter().any(|record| record.provenance.ambiguous) {
                SemanticModelOverlayDisposition::Conflict
            } else {
                SemanticModelOverlayDisposition::Unique
            },
            records,
        }
    }
}

fn jvm_record_pair<T>(
    left: &crate::analyzer::store::active_models::ActivatedSemanticModelRecord<T>,
    right: &crate::analyzer::store::active_models::ActivatedSemanticModelRecord<T>,
) -> bool {
    matches!(
        left.shard.manifest.language.as_str(),
        "java" | "kotlin" | "scala"
    ) && matches!(
        right.shard.manifest.language.as_str(),
        "java" | "kotlin" | "scala"
    )
}

fn jvm_declaration_comparison_applies<T>(matched: &SemanticModelMatch<T>) -> bool {
    match matched.disposition {
        SemanticModelMatchDisposition::Empty | SemanticModelMatchDisposition::Open(_) => false,
        SemanticModelMatchDisposition::Conflict => declaration_records_conflict(matched),
        SemanticModelMatchDisposition::Unique => {
            matched.records.len() < 2 || !distinct_verified_jdk_artifacts(matched)
        }
    }
}

pub(crate) fn type_declaration_records_conflict(matched: &SemanticModelMatch<TypeFact>) -> bool {
    matched.records.first().is_some_and(|first| {
        let compare_jvm =
            jvm_record_pair(first, first) && jvm_declaration_comparison_applies(matched);
        matched.records.iter().any(|other| {
            if jvm_record_pair(first, other) {
                compare_jvm
                    && !type_declarations_equivalent(
                        &effective_claims(first.record.as_ref(), &first.shard),
                        &effective_claims(other.record.as_ref(), &other.shard),
                    )
            } else {
                declaration_records_conflict(matched)
                    && !type_declarations_equivalent(&first.record, &other.record)
            }
        })
    })
}

fn member_declaration_records_conflict(matched: &SemanticModelMatch<MemberFact>) -> bool {
    matched.records.first().is_some_and(|first| {
        if !jvm_record_pair(first, first) {
            return declaration_records_conflict(matched);
        }
        let compare_jvm = jvm_declaration_comparison_applies(matched);
        matched.records.iter().any(|other| {
            if jvm_record_pair(first, other) {
                compare_jvm
                    && effective_claims(first.record.as_ref(), &first.shard)
                        != effective_claims(other.record.as_ref(), &other.shard)
            } else {
                declaration_records_conflict(matched)
            }
        })
    })
}
fn distinct_verified_jdk_artifacts<T>(matched: &SemanticModelMatch<T>) -> bool {
    let mut artifacts = HashSet::default();
    matched.records.iter().all(|record| {
        let evidence = &record.shard.matched_evidence;
        evidence.ecosystem == "jdk"
            && !evidence.verified_raw_artifacts.is_empty()
            && artifacts.insert(evidence.verified_raw_artifacts.as_slice())
    })
}

pub(crate) fn declaration_records_conflict<T>(matched: &SemanticModelMatch<T>) -> bool {
    matched.disposition == SemanticModelMatchDisposition::Conflict
        && !distinct_verified_jdk_artifacts(matched)
}

pub fn explain_semantic_model_site(
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    site: SemanticModelSite,
    rule_id: Option<&str>,
    cancellation: &crate::CancellationToken,
    max_explanations: usize,
) -> SemanticModelMatchExplanationReport {
    let mut report = SemanticModelMatchExplanationReport {
        format: SEMANTIC_MODEL_MATCH_EXPLANATION_FORMAT,
        site: site.clone(),
        complete: true,
        explanations: Vec::new(),
        diagnostics: Vec::new(),
    };
    let rules = active.generator_rules();
    if let Some(open) = rules.jvm_open {
        report.complete = false;
        report
            .diagnostics
            .push(format!("generator rules incomplete: {open:?}"));
        return report;
    }
    let mut rule_ids = rules
        .rows
        .into_iter()
        .map(|activated| {
            (
                brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    &activated.shard.manifest.language,
                )
                .to_owned(),
                activated.record.id.clone(),
            )
        })
        .filter(|(_, id)| rule_id.is_none_or(|requested| requested == id))
        .collect::<Vec<_>>();
    rule_ids.sort_unstable();
    rule_ids.dedup();
    if rule_ids.is_empty() {
        report
            .diagnostics
            .push("no active generator rule matches the requested rule id".to_owned());
        return report;
    }

    for (realm, rule_id) in rule_ids {
        if cancellation.is_cancelled() {
            report.complete = false;
            report.diagnostics.push("operation cancelled".to_owned());
            break;
        }
        if report.explanations.len() >= max_explanations {
            report.complete = false;
            report
                .diagnostics
                .push("explanation limit exceeded".to_owned());
            break;
        }
        let matched_rule = active.rules_with_id_for_realm(&realm, &rule_id);
        let shadowing = match matched_rule.disposition {
            SemanticModelMatchDisposition::Empty => "absent",
            SemanticModelMatchDisposition::Unique => "unique",
            SemanticModelMatchDisposition::Conflict => "conflict",
            SemanticModelMatchDisposition::Open(_) => {
                report.complete = false;
                report
                    .diagnostics
                    .push("rule matching incomplete".to_owned());
                return report;
            }
        };
        for activated in matched_rule.records {
            if report.explanations.len() >= max_explanations {
                report.complete = false;
                report
                    .diagnostics
                    .push("explanation limit exceeded".to_owned());
                break;
            }
            let mut explanation = SemanticModelRuleExplanation {
                pack_id: activated.shard.manifest.pack_id.clone(),
                pack_version: activated.shard.manifest.version.clone(),
                shard_id: activated.shard.descriptor.shard_id.clone(),
                rule_id: activated.record.id.clone(),
                source_kind: source_kind(activated.shard.source_kind).to_owned(),
                source_id: activated.shard.source_id.clone(),
                shadowing: shadowing.to_owned(),
                matched: false,
                activation_evidence: matched_evidence(&activated.shard.matched_evidence),
                captures: BTreeMap::new(),
                emitted_symbols: Vec::new(),
                emitted_relations: Vec::new(),
                emitted_aliases: Vec::new(),
                first_failed_predicate: None,
            };
            if matched_rule.disposition == SemanticModelMatchDisposition::Conflict {
                explanation.first_failed_predicate = Some(SemanticModelPredicateFailure {
                    code: "rule.shadowed".to_owned(),
                    message: "equal-precedence active rules conflict, so production emits neither"
                        .to_owned(),
                });
                report.explanations.push(explanation);
                continue;
            }
            evaluate_explanation_at_site(
                analyzer,
                active,
                &activated.shard,
                &activated.record,
                &site,
                &mut explanation,
            );
            report.explanations.push(explanation);
        }
    }
    report
}

pub(crate) fn evaluate_explanation_at_site(
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    rule: &GeneratorRule,
    site: &SemanticModelSite,
    explanation: &mut SemanticModelRuleExplanation,
) {
    let path = Path::new(&site.path);
    let provider_file = analyzer
        .structural_fact_providers()
        .into_iter()
        .filter(|provider| provider.structural_language().config_label() == shard.manifest.language)
        .find_map(|provider| {
            provider
                .structural_files()
                .into_iter()
                .find(|file| file.rel_path() == path)
                .map(|file| (provider, file))
        });
    let Some((provider, file)) = provider_file else {
        explanation.first_failed_predicate = Some(SemanticModelPredicateFailure {
            code: "site.not_indexed".to_owned(),
            message: "the requested path is not indexed for the rule language".to_owned(),
        });
        return;
    };
    let Some(facts) = provider.structural_facts(&file) else {
        explanation.first_failed_predicate = Some(SemanticModelPredicateFailure {
            code: "site.no_structural_facts".to_owned(),
            message: "the production structural provider has no facts for this file".to_owned(),
        });
        return;
    };
    let mut nodes = facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, node)| node.range.start_line <= site.line && node.range.end_line >= site.line)
        .collect::<Vec<_>>();
    nodes.sort_by_key(|(_, node)| node.range.end_byte.saturating_sub(node.range.start_byte));
    if nodes.is_empty() {
        explanation.first_failed_predicate = Some(SemanticModelPredicateFailure {
            code: "site.no_node".to_owned(),
            message: "the requested line has no normalized structural node".to_owned(),
        });
        return;
    }
    let mut first_failure = None;
    for (node_index, node) in nodes {
        let node_id = u32::try_from(node_index).expect("structural fact IDs fit u32");
        let enclosing = analyzer.enclosing_code_unit(&file, &node.range);
        match evaluate_rule_at_node(analyzer, rule, &facts, node_id, &file, enclosing.as_ref()) {
            Ok(matches) if !matches.is_empty() => {
                explanation.matched = true;
                explanation.captures = matches[0]
                    .values
                    .iter()
                    .map(|(name, value)| (name.clone(), value.value.clone()))
                    .collect();
                explanation
                    .captures
                    .extend(matches[0].groups.iter().map(|(name, values)| {
                        (
                            name.clone(),
                            format!(
                                "{:?}",
                                values.iter().map(|value| &value.value).collect::<Vec<_>>()
                            ),
                        )
                    }));
                let mut aliases = Vec::new();
                for captures in &matches {
                    emit_rule_match(
                        active,
                        shard,
                        rule,
                        captures,
                        &mut explanation.emitted_symbols,
                        &mut explanation.emitted_relations,
                        &mut aliases,
                    );
                }
                explanation.emitted_aliases = aliases
                    .into_iter()
                    .map(|(from, to)| SemanticModelEmittedAlias { from, to })
                    .collect();
                return;
            }
            Ok(_) => {}
            Err(failure) if first_failure.is_none() => first_failure = Some(failure),
            Err(_) => {}
        }
    }
    explanation.first_failed_predicate = first_failure;
}

pub fn preview_semantic_model_emissions(
    active: &ResolvedActiveSemanticModels,
    rule_id: &str,
    captures: &BTreeMap<String, String>,
) -> SemanticModelEmissionPreview {
    let matched = active.rules_with_id(rule_id);
    let shadowing = match matched.disposition {
        SemanticModelMatchDisposition::Empty => "absent",
        SemanticModelMatchDisposition::Unique => "unique",
        SemanticModelMatchDisposition::Conflict => "conflict",
        SemanticModelMatchDisposition::Open(_) => "open",
    };
    let mut report = SemanticModelEmissionPreview {
        format: SEMANTIC_MODEL_EMISSION_PREVIEW_FORMAT,
        complete: matched.disposition == SemanticModelMatchDisposition::Unique,
        pack_id: None,
        rule_id: rule_id.to_owned(),
        shadowing: shadowing.to_owned(),
        captures: captures.clone(),
        emitted_symbols: Vec::new(),
        emitted_relations: Vec::new(),
        emitted_aliases: Vec::new(),
        diagnostics: Vec::new(),
    };
    if matches!(matched.disposition, SemanticModelMatchDisposition::Open(_)) {
        report
            .diagnostics
            .push("the active rule family is incomplete".to_owned());
        return report;
    }
    let [activated] = matched.records.as_slice() else {
        report.diagnostics.push(
            match matched.disposition {
                SemanticModelMatchDisposition::Empty => "the active model set has no such rule",
                SemanticModelMatchDisposition::Conflict => {
                    "equal-precedence active rules conflict, so production emits neither"
                }
                SemanticModelMatchDisposition::Open(_) => "the active rule family is incomplete",
                SemanticModelMatchDisposition::Unique => unreachable!(),
            }
            .to_owned(),
        );
        return report;
    };
    report.pack_id = Some(activated.shard.manifest.pack_id.clone());
    let missing_captures = activated
        .record
        .captures
        .iter()
        .filter(|capture| {
            capture.cardinality == crate::analyzer::semantic_model::CaptureCardinality::One
                && !captures.contains_key(&capture.name)
        })
        .map(|capture| capture.name.clone())
        .collect::<Vec<_>>();
    if !missing_captures.is_empty() {
        report.complete = false;
        report.diagnostics.push(format!(
            "required captures are missing: {missing_captures:?}"
        ));
        return report;
    }
    let captures = GeneratorRuleMatch {
        values: captures
            .iter()
            .map(|(name, value)| {
                (
                    name.clone(),
                    CapturedValue {
                        value: value.clone(),
                        anchor: None,
                    },
                )
            })
            .collect::<HashMap<_, _>>(),
        groups: HashMap::default(),
    };
    let mut aliases = Vec::new();
    emit_rule_match(
        active,
        &activated.shard,
        &activated.record,
        &captures,
        &mut report.emitted_symbols,
        &mut report.emitted_relations,
        &mut aliases,
    );
    report.emitted_aliases = aliases
        .into_iter()
        .map(|(from, to)| SemanticModelEmittedAlias { from, to })
        .collect();
    report
}

pub fn scan_unmapped_semantic_model_sites(
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    selectors: &[SemanticModelGeneratorSelector],
    limits: SemanticModelUnmappedScanLimits,
    cancellation: &crate::CancellationToken,
) -> SemanticModelUnmappedScanReport {
    let mut report = SemanticModelUnmappedScanReport {
        format: SEMANTIC_MODEL_UNMAPPED_SCAN_FORMAT,
        complete: true,
        scanned_files: 0,
        scanned_nodes: 0,
        sites: Vec::new(),
        diagnostics: Vec::new(),
    };
    let active_rules = match read_unique_active_rules(active, |_| true) {
        Ok(rules) => rules,
        Err(error) => {
            report.complete = false;
            report.diagnostics.push(match error {
                CatalogError::Cancelled => "operation cancelled".to_owned(),
                error => format!("generator rules could not be read: {error:?}"),
            });
            return report;
        }
    };
    let provider_files = analyzer
        .structural_fact_providers()
        .into_iter()
        .map(|provider| {
            let mut files = provider.structural_files();
            files.sort();
            files.dedup();
            (provider, files)
        })
        .collect::<Vec<_>>();
    for selector in selectors {
        for (provider, files) in provider_files.iter().filter(|(provider, _)| {
            provider.structural_language().config_label() == selector.language
        }) {
            for file in files {
                if cancellation.is_cancelled() {
                    report.complete = false;
                    report.diagnostics.push("operation cancelled".to_owned());
                    return report;
                }
                if report.scanned_files >= limits.max_files {
                    report.complete = false;
                    report.diagnostics.push("file limit exceeded".to_owned());
                    return report;
                }
                report.scanned_files += 1;
                let Some(facts) = provider.structural_facts(file) else {
                    continue;
                };
                for (node_index, node) in facts.nodes().iter().enumerate() {
                    if report.scanned_nodes >= limits.max_nodes {
                        report.complete = false;
                        report.diagnostics.push("node limit exceeded".to_owned());
                        return report;
                    }
                    report.scanned_nodes += 1;
                    let node_id = u32::try_from(node_index).expect("structural fact IDs fit u32");
                    if !rule_trigger_matches(analyzer, file, &selector.trigger, &facts, node_id) {
                        continue;
                    }
                    let enclosing = analyzer.enclosing_code_unit(file, &node.range);
                    let modeled = active_rules.iter().any(|(shard, rule)| {
                        shard.manifest.language == selector.language
                            && evaluate_rule_at_node(
                                analyzer,
                                rule,
                                &facts,
                                node_id,
                                file,
                                enclosing.as_ref(),
                            )
                            .is_ok_and(|matches| !matches.is_empty())
                    });
                    if modeled {
                        continue;
                    }
                    if report.sites.len() >= limits.max_sites {
                        report.complete = false;
                        report.diagnostics.push("site limit exceeded".to_owned());
                        return report;
                    }
                    report.sites.push(SemanticModelUnmappedSite {
                        path: file.rel_path().to_string_lossy().replace('\\', "/"),
                        line: node.range.start_line,
                        name: node.name.map(|name| name.text(facts.source()).to_owned()),
                        site_kind: selector.site_kind,
                        requested_trigger: selector.trigger.clone(),
                    });
                }
            }
        }
    }
    report.sites.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.name.cmp(&right.name))
    });
    report
}

type ActiveGeneratorRule = (Arc<ActiveSemanticModelShard>, Arc<GeneratorRule>);

fn read_unique_active_rules(
    active: &ResolvedActiveSemanticModels,
    selects_language: impl Fn(&str) -> bool,
) -> Result<Vec<ActiveGeneratorRule>, CatalogError> {
    let rules = active.try_generator_rules(selects_language)?;
    if let Some(open) = rules.jvm_open {
        return Err(if open.is_cancellation() {
            CatalogError::Cancelled
        } else {
            CatalogError::FamilyOpen(open)
        });
    }
    let mut rule_ids = rules
        .rows
        .into_iter()
        .map(|record| {
            (
                brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    &record.shard.manifest.language,
                )
                .to_owned(),
                record.record.id.clone(),
            )
        })
        .collect::<Vec<_>>();
    rule_ids.sort_unstable();
    rule_ids.dedup();
    let mut unique = Vec::new();
    for (realm, rule_id) in rule_ids {
        let matched = active.try_rules_with_id_for_realm(&realm, &rule_id)?;
        match matched.disposition {
            SemanticModelMatchDisposition::Open(open) => {
                return Err(if open.is_cancellation() {
                    CatalogError::Cancelled
                } else {
                    CatalogError::FamilyOpen(open)
                });
            }
            SemanticModelMatchDisposition::Unique => {
                let [activated] = matched.records.as_slice() else {
                    unreachable!("a unique rule has one selected record");
                };
                unique.push((Arc::clone(&activated.shard), Arc::clone(&activated.record)));
            }
            _ => {}
        }
    }
    Ok(unique)
}

fn generator_rules_for_language(
    rules: &[ActiveGeneratorRule],
    language: Language,
) -> Vec<&ActiveGeneratorRule> {
    rules
        .iter()
        .filter(|(shard, _)| shard.manifest.language == language.config_label())
        .collect()
}

pub fn run_semantic_model_conformance(
    analyzer: &dyn IAnalyzer,
    active: &Arc<ResolvedActiveSemanticModels>,
    fixture: &SemanticModelConformanceFixture,
    cancellation: &crate::CancellationToken,
    max_assertions: usize,
    budget: &RetentionBudget,
) -> SemanticModelConformanceReport {
    let mut report = SemanticModelConformanceReport {
        format: SEMANTIC_MODEL_CONFORMANCE_FORMAT,
        complete: true,
        passed: false,
        checked_assertions: 0,
        failures: Vec::new(),
    };
    if fixture.schema_version != 1 {
        report.complete = false;
        report.failures.push(format!(
            "unsupported conformance schema version {}",
            fixture.schema_version
        ));
        return report;
    }
    let assertion_count = fixture
        .symbols
        .len()
        .saturating_add(fixture.relationships.len())
        .saturating_add(fixture.forward_definitions.len())
        .saturating_add(fixture.inverse_usages.len())
        .saturating_add(fixture.positive_matches.len())
        .saturating_add(fixture.negative_matches.len());
    if assertion_count > max_assertions {
        report.complete = false;
        report.failures.push(format!(
            "conformance assertions exceed the limit of {max_assertions}"
        ));
        return report;
    }
    let _scope = AnalyzerQueryScope::new(analyzer);
    let overlay =
        match SemanticModelOverlay::build(analyzer, active, cancellation, u64::MAX, budget) {
            Ok(overlay) => overlay,
            Err(error_value) => {
                report.complete = false;
                report
                    .failures
                    .push(format!("production overlay build failed: {error_value:?}"));
                return report;
            }
        };
    let (symbols, complete) = overlay.symbols();
    if !complete {
        report.complete = false;
        report
            .failures
            .push("symbol enumeration is incomplete".to_owned());
        return report;
    }
    let (relations, complete) = overlay.enumerate_relations();
    if !complete {
        report.complete = false;
        report
            .failures
            .push("relation enumeration is incomplete".to_owned());
        return report;
    }
    for expected in &fixture.symbols {
        report.checked_assertions += 1;
        let matched = symbols.iter().any(|symbol| {
            symbol.id == expected.id
                && symbol.owner_id == expected.owner_id
                && symbol.name == expected.name
                && symbol.signature == expected.signature
                && symbol
                    .location
                    .identity()
                    .starts_with(&expected.location_prefix)
                && symbol.provenance.pack_id == expected.pack_id
                && symbol.provenance.rule_id == expected.rule_id
                && symbol.provenance.completeness.label() == expected.completeness
        });
        if !matched {
            report
                .failures
                .push(format!("missing expected symbol `{}`", expected.id));
        }
    }
    for expected in &fixture.relationships {
        report.checked_assertions += 1;
        if !relations.iter().any(|relation| {
            relation.id == expected.id
                && relation.kind == expected.kind
                && relation.from == expected.from
                && relation.to == expected.to
        }) {
            report
                .failures
                .push(format!("missing expected relationship `{}`", expected.id));
        }
    }
    for expected in &fixture.forward_definitions {
        report.checked_assertions += 1;
        if !relations.iter().any(|relation| {
            relation.kind == "navigates_to"
                && relation.from == expected.from
                && relation.to == expected.to
        }) {
            report.failures.push(format!(
                "missing forward definition {} -> {}",
                expected.from, expected.to
            ));
        }
    }
    for expected in &fixture.inverse_usages {
        report.checked_assertions += 1;
        if !relations.iter().any(|relation| {
            relation.kind == "references"
                && relation.from == expected.from
                && relation.to == expected.to
        }) {
            report.failures.push(format!(
                "missing inverse usage {} -> {}",
                expected.from, expected.to
            ));
        }
    }
    for expected in &fixture.positive_matches {
        report.checked_assertions += 1;
        let explanation = explain_semantic_model_site(
            analyzer,
            active,
            expected.site.clone(),
            Some(&expected.rule_id),
            cancellation,
            64,
        );
        if !explanation
            .explanations
            .iter()
            .any(|explanation| explanation.matched)
        {
            report.failures.push(format!(
                "expected rule `{}` to match {}:{}",
                expected.rule_id, expected.site.path, expected.site.line
            ));
        }
    }
    for expected in &fixture.negative_matches {
        report.checked_assertions += 1;
        let explanation = explain_semantic_model_site(
            analyzer,
            active,
            expected.site.clone(),
            Some(&expected.rule_id),
            cancellation,
            64,
        );
        if explanation
            .explanations
            .iter()
            .any(|explanation| explanation.matched)
        {
            report.failures.push(format!(
                "expected rule `{}` to miss {}:{}",
                expected.rule_id, expected.site.path, expected.site.line
            ));
        }
    }
    if cancellation.is_cancelled() {
        report.complete = false;
        report.failures.push("operation cancelled".to_owned());
    }
    report.passed = report.complete && report.failures.is_empty();
    report
}

#[derive(Debug)]
struct GeneratorLanguageInputs {
    language: Language,
    reads_workspace_declarations: bool,
}

#[derive(Debug, Default)]
struct GeneratedCarryInputs {
    rule_languages: Vec<GeneratorLanguageInputs>,
    output_digest: Option<StableDigest>,
    digests: HashMap<Language, HashMap<PathBuf, StableDigest>>,
    cross_file_anchors: HashSet<String>,
}

impl GeneratedCarryInputs {
    fn retained_bytes(&self) -> usize {
        self.rule_languages.capacity() * std::mem::size_of::<GeneratorLanguageInputs>()
            + self.digests.capacity()
                * std::mem::size_of::<(Language, HashMap<PathBuf, StableDigest>)>()
            + self
                .digests
                .values()
                .map(|digests| {
                    digests.capacity() * std::mem::size_of::<(PathBuf, StableDigest)>()
                        + digests.keys().map(PathBuf::capacity).sum::<usize>()
                })
                .sum::<usize>()
            + self.cross_file_anchors.capacity() * std::mem::size_of::<String>()
            + self
                .cross_file_anchors
                .iter()
                .map(String::capacity)
                .sum::<usize>()
    }
}

fn generated_file_digest(generated: &GeneratedFileFacts) -> Option<StableDigest> {
    if generated.symbols.is_empty()
        && generated.relations.is_empty()
        && generated.aliases.is_empty()
    {
        return None;
    }
    // Array positions preserve deterministic node, rule and emission order.
    // Aliases use the first target in the full scan's order. Include the
    // generator-specific symbol facts skipped by its public wire serializer.
    // Other skipped fields are fixed when the shared emitter creates a symbol.
    let symbols = generated
        .symbols
        .iter()
        .map(|symbol| {
            let scope = symbol
                .rust_generated_scope
                .as_deref()
                .map(|scope| (&scope.file, &scope.module, scope.local));
            (
                symbol,
                symbol.is_static,
                symbol.declaration_is_abstract,
                symbol.declaration_is_sealed,
                symbol.declaration_is_final,
                &symbol.structured_signature,
                &symbol.callable_shape,
                symbol.callable_shape_evidence_complete,
                scope,
            )
        })
        .collect::<Vec<_>>();
    let bytes = serde_json::to_vec(&(symbols, &generated.relations, &generated.aliases))
        .expect("generated facts have a JSON representation");
    Some(StableDigest::sha256(bytes))
}

struct ActivationDeclarations {
    symbols: Vec<SemanticModelSymbol>,
    relations: Vec<SemanticModelRelation>,
    carry: GeneratedCarryInputs,
}

fn generated_overlay_facts(
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    cancellation: &crate::CancellationToken,
) -> Result<ActivationDeclarations, SemanticModelOverlayBuildError> {
    let active_rules = match read_unique_active_rules(active, |_| true) {
        Ok(rules) => rules,
        Err(CatalogError::Cancelled) => return Err(SemanticModelOverlayBuildError::Cancelled),
        Err(CatalogError::FamilyOpen(open)) => return Err(open.into()),
        Err(error) => panic!("active generator rule selection failed: {error:?}"),
    };
    let matcher = GeneratedFileMatcher {
        analyzer,
        active,
        cancellation,
    };
    let mut carry = GeneratedCarryInputs {
        rule_languages: Language::ANALYZABLE
            .into_iter()
            .filter_map(|language| {
                let mut rules = active_rules
                    .iter()
                    .filter(|(shard, _)| shard.manifest.language == language.config_label())
                    .peekable();
                rules.peek()?;
                let reads_workspace_declarations = rules.any(|(_, rule)| {
                    rule.captures
                        .iter()
                        .any(|capture| match capture.binding.source {
                            CaptureSource::OwningType => true,
                            CaptureSource::OwnedFields
                            | CaptureSource::OwnedMutableFields
                            | CaptureSource::OwnedUninitializedFinalFields => {
                                language == Language::Rust
                            }
                            _ => false,
                        })
                });
                Some(GeneratorLanguageInputs {
                    language,
                    reads_workspace_declarations,
                })
            })
            .collect(),
        ..Default::default()
    };
    let mut symbols = Vec::new();
    let mut relations = Vec::new();
    let mut aliases = Vec::new();
    let mut output = LengthDelimitedDigest::new(b"bifrost-generator-outputs-v1");
    for provider in analyzer.structural_fact_providers() {
        if cancellation.is_cancelled() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        let language = provider.structural_language();
        let rules = generator_rules_for_language(&active_rules, language);
        if rules.is_empty() {
            continue;
        }
        let mut files = provider.structural_files();
        files.sort();
        files.dedup();
        // Keep the file outside the rule loop so each file state is loaded only once.
        let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        let generated_files = files
            .par_iter()
            .map(|file| {
                context.run(|| {
                    if cancellation.is_cancelled() {
                        return Err(SemanticModelOverlayBuildError::Cancelled);
                    }
                    let Some(facts) = provider.structural_facts(file) else {
                        return Ok(None);
                    };
                    let generated = matcher.generated_file_facts(provider, file, &rules, &facts)?;
                    Ok(generated_file_digest(&generated).map(|digest| (digest, generated)))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Indexed Rayon collection preserves file order for alias application.
        for (file, generated) in files.into_iter().zip(generated_files) {
            let Some((digest, generated)) = generated else {
                continue;
            };
            // Use the same order as the emitted rows and alias application.
            output.push(digest.as_bytes());
            carry
                .digests
                .entry(language)
                .or_default()
                .insert(file.rel_path().to_path_buf(), digest);
            for symbol in &generated.symbols {
                if let SemanticModelLocation::Authored(anchor) = &symbol.location
                    && Path::new(&anchor.path) != file.rel_path()
                {
                    carry.cross_file_anchors.insert(anchor.path.clone());
                }
            }
            symbols.extend(generated.symbols);
            relations.extend(generated.relations);
            aliases.extend(generated.aliases);
        }
    }
    for (alias, target) in aliases {
        if let Some(symbol) = symbols
            .iter_mut()
            .find(|symbol| symbol.id == target || symbol.qualified_name == target)
            && !symbol.aliases.contains(&alias)
        {
            symbol.aliases.push(alias);
        }
    }
    carry.output_digest = (!carry.digests.is_empty()).then(|| output.finish());
    Ok(ActivationDeclarations {
        symbols,
        relations,
        carry,
    })
}

struct GeneratedFileMatcher<'a> {
    analyzer: &'a dyn IAnalyzer,
    active: &'a ResolvedActiveSemanticModels,
    cancellation: &'a crate::CancellationToken,
}

impl GeneratedFileMatcher<'_> {
    fn generated_file_facts(
        &self,
        provider: &dyn StructuralFactProvider,
        file: &ProjectFile,
        rules: &[&ActiveGeneratorRule],
        facts: &FileFacts,
    ) -> Result<GeneratedFileFacts, SemanticModelOverlayBuildError> {
        let mut generated = GeneratedFileFacts {
            symbols: Vec::new(),
            relations: Vec::new(),
            aliases: Vec::new(),
        };
        for (node_index, node) in facts.nodes().iter().enumerate() {
            if self.cancellation.is_cancelled() {
                return Err(SemanticModelOverlayBuildError::Cancelled);
            }
            let node_id = u32::try_from(node_index)
                .expect("structural fact IDs are bounded to u32 by FileFacts");
            let matching_rules = rules
                .iter()
                .filter(|&(_, rule)| {
                    rule_trigger_matches(self.analyzer, file, &rule.trigger, facts, node_id)
                })
                .copied()
                .collect::<Vec<_>>();
            if matching_rules.is_empty() {
                continue;
            }
            // Enclosing-symbol lookup can hydrate source ranges. Do it
            // only after a cheap trigger match, and share it across rules.
            let enclosing = self.analyzer.enclosing_code_unit(file, &node.range);
            for (shard, rule) in matching_rules {
                // GENUINE skip, not a refusal: a rule whose required capture has
                // no structured value on this node (or whose repeated captures
                // disagree) simply does not match it. A capture emptied by a
                // refused placement read is caught by the whole-build capture
                // (`declarations_with_complete_reads`), which refuses the
                // build instead of publishing the rows that remain (#15765).
                let Ok(captures) = rule_capture_values(
                    self.analyzer,
                    rule,
                    facts,
                    node_id,
                    file,
                    enclosing.as_ref(),
                ) else {
                    continue;
                };
                for captures in &captures {
                    emit_rule_match(
                        self.active,
                        shard,
                        rule,
                        captures,
                        &mut generated.symbols,
                        &mut generated.relations,
                        &mut generated.aliases,
                    );
                }
            }
        }
        crate::analyzer::languages::language_support_for_hook(
            provider.structural_language(),
            "bind_generated_symbols",
        )
        .expect("every structural fact provider language has registered support")
        .bind_generated_symbols(
            self.analyzer,
            file,
            facts.source(),
            &mut generated.symbols,
        );
        Ok(generated)
    }
}

pub(crate) fn rule_trigger_matches(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    trigger: &RuleTrigger,
    facts: &FileFacts,
    node_id: u32,
) -> bool {
    let node = facts.node(node_id);
    let name = node.name.map(|span| span.text(facts.source()));
    match trigger {
        RuleTrigger::LanguageConstruct { construct } => {
            node.construct.as_deref() == Some(construct)
                || NormalizedKind::from_label(construct).is_some_and(|kind| node.kind == kind)
        }
        RuleTrigger::Annotation { name: expected } => {
            node.kind == NormalizedKind::Decorator
                && (name.is_some_and(|actual| exact_trigger_name_matches(expected, actual))
                    || qualified_decorator_matches(expected, node.span().text(facts.source()))
                    || name.is_some_and(|actual| {
                        imported_trigger_name_matches(
                            analyzer,
                            file,
                            expected,
                            actual,
                            node.range.start_byte,
                        )
                    }))
        }
        RuleTrigger::AnnotatedField {
            annotation,
            value,
            excluded_annotations,
            owner_annotation_path,
        } => {
            node.kind == NormalizedKind::Declaration
                && node.name.is_some()
                && matching_applied_decorator(facts, node_id, annotation, value.as_deref())
                && excluded_annotations
                    .iter()
                    .all(|excluded| !matching_applied_decorator(facts, node_id, excluded, None))
                && node.parent.is_some_and(|owner_id| {
                    facts.node(owner_id).kind == NormalizedKind::Class
                        && matching_applied_decorator_path(
                            analyzer,
                            file,
                            facts,
                            owner_id,
                            owner_annotation_path,
                        )
                })
        }
        RuleTrigger::MacroInvocation { name: expected } => {
            node.kind.satisfies(NormalizedKind::Call)
                && (crate::analyzer::common::language_for_file(file) != Language::Rust
                    || node.construct.as_deref() == Some("rust_macro_invocation"))
                && name.is_some_and(|actual| exact_trigger_name_matches(expected, actual))
        }
        RuleTrigger::GeneratorInvocation { name: expected } => {
            node.kind.satisfies(NormalizedKind::Call)
                && name.is_some_and(|actual| exact_trigger_name_matches(expected, actual))
        }
        RuleTrigger::ResolvedOwner { .. } | RuleTrigger::ResolvedCall { .. } => false,
    }
}

pub(crate) fn imported_trigger_name_matches(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    expected: &str,
    actual: &str,
    site_byte: usize,
) -> bool {
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    if !expected.contains('.') || actual.contains('.') {
        return false;
    }
    let Some(provider) = analyzer.import_analysis_provider_for_file(file) else {
        return false;
    };
    let local_imports = provider
        .import_info_of(token, file)
        .into_iter()
        .filter(|import| {
            !import.is_wildcard
                && import.local_name() == Some(actual)
                && import.path.as_ref().is_none_or(|path| {
                    path.lexical_scopes
                        .iter()
                        .all(|scope| scope.start_byte <= site_byte && site_byte < scope.end_byte)
                })
        })
        .collect::<Vec<_>>();
    local_imports.len() == 1
        && local_imports.iter().all(|import| {
            import
                .path
                .as_ref()
                .is_some_and(|path| path.render_segments(".") == expected)
        })
}

pub(crate) fn evaluate_rule_at_node(
    analyzer: &dyn IAnalyzer,
    rule: &GeneratorRule,
    facts: &FileFacts,
    node_id: u32,
    file: &ProjectFile,
    enclosing: Option<&CodeUnit>,
) -> Result<Vec<GeneratorRuleMatch>, SemanticModelPredicateFailure> {
    if !rule_trigger_matches(analyzer, file, &rule.trigger, facts, node_id) {
        let message = match rule.trigger {
            RuleTrigger::ResolvedOwner { .. } | RuleTrigger::ResolvedCall { .. } => {
                "the schema-v1 overlay has no resolved-owner evidence for this site"
            }
            _ => "the normalized node kind or exact trigger name does not match",
        };
        return Err(SemanticModelPredicateFailure {
            code: "trigger.mismatch".to_owned(),
            message: message.to_owned(),
        });
    }
    rule_capture_values(analyzer, rule, facts, node_id, file, enclosing)
}

pub(crate) fn matching_applied_decorator(
    facts: &FileFacts,
    target_id: u32,
    expected: &str,
    value: Option<&str>,
) -> bool {
    applied_decorator_roots(facts, target_id)
        .into_iter()
        .any(|root_id| {
            (root_id..facts.subtree_end(root_id)).any(|candidate_id| {
                facts.node(candidate_id).kind == NormalizedKind::Decorator
                    && decorator_fact_matches(facts, candidate_id, expected)
                    && value.is_none_or(|expected_value| {
                        facts
                            .role_targets(candidate_id, Role::Arg)
                            .any(|target| target.span.text(facts.source()) == expected_value)
                    })
            })
        })
}

pub(crate) fn matching_applied_decorator_path(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    facts: &FileFacts,
    target_id: u32,
    expected: &[String],
) -> bool {
    if expected.is_empty() {
        return false;
    }
    let expected_import = expected.join(".");
    applied_decorator_roots(facts, target_id)
        .into_iter()
        .any(|root_id| {
            (root_id..facts.subtree_end(root_id)).any(|candidate_id| {
                let candidate = facts.node(candidate_id);
                if candidate.kind != NormalizedKind::Decorator {
                    return false;
                }
                let mut actual = facts
                    .role_targets(candidate_id, Role::Module)
                    .filter_map(|target| target.name)
                    .map(|name| name.text(facts.source()))
                    .collect::<Vec<_>>();
                if let Some(name) = candidate.name {
                    let terminal = name.text(facts.source());
                    actual.push(terminal);
                    actual == expected.iter().map(String::as_str).collect::<Vec<_>>()
                        || (actual.len() == 1
                            && imported_trigger_name_matches(
                                analyzer,
                                file,
                                &expected_import,
                                terminal,
                                facts.node(target_id).range.start_byte,
                            ))
                } else {
                    false
                }
            })
        })
}

pub(crate) fn applied_decorator_roots(facts: &FileFacts, target_id: u32) -> Vec<u32> {
    let target = facts.node(target_id);
    let mut roots = Vec::new();
    let mut candidate_id = target_id;
    while candidate_id > 0 {
        candidate_id -= 1;
        let candidate = facts.node(candidate_id);
        if candidate.parent != target.parent {
            continue;
        }
        if candidate.kind != NormalizedKind::Decorator {
            break;
        }
        roots.push(candidate_id);
    }
    roots
}

pub(crate) fn decorator_fact_matches(facts: &FileFacts, decorator_id: u32, expected: &str) -> bool {
    let decorator = facts.node(decorator_id);
    decorator
        .name
        .is_some_and(|name| exact_trigger_name_matches(expected, name.text(facts.source())))
        || qualified_decorator_matches(expected, decorator.span().text(facts.source()))
}

pub(crate) fn rule_capture_values(
    analyzer: &dyn IAnalyzer,
    rule: &GeneratorRule,
    facts: &FileFacts,
    node_id: u32,
    file: &ProjectFile,
    enclosing: Option<&CodeUnit>,
) -> Result<Vec<GeneratorRuleMatch>, SemanticModelPredicateFailure> {
    let mut scalar_match = HashMap::default();
    let mut repeated = Vec::new();
    let mut grouped = HashMap::default();
    for capture in &rule.captures {
        let values = capture_values(analyzer, &capture.binding, facts, node_id, file, enclosing);
        match (capture.cardinality, values.as_slice()) {
            (crate::analyzer::semantic_model::CaptureCardinality::One, []) => {
                return Err(SemanticModelPredicateFailure {
                    code: "capture.unbound".to_owned(),
                    message: format!(
                        "required capture `{}` has no structured value",
                        capture.name
                    ),
                });
            }
            (
                crate::analyzer::semantic_model::CaptureCardinality::One
                | crate::analyzer::semantic_model::CaptureCardinality::Optional,
                [value],
            ) => {
                scalar_match.insert(capture.name.clone(), value.clone());
            }
            (crate::analyzer::semantic_model::CaptureCardinality::Optional, []) => {}
            (crate::analyzer::semantic_model::CaptureCardinality::Many, []) => {
                return Ok(Vec::new());
            }
            (crate::analyzer::semantic_model::CaptureCardinality::Many, values) => {
                repeated.push((capture.name.clone(), values.to_vec()));
            }
            (crate::analyzer::semantic_model::CaptureCardinality::Group, values) => {
                grouped.insert(capture.name.clone(), values.to_vec());
            }
            (_, _) => {
                return Err(SemanticModelPredicateFailure {
                    code: "capture.cardinality".to_owned(),
                    message: format!(
                        "capture `{}` produced more than one structured value",
                        capture.name
                    ),
                });
            }
        }
    }
    let Some((_, first_values)) = repeated.first() else {
        return Ok(vec![GeneratorRuleMatch {
            values: scalar_match,
            groups: grouped,
        }]);
    };
    let row_count = first_values.len();
    if repeated.iter().any(|(_, values)| values.len() != row_count) {
        return Err(SemanticModelPredicateFailure {
            code: "capture.repeated_length".to_owned(),
            message: "repeated captures produced different row counts".to_owned(),
        });
    }
    Ok((0..row_count)
        .map(|index| {
            let mut row = scalar_match.clone();
            for (name, values) in &repeated {
                row.insert(name.clone(), values[index].clone());
            }
            GeneratorRuleMatch {
                values: row,
                groups: grouped.clone(),
            }
        })
        .collect())
}

pub(crate) fn capture_values(
    analyzer: &dyn IAnalyzer,
    binding: &CaptureBinding,
    facts: &FileFacts,
    node_id: u32,
    file: &ProjectFile,
    enclosing: Option<&CodeUnit>,
) -> Vec<CapturedValue> {
    let scalar = |value: Option<String>, anchor| {
        value
            .map(|value| CapturedValue { value, anchor })
            .into_iter()
            .collect()
    };
    match &binding.source {
        CaptureSource::MatchedNode => scalar(
            projected_node_value(
                analyzer,
                binding.projection,
                facts,
                node_id,
                file,
                enclosing,
            ),
            Some(span_anchor(
                facts,
                file,
                facts.node(node_id).span(),
                enclosing,
            )),
        ),
        CaptureSource::EnclosingDeclaration => {
            let Some(enclosing) = enclosing else {
                return Vec::new();
            };
            scalar(
                projected_declaration_value(analyzer, binding.projection, file, enclosing),
                Some(code_unit_anchor(analyzer, enclosing)),
            )
        }
        CaptureSource::OwningType => {
            let Some(enclosing) = enclosing else {
                return Vec::new();
            };
            let owner = if enclosing.is_class() || enclosing.is_module() {
                Some(enclosing.clone())
            } else {
                analyzer.parent_of(enclosing)
            };
            let Some(owner) = owner.filter(|unit| unit.is_class() || unit.is_module()) else {
                return Vec::new();
            };
            scalar(
                projected_declaration_value(analyzer, binding.projection, file, &owner),
                Some(code_unit_anchor(analyzer, &owner)),
            )
        }
        CaptureSource::OwnedFields
        | CaptureSource::OwnedMutableFields
        | CaptureSource::OwnedUninitializedFinalFields => {
            let Some(enclosing) = enclosing else {
                return Vec::new();
            };
            let mut fields = if enclosing.is_field() {
                vec![enclosing.clone()]
            } else {
                analyzer.get_members_in_class(enclosing)
            };
            fields.retain(CodeUnit::is_field);
            fields.retain(|field| {
                let metadata = analyzer.signature_metadata_of(field);
                !metadata.iter().any(|metadata| metadata.field_is_static())
                    && (!matches!(&binding.source, CaptureSource::OwnedMutableFields)
                        || !metadata.iter().any(|metadata| metadata.field_is_final()))
                    && (!matches!(
                        &binding.source,
                        CaptureSource::OwnedUninitializedFinalFields
                    ) || metadata.iter().any(|metadata| metadata.field_is_final())
                        && !metadata
                            .iter()
                            .any(|metadata| metadata.field_has_initializer()))
            });
            fields.sort_by_key(|field| {
                analyzer
                    .ranges(field)
                    .into_iter()
                    .map(|range| (range.start_byte, range.end_byte))
                    .min()
                    .unwrap_or((usize::MAX, usize::MAX))
            });
            fields.dedup();
            fields
                .into_iter()
                .filter_map(|field| {
                    projected_declaration_value(analyzer, binding.projection, file, &field).map(
                        |value| CapturedValue {
                            value,
                            anchor: Some(code_unit_anchor(analyzer, &field)),
                        },
                    )
                })
                .collect()
        }
        CaptureSource::Argument { index } => scalar(
            facts
                .role_targets(node_id, Role::Arg)
                .nth(*index as usize)
                .and_then(|target| {
                    projected_role_value(binding.projection, facts, target, file, enclosing)
                }),
            facts
                .role_targets(node_id, Role::Arg)
                .nth(*index as usize)
                .map(|target| role_span_anchor(facts, file, target, enclosing)),
        ),
        CaptureSource::Arguments { from } => facts
            .roles(node_id)
            .iter()
            .filter(|target| matches!(target.role, Role::Arg | Role::Kwarg))
            .skip(*from as usize)
            .filter_map(|target| {
                projected_role_value(binding.projection, facts, target, file, enclosing).map(
                    |value| CapturedValue {
                        value,
                        anchor: Some(role_span_anchor(facts, file, target, enclosing)),
                    },
                )
            })
            .collect(),
        CaptureSource::AnnotationArgument { name } => facts
            .role_targets(node_id, Role::Kwarg)
            .find(|target| {
                target
                    .keyword
                    .is_some_and(|keyword| keyword.text(facts.source()) == name)
            })
            .and_then(|target| {
                projected_role_value(binding.projection, facts, target, file, enclosing)
                    .map(|value| (target, value))
            })
            .map(|(target, value)| CapturedValue {
                value,
                anchor: Some(role_span_anchor(facts, file, target, enclosing)),
            })
            .into_iter()
            .collect(),
        CaptureSource::ResolvedOwner => Vec::new(),
    }
}

pub(crate) fn role_span_anchor(
    facts: &FileFacts,
    file: &ProjectFile,
    target: &crate::analyzer::structural::RoleTarget,
    enclosing: Option<&CodeUnit>,
) -> SemanticModelAuthoredAnchor {
    let mut anchor = span_anchor(facts, file, target.span, enclosing);
    anchor.symbol =
        projected_role_value(CaptureProjection::StableId, facts, target, file, enclosing)
            .expect("every argument role has a stable capture identity");
    anchor
}

pub(crate) fn span_anchor(
    facts: &FileFacts,
    file: &ProjectFile,
    span: crate::analyzer::structural::Span,
    enclosing: Option<&CodeUnit>,
) -> SemanticModelAuthoredAnchor {
    make_authored_anchor(
        file.rel_path(),
        enclosing
            .map(CodeUnit::fq_name)
            .unwrap_or_else(|| span.text(facts.source()).to_owned()),
        SemanticModelRange {
            start_byte: span.start_byte,
            end_byte: span.end_byte,
            start_line: facts.line_of_byte(span.start_byte),
            end_line: facts.line_of_byte(span.end_byte),
        },
    )
}

pub(crate) fn code_unit_anchor(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
) -> SemanticModelAuthoredAnchor {
    let range = analyzer
        .ranges(unit)
        .into_iter()
        .min_by_key(|range| (range.start_line, range.start_byte));
    make_authored_anchor(
        unit.source().rel_path(),
        unit.fq_name(),
        range.map(Into::into).unwrap_or(SemanticModelRange {
            start_byte: 0,
            end_byte: 0,
            start_line: 0,
            end_line: 0,
        }),
    )
}

pub(crate) fn projected_node_value(
    analyzer: &dyn IAnalyzer,
    projection: CaptureProjection,
    facts: &FileFacts,
    node_id: u32,
    file: &ProjectFile,
    enclosing: Option<&CodeUnit>,
) -> Option<String> {
    let node = facts.node(node_id);
    let declaration = enclosing.and_then(|enclosing| {
        if enclosing.is_field() {
            return Some(enclosing.clone());
        }
        if node.kind != NormalizedKind::Declaration
            || !(enclosing.is_class() || enclosing.is_module())
        {
            return None;
        }
        let name = node.name?.text(facts.source());
        // GENUINE fallback, not a refusal: when the owner has no unique field
        // of this name, the projection below falls back to the enclosing
        // declaration. An empty member list from a refused placement read
        // reaches the same fallback, but the build is then refused whole
        // (`declarations_with_complete_reads`), so that value is not published
        // (#15765).
        let mut fields = analyzer
            .get_members_in_class(enclosing)
            .into_iter()
            .filter(|member| member.is_field() && member.identifier() == name);
        let field = fields.next()?;
        fields.next().is_none().then_some(field)
    });
    match projection {
        CaptureProjection::Name => node
            .name
            .map(|name| name.text(facts.source()).trim_end_matches('!').to_string()),
        CaptureProjection::Text => Some(node.span().text(facts.source()).to_string()),
        CaptureProjection::Path => Some(file.rel_path().to_string_lossy().replace('\\', "/")),
        CaptureProjection::StableId => declaration.as_ref().or(enclosing).map(CodeUnit::fq_name),
        CaptureProjection::Type => declaration
            .as_ref()
            .or(enclosing)
            .and_then(|unit| projected_declaration_value(analyzer, projection, file, unit)),
    }
}

pub(crate) fn projected_declaration_value(
    analyzer: &dyn IAnalyzer,
    projection: CaptureProjection,
    file: &ProjectFile,
    declaration: &CodeUnit,
) -> Option<String> {
    Some(match projection {
        CaptureProjection::Name => declaration.identifier().to_string(),
        CaptureProjection::StableId => declaration.fq_name(),
        CaptureProjection::Type if declaration.is_class() || declaration.is_module() => {
            declaration.fq_name()
        }
        CaptureProjection::Type => analyzer
            .signature_metadata_of(declaration)
            .into_iter()
            .find_map(|metadata| metadata.return_type_text().map(str::to_owned))?,
        CaptureProjection::Path => file.rel_path().to_string_lossy().replace('\\', "/"),
        CaptureProjection::Text => return None,
    })
}

pub(crate) fn projected_role_value(
    projection: CaptureProjection,
    facts: &FileFacts,
    target: &crate::analyzer::structural::RoleTarget,
    file: &ProjectFile,
    enclosing: Option<&CodeUnit>,
) -> Option<String> {
    match projection {
        CaptureProjection::Name => Some(
            target
                .name
                .unwrap_or(target.span)
                .text(facts.source())
                .to_string(),
        ),
        CaptureProjection::Text => Some(target.span.text(facts.source()).to_string()),
        CaptureProjection::Path => Some(file.rel_path().to_string_lossy().replace('\\', "/")),
        CaptureProjection::StableId => Some(enclosing.map_or_else(
            || {
                format!(
                    "{}@{}:{}:{}",
                    file.rel_path().to_string_lossy().replace('\\', "/"),
                    target.span.start_byte,
                    target.span.end_byte,
                    target.name.unwrap_or(target.span).text(facts.source())
                )
            },
            |unit| {
                let name = target.name.unwrap_or(target.span).text(facts.source());
                format!("{}.{}", unit.fq_name(), name)
            },
        )),
        CaptureProjection::Type => enclosing.map(|unit| unit.fq_name()),
    }
}

pub(crate) fn emit_rule_match(
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    rule: &GeneratorRule,
    captures: &GeneratorRuleMatch,
    symbols: &mut Vec<SemanticModelSymbol>,
    relations: &mut Vec<SemanticModelRelation>,
    aliases: &mut Vec<(String, String)>,
) {
    for emission in &rule.emissions {
        match emission {
            RuleEmission::Declaration {
                id,
                name,
                anchor,
                declaration,
            } => {
                let (Some(id), Some(name)) = (
                    evaluate_template(id, captures),
                    evaluate_template(name, captures),
                ) else {
                    continue;
                };
                let location = anchor
                    .as_ref()
                    .and_then(|expression| capture_anchor(expression, captures))
                    .map(SemanticModelLocation::Authored)
                    .unwrap_or_else(|| {
                        model_location(shard, "generated", &format!("{}:{id}", rule.id))
                    });
                let mut model_provenance = provenance(active, shard, &id, &location, None, false);
                model_provenance.rule_id = Some(rule.id.clone());
                let symbol = match declaration {
                    EmittedDeclaration::Type {
                        type_kind: emitted_kind,
                        is_abstract,
                        is_sealed,
                        is_final,
                        ..
                    } => SemanticModelSymbol {
                        callable_group: Default::default(),
                        pre_composition_qualified_name: None,
                        semantic_contributors: Vec::new(),
                        jvm_owner_family_enumerated: false,
                        python_runtime_bases: None,
                        non_overridable: None,
                        ambient_use: None,
                        id,
                        owner_id: None,
                        name: terminal_name(&name).to_string(),
                        qualified_name: name,
                        language: shard.manifest.language.clone(),
                        kind: type_kind(*emitted_kind),
                        visibility: Visibility::Public,
                        is_static: false,
                        declaration_is_abstract: *is_abstract,
                        declaration_is_sealed: *is_sealed,
                        declaration_is_final: *is_final,
                        callable_surface_complete: false,
                        source_completeness: shard.completeness(),
                        values_complete: false,
                        supertypes_complete: false,
                        signature: None,
                        structured_signature: None,
                        has_explicit_type_terms: false,
                        callable_shape: None,
                        callable_shape_evidence_complete: false,
                        callable_family_complete: false,
                        callable_family_target_independent: false,
                        exact_return_classes: Vec::new(),
                        aliases: Vec::new(),
                        type_parameter_constraints: Vec::new(),
                        declaration_type_parameter_bounds: None,
                        underlying_type: None,
                        value_semantics: None,
                        embedded_types: Vec::new(),
                        receiver: None,
                        implicit_operation: None,
                        explicit_operation: None,
                        extension_receiver: None,
                        extension_receiver_constraints: Vec::new(),
                        value_type: None,
                        proxied_type: None,
                        locator_path: None,
                        locator_symbol: None,
                        rust_generated_scope: None,
                        promoted_from: None,
                        members_state: brokk_bifrost_semantic_model::analyzer::semantic_model::ModelMembersState::Exact,
                        location,
                        provenance: model_provenance,
                    },
                    EmittedDeclaration::Member {
                        owner,
                        member_kind: emitted_kind,
                        signature,
                        is_static,
                        is_abstract,
                        ..
                    } => {
                        let owner = match owner {
                            Some(owner) => {
                                let Some(owner) = evaluate_template(owner, captures) else {
                                    continue;
                                };
                                Some(owner)
                            }
                            None => None,
                        };
                        let structured_signature = signature
                            .as_ref()
                            .and_then(|signature| evaluate_template_signature(signature, captures));
                        let callable_shape_evidence_complete = structured_signature
                            .as_ref()
                            .is_some_and(signature_has_complete_callable_shape);
                        SemanticModelSymbol {
                            callable_group: Default::default(),
                            callable_family_target_independent: false,
                            pre_composition_qualified_name: None,
                            semantic_contributors: Vec::new(),
                            jvm_owner_family_enumerated: false,
                            python_runtime_bases: None,
                            non_overridable: None,
                            ambient_use: None,
                            id,
                            owner_id: owner.clone(),
                            name: name.clone(),
                            qualified_name: owner
                                .as_ref()
                                .map(|owner| format!("{owner}.{name}"))
                                .unwrap_or_else(|| name.clone()),
                            language: shard.manifest.language.clone(),
                            kind: member_kind(*emitted_kind),
                            visibility: Visibility::Public,
                            is_static: *is_static,
                            declaration_is_abstract: *is_abstract,
                            declaration_is_sealed: false,
                            declaration_is_final: None,
                            callable_surface_complete: false,
                        source_completeness: shard.completeness(),
                        values_complete: false,
                        supertypes_complete: false,
                            signature: signature.as_ref().and_then(|signature| {
                                render_template_signature(&name, signature, captures)
                            }),
                            structured_signature,
                            has_explicit_type_terms: false,
                            callable_shape: signature.as_ref().and_then(|signature| {
                                render_template_callable_shape(signature, captures)
                            }),
                            callable_shape_evidence_complete,
                            callable_family_complete: false,
                            exact_return_classes: Vec::new(),
                            aliases: Vec::new(),
                            type_parameter_constraints: Vec::new(),
                            declaration_type_parameter_bounds: None,
                            underlying_type: None,
                            value_semantics: None,
                            embedded_types: Vec::new(),
                            receiver: None,
                            implicit_operation: None,
                            explicit_operation: None,
                            value_type: None,
                            proxied_type: None,
                            extension_receiver: None,
                            extension_receiver_constraints: Vec::new(),
                            locator_path: None,
                            locator_symbol: None,
                            rust_generated_scope: None,
                            promoted_from: None,
                            members_state: brokk_bifrost_semantic_model::analyzer::semantic_model::ModelMembersState::Exact,
                            location,
                            provenance: model_provenance,
                        }
                    }
                };
                symbols.push(symbol);
            }
            RuleEmission::Alias { from, to, .. } => {
                if let (Some(from), Some(to)) = (
                    evaluate_template(from, captures),
                    evaluate_template(to, captures),
                ) {
                    aliases.push((from, to));
                }
            }
            RuleEmission::Relation {
                id,
                relation_kind,
                from,
                to,
            } => {
                let (Some(id), Some(from), Some(to)) = (
                    evaluate_template(id, captures),
                    evaluate_template(from, captures),
                    evaluate_template(to, captures),
                ) else {
                    continue;
                };
                let location =
                    model_location(shard, "generated-relation", &format!("{}:{id}", rule.id));
                let mut model_provenance = provenance(active, shard, &id, &location, None, false);
                model_provenance.rule_id = Some(rule.id.clone());
                relations.push(SemanticModelRelation {
                    pre_composition_endpoints: None,
                    id,
                    kind: relation_kind_label(*relation_kind).to_string(),
                    from,
                    to,
                    declaration_ordinal: None,
                    provenance: model_provenance,
                });
            }
        }
    }
}

// JVM inventory claims cannot exhaust a partially activated provider.
fn jvm_exhaustion_allowed(language: &str, completeness: Completeness) -> bool {
    !matches!(language, "java" | "kotlin" | "scala") || completeness == Completeness::Complete
}

trait DemoteJvmClaims: Clone {
    fn demote_jvm_claims(&mut self);
}

impl DemoteJvmClaims for TypeFact {
    fn demote_jvm_claims(&mut self) {
        self.callable_surface_complete = false;
        self.implemented_traits_complete = false;
        self.generic_trait_impls_complete = false;
        if let Some(inventory) = &mut self.jvm_inventory {
            inventory.callables_complete = false;
            inventory.values_complete = false;
            inventory.types_complete = false;
            inventory.supertypes_complete = false;
            for member in &mut inventory.additional_members {
                member.demote_jvm_claims();
            }
        }
    }
}

impl DemoteJvmClaims for MemberFact {
    fn demote_jvm_claims(&mut self) {
        self.callable_family_complete = false;
        self.exact_return_classes.clear();
    }
}

fn effective_claims<'a, T: DemoteJvmClaims>(
    record: &'a T,
    shard: &ActiveSemanticModelShard,
) -> std::borrow::Cow<'a, T> {
    if jvm_exhaustion_allowed(&shard.manifest.language, shard.completeness()) {
        std::borrow::Cow::Borrowed(record)
    } else {
        let mut record = record.clone();
        record.demote_jvm_claims();
        std::borrow::Cow::Owned(record)
    }
}

fn symbol_exhaustion_allowed(symbol: &SemanticModelSymbol) -> bool {
    jvm_exhaustion_allowed(&symbol.language, symbol.source_completeness)
        && (!matches!(symbol.language.as_str(), "java" | "kotlin" | "scala")
            || symbol.provenance.completeness == SemanticModelCompleteness::Complete)
}

#[doc(hidden)]
pub fn type_symbol(
    analyzer: &(impl SemanticModelLocations + ?Sized),
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    record: &TypeFact,
    ambiguous: bool,
) -> SemanticModelSymbol {
    let effective = effective_claims(record, shard);
    let record = effective.as_ref();
    let location = location(
        analyzer,
        shard,
        &record.locator,
        &record.name,
        "type",
        &record.id,
    );
    SemanticModelSymbol {
        callable_group: Default::default(),
        pre_composition_qualified_name: None,
        semantic_contributors: Vec::new(),
        jvm_owner_family_enumerated: shard.independently_enumerates_jvm_owner(record),
        python_runtime_bases: (shard.manifest.language == "python")
            .then(|| record.runtime_bases.clone())
            .flatten(),
        non_overridable: None,
        id: record.id.clone(),
        owner_id: None,
        name: terminal_name(&record.name).to_string(),
        qualified_name: record.name.clone(),
        language: shard.manifest.language.clone(),
        kind: type_kind(record.type_kind),
        visibility: record.visibility,
        is_static: false,
        declaration_is_abstract: record.is_abstract,
        declaration_is_sealed: record.is_sealed,
        declaration_is_final: record.is_final,
        callable_surface_complete: record.callable_surface_complete,
        source_completeness: shard.completeness(),
        values_complete: record
            .jvm_inventory
            .as_ref()
            .is_some_and(|inventory| inventory.values_complete),
        supertypes_complete: record
            .jvm_inventory
            .as_ref()
            .is_some_and(|inventory| inventory.supertypes_complete),
        signature: None,
        structured_signature: None,
        has_explicit_type_terms: record.has_explicit_type_terms,
        callable_shape: None,
        callable_shape_evidence_complete: false,
        callable_family_complete: false,
        callable_family_target_independent: false,
        exact_return_classes: Vec::new(),
        aliases: record.aliases.clone(),
        type_parameter_constraints: record.type_parameter_constraints.clone(),
        declaration_type_parameter_bounds: record.declaration_type_parameter_bounds.clone(),
        underlying_type: record.underlying_type.clone(),
        value_semantics: record.value_semantics.clone(),
        embedded_types: record.embedded_types.clone(),
        receiver: None,
        implicit_operation: None,
        explicit_operation: None,
        ambient_use: record.ambient_use,
        value_type: None,
        proxied_type: None,
        extension_receiver: None,
        extension_receiver_constraints: Vec::new(),
        locator_path: Some(locator_path(&record.locator).to_owned()),
        locator_symbol: locator_symbol(&record.locator).map(str::to_owned),
        rust_generated_scope: None,
        promoted_from: None,
        members_state:
            brokk_bifrost_semantic_model::analyzer::semantic_model::ModelMembersState::Exact,
        provenance: provenance(
            active,
            shard,
            &record.id,
            &location,
            Some(&record.locator),
            ambiguous,
        ),
        location,
    }
}

#[doc(hidden)]
pub fn member_symbol(
    analyzer: &(impl SemanticModelLocations + ?Sized),
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    record: &MemberFact,
    qualified_owner: Option<&str>,
    ambiguous: bool,
) -> SemanticModelSymbol {
    let effective = effective_claims(record, shard);
    let record = effective.as_ref();
    let qualified_name = format!(
        "{}.{}",
        qualified_owner.unwrap_or(&record.owner),
        record.name
    );
    let location = location(
        analyzer,
        shard,
        &record.locator,
        &qualified_name,
        "member",
        &record.id,
    );
    SemanticModelSymbol {
        callable_group: Language::from_config_label(&shard.manifest.language)
            .and_then(|language| {
                crate::analyzer::languages::language_support_for_hook(
                    language,
                    "model_callable_family_group",
                )
            })
            .map_or(SemanticModelCallableGroup::Owner, |support| {
                support.model_callable_family_group(record)
            }),
        pre_composition_qualified_name: None,
        semantic_contributors: Vec::new(),
        jvm_owner_family_enumerated: false,
        python_runtime_bases: None,
        non_overridable: record.non_overridable,
        id: record.id.clone(),
        owner_id: Some(record.owner.clone()),
        name: record.name.clone(),
        qualified_name,
        language: shard.manifest.language.clone(),
        kind: member_kind(record.member_kind),
        visibility: record.visibility,
        is_static: record.is_static,
        declaration_is_abstract: record.is_abstract,
        declaration_is_sealed: false,
        declaration_is_final: None,
        callable_surface_complete: false,
        source_completeness: shard.completeness(),
        values_complete: false,
        supertypes_complete: false,
        signature: record
            .signature
            .as_ref()
            .map(|signature| render_signature(&record.name, signature)),
        structured_signature: record.signature.clone(),
        has_explicit_type_terms: false,
        callable_shape: record
            .signature
            .as_ref()
            .filter(|signature| !signature.contains_unknown_types())
            .map(render_callable_shape),
        callable_shape_evidence_complete: member_callable_shape_evidence_complete(record),
        // A reviewed authored claim survives target-only uncertainty on its
        // own activation too; generated approximate families remain non-exact.
        callable_family_complete: record.callable_family_complete
            && composition::authored_family_survives(
                shard.approximation,
                record.target_independent.is_some() && authored_shard(shard),
            ),
        // A review claim, honored only from an authored shard; the generated
        // side's `callable_family_complete` above stays non-exact whenever the
        // activation is approximate.
        callable_family_target_independent: record.target_independent.is_some()
            && authored_shard(shard),
        exact_return_classes: record.exact_return_classes.clone(),
        aliases: {
            let mut aliases = record.aliases.clone();
            if shard.manifest.language == "ruby" && record.member_kind == MemberKind::Method {
                let separator = if record.is_static { "::" } else { "#" };
                aliases.push(format!(
                    "{}{separator}{}",
                    qualified_owner.unwrap_or(&record.owner),
                    record.name
                ));
            }
            aliases
        },
        type_parameter_constraints: Vec::new(),
        declaration_type_parameter_bounds: None,
        underlying_type: None,
        value_semantics: None,
        embedded_types: Vec::new(),
        receiver: record.receiver,
        implicit_operation: record.implicit_operation.clone(),
        explicit_operation: record.explicit_operation,
        ambient_use: record.ambient_use,
        value_type: record.value_type.clone(),
        proxied_type: record.proxied_type.clone(),
        extension_receiver: record.extension_receiver.clone(),
        extension_receiver_constraints: record.extension_receiver_constraints.clone(),
        locator_path: Some(locator_path(&record.locator).to_owned()),
        locator_symbol: locator_symbol(&record.locator).map(str::to_owned),
        rust_generated_scope: None,
        promoted_from: None,
        members_state:
            brokk_bifrost_semantic_model::analyzer::semantic_model::ModelMembersState::Exact,
        provenance: provenance(
            active,
            shard,
            &record.id,
            &location,
            Some(&record.locator),
            ambiguous,
        ),
        location,
    }
}

pub(crate) fn relation(
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    record: &RelationFact,
    ambiguous: bool,
) -> SemanticModelRelation {
    let location = model_location(shard, "relation", &record.id);
    SemanticModelRelation {
        pre_composition_endpoints: None,
        id: record.id.clone(),
        kind: relation_kind_label(record.relation_kind).to_string(),
        from: record.from.clone(),
        to: record.to.clone(),
        declaration_ordinal: None,
        provenance: provenance(active, shard, &record.id, &location, None, ambiguous),
    }
}

pub(crate) fn hierarchy_relation(
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    owner_id: &str,
    hierarchy: &HierarchyFact,
    ambiguous: bool,
) -> SemanticModelRelation {
    let edge = project_hierarchy_relation(owner_id, hierarchy);
    let location = model_location(shard, "hierarchy", &edge.id);
    let provenance = provenance(active, shard, &edge.id, &location, None, ambiguous);
    SemanticModelRelation {
        pre_composition_endpoints: None,
        id: edge.id,
        kind: edge.kind.to_owned(),
        from: edge.from,
        to: edge.to,
        declaration_ordinal: edge.declaration_ordinal,
        provenance,
    }
}

pub(crate) fn location(
    analyzer: &(impl SemanticModelLocations + ?Sized),
    shard: &ActiveSemanticModelShard,
    locator: &Locator,
    fallback_symbol: &str,
    record_kind: &str,
    record_id: &str,
) -> SemanticModelLocation {
    analyzer.record_location(shard, locator, fallback_symbol, record_kind, record_id)
}

fn workspace_source_locator(
    analyzer: &(impl IAnalyzer + ?Sized),
    locator: &Locator,
) -> Option<(ProjectFile, Vec<Language>)> {
    let Locator::Source { path, .. } = locator else {
        return None;
    };
    let path = Path::new(path);
    let file = if path.is_absolute() {
        analyzer.project().file_by_abs_path(path)
    } else {
        analyzer.project().file_by_rel_path(path)
    }?;
    let language = analyzer.file_dispatch_language(&file);
    let languages = if language == Language::None {
        Vec::new()
    } else {
        vec![language]
    };
    Some((file, languages))
}

#[doc(hidden)]
pub fn authored_anchor(
    analyzer: &(impl IAnalyzer + ?Sized),
    carried_sources: &[String],
    locator: &Locator,
    fallback_symbol: &str,
) -> Option<SemanticModelAuthoredAnchor> {
    let Locator::Source { path: _, symbol } = locator else {
        return None;
    };
    let symbol = symbol.as_deref().unwrap_or(fallback_symbol);
    if let Some((file, languages)) = workspace_source_locator(analyzer, locator)
        && let Some(unit) = {
            let definitions = analyzer.get_definitions_for_languages(&languages, symbol);
            definitions.into_iter().find(|unit| {
                unit.source() == &file && (unit.fq_name() == symbol || unit.identifier() == symbol)
            })
        }
        && let Some(range) = analyzer
            .ranges(&unit)
            .into_iter()
            .min_by_key(|range| (range.start_line, range.start_byte))
    {
        return Some(SemanticModelAuthoredAnchor {
            path: file.rel_path().to_string_lossy().replace('\\', "/"),
            symbol: unit.fq_name(),
            range: range.into(),
        });
    }
    // GENUINE fallback, not a refusal: the pack's locator names a symbol the
    // workspace does not declare, so the pack's own carried location stands. A
    // refused `definitions` read also lands here, but then the build that
    // called this is refused whole (`declarations_with_complete_reads`), so
    // that location is never published (#15765).
    carried_source_anchor(carried_sources, locator, fallback_symbol)
}

/// Resolve only a source carried by this pack, without consulting the workspace.
#[doc(hidden)]
pub fn carried_source_anchor(
    carried_sources: &[String],
    locator: &Locator,
    fallback_symbol: &str,
) -> Option<SemanticModelAuthoredAnchor> {
    let Locator::Source {
        path: locator_path,
        symbol,
    } = locator
    else {
        return None;
    };
    let symbol = symbol.as_deref().unwrap_or(fallback_symbol);
    let path = Path::new(locator_path);
    // The pack carries this source (its producer parsed the named entry), so
    // the verbatim entry path is a legitimate authored target even though it is
    // not a workspace file. A path the pack merely names without carrying it
    // has no openable source anywhere, so the caller falls back to the durable
    // bifrost-model URI (#2613). Carried sources are validated to be strictly
    // ascending, which makes the binary search sound.
    if carried_sources
        .binary_search_by(|carried| carried.as_str().cmp(locator_path))
        .is_ok()
    {
        return Some(SemanticModelAuthoredAnchor {
            path: path.to_string_lossy().replace('\\', "/"),
            symbol: symbol.to_owned(),
            range: SemanticModelRange {
                start_byte: 0,
                end_byte: 0,
                start_line: 0,
                end_line: 0,
            },
        });
    }
    None
}

/// Preserve the declaration's own origin and activation for runtime ancestry.
#[doc(hidden)]
pub fn activated_type_provenance<E>(
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    record: &TypeFact,
    ambiguous: bool,
    visit: &mut impl FnMut() -> Result<(), E>,
) -> Result<SemanticModelProvenance, E> {
    let location = model_location(shard, "type", &record.id);
    provenance_with_visits(
        active,
        shard,
        &record.id,
        &location,
        Some(&record.locator),
        ambiguous,
        visit,
    )
}

fn member_matches_owner_declaration(
    joined: bool,
    declaration_provider: &ModelProvider,
    contributors: &[ModelProvider],
    member_provider: &ModelProvider,
) -> bool {
    member_provider == declaration_provider || (joined && contributors.contains(member_provider))
}

#[cfg(test)]
thread_local! {
    static SEARCH_RESULT_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod tests {
    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: capped searches cloned every matching model symbol"
    )]
    fn decoded_search_preserves_shared_symbols() {
        let model = overlay(
            (0..100)
                .map(|index| class(&format!("fixture.Type{index}"), "java"))
                .collect(),
            Vec::new(),
        );
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".to_owned()], false, None);
        for limit in [0, 1, 20, 200] {
            super::SEARCH_RESULT_CLONES.with(|count| count.set(0));
            let (records, total, complete) = model.search_with_limit(&patterns, limit, None);
            assert!(complete);
            assert_eq!(total, 100);
            assert_eq!(records.len(), limit.min(100));
            super::SEARCH_RESULT_CLONES.with(|count| assert_eq!(count.get(), 0));
            for record in &records {
                assert!(
                    model
                        .symbols
                        .iter()
                        .any(|source| Arc::ptr_eq(source, record))
                );
            }
        }
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: cancellation reaches defining-path prefix validation"
    )]
    fn cancelled_defining_prefix_check_is_not_a_nonpublic_path() {
        let root = class("sqlx_core", "rust");
        let digest = root.provenance.pack_digest.clone();
        let model = overlay(vec![root], Vec::new());
        let cancellation = crate::CancellationToken::new();
        cancellation.cancel();
        assert_eq!(
            model.rust_reexport_defining_path_is_public(
                "sqlx_core.query.query",
                "sqlx_core",
                &digest,
                Some(&cancellation),
            ),
            Err(super::RustReexportMissingEvidence::Cancelled),
        );
    }
    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: facade path is evaluated once per pack, not once per shard"
    )]
    fn facade_pack_walk_deduplicates_shards() {
        let shards = [("facade", 1), ("facade", 2), ("core", 1)];
        let mut evaluations = 0;
        for _ in super::unique_by_pack_digest(&shards, |(digest, _)| digest) {
            evaluations += 1;
        }
        assert_eq!(evaluations, 2);
        assert_eq!(
            super::unique_by_pack_digest(&shards[..2], |(digest, _)| digest).len(),
            1,
            "named-route precedence counts the two defining shards as one pack"
        );
    }
    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: unrelated truncated paths do not query selected rows"
    )]
    fn unrelated_truncated_facade_path_does_not_open_selected_rows() {
        let calls = std::cell::Cell::new(0);
        let names: crate::hash::HashSet<_> = ["sqlx".to_owned(), "renamed_sqlx".to_owned()]
            .into_iter()
            .collect();
        let matches = super::truncated_facade_root_matches("other", "sqlx", Some(&names), || {
            calls.set(calls.get() + 1);
            Ok::<bool, ()>(true)
        });
        assert_eq!(matches, Ok(false));
        assert_eq!(calls.get(), 0, "no selected-row SQL for unrelated root");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: a nested glob imports its first remaining segment"
    )]
    fn nested_glob_shadow_uses_imported_module_name() {
        assert_eq!(
            super::first_glob_imported_name("facade", "facade.m.f"),
            Some("m")
        );
        assert_eq!(
            super::first_glob_imported_name("facade.api", "facade.api.m.f"),
            Some("m")
        );
        assert_eq!(
            super::first_glob_imported_name("facade", "facade.f"),
            Some("f")
        );
        assert_eq!(
            super::first_glob_imported_name("facade", "facades.m.f"),
            None
        );
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#10258: unrelated facade paths never open selected rows")]
    fn unrelated_facade_path_does_not_open_selected_rows() {
        let calls = std::cell::Cell::new(0);
        let edge =
            brokk_bifrost_semantic_model::analyzer::semantic_model::RustExternalReexport::ExplicitUse {
                facade_path: "sqlx.query".into(),
                use_item_id: 1,
                target:
                    brokk_bifrost_semantic_model::analyzer::semantic_model::RustExternalReexportTarget {
                        namespace: None,
                        external_crate_id: 1,
                        external_crate_name: "sqlx_core".into(),
                        item_id: 2,
                        path: vec!["sqlx_core".into(), "query".into()],
                    },
            };
        let answer =
            super::rust_route_before_root_lookup(&[edge], "sqlx.not_exported".into(), || {
                calls.set(calls.get() + 1);
                Ok::<bool, ()>(true)
            });
        assert_eq!(answer, Ok(None));
        assert_eq!(calls.get(), 0, "no selected-row SQL for unmatched routes");
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: ordinary Rust activations have no reexport shards to visit"
    )]
    fn ordinary_rust_lookup_skips_reexport_shards() {
        let model = overlay(vec![class("plain", "rust")], Vec::new());
        assert!(model.rust_reexport_shards.is_empty());
        assert!(matches!(
            model.rust_reexport_lookup("plain.query", super::RustReexportNamespace::Unknown),
            super::RustReexportLookup::Absent
        ));
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: incomplete selected root rows are missing evidence"
    )]
    fn incomplete_facade_root_lookup_is_not_absence() {
        let edge =
            brokk_bifrost_semantic_model::analyzer::semantic_model::RustExternalReexport::ExplicitUse {
                facade_path: "sqlx.query".into(),
                use_item_id: 1,
                target:
                    brokk_bifrost_semantic_model::analyzer::semantic_model::RustExternalReexportTarget {
                        namespace: None,
                        external_crate_id: 1,
                        external_crate_name: "sqlx_core".into(),
                        item_id: 2,
                        path: vec!["sqlx_core".into(), "query".into()],
                    },
            };
        assert_eq!(
            super::rust_route_before_root_lookup(&[edge], "sqlx.query".into(), || {
                Err::<bool, _>(super::RustReexportMissingEvidence::DefiningDeclaration)
            }),
            Err(super::RustReexportMissingEvidence::DefiningDeclaration),
        );
    }

    #[test]
    fn declared_type_names_are_derived_per_active_set() {
        let first = overlay(
            vec![
                class("example.test/p.error", "go"),
                class("example.test/p.Other", "go"),
                class("example.test/p.error", "java"),
            ],
            Vec::new(),
        );
        let names = first.model_declared_types_named("go", &["error"]).unwrap();
        assert_eq!(
            &*names,
            &std::collections::HashSet::from([("example.test/p".to_owned(), "error".to_owned())])
        );
        assert!(std::sync::Arc::ptr_eq(
            &names,
            &first.model_declared_types_named("go", &["error"]).unwrap()
        ));
        let second = overlay(vec![class("example.test/p.Other", "go")], Vec::new());
        assert!(
            second
                .model_declared_types_named("go", &["error"])
                .unwrap()
                .is_empty()
        );
        assert_eq!(names.len(), 1);
    }

    #[test]
    fn model_declarations_keep_provider_versions_and_selections_separate() {
        use super::{ModelOwnerAnswer, ModelProvider, ModelProviderSelection, ModelSymbolRef};
        // Test-only composed pack fixture: both releases reuse declaration IDs.
        let owner_a = class("example.Owner", "go");
        let mut owner_b = owner_a.clone();
        owner_b.provenance.pack_version = "2.0.0".into();
        owner_b.provenance.pack_digest = "second-release".into();
        let provider_a = ModelProvider::from(&owner_a.provenance);
        let provider_b = ModelProvider::from(&owner_b.provenance);
        let selection_a = ModelProviderSelection::new([provider_a.clone()]);
        let selection_b = ModelProviderSelection::new([provider_b.clone()]);
        let selection_both = ModelProviderSelection::new([provider_b.clone(), provider_a.clone()]);
        let owner_ref_a = ModelSymbolRef {
            symbol_id: owner_a.id.clone(),
            provider: provider_a.clone(),
        };
        let owner_ref_b = ModelSymbolRef {
            symbol_id: owner_b.id.clone(),
            provider: provider_b.clone(),
        };
        let mut member_a = method(
            &owner_a,
            "same-method-id",
            "First",
            Some(signature(&[], false)),
        );
        member_a.provenance = owner_a.provenance.clone();
        member_a.structured_signature.as_mut().unwrap().returns = Some(TypeRef::Tuple {
            elements: vec![
                TypeRef::Unknown,
                TypeRef::Declared {
                    id: owner_a.id.clone(),
                    arguments: Vec::new(),
                    nullable: false,
                },
            ],
        });
        let mut member_b = member_a.clone();
        member_b.name = "Second".into();
        member_b.provenance = owner_b.provenance.clone();
        member_b.structured_signature.as_mut().unwrap().returns = Some(TypeRef::Tuple {
            elements: Vec::new(),
        });
        let overlay = overlay(vec![owner_a, owner_b, member_a, member_b], Vec::new());
        for (owner, selection, expected) in [
            (&owner_ref_a, &selection_a, "First"),
            (&owner_ref_b, &selection_b, "Second"),
            (&owner_ref_a, &selection_both, "First"),
            (&owner_ref_b, &selection_both, "Second"),
        ] {
            let Some(ModelOwnerAnswer::Declared(answer)) = overlay
                .model_member_declarations(owner, selection, &crate::CancellationToken::new())
                .unwrap()
            else {
                panic!("selected owner must be declared");
            };
            assert_eq!(answer.owner, *owner);
            assert_eq!(answer.members.len(), 1);
            assert_eq!(answer.members[0].declaration.name, expected);
            assert_eq!(answer.members[0].member.provider, owner.provider);
        }
        // The same request under a different compilation cannot reuse a hit.
        assert!(
            overlay
                .model_member_declarations(
                    &owner_ref_a,
                    &selection_b,
                    &crate::CancellationToken::new()
                )
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            overlay
                .model_member_declarations(
                    &owner_ref_a,
                    &selection_a,
                    &crate::CancellationToken::new()
                )
                .unwrap(),
            Some(ModelOwnerAnswer::Declared(_))
        ));
        assert_ne!(
            overlay
                .model_declaration_request(&owner_ref_a, &selection_a)
                .unwrap(),
            overlay
                .model_declaration_request(&owner_ref_a, &selection_b)
                .unwrap()
        );
        let callable_a = ModelSymbolRef {
            symbol_id: "same-method-id".into(),
            provider: provider_a,
        };
        let callable_b = ModelSymbolRef {
            symbol_id: "same-method-id".into(),
            provider: provider_b,
        };
        let results = overlay
            .model_callable_results(&callable_a, &selection_a, &crate::CancellationToken::new())
            .unwrap()
            .unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0], None);
        assert!(
            matches!(&results[1], Some(TypeRef::Declared { id, .. }) if id == &owner_ref_a.symbol_id)
        );
        assert_eq!(
            overlay
                .model_callable_results(&callable_b, &selection_b, &crate::CancellationToken::new())
                .unwrap(),
            Some(Vec::new())
        );
        assert!(
            overlay
                .model_callable_results(&callable_a, &selection_b, &crate::CancellationToken::new())
                .unwrap()
                .is_none()
        );
    }

    #[cfg(test)]
    use crate::analyzer::semantic_model::overlay::go_extra_support_0::*;
    #[cfg(test)]
    use std::sync::Arc;

    #[cfg(test)]
    use crate::analyzer::semantic_model::SemanticModelCallableMatch;

    #[cfg(test)]
    fn callable_key(parameter_count: u32) -> SemanticModelCallableKey<'static> {
        SemanticModelCallableKey::new("java", "pkg.Owner", "run", true, parameter_count)
    }
    #[cfg(test)]
    fn lookup(overlay: &SemanticModelOverlay, parameter_count: u32) -> SemanticModelCallableMatch {
        overlay.callable_for_target(callable_key(parameter_count))
    }

    #[cfg(test)]
    pub(super) use super::test_support::*;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::CollectionFlowContract;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Completeness;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::model::EmbeddedTypeFact;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::model::HierarchyFact;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::model::HierarchyKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::model::ImplicitOperation;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::java_hierarchy::JavaHierarchyIncomplete;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelCallApplication;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelCallableDisposition;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelCallableIncompleteReason;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelCallableKey;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelCompleteness;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelEdgeDefect;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelMemberTargetDisposition;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOriginKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOwnerSurface;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSurfaceGap;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbolKind;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelUnresolvedEdge;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::model::TypeRef;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::augment_go_overlay_surface;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::semantic_model_callable_family_id;

    #[cfg(test)]
    use brokk_bifrost_core::analyzer::model::Language;

    #[cfg(test)]
    use brokk_bifrost_analysis::analyzer::semantic_model::model::ParameterPassingMode;

    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;

    #[cfg(test)]
    fn collection_flow_contract(
        callable: &str,
        completeness: SemanticModelCompleteness,
        ambiguous: bool,
    ) -> CollectionFlowContract {
        let mut provenance = provenance(completeness);
        provenance.ambiguous = ambiguous;
        CollectionFlowContract {
            provenance,
            callable: callable.to_owned(),
            payload: brokk_bifrost_analysis::analyzer::semantic_model::csmi::model::CsmiCollectionFlowPayload {
                kind: brokk_bifrost_analysis::analyzer::semantic_model::csmi::CsmiCollectionFlowKind::CollectionFlow,
                callable: callable.to_owned(),
                receiver_substitution: None,
                roots: Vec::new(),
                transfers: Vec::new(),
                invocations: Vec::new(),
                sequence_effect: None,
            },
            coverage: Some(Completeness::Complete),
        }
    }

    #[test]
    #[hardwon(
        "#21138: a complete per-callable flow from a partial provider was treated as exhaustive"
    )]
    fn partial_provider_with_complete_collection_flow_stays_open() {
        let callable = "callable.normalize";
        let partial = collection_flow_contract(callable, SemanticModelCompleteness::Partial, false);
        assert_eq!(partial.coverage, Some(Completeness::Complete));
        let mut overlay = overlay(Vec::new(), Vec::new());
        overlay.collection_flows.push(Arc::new(partial));
        overlay
            .collection_flows_by_callable
            .insert(callable.to_owned(), vec![0]);
        let mut symbol = class("normalize", "python");
        symbol.id = callable.into();
        assert_eq!(overlay.collection_flows_for(&symbol).records.len(), 1);
        assert!(overlay.unique_complete_collection_flow(&symbol).is_none());
        overlay.collection_flows[0] = Arc::new(collection_flow_contract(
            callable,
            SemanticModelCompleteness::Complete,
            false,
        ));
        assert!(overlay.unique_complete_collection_flow(&symbol).is_some());
    }

    #[cfg(test)]
    #[test]
    fn collection_flow_lookup_preserves_typed_contract_and_conflicts() {
        let contract = collection_flow_contract(
            "callable.normalize",
            SemanticModelCompleteness::Complete,
            false,
        );
        let mut overlay = overlay(Vec::new(), Vec::new());
        overlay.collection_flows.push(Arc::new(contract));
        overlay
            .collection_flows_by_callable
            .insert("callable.normalize".to_owned(), vec![0]);

        let mut symbol = class("normalize", "python");
        symbol.id = "callable.normalize".into();
        let unique = overlay.collection_flows_for(&symbol);
        assert_eq!(unique.disposition, SemanticModelOverlayDisposition::Unique);
        assert_eq!(unique.records.len(), 1);
        assert!(unique.records[0].is_complete());
        assert_eq!(unique.records[0].payload.callable, "callable.normalize");
        assert_eq!(
            overlay
                .collection_flows_for(&class("missing", "python"))
                .disposition,
            SemanticModelOverlayDisposition::Empty
        );

        overlay
            .collection_flows
            .push(Arc::new(collection_flow_contract(
                "callable.normalize",
                SemanticModelCompleteness::Complete,
                false,
            )));
        overlay
            .collection_flows_by_callable
            .insert("callable.normalize".to_owned(), vec![0, 1]);
        let duplicate = overlay.collection_flows_for(&symbol);
        assert_eq!(
            duplicate.disposition,
            SemanticModelOverlayDisposition::Unique
        );
        assert_eq!(duplicate.records.len(), 1);
        let mut different = collection_flow_contract(
            "callable.normalize",
            SemanticModelCompleteness::Complete,
            false,
        );
        different.coverage = None;
        overlay.collection_flows[1] = Arc::new(different);
        let conflict = overlay.collection_flows_for(&symbol);
        assert_eq!(
            conflict.disposition,
            SemanticModelOverlayDisposition::Conflict
        );
        assert_eq!(conflict.records.len(), 2);
    }

    #[test]
    fn contributed_collection_flow_agreement_and_representative_conflict() {
        for (count, disagree) in [(3, false), (3, true), (2, true)] {
            let mut symbol = class("joined", "python");
            symbol.id = "callable.joined".to_owned();
            symbol.provenance.record_id = symbol.id.clone();
            symbol.provenance.pack_digest = "0".to_owned();
            let mut flows = Vec::new();
            for i in 0..count {
                let mut contract = collection_flow_contract(
                    &symbol.id,
                    SemanticModelCompleteness::Complete,
                    false,
                );
                contract.provenance = symbol.provenance.clone();
                contract.provenance.pack_digest = i.to_string();
                if i > 0 {
                    symbol
                        .semantic_contributors
                        .push(contract.provenance.clone());
                }
                if disagree && i == 0 {
                    contract.coverage = None;
                }
                flows.push(Arc::new(contract));
            }
            let mut overlay = overlay(vec![symbol.clone()], Vec::new());
            overlay.collection_flows = flows;
            overlay
                .collection_flows_by_callable
                .insert("callable.joined".to_owned(), (0..count).collect());
            let result = overlay.collection_flows_for(&symbol);
            assert_eq!(
                result.disposition,
                if disagree {
                    SemanticModelOverlayDisposition::Conflict
                } else {
                    SemanticModelOverlayDisposition::Unique
                }
            );
            assert_eq!(result.records.len(), if disagree { count } else { 1 });
            assert_eq!(
                overlay.unique_complete_collection_flow(&symbol).is_some(),
                !disagree
            );
            assert_eq!(result.records[0].provenance.pack_digest, "0");
        }
    }

    #[test]
    #[hardwon(
        "29577192c1fe: provider matching compared shard activation, dropping a pack's contract published in a sibling shard of its declaration"
    )]
    fn direct_collection_flow_matches_pack_provider_across_sibling_shards() {
        let mut symbol = class("sibling", "python");
        symbol.id = "callable.sibling".to_owned();
        symbol.provenance.record_id = symbol.id.clone();
        symbol.provenance.activation.reason = "declaration shard".to_owned();
        let mut sibling =
            collection_flow_contract(&symbol.id, SemanticModelCompleteness::Complete, false);
        sibling.provenance = symbol.provenance.clone();
        sibling.provenance.activation.reason = "contract shard".to_owned();
        let mut unrelated =
            collection_flow_contract(&symbol.id, SemanticModelCompleteness::Complete, false);
        unrelated.provenance = sibling.provenance.clone();
        unrelated.provenance.pack_digest = "unrelated".to_owned();
        unrelated.coverage = None;
        let id = symbol.id.clone();
        let mut overlay = overlay(vec![symbol.clone()], Vec::new());
        overlay.collection_flows = vec![Arc::new(unrelated), Arc::new(sibling)];
        overlay
            .collection_flows_by_callable
            .insert(id.clone(), vec![0, 1]);
        let result = overlay.collection_flows_for(&symbol);
        assert_eq!(result.disposition, SemanticModelOverlayDisposition::Unique);
        assert_eq!(
            result.records[0].provenance.activation.reason,
            "contract shard"
        );
        assert!(overlay.unique_complete_collection_flow(&symbol).is_some());
    }

    #[test]
    fn extracted_collection_flow_uses_curated_authority() {
        use crate::analyzer::semantic_model::{ArtifactExtraction, ArtifactExtractionKind};
        let mut symbol = class("artifact", "java");
        symbol.provenance.record_id = symbol.id.clone();
        symbol.provenance.extraction = Some(ArtifactExtraction::single(
            ArtifactExtractionKind::JavaClassJar,
            &"a".repeat(64),
        ));
        let mut artifact =
            collection_flow_contract(&symbol.id, SemanticModelCompleteness::Complete, false);
        artifact.provenance = symbol.provenance.clone();
        artifact.coverage = None;
        let mut curated =
            collection_flow_contract(&symbol.id, SemanticModelCompleteness::Complete, false);
        curated.provenance = symbol.provenance.clone();
        curated.provenance.extraction = None;
        curated.provenance.pack_digest = "curated".to_owned();
        symbol
            .semantic_contributors
            .push(curated.provenance.clone());
        let id = symbol.id.clone();
        let mut overlay = overlay(vec![symbol.clone()], Vec::new());
        overlay.collection_flows = vec![Arc::new(artifact), Arc::new(curated)];
        overlay
            .collection_flows_by_callable
            .insert(id.clone(), vec![0, 1]);
        let result = overlay.collection_flows_for(&symbol);
        assert_eq!(result.disposition, SemanticModelOverlayDisposition::Unique);
        assert_eq!(result.records[0].provenance.pack_digest, "curated");
        assert!(overlay.unique_complete_collection_flow(&symbol).is_some());
    }

    #[cfg(test)]
    #[test]
    fn type_flow_external_class_identity_filters_before_uniqueness_and_keeps_canonical_identity() {
        use brokk_bifrost_analysis::analyzer::semantic::type_flow::ExternalClassCache;

        use brokk_bifrost_analysis::analyzer::semantic::type_flow::external_class_identity;

        let mut good = class("builtins.str", "python");
        good.aliases.push("StringAlias".to_string());
        let good_id = good.id.clone();
        let mut cache = ExternalClassCache::default();
        let good_overlay = overlay(vec![good], Vec::new());
        let identity = external_class_identity(
            Some(&good_overlay),
            Language::Python,
            "StringAlias",
            Some(&good_id),
            &mut cache,
        )
        .expect("an exact eligible class resolves");
        assert_eq!(identity.qualified_name(), "builtins.str");

        let mut owned = class("builtins.str", "python");
        owned.owner_id = Some("owner".to_string());
        let mut ambiguous = class("builtins.str", "python");
        ambiguous.provenance.ambiguous = true;
        let foreign = class("builtins.str", "ruby");
        for rejected in [owned, ambiguous, foreign] {
            let overlay = overlay(vec![rejected], Vec::new());
            assert!(
                external_class_identity(
                    Some(&overlay),
                    Language::Python,
                    "builtins.str",
                    None,
                    &mut ExternalClassCache::default(),
                )
                .is_none()
            );
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#4619: a colliding class alias hid the canonical open() return class")]
    fn type_flow_external_class_identity_prefers_exact_names_and_resolves_unique_aliases() {
        use brokk_bifrost_analysis::analyzer::semantic::type_flow::ExternalClassCache;

        use brokk_bifrost_analysis::analyzer::semantic::type_flow::external_class_identity;

        let mut alias = class("_io.TextIOWrapper", "python");
        alias.aliases.push("io.TextIOWrapper".to_string());
        let canonical = class("io.TextIOWrapper", "python");
        let model = overlay(vec![alias, canonical], Vec::new());
        let exact = external_class_identity(
            Some(&model),
            Language::Python,
            "io.TextIOWrapper",
            None,
            &mut ExternalClassCache::default(),
        )
        .expect("a canonical class name wins over another class's alias");
        assert_eq!(exact.qualified_name(), "io.TextIOWrapper");

        let mut lock = class("_thread.LockType", "python");
        lock.aliases.push("threading.Lock".to_string());
        let model = overlay(vec![lock], Vec::new());
        let alias = external_class_identity(
            Some(&model),
            Language::Python,
            "threading.Lock",
            None,
            &mut ExternalClassCache::default(),
        )
        .expect("a unique class record resolves through its published alias");
        assert_eq!(alias.qualified_name(), "_thread.LockType");
    }

    #[cfg(test)]
    fn named(overlay: &SemanticModelOverlay, qualified_name: &str) -> Arc<SemanticModelSymbol> {
        overlay
            .symbols_named(qualified_name)
            .records
            .into_iter()
            .find(|symbol| symbol.qualified_name == qualified_name)
            .unwrap_or_else(|| panic!("`{qualified_name}` is published"))
    }

    #[cfg(test)]
    fn closure_names(surface: &SemanticModelOwnerSurface) -> Vec<&str> {
        surface
            .closure
            .iter()
            .map(|symbol| symbol.qualified_name.as_str())
            .collect()
    }

    #[cfg(test)]
    fn global_value(
        owner: &SemanticModelSymbol,
        id: &str,
        name: &str,
        return_type: &str,
    ) -> SemanticModelSymbol {
        let mut value = method(
            owner,
            id,
            name,
            Some(Signature {
                bounds: None,
                type_parameters: Vec::new(),
                parameters: Vec::new(),
                returns: Some(TypeRef::Named {
                    name: return_type.to_string(),
                    arguments: Vec::new(),
                    nullable: false,
                }),
            }),
        );
        value.kind = SemanticModelSymbolKind::Constant;
        value.is_static = true;
        value.callable_shape = None;
        value
    }

    #[cfg(test)]
    #[test]
    fn callable_lookup_ignores_an_unrelated_same_named_owner() {
        let mut header = class("sqlite3", "cpp");
        header.id = "module.sqlite3".to_string();
        header.kind = SemanticModelSymbolKind::Module;
        let typedef = class("sqlite3", "cpp");
        let mut function = method(
            &header,
            "member.sqlite3.sqlite3_exec",
            "sqlite3_exec",
            Some(signature(&[Some("sql")], false)),
        );
        function.kind = SemanticModelSymbolKind::Function;
        function.is_static = true;
        function.receiver = None;
        let overlay = overlay(vec![header, typedef, function], Vec::new());
        let key = SemanticModelCallableKey::new("cpp", "sqlite3", "sqlite3_exec", false, 1);

        let result =
            overlay.callable_for_application(key, &SemanticModelCallApplication::positional(1));

        assert_eq!(result.disposition, SemanticModelCallableDisposition::Unique);
        assert_eq!(result.records.len(), 1);
        assert_eq!(
            overlay.callable_family_id_for_target(key),
            Some(result.records[0].id.clone())
        );
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: selected Go callable owner aliases retain their declaration identity"
    )]
    fn selected_go_callable_accepts_published_owner_alias() {
        let mut owner = class("path/filepath", "go");
        owner.aliases.push("filepath".into());
        let mut join = method(
            &owner,
            "member.filepath.Rel",
            "Rel",
            Some(signature(&[Some("base"), Some("target")], false)),
        );
        join.kind = SemanticModelSymbolKind::Function;
        join.is_static = true;
        join.receiver = None;
        let provider = join.provenance.pack_digest.clone();
        let record_id = join.provenance.record_id.clone();
        let model = overlay(vec![owner, join], Vec::new());
        let result = model.callable_for_selected_application(
            SemanticModelCallableKey::new("go", "filepath", "Rel", false, 2),
            &SemanticModelCallApplication::positional(2),
            Some((&provider, &record_id)),
        );
        assert_eq!(result.disposition, SemanticModelCallableDisposition::Unique);
        let ordinary = model.callable_for_application(
            SemanticModelCallableKey::new("go", "filepath", "Rel", false, 2),
            &SemanticModelCallApplication::positional(2),
        );
        assert_eq!(result.disposition, ordinary.disposition);
        assert_eq!(
            result
                .records
                .iter()
                .map(|record| &record.id)
                .collect::<Vec<_>>(),
            ordinary
                .records
                .iter()
                .map(|record| &record.id)
                .collect::<Vec<_>>()
        );
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: selected ordinary Rust calls retain the pre-carrier owner-ID member path"
    )]
    fn selected_non_facade_rust_callable_matches_ordinary_selection() {
        let owner = class("plain", "rust");
        let mut member = method(&owner, "plain.query", "query", Some(signature(&[], false)));
        member.kind = SemanticModelSymbolKind::Function;
        member.is_static = true;
        member.receiver = None;
        let provider = member.provenance.pack_digest.clone();
        let record = member.provenance.record_id.clone();
        let model = overlay(vec![owner, member], Vec::new());
        let key = SemanticModelCallableKey::new("rust", "plain", "query", false, 0);
        let application = SemanticModelCallApplication::positional(0);
        let selected =
            model.callable_for_selected_application(key, &application, Some((&provider, &record)));
        let ordinary = model.callable_for_application(key, &application);
        assert_eq!(selected.disposition, ordinary.disposition);
        assert_eq!(
            selected
                .records
                .iter()
                .map(|record| &record.id)
                .collect::<Vec<_>>(),
            ordinary
                .records
                .iter()
                .map(|record| &record.id)
                .collect::<Vec<_>>()
        );
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10258: eager Rust lookup retains a published facade root alias"
    )]
    fn eager_rust_selected_lookup_accepts_root_alias() {
        let mut root = class("sqlx", "rust");
        root.aliases.push("renamed_sqlx".into());
        let digest = root.provenance.pack_digest.clone();
        let model = overlay(vec![root.clone()], Vec::new());
        let selected = model
            .rust_reexport_selected_symbols("renamed_sqlx", &digest)
            .unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, root.id);
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3312: same-arity Java overloads selected by argument layout")]
    fn external_callable_lookup_keeps_same_arity_overloads_layout_compatible() {
        let owner = class("pkg.Owner", "java");
        let mut first = method(
            &owner,
            "member.run.first",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        first.callable_family_complete = true;
        let mut second = method(
            &owner,
            "member.run.second",
            "run",
            Some(signature(&[Some("other")], false)),
        );
        second.callable_family_complete = true;
        let overlay = overlay(vec![owner, first, second], Vec::new());

        let result = lookup(&overlay, 1);

        assert_eq!(
            result.disposition,
            SemanticModelCallableDisposition::CompatibleLayout
        );
        assert_eq!(result.records.len(), 2);
        assert!(result.unique().is_none());
    }

    #[cfg(test)]
    #[test]
    fn external_callable_lookup_keeps_an_unmodeled_sibling_signature_incomplete() {
        let owner = class("pkg.Owner", "java");
        let known = method(
            &owner,
            "member.run.known",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        let missing = method(&owner, "member.run.missing", "run", None);
        let overlay = overlay(vec![owner, known, missing], Vec::new());

        let result = lookup(&overlay, 1);

        assert_eq!(
            result.disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::MissingSignature
            )
        );
        assert!(result.unique().is_none());
    }

    #[cfg(test)]
    #[test]
    fn external_callable_application_honors_defaults_names_and_passing_modes() {
        let owner = class("pkg.Owner", "java");
        let mut modeled = signature(
            &[Some("args"), Some("shell"), Some("capture_output")],
            false,
        );
        modeled.parameters[0].passing_mode = ParameterPassingMode::PositionalOnly;
        modeled.parameters[1].optional = true;
        modeled.parameters[1].passing_mode = ParameterPassingMode::NamedOnly;
        modeled.parameters[2].optional = true;
        modeled.parameters[2].passing_mode = ParameterPassingMode::NamedOnly;
        let member = method(&owner, "member.run", "run", Some(modeled));
        let overlay = overlay(vec![owner, member], Vec::new());

        let exact = SemanticModelCallApplication::structured(1, vec!["shell".to_owned()], false);
        assert_eq!(
            overlay
                .callable_for_application(callable_key(2), &exact)
                .disposition,
            SemanticModelCallableDisposition::Unique
        );

        let positional_keyword_only =
            SemanticModelCallApplication::structured(2, Vec::new(), false);
        assert_eq!(
            overlay
                .callable_for_application(callable_key(2), &positional_keyword_only)
                .disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::ApplicationMismatch
            )
        );

        let named_positional_only =
            SemanticModelCallApplication::structured(0, vec!["args".to_owned()], false);
        assert_eq!(
            overlay
                .callable_for_application(callable_key(1), &named_positional_only)
                .disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::ApplicationMismatch
            )
        );
    }

    #[cfg(test)]
    #[test]
    fn external_callable_application_rejects_duplicate_binding_before_keyword_variadic() {
        let owner = class("pkg.Owner", "java");
        let mut modeled = signature(&[Some("value"), Some("kwargs")], false);
        modeled.parameters[1].variadic = true;
        modeled.parameters[1].passing_mode = ParameterPassingMode::NamedOnly;
        let member = method(&owner, "member.run", "run", Some(modeled));
        let overlay = overlay(vec![owner, member], Vec::new());
        let duplicate =
            SemanticModelCallApplication::structured(1, vec!["value".to_owned()], false);

        assert_eq!(
            overlay
                .callable_for_application(callable_key(2), &duplicate)
                .disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::ApplicationMismatch
            )
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "#4709: a Kotlin vararg before named-only formals was rejected as a non-final keyword collector"
    )]
    fn external_callable_application_distinguishes_named_vararg_slot_from_keyword_rest() {
        let owner = class("pkg.Owner", "java");
        let mut modeled = signature(&[Some("values"), Some("tail")], false);
        modeled.parameters[0].variadic = true;
        modeled.parameters[0].passing_mode = ParameterPassingMode::PositionalOrNamed;
        modeled.parameters[1].optional = true;
        modeled.parameters[1].passing_mode = ParameterPassingMode::NamedOnly;
        let member = method(&owner, "member.run", "run", Some(modeled));
        let named_overlay = overlay(vec![owner, member], Vec::new());

        let declared_name =
            SemanticModelCallApplication::structured(0, vec!["values".to_owned()], false);
        assert_eq!(
            named_overlay
                .callable_for_application(callable_key(2), &declared_name)
                .disposition,
            SemanticModelCallableDisposition::Unique
        );

        let unknown_name =
            SemanticModelCallApplication::structured(0, vec!["other".to_owned()], false);
        assert_eq!(
            named_overlay
                .callable_for_application(callable_key(2), &unknown_name)
                .disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::ApplicationMismatch
            )
        );

        let duplicate_known_slot =
            SemanticModelCallApplication::structured(1, vec!["values".to_owned()], false);
        assert_eq!(
            named_overlay
                .callable_for_application(callable_key(2), &duplicate_known_slot)
                .disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::ApplicationMismatch
            )
        );

        let mut keyword_rest = signature(&[Some("kwargs")], false);
        keyword_rest.parameters[0].variadic = true;
        keyword_rest.parameters[0].passing_mode = ParameterPassingMode::NamedOnly;
        let keyword_owner = class("pkg.Owner", "java");
        let keyword_member = method(
            &keyword_owner,
            "member.run.kwargs",
            "run",
            Some(keyword_rest),
        );
        let keyword_overlay = overlay(vec![keyword_owner, keyword_member], Vec::new());
        let arbitrary_name =
            SemanticModelCallApplication::structured(0, vec!["other".to_owned()], false);
        assert_eq!(
            keyword_overlay
                .callable_for_application(callable_key(1), &arbitrary_name)
                .disposition,
            SemanticModelCallableDisposition::Unique
        );
    }

    #[cfg(test)]
    #[test]
    fn external_callable_application_keeps_shared_layout_overloads_distinct() {
        let owner = class("pkg.Owner", "java");
        let first = method(
            &owner,
            "member.run.first",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        let second = method(
            &owner,
            "member.run.second",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        let overlay = overlay(vec![owner, first, second], Vec::new());
        let application = SemanticModelCallApplication::positional(1);

        let result = overlay.callable_for_application(callable_key(1), &application);

        assert_eq!(
            result.disposition,
            SemanticModelCallableDisposition::CompatibleLayout
        );
        assert_eq!(result.records.len(), 2);
        assert!(result.unique().is_none(), "no overload was selected");
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3312: same-layout overloads with different formal names were conflated")]
    fn external_callable_application_keeps_different_formal_names_in_one_layout() {
        let owner = class("pkg.Owner", "java");
        let first = method(
            &owner,
            "member.run.first",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        let second = method(
            &owner,
            "member.run.second",
            "run",
            Some(signature(&[Some("values")], false)),
        );
        let overlay = overlay(vec![owner, first, second], Vec::new());

        let result = overlay.callable_for_application(
            callable_key(1),
            &SemanticModelCallApplication::positional(1),
        );

        assert_eq!(
            result.disposition,
            SemanticModelCallableDisposition::CompatibleLayout
        );
        assert_eq!(result.records.len(), 2);
    }

    #[cfg(test)]
    #[test]
    fn callable_family_identity_is_stable_when_target_selects_one_overload() {
        let owner = class("pkg.Owner", "java");
        let first = method(
            &owner,
            "member.run.first",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        let mut wider = signature(&[Some("value"), Some("mode")], false);
        wider.parameters[1].optional = true;
        let second = method(&owner, "member.run.second", "run", Some(wider));
        let overlay = overlay(vec![owner, first, second], Vec::new());
        let key = callable_key(1);

        let selected = overlay
            .callable_for_target(key)
            .unique()
            .expect("the declared-arity preference selects one overload");
        let family_id = overlay
            .callable_family_id_for_target(key)
            .expect("the complete overload family has one identity");

        assert_eq!(selected.id, "member.run.first");
        assert_ne!(family_id, selected.id);
        assert_eq!(
            family_id,
            semantic_model_callable_family_id(
                &overlay
                    .symbols_named("pkg.Owner.run")
                    .records
                    .into_iter()
                    .filter(|record| record.owner_id.is_some())
                    .collect::<Vec<_>>()
            )
            .expect("the name index exposes the same structured family")
        );
    }

    #[cfg(test)]
    #[test]
    fn generated_c_variadic_function_uses_qualified_family_identity() {
        let mut owner = class("fcntl", "cpp");
        owner.kind = SemanticModelSymbolKind::Module;
        let mut member = method(
            &owner,
            "member.content-derived-digest",
            "open",
            Some(signature(
                &[Some("path"), Some("flags"), Some("args")],
                true,
            )),
        );
        member.kind = SemanticModelSymbolKind::Function;
        member.is_static = true;
        member.provenance.origin = SemanticModelOriginKind::ExactGeneratedOutput;
        member.provenance.completeness = SemanticModelCompleteness::Partial;
        member.provenance.activation.matched_evidence.language = "cpp".to_owned();

        let overlay = overlay(vec![owner, member], Vec::new());
        let records = overlay
            .symbols_named("fcntl.open")
            .records
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 1);
        assert!(!records[0].callable_family_complete);
        assert_eq!(records[0].id, "member.content-derived-digest");
        assert_eq!(
            semantic_model_callable_family_id(&records),
            Some("fcntl.open".to_owned())
        );
        assert_eq!(
            overlay.callable_family_id_for_symbol(&records[0]),
            Some("fcntl.open".to_owned())
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("ae5ec7304945: callable owner filtering hid partial sibling coverage")]
    fn external_callable_lookup_uses_scoped_completeness_without_promoting_provenance() {
        let mut owner = class("pkg.Owner", "java");
        owner.provenance.completeness = SemanticModelCompleteness::Partial;
        let mut claimed = method(
            &owner,
            "member.run.claimed",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        claimed.provenance.completeness = SemanticModelCompleteness::Partial;
        claimed.callable_family_complete = true;

        let claimed_overlay = overlay(vec![owner.clone(), claimed.clone()], Vec::new());
        let claimed_result = lookup(&claimed_overlay, 1);
        assert_eq!(
            claimed_result.disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::PartialModel
            )
        );
        assert_eq!(
            claimed_result.records.len(),
            1,
            "the declaration remains visible"
        );
        assert_eq!(
            claimed_overlay
                .callable_for_application(
                    SemanticModelCallableKey::new("java", "pkg.Owner", "unmodeled", true, 1),
                    &SemanticModelCallApplication::positional(1),
                )
                .disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::PartialModel
            ),
            "a scoped callable claim does not close an unmodeled sibling name"
        );

        let mut complete_owner = owner.clone();
        complete_owner.provenance.completeness = SemanticModelCompleteness::Complete;
        let mut complete_claimed = claimed.clone();
        complete_claimed.provenance.completeness = SemanticModelCompleteness::Complete;
        let complete_overlay = overlay(vec![complete_owner, complete_claimed], Vec::new());
        assert_eq!(
            lookup(&complete_overlay, 1).disposition,
            SemanticModelCallableDisposition::Unique
        );
        assert_eq!(
            complete_overlay
                .callable_for_application(
                    SemanticModelCallableKey::new("java", "pkg.Owner", "unmodeled", true, 1),
                    &SemanticModelCallApplication::positional(1),
                )
                .disposition,
            SemanticModelCallableDisposition::Empty
        );

        claimed.callable_family_complete = false;
        let unclaimed_overlay = overlay(vec![owner, claimed], Vec::new());
        let unclaimed_result = lookup(&unclaimed_overlay, 1);
        assert_eq!(
            unclaimed_result.disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::PartialModel
            )
        );
    }

    #[cfg(test)]
    #[test]
    fn external_callable_lookup_reports_partial_and_missing_formals() {
        let owner = class("pkg.Owner", "java");
        let mut partial = method(
            &owner,
            "member.run.partial",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        partial.provenance.completeness = SemanticModelCompleteness::Partial;
        let partial_overlay = overlay(vec![owner.clone(), partial], Vec::new());
        let result = lookup(&partial_overlay, 1);
        assert_eq!(
            result.disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::PartialModel
            )
        );

        let owner = class("pkg.Owner", "java");
        let missing = method(
            &owner,
            "member.run.missing",
            "run",
            Some(signature(&[None], false)),
        );
        let missing_overlay = overlay(vec![owner, missing], Vec::new());
        let result = lookup(&missing_overlay, 1);
        assert_eq!(
            result.disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::MissingFormalName { ordinal: 0 }
            )
        );

        let owner = class("pkg.Owner", "java");
        let mut positional_signature = signature(&[None], false);
        positional_signature.parameters[0].passing_mode = ParameterPassingMode::PositionalOnly;
        let positional = method(
            &owner,
            "member.run.positional",
            "run",
            Some(positional_signature),
        );
        let positional_overlay = overlay(vec![owner, positional], Vec::new());
        assert_eq!(
            lookup(&positional_overlay, 1).disposition,
            SemanticModelCallableDisposition::Unique
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#2482: exact declared arity lost to a variadic fallback")]
    fn external_callable_lookup_prefers_declared_arity_over_variadic_fallback() {
        let owner = class("pkg.Owner", "java");
        let variadic = method(
            &owner,
            "member.run.variadic",
            "run",
            Some(signature(&[Some("values")], true)),
        );
        let exact = method(
            &owner,
            "member.run.exact",
            "run",
            Some(signature(
                &[Some("locale"), Some("format"), Some("values")],
                true,
            )),
        );
        let overlay = overlay(vec![owner, variadic, exact], Vec::new());

        let result = lookup(&overlay, 3);

        assert_eq!(result.disposition, SemanticModelCallableDisposition::Unique);
        assert_eq!(result.unique().unwrap().id, "member.run.exact");
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#2741: incomplete TypeScript stdlib inventory produced a false member proof")]
    fn typescript_global_value_follows_declared_constructor_to_exact_member() {
        let global = class("global.es5", "typescript");
        let constructor = class("ArrayConstructor", "typescript");
        let value = global_value(
            &global,
            "typescript-global-array",
            "Array",
            "ArrayConstructor",
        );
        let member = method(&constructor, "typescript-array-is-array", "isArray", None);
        let resolved_overlay = overlay(
            vec![
                global.clone(),
                constructor.clone(),
                value.clone(),
                member.clone(),
            ],
            Vec::new(),
        );

        assert_eq!(
            resolved_overlay
                .typescript_global_member_target("Array", "isArray")
                .map(|symbol| symbol.id.clone()),
            Some("typescript-array-is-array".to_owned())
        );
        assert!(
            resolved_overlay
                .typescript_global_member_target("Array", "missing")
                .is_none()
        );

        let mut ambiguous_member = member.clone();
        ambiguous_member.id = "typescript-array-is-array-duplicate".to_string();
        let ambiguous_overlay = overlay(
            vec![
                global.clone(),
                constructor.clone(),
                value.clone(),
                member.clone(),
                ambiguous_member,
            ],
            Vec::new(),
        );
        assert!(
            ambiguous_overlay
                .typescript_global_member_target("Array", "isArray")
                .is_none(),
            "competing member records must not produce an exact target"
        );

        let mut partial_member = method(
            &constructor,
            "typescript-array-is-array-partial",
            "isArray",
            None,
        );
        partial_member.provenance.completeness = SemanticModelCompleteness::Partial;
        let partial_overlay = overlay(vec![global, constructor, value, partial_member], Vec::new());
        assert!(
            partial_overlay
                .typescript_global_member_target("Array", "isArray")
                .is_none(),
            "a partial member record must not produce an exact target"
        );
    }

    #[cfg(test)]
    fn java_functional_fixture() -> (
        SemanticModelSymbol,
        SemanticModelSymbol,
        SemanticModelSymbol,
    ) {
        let mut object = class("java.lang.Object", "java");
        object.callable_surface_complete = true;
        let mut action = class("java.lang.Runnable", "java");
        action.kind = SemanticModelSymbolKind::Interface;
        action.callable_surface_complete = true;
        let mut run = method(
            &action,
            "runnable.run",
            "run",
            Some(Signature {
                bounds: None,
                type_parameters: Vec::new(),
                parameters: Vec::new(),
                returns: None,
            }),
        );
        run.declaration_is_abstract = true;
        (object, action, run)
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "aecfe70e503c: decoded SAM members hid an Open JVM inventory"
    )]
    fn java_functional_open_jdk_member_inventory_has_no_proof() {
        use crate::analyzer::semantic_model::runtime::FamilyOpen;
        let (object, action, run) = java_functional_fixture();
        let mut model = overlay(vec![object.clone(), action.clone(), run], Vec::new());
        let cancellation = crate::CancellationToken::default();
        assert!(
            model
                .java_functional_method(
                    &Arc::new(action.clone()),
                    &object,
                    &mut 1000,
                    &cancellation
                )
                .is_some()
        );
        let mut active = super::ResolvedActiveSemanticModels::default();
        let catalog = crate::analyzer::semantic_model::SemanticPackCatalog::open_ephemeral(
            crate::analyzer::semantic_model::CatalogOptions::default(),
        )
        .unwrap();
        let (reader, _) = catalog
            .runtime_source_reader_with_shard_keys(std::iter::empty())
            .unwrap();
        active.source_reader = Some(Arc::new(reader));
        active
            .install_request_source(Some(Arc::new(
                crate::analyzer::store::model_catalog::RefusingRowReaderSource {
                    reason: FamilyOpen::jvm("test uncertified JDK inventory"),
                },
            )))
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let analyzer = crate::analyzer::workspace::EmptyAnalyzer::new(Arc::new(
            crate::TestProject::new(directory.path(), Language::Java),
        ));
        model.row_source = Some(Arc::new(super::row_entry_points::RowOverlay::new(
            &analyzer,
            &Arc::new(active),
            Vec::new(),
            Vec::new(),
            None,
            &[],
        )));
        assert!(matches!(
            model.members_of_in_family(&action.id, "java").disposition,
            SemanticModelOverlayDisposition::Open(_)
        ));
        assert!(
            model
                .java_functional_method(&Arc::new(action), &object, &mut 1000, &cancellation)
                .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "aecfe70e503c: functional proof must retain disagreeing provider members"
    )]
    fn java_functional_abstract_default_provider_conflict_has_no_proof() {
        let (object, action, run) = java_functional_fixture();
        let mut default = run.clone();
        default.id = "other-provider.run".to_owned();
        default.provenance.pack_id = "other.provider".to_owned();
        default.provenance.pack_digest = "other-digest".to_owned();
        default.declaration_is_abstract = false;
        let model = overlay(
            vec![object.clone(), action.clone(), run, default],
            Vec::new(),
        );
        let inventory = model.members_of_in_family(&action.id, "java");
        assert_eq!(inventory.records.len(), 2);
        assert_eq!(
            inventory.disposition,
            SemanticModelOverlayDisposition::Conflict
        );
        assert!(
            model
                .java_functional_method(
                    &Arc::new(action),
                    &object,
                    &mut 1000,
                    &crate::CancellationToken::default()
                )
                .is_none()
        );
    }

    #[cfg(test)]
    #[test]
    fn java_functional_return_requires_positive_inventory_and_an_agreeing_method() {
        let mut object = class("java.lang.Object", "java");
        object.callable_surface_complete = true;
        let mut action = class("fixture.Action", "java");
        action.kind = SemanticModelSymbolKind::Interface;
        action.callable_surface_complete = true;
        let void_signature = Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        };
        let value_signature = Signature {
            returns: Some(TypeRef::Named {
                name: "int".to_owned(),
                arguments: Vec::new(),
                nullable: false,
            }),
            ..void_signature.clone()
        };
        let hash = method(
            &object,
            "object.hash",
            "hashCode",
            Some(value_signature.clone()),
        );
        let mut declared_hash = method(
            &action,
            "action.hash",
            "hashCode",
            Some(value_signature.clone()),
        );
        declared_hash.declaration_is_abstract = true;
        let mut run = method(&action, "action.run", "run", Some(void_signature));
        run.declaration_is_abstract = true;
        let mut factory = method(
            &action,
            "action.factory",
            "factory",
            Some(value_signature.clone()),
        );
        factory.is_static = true;
        let default = method(
            &action,
            "action.size",
            "size",
            Some(value_signature.clone()),
        );
        for returns in [None, value_signature.returns.clone()] {
            run.structured_signature.as_mut().unwrap().returns = returns.clone();
            let model = overlay(
                vec![
                    object.clone(),
                    action.clone(),
                    hash.clone(),
                    declared_hash.clone(),
                    run.clone(),
                    factory.clone(),
                    default.clone(),
                ],
                Vec::new(),
            );
            let mut work = 1000;
            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
            assert_eq!(
                model
                    .java_functional_method(
                        &named(&model, "fixture.Action"),
                        &named(&model, "java.lang.Object"),
                        &mut work,
                        &cancellation
                    )
                    .map(|method| method
                        .structured_signature
                        .as_ref()
                        .unwrap()
                        .returns
                        .is_some()),
                Some(returns.is_some())
            );
            assert!(work < 1000);
            assert!(
                model
                    .java_functional_method(
                        &named(&model, "fixture.Action"),
                        &named(&model, "java.lang.Object"),
                        &mut 0,
                        &cancellation
                    )
                    .is_none()
            );
        }
        // A partial interface or Object inventory must leave SAM proof open,
        // while their positive method declarations remain in the overlay.
        for partial_object in [false, true] {
            let mut partial_action = action.clone();
            let mut partial_base = object.clone();
            if partial_object {
                partial_base.provenance.completeness = SemanticModelCompleteness::Partial;
            } else {
                partial_action.provenance.completeness = SemanticModelCompleteness::Partial;
            }
            let model = overlay(
                vec![
                    partial_base,
                    partial_action,
                    hash.clone(),
                    declared_hash.clone(),
                    run.clone(),
                    factory.clone(),
                    default.clone(),
                ],
                Vec::new(),
            );
            assert!(
                model
                    .java_functional_method(
                        &named(&model, "fixture.Action"),
                        &named(&model, "java.lang.Object"),
                        &mut 1000,
                        &crate::CancellationToken::default(),
                    )
                    .is_none()
            );
            assert!(
                !model
                    .members_of_in_family(&action.id, "java")
                    .records
                    .is_empty()
            );
        }
        action.callable_surface_complete = false;
        let model = overlay(
            vec![object.clone(), action.clone(), hash.clone(), run.clone()],
            Vec::new(),
        );
        assert!(
            model
                .java_functional_method(
                    &named(&model, "fixture.Action"),
                    &named(&model, "java.lang.Object"),
                    &mut 1000,
                    &brokk_bifrost_core::cancellation::CancellationToken::default()
                )
                .is_none()
        );
        action.callable_surface_complete = true;
        action.declaration_is_sealed = true;
        let model = overlay(vec![object, action, hash, run], Vec::new());
        assert!(
            model
                .java_functional_method(
                    &named(&model, "fixture.Action"),
                    &named(&model, "java.lang.Object"),
                    &mut 1000,
                    &brokk_bifrost_core::cancellation::CancellationToken::default()
                )
                .is_none()
        );
    }

    #[cfg(test)]
    #[test]
    fn java_functional_return_respects_inherited_default_overrides() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            brokk_bifrost_core::analyzer::Language::Java,
        ]);
        let mut object = class("java.lang.Object", "java");
        object.callable_surface_complete = true;
        let mut parent = class("fixture.Parent", "java");
        parent.kind = SemanticModelSymbolKind::Interface;
        parent.callable_surface_complete = true;
        let mut child = class("fixture.Child", "java");
        child.kind = SemanticModelSymbolKind::Interface;
        child.callable_surface_complete = true;
        let signature = Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        };
        let mut inherited = method(&parent, "parent.run", "run", Some(signature.clone()));
        inherited.declaration_is_abstract = true;
        let default = method(&child, "child.run", "run", Some(signature.clone()));
        let mut own = method(
            &child,
            "child.get",
            "get",
            Some(Signature {
                returns: Some(TypeRef::Named {
                    name: "int".to_owned(),
                    arguments: Vec::new(),
                    nullable: false,
                }),
                ..signature
            }),
        );
        own.declaration_is_abstract = true;
        let edge = extends(&child, &parent.qualified_name);
        let model = overlay(
            vec![
                object.clone(),
                parent,
                child.clone(),
                inherited,
                default,
                own,
            ],
            vec![edge],
        );
        assert_eq!(
            model
                .java_functional_method(
                    &named(&model, "fixture.Child"),
                    &named(&model, "java.lang.Object"),
                    &mut 1000,
                    &brokk_bifrost_core::cancellation::CancellationToken::default()
                )
                .map(|method| method
                    .structured_signature
                    .as_ref()
                    .unwrap()
                    .returns
                    .is_some()),
            Some(true)
        );
        let missing = extends(&child, "fixture.Missing");
        let model = overlay(vec![object, child], vec![missing]);
        assert!(
            model
                .java_functional_method(
                    &named(&model, "fixture.Child"),
                    &named(&model, "java.lang.Object"),
                    &mut 1000,
                    &brokk_bifrost_core::cancellation::CancellationToken::default()
                )
                .is_none()
        );
    }

    #[test]
    fn java_functional_return_keeps_parameterized_signatures_distinct() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            brokk_bifrost_core::analyzer::Language::Java,
        ]);
        let mut object = class("java.lang.Object", "java");
        object.callable_surface_complete = true;
        let mut list = class("java.util.List", "java");
        list.provenance.pack_id = "dependency-types".to_owned();
        let mut left = class("fixture.Left", "java");
        let mut right = class("fixture.Right", "java");
        let mut child = class("fixture.Child", "java");
        for owner in [&mut left, &mut right, &mut child] {
            owner.kind = SemanticModelSymbolKind::Interface;
            owner.callable_surface_complete = true;
        }
        for arguments in [
            ["java.lang.String", "java.lang.Integer"],
            ["java.lang.String", "java.lang.String"],
        ] {
            let methods = [&left, &right]
                .into_iter()
                .zip(arguments)
                .map(|(owner, argument)| {
                    let mut member = method(
                        owner,
                        &format!("{}.m", owner.id),
                        "m",
                        Some(Signature {
                            bounds: None,
                            type_parameters: Vec::new(),
                            returns: None,
                            parameters: vec![crate::analyzer::semantic_model::Parameter {
                                name: None,
                                optional: false,
                                variadic: false,
                                passing_mode: Default::default(),
                                role: None,
                                r#type: TypeRef::Named {
                                    name: "java.util.List".to_owned(),
                                    nullable: false,
                                    arguments: vec![TypeRef::Named {
                                        name: argument.to_owned(),
                                        arguments: Vec::new(),
                                        nullable: false,
                                    }],
                                },
                            }],
                        }),
                    );
                    member.declaration_is_abstract = true;
                    member
                })
                .collect::<Vec<_>>();
            let edges = vec![
                extends(&child, &left.qualified_name),
                extends(&child, &right.qualified_name),
            ];
            let mut symbols = vec![
                object.clone(),
                list.clone(),
                left.clone(),
                right.clone(),
                child.clone(),
            ];
            symbols.extend(methods);
            let model = overlay(symbols, edges);
            // Different applications have one erasure but no common subsignature
            // (JLS 9.8). The equal case is a positive control that also requires
            // resolving List from a different active pack.
            assert_eq!(
                model
                    .java_functional_method(
                        &named(&model, "fixture.Child"),
                        &named(&model, "java.lang.Object"),
                        &mut 1000,
                        &brokk_bifrost_core::cancellation::CancellationToken::default()
                    )
                    .is_some(),
                arguments[0] == arguments[1]
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn java_argument_family_requires_complete_inherited_inventory() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            brokk_bifrost_core::analyzer::Language::Java,
        ]);
        let mut parent = class("fixture.Parent", "java");
        parent.kind = SemanticModelSymbolKind::Interface;
        parent.callable_surface_complete = true;
        let mut child = class("fixture.Child", "java");
        child.kind = SemanticModelSymbolKind::Interface;
        child.callable_surface_complete = true;
        let signature = Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        };
        let inherited = method(
            &parent,
            "parent.consume",
            "consume",
            Some(signature.clone()),
        );
        let overload = method(&child, "child.consume", "consume", Some(signature));
        let edge = extends(&child, &parent.qualified_name);
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let model = overlay(
            vec![parent.clone(), child.clone(), inherited.clone()],
            vec![edge.clone()],
        );
        assert_eq!(
            model
                .java_single_instance_method(
                    &named(&model, "fixture.Child"),
                    "consume",
                    &mut 1000,
                    &cancellation
                )
                .map(|method| method.id.clone()),
            Some("parent.consume".to_owned())
        );
        let model = overlay(
            vec![parent.clone(), child.clone(), inherited.clone(), overload],
            vec![edge.clone()],
        );
        assert!(
            model
                .java_single_instance_method(
                    &named(&model, "fixture.Child"),
                    "consume",
                    &mut 1000,
                    &cancellation
                )
                .is_none()
        );
        parent.callable_surface_complete = false;
        let model = overlay(vec![parent, child, inherited], vec![edge]);
        assert!(
            model
                .java_single_instance_method(
                    &named(&model, "fixture.Child"),
                    "consume",
                    &mut 1000,
                    &cancellation
                )
                .is_none()
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#1789: unpublished ancestor edges were omitted from absence proofs")]
    fn a_direct_edge_to_an_unpublished_target_is_reported_rather_than_dropped() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Php,
        ]);
        let child = class("pkg.Child", "php");
        let edge = extends(&child, "vendor.Base");
        let overlay = overlay(vec![child], vec![edge]);

        let ancestry = overlay.ancestors_of(&named(&overlay, "pkg.Child"));

        assert!(ancestry.records.is_empty(), "{ancestry:#?}");
        assert_eq!(
            vec![SemanticModelUnresolvedEdge {
                from: "pkg.Child".to_string(),
                to: "vendor.Base".to_string(),
                defect: SemanticModelEdgeDefect::Unpublished,
            }],
            ancestry.defects,
            "an unpublished base must be distinguishable from no base"
        );
    }

    #[cfg(test)]
    #[test]
    fn go_embedded_type_gaps_make_the_owner_surface_partial_at_every_depth() {
        let embed = |owner: &mut SemanticModelSymbol, target: TypeRef| {
            owner.embedded_types.push(EmbeddedTypeFact {
                target,
                pointer: false,
            });
        };
        let declared = |id: &str| TypeRef::Declared {
            id: id.to_owned(),
            arguments: Vec::new(),
            nullable: false,
        };
        let owner_is_partial = |mut symbols: Vec<SemanticModelSymbol>, owner_id: &str| {
            let mut relations = Vec::new();
            augment_go_overlay_surface(
                &mut symbols,
                &mut relations,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .expect("bounded Go surface augmentation succeeds");
            assert_eq!(
                symbols
                    .iter()
                    .find(|symbol| symbol.id == owner_id)
                    .unwrap()
                    .provenance
                    .completeness,
                SemanticModelCompleteness::Partial,
                "a missing embedded method surface cannot prove absence"
            );
        };

        let mut unknown_owner = class("pkg.UnknownOwner", "go");
        embed(&mut unknown_owner, TypeRef::Unknown);
        owner_is_partial(vec![unknown_owner.clone()], &unknown_owner.id);

        let mut absent_owner = class("pkg.AbsentOwner", "go");
        embed(&mut absent_owner, declared("type.pkg.Missing"));
        owner_is_partial(vec![absent_owner.clone()], &absent_owner.id);

        let mut partial_target = class("pkg.PartialTarget", "go");
        partial_target.provenance.completeness = SemanticModelCompleteness::Partial;
        let mut partial_owner = class("pkg.PartialOwner", "go");
        embed(&mut partial_owner, declared(&partial_target.id));
        owner_is_partial(
            vec![partial_owner.clone(), partial_target],
            &partial_owner.id,
        );

        let mut nested_owner = class("pkg.NestedOwner", "go");
        let mut nested_middle = class("pkg.NestedMiddle", "go");
        embed(&mut nested_owner, declared(&nested_middle.id));
        embed(&mut nested_middle, declared("type.pkg.NestedMissing"));
        owner_is_partial(vec![nested_owner.clone(), nested_middle], &nested_owner.id);
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "8ea61138c182: unpublished ancestor edges were silently dropped, making an incomplete inherited surface look complete; transitive control"
    )]
    fn a_dangling_edge_deeper_in_the_closure_still_fails_the_gate() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Php,
        ]);
        let child = class("pkg.Child", "php");
        let middle = class("pkg.Middle", "php");
        let child_edge = extends(&child, "pkg.Middle");
        let middle_edge = extends(&middle, "vendor.Missing");
        let overlay = overlay(vec![child, middle], vec![child_edge, middle_edge]);

        let surface = overlay.owner_surface(&named(&overlay, "pkg.Child"));

        assert!(!surface.proves_absence(), "{surface:#?}");
        assert_eq!(
            vec![SemanticModelSurfaceGap::UnresolvedEdge(
                SemanticModelUnresolvedEdge {
                    from: "pkg.Middle".to_string(),
                    to: "vendor.Missing".to_string(),
                    defect: SemanticModelEdgeDefect::Unpublished,
                }
            )],
            surface.gaps,
            "the transitive edge must name the type that declares it"
        );
        assert!(
            surface.gaps[0].to_string().contains("vendor.Missing"),
            "{surface:#?}"
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#2958: exact wildcard re-export alias failed across a hierarchy edge")]
    fn an_exact_re_export_alias_crosses_a_hierarchy_edge_and_proves_absence() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Python,
        ]);
        let mut declaring = class("typing.MutableSet", "python");
        declaring.aliases.push("shim.MutableSet".to_string());
        let root = class("builtins.object", "python");
        let uses = class("pkg.Uses", "python");
        let overlay = overlay(
            vec![uses.clone(), declaring.clone(), root],
            vec![
                extends(&uses, "shim.MutableSet"),
                extends(&declaring, "builtins.object"),
            ],
        );

        let surface = overlay.owner_surface(&named(&overlay, "pkg.Uses"));
        assert!(surface.proves_absence(), "{surface:#?}");
        assert_eq!(
            vec!["pkg.Uses", "typing.MutableSet", "builtins.object"],
            closure_names(&surface),
            "a wildcard re-export shim names the declaring class"
        );
        assert_eq!(
            overlay
                .member_target_on_owner(&uses.id, "strip")
                .disposition,
            SemanticModelMemberTargetDisposition::Absent,
            "a resolved re-export edge closes the surface"
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#2958: cross-language alias falsely proved hierarchy absence")]
    fn an_alias_another_language_published_never_crosses_a_hierarchy_edge() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Python,
        ]);
        let mut foreign = class("widget.Local", "typescript");
        foreign.aliases.push("Base".to_string());
        let child = class("pkg.Child", "python");
        let root = class("builtins.object", "python");
        let overlay = overlay(
            vec![child.clone(), foreign, root],
            vec![extends(&child, "Base")],
        );

        let surface = overlay.owner_surface(&named(&overlay, "pkg.Child"));
        assert!(
            !surface.proves_absence(),
            "a bare export spelling from another language is a guess: {surface:#?}"
        );
    }

    #[cfg(test)]
    #[test]
    fn exact_owner_member_lookup_prefers_a_direct_member_then_a_complete_base() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::TypeScript,
        ]);
        let child = class("pkg.Child", "typescript");
        let base = class("pkg.Base", "typescript");
        let base_member = field(&base, "member.base.value", "value");
        let edge = extends(&child, "pkg.Base");
        let inherited = overlay(
            vec![child.clone(), base.clone(), base_member.clone()],
            vec![edge.clone()],
        );

        let inherited_match = inherited.member_target_on_owner(&child.id, "value");
        assert_eq!(
            inherited_match.disposition,
            SemanticModelMemberTargetDisposition::Unique
        );
        assert_eq!(
            inherited_match.records[0].id, base_member.id,
            "the exact inherited model record is retained"
        );

        let direct_member = field(&child, "member.child.value", "value");
        let overridden = overlay(
            vec![child.clone(), base, base_member, direct_member.clone()],
            vec![edge],
        );
        let direct_match = overridden.member_target_on_owner(&child.id, "value");
        assert_eq!(
            direct_match.disposition,
            SemanticModelMemberTargetDisposition::Unique
        );
        assert_eq!(
            direct_match.records[0].id, direct_member.id,
            "dispatch order must select the direct member before its base"
        );

        let absent = overridden.member_target_on_owner(&child.id, "missing");
        assert_eq!(
            absent.disposition,
            SemanticModelMemberTargetDisposition::Absent,
            "a complete owner surface may prove exact absence"
        );
    }

    #[cfg(test)]
    #[test]
    fn exact_owner_member_lookup_preserves_conflict_and_incompleteness() {
        let owner = class("pkg.Owner", "typescript");
        let first = field(&owner, "member.owner.value.first", "value");
        let second = field(&owner, "member.owner.value.second", "value");
        let conflict = overlay(vec![owner.clone(), first, second], Vec::new());
        assert_eq!(
            conflict
                .member_target_on_owner(&owner.id, "value")
                .disposition,
            SemanticModelMemberTargetDisposition::Conflict
        );

        let mut partial = field(&owner, "member.owner.value.partial", "value");
        partial.provenance.completeness = SemanticModelCompleteness::Partial;
        let partial_overlay = overlay(vec![owner.clone(), partial], Vec::new());
        assert_eq!(
            partial_overlay
                .member_target_on_owner(&owner.id, "value")
                .disposition,
            SemanticModelMemberTargetDisposition::Incomplete
        );
        assert_eq!(
            partial_overlay
                .member_target_on_owner("type.missing", "value")
                .disposition,
            SemanticModelMemberTargetDisposition::Incomplete,
            "an unpublished owner is not an absence proof"
        );
    }

    #[cfg(test)]
    #[test]
    fn exact_owner_member_presence_accepts_only_complete_callable_families() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Python,
        ]);
        let owner = class("pkg.Owner", "python");
        let first = method(
            &owner,
            "member.owner.run.first",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        let second = method(
            &owner,
            "member.owner.run.second",
            "run",
            Some(signature(&[Some("value"), Some("mode")], false)),
        );
        let direct = overlay(
            vec![owner.clone(), first.clone(), second.clone()],
            Vec::new(),
        );
        assert!(direct.member_present_on_owner(&owner.id, "run"));

        let child = class("pkg.Child", "python");
        let inherited = overlay(
            vec![child.clone(), owner.clone(), first, second],
            vec![extends(&child, "pkg.Owner")],
        );
        assert!(inherited.member_present_on_owner(&child.id, "run"));

        let fields = overlay(
            vec![
                owner.clone(),
                field(&owner, "member.owner.value.first", "value"),
                field(&owner, "member.owner.value.second", "value"),
            ],
            Vec::new(),
        );
        assert!(!fields.member_present_on_owner(&owner.id, "value"));

        let mut ambiguous_first = method(
            &owner,
            "member.owner.ambiguous.first",
            "ambiguous",
            Some(signature(&[Some("value")], false)),
        );
        ambiguous_first.provenance.ambiguous = true;
        let ambiguous_second = method(
            &owner,
            "member.owner.ambiguous.second",
            "ambiguous",
            Some(signature(&[Some("value"), Some("mode")], false)),
        );
        let ambiguous = overlay(
            vec![owner.clone(), ambiguous_first, ambiguous_second],
            Vec::new(),
        );
        assert!(!ambiguous.member_present_on_owner(&owner.id, "ambiguous"));

        let different_pack_first = method(
            &owner,
            "member.owner.mixed.first",
            "mixed",
            Some(signature(&[Some("value")], false)),
        );
        let mut different_pack_second = method(
            &owner,
            "member.owner.mixed.second",
            "mixed",
            Some(signature(&[Some("value"), Some("mode")], false)),
        );
        different_pack_second.provenance.pack_id = "other.pack".to_string();
        different_pack_second.provenance.pack_digest = "other.digest".to_string();
        let different_pack = overlay(
            vec![owner.clone(), different_pack_first, different_pack_second],
            Vec::new(),
        );
        assert!(!different_pack.member_present_on_owner(&owner.id, "mixed"));

        let mut partial = method(
            &owner,
            "member.owner.partial.first",
            "partial",
            Some(signature(&[Some("value")], false)),
        );
        partial.provenance.completeness = SemanticModelCompleteness::Partial;
        let incomplete = overlay(vec![owner.clone(), partial], Vec::new());
        assert!(!incomplete.member_present_on_owner(&owner.id, "partial"));
        assert!(!incomplete.member_present_on_owner(&owner.id, "missing"));
    }

    #[cfg(test)]
    #[test]
    fn exact_owner_implicit_operation_lookup_preserves_conflicts_and_incompleteness() {
        let owner = class("std.basic_string", "cpp");
        let mut first = method(&owner, "member.copy_assignment.first", "operator=", None);
        first.implicit_operation = Some(ImplicitOperation::CopyAssignment);
        let mut second = method(&owner, "member.copy_assignment.second", "operator=", None);
        second.implicit_operation = Some(ImplicitOperation::CopyAssignment);
        let conflict = overlay(vec![owner.clone(), first, second], Vec::new());
        let conflict_match =
            conflict.implicit_member_target_on_owner(&owner.id, &ImplicitOperation::CopyAssignment);
        assert_eq!(
            conflict_match.disposition,
            SemanticModelMemberTargetDisposition::Conflict
        );
        assert_eq!(conflict_match.records.len(), 2);

        let mut duplicate_id = method(&owner, "member.copy_assignment", "operator=", None);
        duplicate_id.implicit_operation = Some(ImplicitOperation::CopyAssignment);
        let duplicate_id_overlay = overlay(
            vec![owner.clone(), duplicate_id.clone(), duplicate_id],
            Vec::new(),
        );
        let duplicate_id_match = duplicate_id_overlay
            .implicit_member_target_on_owner(&owner.id, &ImplicitOperation::CopyAssignment);
        assert_eq!(
            duplicate_id_match.disposition,
            SemanticModelMemberTargetDisposition::Conflict,
            "duplicate records with one stable id are still competing evidence"
        );

        let mut partial = method(&owner, "member.copy_assignment.partial", "operator=", None);
        partial.implicit_operation = Some(ImplicitOperation::CopyAssignment);
        partial.provenance.completeness = SemanticModelCompleteness::Partial;
        let incomplete = overlay(vec![owner.clone(), partial], Vec::new());
        let incomplete_match = incomplete
            .implicit_member_target_on_owner(&owner.id, &ImplicitOperation::CopyAssignment);
        assert_eq!(
            incomplete_match.disposition,
            SemanticModelMemberTargetDisposition::Incomplete
        );
        assert_eq!(incomplete_match.records.len(), 1);
        assert_eq!(
            incomplete_match.records[0].provenance.completeness,
            SemanticModelCompleteness::Partial,
            "partial operation provenance remains visible to the caller"
        );

        let mut ambiguous = method(
            &owner,
            "member.copy_assignment.ambiguous",
            "operator=",
            None,
        );
        ambiguous.implicit_operation = Some(ImplicitOperation::CopyAssignment);
        ambiguous.provenance.ambiguous = true;
        let ambiguous_overlay = overlay(vec![owner, ambiguous], Vec::new());
        let ambiguous_match = ambiguous_overlay.implicit_member_target_on_owner(
            "type.std.basic_string",
            &ImplicitOperation::CopyAssignment,
        );
        assert_eq!(
            ambiguous_match.disposition,
            SemanticModelMemberTargetDisposition::Conflict
        );
        assert_eq!(ambiguous_match.records.len(), 1);
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "8ea61138c182: the introducing repair explicitly identifies the #1619 simple-name-posting bug: navigation guesses cannot certify proof edges"
    )]
    fn a_simple_name_edge_resolves_for_navigation_but_never_for_a_proof() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Php,
        ]);
        // What Python's producer records for `class Child(Base)` is the source
        // spelling `Base`, which the overlay's simple-name postings will happily
        // match against any indexed `Base`.
        let child = class("pkg.Child", "php");
        let base = class("pkg.Base", "php");
        let edge = extends(&child, "Base");
        let overlay = overlay(vec![child, base], vec![edge]);

        let surface = overlay.owner_surface(&named(&overlay, "pkg.Child"));

        assert_eq!(
            vec!["pkg.Child", "pkg.Base"],
            closure_names(&surface),
            "the candidate stays available to navigation"
        );
        assert_eq!(
            vec![SemanticModelSurfaceGap::UnresolvedEdge(
                SemanticModelUnresolvedEdge {
                    from: "pkg.Child".to_string(),
                    to: "Base".to_string(),
                    defect: SemanticModelEdgeDefect::NameResolved,
                }
            )],
            surface.gaps
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "8ea61138c182: the missing-ancestor repair must reject a partial published base as an absence proof"
    )]
    fn a_partial_pack_anywhere_in_the_closure_fails_the_gate() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Php,
        ]);
        let child = class("pkg.Child", "php");
        let mut base = class("pkg.Base", "php");
        base.provenance.completeness = SemanticModelCompleteness::Partial;
        let edge = extends(&child, "pkg.Base");
        let overlay = overlay(vec![child, base], vec![edge]);

        let surface = overlay.owner_surface(&named(&overlay, "pkg.Child"));

        assert_eq!(
            vec![SemanticModelSurfaceGap::PartialType {
                qualified_name: "pkg.Base".to_string(),
            }],
            surface.gaps
        );
    }

    #[cfg(test)]
    #[test]
    fn a_python_class_without_a_published_object_root_cannot_prove_absence() {
        let klass = class("theta.Klass", "python");
        let overlay = overlay(vec![klass], Vec::new());

        let surface = overlay.owner_surface(&named(&overlay, "theta.Klass"));

        assert_eq!(
            vec![SemanticModelSurfaceGap::UnresolvedEdge(
                SemanticModelUnresolvedEdge {
                    from: "theta.Klass".to_string(),
                    to: "builtins.object".to_string(),
                    defect: SemanticModelEdgeDefect::Unpublished,
                }
            )],
            surface.gaps,
            "an unseen `object` surface is a hole, not a clean bottom"
        );
    }

    #[cfg(test)]
    fn java_hierarchy_facts(
        result: &SemanticModelOverlay,
    ) -> Vec<crate::analyzer::semantic_model::TypeFact> {
        result
            .symbols
            .iter()
            .map(|symbol| {
                (*crate::analyzer::semantic_model::overlay::owner_declaration(
                    result.active_models.as_ref().unwrap(),
                    symbol,
                )
                .unwrap())
                .clone()
            })
            .collect()
    }

    #[cfg(test)]
    fn install_java_hierarchy_facts(
        result: &mut SemanticModelOverlay,
        facts: Vec<crate::analyzer::semantic_model::TypeFact>,
    ) {
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let mut wire: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../testdata/semantic-model-packs/declarations-v1.json"
        ))
        .unwrap();
        wire["shards"][0]["payload"]["types"] = serde_json::to_value(facts).unwrap();
        wire["shards"][0]["payload"]["members"] = serde_json::json!([]);
        wire["shards"][0]["payload"]["relations"] = serde_json::json!([]);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&wire).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let validated = crate::analyzer::semantic_model::catalog::validate_pack(
            &pack,
            &crate::analyzer::semantic_model::DecodeLimits::default(),
        )
        .unwrap();
        let shards =
            super::catalog_row_parity::fixture_shards(&pack, validated.shards, "java-hierarchy");
        let active = Arc::new(
            crate::analyzer::semantic_model::runtime::resolved_active_models_fixture(
                "java-hierarchy",
                shards.into_iter().map(Arc::new).collect(),
            ),
        );
        for symbol in &mut result.symbols {
            Arc::make_mut(symbol).provenance.pack_digest = pack.manifest.semantic_sha256.clone();
        }
        result.active_models = Some(active);
    }

    #[cfg(test)]
    fn java_hierarchy_fixture() -> SemanticModelOverlay {
        let child = class("example.Child", "java");
        let parent = class("example.Parent", "java");
        let unrelated = class("example.Other", "java");
        let mut result = overlay(vec![child, parent, unrelated], Vec::new());
        for symbol in &mut result.symbols {
            let id = match symbol.qualified_name.as_str() {
                "example.Child" => "type.example_child",
                "example.Parent" => "type.example_parent",
                "example.Other" => "type.example_other",
                _ => unreachable!(),
            };
            Arc::make_mut(symbol).id = id.into();
        }
        let mut facts = Vec::new();
        for name in ["example.Child", "example.Parent", "example.Other"] {
            let id = named(&result, name).id.clone();
            let edges = if name == "example.Child" {
                vec![HierarchyFact {
                    hierarchy_kind: HierarchyKind::Extends,
                    target: TypeRef::Named {
                        name: "example.Parent".into(),
                        arguments: Vec::new(),
                        nullable: false,
                    },
                    declaration_ordinal: None,
                }]
            } else {
                Vec::new()
            };
            facts.push(
                serde_json::from_value(serde_json::json!({
                    "id": id, "name": name, "type_kind": "class", "visibility": "public",
                    "hierarchy": edges,
                    "locator": { "kind": "artifact", "path": "hierarchy.class", "symbol": name }
                }))
                .unwrap(),
            );
        }
        install_java_hierarchy_facts(&mut result, facts);
        result
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3713: Java widening lost the exact hierarchy witness")]
    fn java_hierarchy_witness_retains_exact_path() {
        let result = java_hierarchy_fixture();
        let answer = result.java_reference_widening(
            &named(&result, "example.Child"),
            &named(&result, "example.Parent"),
            8,
            None,
        );
        assert!(answer.incomplete.is_empty(), "{answer:?}");
        let witness = answer.witness.unwrap();
        assert_eq!(witness.declarations.len(), 2);
        assert_eq!(witness.type_parameters, vec![None, None]);
        assert!(
            result
                .java_reference_widening(
                    &named(&result, "example.Parent"),
                    &named(&result, "example.Child"),
                    8,
                    None
                )
                .witness
                .is_none()
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3713: partial Java hierarchy erased a known positive path")]
    fn java_hierarchy_partialness_does_not_erase_positive_path() {
        let mut result = java_hierarchy_fixture();
        let child = result
            .symbols
            .iter_mut()
            .find(|symbol| symbol.qualified_name == "example.Child")
            .unwrap();
        Arc::make_mut(child).provenance.completeness = SemanticModelCompleteness::Partial;
        let answer = result.java_reference_widening(
            &named(&result, "example.Child"),
            &named(&result, "example.Parent"),
            8,
            None,
        );
        assert!(answer.witness.is_some());
        assert_eq!(
            answer.incomplete,
            vec![JavaHierarchyIncomplete::MissingHierarchy]
        );
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3713: missing or ambiguous generic hierarchy evidence proved widening")]
    fn java_hierarchy_missing_generic_and_ambiguous_do_not_prove_widening() {
        for reason in [
            JavaHierarchyIncomplete::MissingHierarchy,
            JavaHierarchyIncomplete::GenericSubstitution,
            JavaHierarchyIncomplete::Ambiguous,
        ] {
            let mut result = java_hierarchy_fixture();
            let id = named(&result, "example.Child").id.clone();
            match reason {
                JavaHierarchyIncomplete::MissingHierarchy => {
                    result.active_models = None;
                }
                JavaHierarchyIncomplete::GenericSubstitution => {
                    let mut facts = java_hierarchy_facts(&result);
                    facts
                        .iter_mut()
                        .find(|fact| fact.id == id)
                        .unwrap()
                        .type_parameters
                        .push("T".into());
                    install_java_hierarchy_facts(&mut result, facts);
                }
                JavaHierarchyIncomplete::Ambiguous => {
                    Arc::make_mut(result.symbols.iter_mut().find(|s| s.id == id).unwrap())
                        .provenance
                        .ambiguous = true;
                }
                _ => unreachable!(),
            }
            let answer = result.java_reference_widening(
                &named(&result, "example.Child"),
                &named(&result, "example.Parent"),
                8,
                None,
            );
            assert!(answer.witness.is_none(), "{answer:?}");
            assert_eq!(answer.incomplete, vec![reason]);
        }
    }

    #[cfg(test)]
    #[test]
    #[hardwon("#3713: implements and unrelated Java types shared a widening result")]
    fn java_hierarchy_implements_and_unrelated_types_keep_distinct_proof() {
        let mut result = java_hierarchy_fixture();
        let parent_id = named(&result, "example.Parent").id.clone();
        Arc::make_mut(
            result
                .symbols
                .iter_mut()
                .find(|s| s.id == parent_id)
                .unwrap(),
        )
        .kind = SemanticModelSymbolKind::Interface;
        let child_id = named(&result, "example.Child").id.clone();
        let mut facts = java_hierarchy_facts(&result);
        facts
            .iter_mut()
            .find(|fact| fact.id == child_id)
            .unwrap()
            .hierarchy[0]
            .hierarchy_kind = HierarchyKind::Implements;
        install_java_hierarchy_facts(&mut result, facts);
        let answer = result.java_reference_widening(
            &named(&result, "example.Child"),
            &named(&result, "example.Parent"),
            8,
            None,
        );
        assert_eq!(
            answer.witness.unwrap().edges[0].hierarchy_kind,
            HierarchyKind::Implements
        );
        assert!(
            result
                .java_reference_widening(
                    &named(&result, "example.Other"),
                    &named(&result, "example.Parent"),
                    8,
                    None
                )
                .witness
                .is_none()
        );
    }

    #[cfg(test)]
    #[test]
    fn external_callable_application_keeps_spread_incomplete() {
        let owner = class("pkg.Owner", "java");
        let member = method(
            &owner,
            "member.run",
            "run",
            Some(signature(&[Some("values")], true)),
        );
        let overlay = overlay(vec![owner, member], Vec::new());
        let application = SemanticModelCallApplication::structured(0, Vec::new(), true);

        assert_eq!(
            overlay
                .callable_for_application(callable_key(1), &application)
                .disposition,
            SemanticModelCallableDisposition::Incomplete(
                SemanticModelCallableIncompleteReason::UnexpandedSpread
            )
        );
    }

    #[cfg(test)]
    #[test]
    fn external_callable_lookup_preserves_variadic_metadata_for_the_binder() {
        let owner = class("pkg.Owner", "java");
        let member = method(
            &owner,
            "member.run.variadic",
            "run",
            Some(signature(&[Some("values")], true)),
        );
        let overlay = overlay(vec![owner, member], Vec::new());

        let result = lookup(&overlay, 1);

        assert_eq!(result.disposition, SemanticModelCallableDisposition::Unique);
        assert!(
            result
                .unique()
                .unwrap()
                .structured_signature()
                .unwrap()
                .parameters[0]
                .variadic
        );

        let repeated = lookup(&overlay, 3);
        assert_eq!(
            repeated.disposition,
            SemanticModelCallableDisposition::Unique
        );
        assert!(
            repeated
                .unique()
                .unwrap()
                .structured_signature()
                .unwrap()
                .parameters[0]
                .variadic
        );
    }

    #[cfg(test)]
    #[test]
    fn a_type_that_declares_no_supertype_bottoms_out_cleanly() {
        let root = class("pkg.Root", "php");
        let overlay = overlay(vec![root], Vec::new());

        let surface = overlay.owner_surface(&named(&overlay, "pkg.Root"));

        assert!(surface.proves_absence(), "{surface:#?}");
        assert_eq!(vec!["pkg.Root"], closure_names(&surface));
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "8ea61138c182: the missing-ancestor repair must still admit an exact fully published closure; positive control"
    )]
    fn a_fully_qualified_edge_across_a_complete_closure_proves_absence() {
        let _neutral_rules = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            crate::analyzer::Language::Php,
        ]);
        let child = class("pkg.Child", "php");
        let base = class("pkg.Base", "php");
        let edge = extends(&child, "pkg.Base");
        let overlay = overlay(vec![child, base], vec![edge]);

        let surface = overlay.owner_surface(&named(&overlay, "pkg.Child"));

        assert!(surface.proves_absence(), "{surface:#?}");
        assert_eq!(vec!["pkg.Child", "pkg.Base"], closure_names(&surface));
    }

    #[cfg(test)]
    #[test]
    fn exact_owner_implicit_operation_lookup_uses_owner_id_and_role() {
        let owner = class("std.basic_string", "cpp");
        let other_owner = class("other.basic_string", "cpp");
        let mut copy = method(&owner, "member.copy_assignment", "operator=", None);
        copy.implicit_operation = Some(ImplicitOperation::CopyAssignment);
        let mut move_member = method(&owner, "member.move_assignment", "operator=", None);
        move_member.implicit_operation = Some(ImplicitOperation::MoveAssignment);
        let mut same_name_other_owner = method(
            &other_owner,
            "member.other.copy_assignment",
            "operator=",
            None,
        );
        same_name_other_owner.implicit_operation = Some(ImplicitOperation::CopyAssignment);
        let overlay = overlay(
            vec![
                owner.clone(),
                copy.clone(),
                move_member.clone(),
                other_owner,
                same_name_other_owner,
            ],
            Vec::new(),
        );
        assert_eq!(
            overlay.members_of(&owner.id).disposition,
            SemanticModelOverlayDisposition::Conflict,
            "the broad member posting contains both operation roles"
        );

        let copy_match =
            overlay.implicit_member_target_on_owner(&owner.id, &ImplicitOperation::CopyAssignment);
        assert_eq!(
            copy_match.disposition,
            SemanticModelMemberTargetDisposition::Unique
        );
        assert_eq!(copy_match.records.len(), 1);
        assert_eq!(copy_match.records[0].id, copy.id);
        assert_eq!(
            copy_match.records[0].provenance.pack_id, "test.pack",
            "the selected operation keeps its model provenance"
        );

        let move_match =
            overlay.implicit_member_target_on_owner(&owner.id, &ImplicitOperation::MoveAssignment);
        assert_eq!(
            move_match.disposition,
            SemanticModelMemberTargetDisposition::Unique
        );
        assert_eq!(move_match.records[0].id, move_member.id);

        let missing_role =
            overlay.implicit_member_target_on_owner(&owner.id, &ImplicitOperation::CopyConstructor);
        assert_eq!(
            missing_role.disposition,
            SemanticModelMemberTargetDisposition::Incomplete,
            "a zero operation match is not a proved absence"
        );

        let missing_owner = overlay
            .implicit_member_target_on_owner("type.missing", &ImplicitOperation::CopyAssignment);
        assert_eq!(
            missing_owner.disposition,
            SemanticModelMemberTargetDisposition::Incomplete
        );
    }

    #[cfg(test)]
    #[test]
    fn a_python_class_reaches_the_published_object_root() {
        let klass = class("theta.Klass", "python");
        let object = class("builtins.object", "python");
        let overlay = overlay(vec![klass, object], Vec::new());

        let surface = overlay.owner_surface(&named(&overlay, "theta.Klass"));

        assert!(surface.proves_absence(), "{surface:#?}");
        assert_eq!(
            vec!["theta.Klass", "builtins.object"],
            closure_names(&surface),
            "Python's implicit `object` base contributes universal members"
        );
    }

    #[cfg(test)]
    #[test]
    fn the_object_root_itself_does_not_inherit_itself() {
        let object = class("builtins.object", "python");
        let overlay = overlay(vec![object], Vec::new());

        let surface = overlay.owner_surface(&named(&overlay, "builtins.object"));

        assert!(surface.proves_absence(), "{surface:#?}");
        assert_eq!(vec!["builtins.object"], closure_names(&surface));
    }
    #[cfg(test)]
    #[hardwon(
        "#3713: Java hierarchy proof exhaustion and cancellation were not kept as typed incomplete evidence"
    )]
    #[test]
    fn java_hierarchy_budget_and_cancellation_stay_typed() {
        let result = java_hierarchy_fixture();
        let source = &named(&result, "example.Child");
        let target = &named(&result, "example.Parent");
        let answer = result.java_reference_widening(source, target, 0, None);
        assert_eq!(
            answer.incomplete,
            vec![JavaHierarchyIncomplete::BudgetExhausted]
        );
        assert!(answer.witness.is_none());
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        cancellation.cancel();
        let answer = result.java_reference_widening(source, target, 8, Some(&cancellation));
        assert_eq!(answer.incomplete, vec![JavaHierarchyIncomplete::Cancelled]);
        assert!(answer.witness.is_none());
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod go_extra_support_0 {
    use brokk_bifrost_semantic_model::analyzer::semantic_model::model::ReceiverFact;

    pub(super) use crate::analyzer::semantic_model::overlay::test_support::*;

    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::TypeRef;

    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbolKind;

    #[doc(hidden)]
    pub fn field(owner: &SemanticModelSymbol, id: &str, name: &str) -> SemanticModelSymbol {
        let mut field = method(owner, id, name, None);
        field.kind = SemanticModelSymbolKind::Field;
        field.receiver = None;
        field
    }
    #[doc(hidden)]
    pub fn signature(names: &[Option<&str>], variadic: bool) -> Signature {
        Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: names
                .iter()
                .enumerate()
                .map(|(ordinal, name)| {
                    brokk_bifrost_analysis::analyzer::semantic_model::model::Parameter {
                        name: name.map(str::to_owned),
                        r#type: TypeRef::Named {
                            name: format!("java.lang.T{ordinal}"),
                            arguments: Vec::new(),
                            nullable: false,
                        },
                        optional: false,
                        variadic: variadic && ordinal + 1 == names.len(),
                        role: None,
                        passing_mode: Default::default(),
                    }
                })
                .collect(),
            returns: None,
        }
    }

    use super::*;
    #[doc(hidden)]
    pub fn go_external_receiver_test_overlay() -> std::sync::Arc<SemanticModelOverlay> {
        let mut strings_package = class("strings", "go");
        strings_package.kind = SemanticModelSymbolKind::Module;
        strings_package.visibility = Visibility::Package;
        strings_package.aliases = vec!["strings".to_owned()];
        let mut codec_package = class("example.com/acme/codec", "go");
        codec_package.kind = SemanticModelSymbolKind::Module;
        codec_package.visibility = Visibility::Package;
        codec_package.aliases = vec!["wire".to_owned()];
        let mut buffer = class("example.com/acme/codec.Buffer", "go");
        buffer.kind = SemanticModelSymbolKind::Struct;
        let mut builder = class("strings.Builder", "go");
        builder.kind = SemanticModelSymbolKind::Struct;
        let mut len = method(
            &builder,
            "strings.Builder.Len",
            "Len",
            Some(signature(&[], false)),
        );
        len.receiver = Some(ReceiverFact { pointer: false });
        let mut write_string = method(
            &builder,
            "strings.Builder.WriteString",
            "WriteString",
            Some(signature(&[Some("value")], false)),
        );
        write_string.receiver = Some(ReceiverFact { pointer: true });

        let mut os_package = class("os", "go");
        os_package.kind = SemanticModelSymbolKind::Module;
        os_package.visibility = Visibility::Package;
        os_package.aliases = vec!["os".to_owned()];
        let mut file = class("os.File", "go");
        file.kind = SemanticModelSymbolKind::Struct;
        let mut close = method(&file, "os.File.Close", "Close", Some(signature(&[], false)));
        close.receiver = Some(ReceiverFact { pointer: true });

        let mut image_package = class("image", "go");
        image_package.kind = SemanticModelSymbolKind::Module;
        image_package.visibility = Visibility::Package;
        image_package.aliases = vec!["image".to_owned()];
        let mut point = class("image.Point", "go");
        point.kind = SemanticModelSymbolKind::Struct;
        let mut string = method(
            &point,
            "image.Point.String",
            "String",
            Some(signature(&[], false)),
        );
        string.receiver = Some(ReceiverFact { pointer: false });

        let mut sync_package = class("sync", "go");
        sync_package.kind = SemanticModelSymbolKind::Module;
        sync_package.visibility = Visibility::Package;
        sync_package.aliases = vec!["sync".to_owned()];
        let mut once = class("sync.Once", "go");
        once.kind = SemanticModelSymbolKind::Struct;
        let mut once_do = method(
            &once,
            "sync.Once.Do",
            "Do",
            Some(signature(&[Some("f")], false)),
        );
        once_do.receiver = Some(ReceiverFact { pointer: true });

        let mut embed_package = class("embed", "go");
        embed_package.kind = SemanticModelSymbolKind::Module;
        embed_package.visibility = Visibility::Package;
        embed_package.aliases = vec!["embed".to_owned()];
        let mut embed_fs = class("embed.FS", "go");
        embed_fs.kind = SemanticModelSymbolKind::Struct;
        let mut embed_open = method(
            &embed_fs,
            "embed.FS.Open",
            "Open",
            Some(signature(&[Some("name")], false)),
        );
        embed_open.receiver = Some(ReceiverFact { pointer: false });

        std::sync::Arc::new(overlay(
            vec![
                strings_package,
                codec_package,
                buffer,
                builder,
                len,
                write_string,
                os_package,
                file,
                close,
                image_package,
                point,
                string,
                sync_package,
                once,
                once_do,
                embed_package,
                embed_fs,
                embed_open,
            ],
            Vec::new(),
        ))
    }
    #[doc(hidden)]
    pub fn go_callback_source_field_test_overlay(artifact_sha256: &str) -> SemanticModelOverlay {
        let mut overlay =
            go_callback_field_test_overlay(artifact_sha256, Visibility::Public, false);
        for symbol in &mut overlay.symbols {
            let symbol = Arc::make_mut(symbol);
            symbol.locator_path = Some("api.go".to_owned());
            symbol.locator_symbol = Some(if symbol.owner_id.is_none() {
                "example.test/ssh.Config".to_owned()
            } else {
                "example.test/ssh.Config.Callback".to_owned()
            });
        }
        overlay
    }
    #[doc(hidden)]
    pub fn go_joined_incomplete_inventory_test_overlay() -> SemanticModelOverlay {
        let mut owner = class("example.test/ssh.Config", "go");
        owner.kind = SemanticModelSymbolKind::Struct;
        let mut contributor = owner.provenance.clone();
        contributor.pack_digest = "contributor".to_owned();
        contributor.record_id = owner.id.clone();
        owner.semantic_contributors.push(contributor.clone());
        let mut extra = field(&owner, "field.extra", "Extra");
        extra.provenance = contributor;
        overlay(vec![owner, extra], Vec::new())
    }

    #[doc(hidden)]
    pub fn go_callback_field_test_overlay(
        artifact_sha256: &str,
        field_visibility: Visibility,
        conflict: bool,
    ) -> SemanticModelOverlay {
        let mut owner = class("example.test/ssh.Config", "go");
        owner.kind = SemanticModelSymbolKind::Struct;
        let mut callback = field(&owner, "field.callback", "Callback");
        callback.structured_signature = Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: Some(TypeRef::Function {
                parameters: Vec::new(),
                result: None,
            }),
        });
        callback.visibility = field_visibility;
        for record in [&mut owner, &mut callback] {
            record.provenance.proof = SemanticModelProof::ExactArtifact;
            record.provenance.activation.matched_evidence.language = "go".to_owned();
            record
                .provenance
                .activation
                .matched_evidence
                .artifact_sha256 = Some(artifact_sha256.to_owned());
        }
        let mut records = vec![owner, callback];
        if conflict {
            let mut other_owner = records[0].clone();
            other_owner.provenance.pack_digest = "other pack".to_owned();
            let mut other_field = records[1].clone();
            other_field.provenance.pack_digest = "other pack".to_owned();
            records.extend([other_owner, other_field]);
        }
        overlay(records, Vec::new())
    }
}

#[doc(hidden)]
pub mod jvm_external;

// Ambiguity and qualification are properties of one language family's surface.
fn matches_by_family<T: PartialEq>(
    matched: SemanticModelMatch<T>,
) -> Vec<(String, SemanticModelMatch<T>)> {
    let mut groups: HashMap<String, Vec<_>> = HashMap::default();
    for record in matched.records {
        groups
            .entry(
                brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    &record.shard.manifest.language,
                )
                .to_owned(),
            )
            .or_default()
            .push(record);
    }
    let mut groups = groups
        .into_iter()
        .map(|(family, records)| {
            (
                family,
                SemanticModelMatch {
                    disposition: if records.iter().enumerate().any(|(index, left)| {
                        records.iter().skip(index + 1).any(|right| {
                            left.record != right.record
                                || (left.shard.matched_evidence.ecosystem == "jdk"
                                    && right.shard.matched_evidence.ecosystem == "jdk"
                                    && left.shard.matched_evidence.verified_raw_artifacts
                                        != right.shard.matched_evidence.verified_raw_artifacts)
                        })
                    }) {
                        SemanticModelMatchDisposition::Conflict
                    } else {
                        SemanticModelMatchDisposition::Unique
                    },
                    records,
                    candidates_examined: matched.candidates_examined,
                    fallback_candidates_examined: matched.fallback_candidates_examined,
                },
            )
        })
        .collect::<Vec<_>>();
    groups.sort_by(|left, right| left.0.cmp(&right.0));
    groups
}

/// Run the eager declaration build, including the row-backed source-locator
/// binding that `RowOverlay::new` does with the live analyzer, under the same
/// independent-answer capture
/// that `generated_facts_unchanged` uses for its carry check, and refuse the
/// whole build when any read behind it was refused or failed (#15765). The
/// placement-backed `Vec` APIs (`enclosing_code_unit`, `parent_of`,
/// `get_members_in_class`) map a refusal to an empty answer, so without this a
/// refused read silently drops generated symbols, or projects the enclosing
/// owner's name in place of a field's, and the overlay publishes as complete.
/// Nothing is cached on refusal: the caller publishes only an `Ok` overlay, so
/// the next build reads again and recovers once the placement is repaired.
fn declarations_with_complete_reads(
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    cancellation: &crate::CancellationToken,
    type_ids: Vec<String>,
    member_ids: Vec<String>,
    relation_ids: Vec<String>,
    select_source: impl FnOnce(&ActivationDeclarations) -> Option<Arc<row_entry_points::RowOverlay>>,
) -> Result<
    (
        ActivationDeclarations,
        Option<Arc<row_entry_points::RowOverlay>>,
    ),
    SemanticModelOverlayBuildError,
> {
    let answer = crate::analyzer::i_analyzer::independent_answer(analyzer, || {
        let declarations = overlay_declarations(
            analyzer,
            active,
            cancellation,
            type_ids,
            member_ids,
            relation_ids,
        )?;
        let selected_source = select_source(&declarations);
        Ok((declarations, selected_source))
    });
    // A workspace with no listing, or without the requested languages, is a
    // host state that dependency discovery already reports
    // (`GenerationListingUnavailable`); explicit models still activate over
    // it, and the reads it blocks answer empty by design. Every other store
    // error, and every other typed incompleteness, is a refused read.
    let host_state = |error: &brokk_bifrost_core::analyzer::store_error::StoreError| {
        use brokk_bifrost_core::analyzer::store_error::StoreErrorKind;
        matches!(
            error.kind,
            StoreErrorKind::WorkspaceListingUnavailable
                | StoreErrorKind::WorkspaceLanguageNotSelected
        )
    };
    let store_failure = answer
        .store_error
        .as_ref()
        .filter(|error| !host_state(error));
    let refused_reads: Vec<_> = answer
        .incomplete
        .iter()
        .filter(|reason| {
            !matches!(
                reason.base_cause(),
                crate::analyzer::QueryReadIncomplete::StoreFailure(error) if host_state(error)
            )
        })
        .collect();
    if store_failure.is_none() && refused_reads.is_empty() {
        return answer.value;
    }
    crate::profiling::note_with(|| {
        format!(
            r#"semantic_pack.overlay_refused {{store_error: {store_failure:?}, reasons: {refused_reads:?}}}"#
        )
    });
    if cancellation.is_cancelled()
        || refused_reads.iter().any(|reason| {
            matches!(
                reason.base_cause(),
                crate::analyzer::QueryReadIncomplete::Cancelled
            )
        })
    {
        return Err(SemanticModelOverlayBuildError::Cancelled);
    }
    Err(SemanticModelOverlayBuildError::ReadIncomplete(
        refused_reads
            .first()
            .map_or("store_failure", |reason| reason.label()),
    ))
}

/// Shared eager declaration publication, before alias-group composition.
fn overlay_declarations(
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    cancellation: &crate::CancellationToken,
    type_ids: Vec<String>,
    member_ids: Vec<String>,
    relation_ids: Vec<String>,
) -> Result<ActivationDeclarations, SemanticModelOverlayBuildError> {
    let mut symbols = Vec::new();
    let mut hierarchy_relations = Vec::new();
    let mut qualified_types = HashMap::default();
    let member_publication = composition::MemberPublication::default();
    for id in type_ids {
        if cancellation.is_cancelled() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        let records = active.activation_owned().all_type_records_with_id(&id);
        if let Some(open) = records.jvm_open {
            return Err(open.into());
        }
        let rows = records.rows.collect::<Vec<_>>();
        for (family, matched) in row_entry_points::selected_question(
            "OWNER_DECLARATIONS",
            &id,
            composition::owner_declaration_families(active, &id, rows),
        )? {
            let ambiguous = type_declaration_records_conflict(&matched);
            let finality_conflict = matched
                .records
                .iter()
                .try_fold(None, |known, candidate| {
                    match (known, candidate.record.is_final) {
                        (Some(left), Some(right)) if left != right => Err(()),
                        (left, right) => Ok(left.or(right)),
                    }
                })
                .is_err();
            if let Some(owner) = qualified_owner_name(&matched) {
                qualified_types.insert((family, id.clone()), owner.to_owned());
            }
            for (index, activated) in matched.records.iter().enumerate() {
                // Runtime claims are adjudicated by the ancestry consumer. Do
                // not manufacture duplicate declaration identities from them.
                // Raw active records remain available with their provenance.
                if matched.records[..index].iter().any(|earlier| {
                    earlier.record.runtime_bases != activated.record.runtime_bases
                        && type_declarations_equivalent(&earlier.record, &activated.record)
                }) {
                    continue;
                }
                let mut symbol = type_symbol(
                    analyzer,
                    active,
                    &activated.shard,
                    &activated.record,
                    ambiguous,
                );
                if finality_conflict {
                    symbol.declaration_is_final = None;
                }
                hierarchy_relations.extend(activated.record.hierarchy.iter().map(|hierarchy| {
                    hierarchy_relation(
                        active,
                        &activated.shard,
                        &activated.record.id,
                        hierarchy,
                        ambiguous,
                    )
                }));
                symbols.push(symbol);
            }
        }
    }
    for id in member_ids {
        if cancellation.is_cancelled() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        let records = active.activation_owned().all_member_records_with_id(&id);
        if let Some(open) = records.jvm_open {
            return Err(open.into());
        }
        let rows = records.rows.collect::<Vec<_>>();
        for (family, matched) in row_entry_points::selected_question(
            "MEMBER_DECLARATIONS",
            &id,
            composition::member_declaration_families(active, rows, &member_publication),
        )? {
            let ambiguous = member_declaration_records_conflict(&matched);
            for activated in matched.records {
                symbols.push(member_symbol(
                    analyzer,
                    active,
                    &activated.shard,
                    &activated.record,
                    qualified_types
                        .get(&(family.clone(), activated.record.owner.clone()))
                        .map(String::as_str),
                    ambiguous,
                ));
            }
        }
    }
    let generated = generated_overlay_facts(analyzer, active, cancellation)?;
    symbols.extend(generated.symbols);
    for _pass in 0..2 {
        composition::mark_symbol_identity_conflicts_with(&mut symbols);
        if _pass == 0 {
            augment_go_overlay_surface(&mut symbols, &mut hierarchy_relations, cancellation)?;
        }
    }
    symbols.sort_by_cached_key(composition::owned_symbol_source_key);

    let mut relations = hierarchy_relations;
    relations.extend(generated.relations);
    for id in relation_ids {
        if cancellation.is_cancelled() {
            return Err(SemanticModelOverlayBuildError::Cancelled);
        }
        let matched = active.activation_owned().relations_with_id(&id);
        for (_, matched) in matches_by_family(matched) {
            let ambiguous = matched.disposition == SemanticModelMatchDisposition::Conflict;
            for activated in matched.records {
                relations.push(relation(
                    active,
                    &activated.shard,
                    &activated.record,
                    ambiguous,
                ));
            }
        }
    }
    relations.sort_by(|left, right| {
        left.from
            .cmp(&right.from)
            .then_with(|| {
                left.declaration_ordinal
                    .is_some()
                    .cmp(&right.declaration_ordinal.is_some())
            })
            .then_with(|| left.declaration_ordinal.cmp(&right.declaration_ordinal))
            .then_with(|| left.to.cmp(&right.to))
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(ActivationDeclarations {
        symbols,
        relations,
        carry: generated.carry,
    })
}

/// The retained bytes this owner charges for one model symbol.
#[doc(hidden)]
pub fn symbol_retained_bytes(symbol: &SemanticModelSymbol) -> usize {
    std::mem::size_of::<SemanticModelSymbol>()
        .saturating_add(symbol.id.capacity())
        .saturating_add(
            symbol
                .promoted_from
                .as_ref()
                .map_or(0, |mark| mark.declaring_member_id.capacity()),
        )
        .saturating_add(symbol.owner_id.as_ref().map_or(0, String::capacity))
        .saturating_add(symbol.name.capacity())
        .saturating_add(symbol.qualified_name.capacity())
        .saturating_add(semantic_symbol_source_key(symbol).0.len())
        .saturating_add(symbol.rust_generated_scope.as_ref().map_or(0, |scope| {
            std::mem::size_of_val(scope.as_ref())
                .saturating_add(scope.module.capacity())
                .saturating_add(scope.file.capacity())
        }))
        .saturating_add(symbol.language.capacity())
        .saturating_add(symbol.signature.as_ref().map_or(0, String::capacity))
        .saturating_add(symbol.aliases.iter().map(String::capacity).sum::<usize>())
        .saturating_add(match &symbol.location {
            SemanticModelLocation::Authored(anchor) => anchor
                .path
                .capacity()
                .saturating_add(anchor.symbol.capacity()),
            SemanticModelLocation::Model(location) => location.uri.capacity(),
        })
        .saturating_add(symbol.provenance.retained_string_bytes())
        .saturating_add(
            symbol
                .semantic_contributors
                .iter()
                .map(|contributor| {
                    std::mem::size_of::<SemanticModelProvenance>()
                        + contributor.retained_string_bytes()
                })
                .sum::<usize>(),
        )
}

fn relation_retained_bytes(relation: &SemanticModelRelation) -> usize {
    std::mem::size_of::<SemanticModelRelation>()
        .saturating_add(relation.id.capacity())
        .saturating_add(relation.kind.capacity())
        .saturating_add(relation.from.capacity())
        .saturating_add(relation.to.capacity())
        .saturating_add(semantic_relation_source_key(relation).0.len())
        .saturating_add(semantic_relation_source_key(relation).3.len())
        .saturating_add(relation.provenance.retained_string_bytes())
}

pub(crate) fn active_jvm_dependency_gaps(
    active: &ResolvedActiveSemanticModels,
) -> Result<Vec<JvmDependencyGap>, crate::analyzer::semantic_model::FamilyOpen> {
    if active
        .request_source()
        .is_none_or(|source| source.reads_through_activation())
    {
        return Ok(dependency_gaps(active.preparation_failures(), active));
    }
    let owners = active.question_row_owners(Some("jvm"));
    if let Some(open) = owners.jvm_open {
        return Err(open);
    }
    let mut gaps = Vec::new();
    for gap in owners
        .readers
        .iter()
        .flat_map(|reader| reader.jvm_dependency_gaps())
    {
        if !gaps.contains(gap) {
            gaps.push(gap.clone());
        }
    }
    Ok(gaps)
}

/// Derive JVM coverage gaps from terminal outcomes and active declaration content.
pub fn dependency_gaps(
    preparation_failures: &[brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::RecordedPreparationFailure],
    active: &ResolvedActiveSemanticModels,
) -> Vec<JvmDependencyGap> {
    use brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::JvmDependencyGapCause;
    let mut gaps: Vec<_> = preparation_failures
        .iter()
        .filter(|failure| {
            matches!(
                failure.dependency.evidence.language.as_str(),
                "java" | "kotlin" | "scala"
            )
        })
        .map(|failure| JvmDependencyGap {
            dependency_id: failure.dependency.id.clone(),
            cause: JvmDependencyGapCause::PreparationFailure(failure.cause),
            partial_pack_id: None,
            partial_pack_digest: None,
        })
        .collect();
    let shards = active.shards();
    let partial = |shard: &&Arc<ActiveSemanticModelShard>| {
        shard.descriptor.payload_kind == super::PayloadKind::DeclarationFacts
            && matches!(
                shard.manifest.language.as_str(),
                "java" | "kotlin" | "scala"
            )
            && (shard.completeness() != Completeness::Complete
                || (active
                    .packs_requiring_loss_receipt
                    .contains(&shard.manifest.semantic_sha256)
                    && !active
                        .packs_naming_every_loss
                        .contains(&shard.manifest.semantic_sha256)))
    };
    // A coverage gap belongs to a dependency, not to a pack. The complete
    // extraction of the selected JDK is that dependency's declaration
    // authority, so a partial companion activated for the same JDK selection
    // (the curated JDK pack) cannot reopen its inventory.
    let complete_jdk_rows: Vec<_> = if shards.iter().any(|shard| partial(&shard)) {
        shards
            .iter()
            .filter(|shard| {
                shard.descriptor.payload_kind == super::PayloadKind::DeclarationFacts
                    && shard.completeness() == Completeness::Complete
                    && (!active.packs_requiring_loss_receipt.contains(&shard.manifest.semantic_sha256)
                        || active.packs_naming_every_loss.contains(&shard.manifest.semantic_sha256))
                    // `extraction()` is the authority the production path
                    // granted, never the manifest's claim, and it is absent
                    // for an extraction that only coordinates selected.
                    && shard.extraction().is_some_and(|extraction| {
                        matches!(
                            extraction.kind,
                            ArtifactExtractionKind::JdkJmodSet
                                | ArtifactExtractionKind::JdkSourceZip
                        )
                    })
            })
            .map(|shard| &shard.matched_evidence)
            .collect()
    } else {
        Vec::new()
    };
    // The same evidence row is the same JDK selection: the row carries the
    // toolchain version and the digest of the pinned artifacts the extraction
    // was produced from. Every row the partial shard matched must be covered,
    // so a pack that also matched another JDK keeps its gap.
    let covered_by_complete_jdk = |shard: &ActiveSemanticModelShard| {
        let rows = if shard.matching_evidence.is_empty() {
            std::slice::from_ref(&shard.matched_evidence)
        } else {
            shard.matching_evidence.as_slice()
        };
        rows.iter().all(|row| complete_jdk_rows.contains(&row))
    };
    gaps.extend(
        shards
            .iter()
            .filter(partial)
            .filter(|shard| !covered_by_complete_jdk(shard))
            .map(|shard| JvmDependencyGap {
                dependency_id: format!(
                    "{}@{} ({})",
                    shard.manifest.pack_id,
                    shard.manifest.version,
                    shard.manifest.provenance.source
                ),
                cause: JvmDependencyGapCause::PartialCoverage,
                partial_pack_id: Some(shard.manifest.pack_id.clone()),
                partial_pack_digest: Some(shard.manifest.semantic_sha256.clone()),
            }),
    );
    // Several active shards of one pack give identical gaps. The set of gaps
    // is what the answer digest and the diagnostics need, in first-seen order.
    let mut seen = std::collections::HashSet::new();
    gaps.retain(|gap| {
        seen.insert((
            gap.dependency_id.clone(),
            gap.cause_label(),
            gap.partial_pack_digest.clone(),
        ))
    });
    gaps
}

/// The shard is authored content: not generator output, and not an extraction
/// pack. The only shards whose `target_independent` review claim composition
/// may honor.
fn authored_shard(
    shard: &crate::analyzer::store::active_models::ActiveSemanticModelShardMetadata,
) -> bool {
    use crate::analyzer::store::model_catalog::CatalogPackSourceKind;
    shard.manifest.extraction.is_none()
        && !matches!(
            shard.source_kind,
            CatalogPackSourceKind::Generated | CatalogPackSourceKind::WorkspaceProduced
        )
}

struct AssemblyRows<'a>(&'a dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader);
impl brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::type_forwards::AssemblyTypeReader
    for AssemblyRows<'_>
{
    fn owner(
        &self,
        current: &AssemblyProvider,
    ) -> Result<Option<crate::analyzer::semantic_model::AssemblyReference>, CatalogError> {
        self.0.scalar_question(statements::ASSEMBLY_IDENTITY_BY_PROVIDER, brokk_bifrost_store_api::catalog_params! {":manifest": &current.manifest_digest, ":shard": &current.shard_id}, |row| Ok(crate::analyzer::semantic_model::AssemblyReference {name:row.get("name")?, version:row.get("version")?, culture:row.get("culture")?, public_key_token:row.get("public_key_token")?})).map_err(CatalogError::from).map(|rows| rows.into_iter().next())
    }
    fn visible(
        &self,
        current: &AssemblyProvider,
        name: &str,
    ) -> Result<Option<bool>, CatalogError> {
        self.0.scalar_question(statements::ASSEMBLY_DEFINED_TYPES_BY_NAME, brokk_bifrost_store_api::catalog_params! {":manifest": &current.manifest_digest, ":shard": &current.shard_id, ":name":name}, |row| row.get(0)).map_err(CatalogError::from).map(|rows| rows.into_iter().next())
    }
    fn target(
        &self,
        current: &AssemblyProvider,
        name: &str,
    ) -> Result<Option<crate::analyzer::semantic_model::AssemblyReference>, CatalogError> {
        self.0.scalar_question(statements::TYPE_FORWARDS_BY_PROVIDER_NAME, brokk_bifrost_store_api::catalog_params! {":manifest": &current.manifest_digest, ":shard": &current.shard_id, ":name":name}, |row| Ok(crate::analyzer::semantic_model::AssemblyReference {name:row.get("target_name")?, version:row.get("target_version")?, culture:row.get("target_culture")?, public_key_token:row.get("target_public_key_token")?})).map_err(CatalogError::from).map(|rows| rows.into_iter().next())
    }
    fn candidates(
        &self,
        target: &crate::analyzer::semantic_model::AssemblyReference,
        selected_json: &str,
    ) -> Result<
        Vec<(
            String,
            String,
            crate::analyzer::semantic_model::AssemblyReference,
        )>,
        CatalogError,
    > {
        self.0.scalar_question(statements::ASSEMBLIES_BY_REFERENCE, brokk_bifrost_store_api::catalog_params! {":name": &target.name, ":culture": target.culture, ":token": target.public_key_token, ":providers":selected_json}, |row| Ok((row.get("manifest_digest")?,row.get("shard_id")?,crate::analyzer::semantic_model::AssemblyReference {name:row.get("name")?, version:row.get("version")?, culture:row.get("culture")?, public_key_token:row.get("public_key_token")?}))).map_err(CatalogError::from)
    }
}

#[cfg(test)]
mod namespace_selection_tests {
    use super::test_support::{class, overlay};
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#18114: PHP modeled type collisions require ASCII folded postings")]
    fn overlay_php_folded_type_names_preserve_other_languages() {
        let selected = overlay(
            vec![
                class("PDO", "php"),
                class("pdo", "php"),
                class("Widget", "python"),
                class("Ä", "php"),
            ],
            vec![],
        );
        let php = selected.type_symbols_named_for("PDO", "php");
        assert_eq!(php.records.len(), 2);
        assert_eq!(php.disposition, SemanticModelOverlayDisposition::Conflict);
        assert_eq!(
            selected
                .type_symbols_named_for("widget", "python")
                .records
                .len(),
            0
        );
        assert_eq!(
            selected
                .type_symbols_named_for("Widget", "python")
                .records
                .len(),
            1
        );
        assert_eq!(selected.type_symbols_named_for("ä", "php").records.len(), 0);
        assert_eq!(selected.type_symbols_named_for("Ä", "php").records.len(), 1);
    }

    #[test]
    #[hardwon("#11594: uniqueness must be computed within the requested namespace")]
    fn namespace_selection_preserves_same_namespace_conflicts_and_open_reads() {
        let mut module = class("std.env", "rust");
        module.kind = SemanticModelSymbolKind::Module;
        let mut mac = module.clone();
        mac.id = "env-macro".into();
        mac.kind = SemanticModelSymbolKind::Macro;
        mac.qualified_name = "core.env".into();
        mac.aliases = vec!["std.env".into()];
        let selected = overlay(vec![module.clone(), mac], vec![]);
        assert_eq!(
            selected
                .symbols_named_in_family("std.env", "rust", SemanticModelNamespace::Unknown)
                .disposition,
            SemanticModelOverlayDisposition::Conflict
        );
        assert_eq!(
            selected
                .symbols_named_in_family("std.env", "rust", SemanticModelNamespace::TypeOrModule)
                .unique()
                .unwrap()
                .id,
            module.id
        );
        assert_eq!(
            selected
                .symbols_named_in_family("core.env", "rust", SemanticModelNamespace::Unknown)
                .unique()
                .unwrap()
                .kind,
            SemanticModelSymbolKind::Macro
        );
        let mut other = module.clone();
        other.id = "second-module".into();
        let conflict = overlay(vec![module, other], vec![]);
        assert_eq!(
            conflict
                .symbols_named_in_family("std.env", "rust", SemanticModelNamespace::TypeOrModule)
                .disposition,
            SemanticModelOverlayDisposition::Conflict
        );
        let open = SemanticModelOverlayMatch::<SemanticModelSymbol> {
            records: vec![],
            disposition: SemanticModelOverlayDisposition::Open(
                super::super::runtime::FamilyOpen::jvm_cancelled(),
            ),
        };
        assert!(matches!(
            open.in_namespace(SemanticModelNamespace::TypeOrModule)
                .disposition,
            SemanticModelOverlayDisposition::Open(_)
        ));
    }
}

#[cfg(test)]
mod callable_group_identity_boundary {
    use super::go_extra_support_0::signature;
    use super::test_support::{class, method};
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13916: code-derived callable groups changed composition input identities for every language"
    )]
    fn derived_callable_groups_preserve_composition_and_java_identities() {
        let directory = tempfile::TempDir::new().unwrap();
        let analyzer = crate::analyzer::workspace::EmptyAnalyzer::new(Arc::new(
            crate::TestProject::new(directory.path(), Language::Java),
        ));
        let catalog = crate::analyzer::semantic_model::SemanticPackCatalog::open_ephemeral(
            crate::analyzer::semantic_model::CatalogOptions::default(),
        )
        .unwrap();
        let (reader, _) = catalog
            .runtime_source_reader_with_shard_keys(std::iter::empty())
            .unwrap();
        let mut active = crate::analyzer::semantic_model::runtime::resolved_active_models_fixture(
            "13916-callable-group-input-control",
            Vec::new(),
        );
        active.source_reader = Some(Arc::new(reader));
        let active = Arc::new(active);
        let owner = class("pkg.Owner", "java");
        let first = method(
            &owner,
            "member.run.first",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        let second = method(
            &owner,
            "member.run.second",
            "run",
            Some(signature(&[Some("value"), Some("mode")], false)),
        );
        // Values captured on the exact pre-field 9944bfedeed control, using
        // these same production key builders and declaration inputs.
        assert_eq!(
            semantic_model_callable_family_id(&[&first, &second]).as_deref(),
            Some("e21eba8c71f6e80857b48bc3f0f73b5673d82bde06c509a480c4cdbfcb9b7bdd")
        );
        let identities = |symbols: Vec<SemanticModelSymbol>| {
            let source = row_entry_points::RowOverlay::new(
                &analyzer,
                &active,
                symbols,
                Vec::new(),
                None,
                &[],
            );
            let search_key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
                realm: Some("jvm".into()),
                build: source.build_identity,
                jvm_binding: None,
            };
            use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;
            (
                lower_hex_string(&source.build_identity.0),
                lower_hex_string(&source.effective_search_inputs(&search_key).digest()),
            )
        };
        let mut generated = vec![owner, first, second];
        // Master 6e1aa9afcf97 deliberately moves composition inputs to v7 and
        // adds the authored target-independence claim. Exact-master controls
        // below must include it; only code-derived callable_group is excluded.
        let mut unreviewed = None;
        for claim in [false, true] {
            generated[1].callable_family_target_independent = claim;
            generated[1].callable_group = SemanticModelCallableGroup::Owner;
            let before = identities(generated.clone());
            let expected = if claim {
                (
                    "a5b95b038e4afd90fc7d04f47263521ea9640b49bda83381c818a9be9f0a5b7f",
                    "a2cd21c73da3cd363cf543bb6585f790a152b7d570820480fd624eef631104f7",
                )
            } else {
                (
                    "e4b597b4e4208e32c3543b7fe3234be041c70e67787f85f13b89c67aee9bee8d",
                    "f78a03a7a651d2c12eb5e945a7ba8893eec0c81c97b0631cbb42dd1016da056d",
                )
            };
            assert_eq!(before, (expected.0.to_owned(), expected.1.to_owned()));
            if claim {
                assert_ne!(
                    Some(&before),
                    unreviewed.as_ref(),
                    "authored claim is an input"
                );
            } else {
                unreviewed = Some(before.clone());
            }
            let wire = serde_json::to_value(&generated).unwrap();
            for group in [
                SemanticModelCallableGroup::Owner,
                SemanticModelCallableGroup::Trait([42; 32]),
                SemanticModelCallableGroup::UnknownTrait,
            ] {
                generated[1].callable_group = group;
                assert_eq!(
                    identities(generated.clone()),
                    before,
                    "derived group {group:?}"
                );
                assert_eq!(serde_json::to_value(&generated).unwrap(), wire);
            }
        }
        let without_bounds = identities(generated.clone());
        generated[0].declaration_type_parameter_bounds = Some(Vec::new());
        assert_ne!(
            identities(generated),
            without_bounds,
            "reviewed bounds affect the overlay key"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13916: full-group locator expansion changed an existing Java alias-subset endpoint identity"
    )]
    fn java_alias_subset_keeps_its_existing_locator_identity() {
        let owner = class("pkg.Owner", "java");
        let mut first = method(
            &owner,
            "member.run.first",
            "run",
            Some(signature(&[Some("value")], false)),
        );
        let mut second = method(
            &owner,
            "member.run.second",
            "run",
            Some(signature(&[Some("value"), Some("mode")], false)),
        );
        first.aliases.push("pkg.Owner.run_alias".into());
        second.aliases.push("pkg.Owner.run_alias".into());
        let third = method(
            &owner,
            "member.run.third",
            "run",
            Some(signature(
                &[Some("value"), Some("mode"), Some("extra")],
                false,
            )),
        );
        let overlay = super::test_support::overlay(vec![owner, first, second, third], Vec::new());
        let records = overlay.symbols_named("pkg.Owner.run_alias").records;
        assert_eq!(records.len(), 2);
        // Captured from the pre-group loaded-locator algorithm on 9944bfedeed.
        assert_eq!(
            overlay
                .callable_family_id_for_locator_records(&records)
                .as_deref(),
            Some("e21eba8c71f6e80857b48bc3f0f73b5673d82bde06c509a480c4cdbfcb9b7bdd")
        );
        assert_eq!(
            overlay
                .callable_family_id_for_target(SemanticModelCallableKey::new(
                    "java",
                    "pkg.Owner",
                    "run",
                    true,
                    1
                ))
                .as_deref(),
            Some("a59a1d1cb2a6695bcaa35e29315bcda47638081959eb824a04ad95cf5aeb4be2")
        );
        assert_eq!(
            overlay.callable_possible_family_id_for_locator_records(&records),
            semantic_model_possible_callable_family_id(&records)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14705: background prefill_search_inputs mutated publication_diagnostics and killed Tier 1/Tier 2 activation reuse"
    )]
    fn prefill_search_inputs_does_not_mutate_publication_diagnostics_when_row_inputs_are_open() {
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let active = Arc::new(ResolvedActiveSemanticModels::default());
        let mut overlay = super::test_support::overlay(Vec::new(), Vec::new());
        overlay.active_models = Some(Arc::clone(&active));
        overlay.row_source = Some(Arc::new(row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        )));
        let cancellation = crate::CancellationToken::default();
        overlay
            .prefill_search_inputs(&analyzer, &cancellation)
            .expect("prefill should succeed");
        assert!(
            active
                .activation_report()
                .publication_diagnostics
                .lock()
                .expect("publication diagnostics lock")
                .is_empty(),
            "prefill_search_inputs must not push into publication_diagnostics"
        );
    }

    #[test]
    fn search_with_limit_still_reports_incomplete_after_prefill_search_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let analyzer = crate::analyzer::workspace::EmptyAnalyzer::new(Arc::new(
            crate::TestProject::new(directory.path(), Language::Java),
        ));
        let catalog = super::super::SemanticPackCatalog::open_ephemeral(
            super::super::CatalogOptions::default(),
        )
        .unwrap();
        let request = super::super::SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: super::super::HostActivationContext::library_none(),
            bifrost_version: semver::Version::new(0, 15, 1),
            approximate_standard_libraries: Vec::new(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: super::super::SemanticModelRuntimeLimits::default(),
        };
        let cancellation = crate::CancellationToken::default();
        let active =
            match super::super::resolve_active_semantic_models(&catalog, &request, &cancellation) {
                super::super::SemanticModelResolutionOutcome::Ready(active) => Arc::new(active),
                other => panic!("expected Ready resolution outcome, got {other:?}"),
            };
        let mut overlay = super::test_support::overlay(Vec::new(), Vec::new());
        overlay.active_models = Some(Arc::clone(&active));
        overlay.row_source = Some(Arc::new(row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        )));
        overlay
            .prefill_search_inputs(&analyzer, &cancellation)
            .expect("prefill should succeed");
        assert!(
            active
                .activation_report()
                .publication_diagnostics
                .lock()
                .expect("publication diagnostics lock")
                .is_empty()
        );
        let patterns = crate::analyzer::SearchSymbolPatternBatch::compile(
            vec!["Example".to_owned()],
            false,
            None,
        );
        let ((_, _, complete), _, completion) =
            crate::analyzer::i_analyzer::capture_query_completion(&analyzer, || {
                overlay.search_with_limit(&patterns, 10, None)
            });
        if !complete {
            assert!(
                completion.reasons().iter().any(|reason| matches!(
                    reason,
                    crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(msg)
                        if msg.contains("row-backed candidates are missing")
                )),
                "expected SemanticEvidenceUnavailable when complete == false, got {:?}",
                completion.reasons()
            );
        }
    }
}

#[cfg(test)]
mod joined_member_scope_tests {
    use super::*;

    fn provider(pack: &str) -> ModelProvider {
        ModelProvider {
            pack_id: pack.to_owned(),
            pack_version: "1".to_owned(),
            pack_digest: pack.to_owned(),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16490: a joined Python contributor must not widen Go artifact member publication"
    )]
    fn curated_go_member_is_not_a_joined_owner_member() {
        let declaration = provider("go.artifact");
        let curated = provider("go.curated");
        assert!(!member_matches_owner_declaration(
            false,
            &declaration,
            std::slice::from_ref(&curated),
            &curated,
        ));
        assert!(member_matches_owner_declaration(
            true,
            &declaration,
            std::slice::from_ref(&curated),
            &curated,
        ));
    }
}

#[cfg(test)]
mod closed_member_step_tests {
    use super::test_support::{class, method};
    use super::*;

    #[test]
    fn open_member_read_stops_the_walk_and_closed_reads_keep_every_record() {
        let owner = class("pkg.Owner", "javascript");
        let run = Arc::new(method(&owner, "owner.run", "run", None));
        // An open read that still carries the requested name proves nothing:
        // the walk must not take its record or move on to a base.
        let open = SemanticModelOverlayMatch {
            records: vec![Arc::clone(&run)],
            disposition: SemanticModelOverlayDisposition::Open(
                brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::jvm(
                    "test open member read",
                ),
            ),
        };
        assert!(matches!(
            SemanticModelOverlay::closed_member_step(open, |_| true),
            SemanticModelMemberStep::Open
        ));
        let overload = Arc::new(method(&owner, "owner.a.run", "run", None));
        let other = Arc::new(method(&owner, "owner.stop", "stop", None));
        let closed = SemanticModelOverlayMatch {
            records: vec![
                Arc::clone(&run),
                Arc::clone(&overload),
                Arc::clone(&run),
                other,
            ],
            disposition: SemanticModelOverlayDisposition::Conflict,
        };
        let SemanticModelMemberStep::Records(records) =
            SemanticModelOverlay::closed_member_step(closed, |symbol| symbol.name == "run")
        else {
            panic!("a closed read yields its selected records");
        };
        // Records sharing an id are competing evidence and all stay.
        assert_eq!(
            records
                .iter()
                .map(|record| record.id.as_str())
                .collect::<Vec<_>>(),
            ["owner.run", "owner.a.run", "owner.run"]
        );
    }
}
