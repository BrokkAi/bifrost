//! Query-local contracts for nominal reverse search.
use super::reverse::*;
use super::*;
use crate::analyzer::resolution::SelectedTypedFactSource;
use crate::analyzer::store::resolution_selection::SelectedResolutionMountRecord;
use brokk_bifrost_core::analyzer::source_facts::{DeclarationAccessBoundary, PackageAccessRegion};
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;

/// Query-local target facts; no source inventory survives the operation.
pub struct NominalReverseTarget<'a> {
    pub storage_language: &'a str,
    pub semantic: SemanticId,
    pub unit: &'a CodeUnit,
    pub owner: Option<SemanticId>,
    pub package: &'a str,
    pub visibility: Option<DeclaredVisibility>,
    pub boundary: Option<DeclarationAccessBoundary<SemanticId>>,
}

pub enum PeerNaming {
    Closed,
    WithinRegion(MountRegion),
    Open,
    OpenIncomplete(ResolutionIncompleteReason),
}

/// Mounts that may spell a reference to a target. A region is judged from the
/// facts a candidate mount records; a family whose visibility is not a package
/// region adds its own variant with the facts it needs.
pub enum MountRegion {
    /// JVM lexical package visibility, judged from the mount's content package.
    Package(PackageAccessRegion),
}

impl MountRegion {
    /// Whether a mount with this recorded content package may spell the target.
    /// A mount with no recorded package is never excluded.
    pub(super) fn admits(&self, content_package: Option<&str>) -> bool {
        match self {
            Self::Package(region) => content_package.is_none_or(|package| region.contains(package)),
        }
    }
}

pub struct HierarchyRoute {
    pub open_world: bool,
}

/// Query-owned family evidence. Routes only nominate; equivalent definitions
/// additionally authorize a confirmed reference to the authored declaration.
pub struct TargetFamilies {
    pub equivalent_targets: Vec<SemanticId>,
    pub nominations: Vec<NominalReverseFamilyRoute>,
    /// The exact names a name-keyed reverse gap must carry to reach this
    /// target, per referencing storage language. Unlike `nominations` this is
    /// never an over-approximation of spellings: a gap that matches too much
    /// makes unrelated targets Incomplete. Empty for families with no
    /// name-keyed gap reader.
    pub gap_keys: Vec<MountGapKey>,
    pub completion: ResolutionCompletion,
}

/// One typed name a name-keyed reverse gap can be matched against: one of a
/// target family member's own names or aliases, in one namespace that
/// references to that member use. Never an owner segment.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GapKey {
    pub namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
    pub spelling: String,
}

/// A key and the storage language of the files whose gaps it matches. What a
/// gap keyed in one namespace can reach depends on the language that wrote it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MountGapKey {
    pub storage_language: &'static str,
    pub key: GapKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NominalReverseFamilyRoute {
    pub member_name: String,
    /// Enclosing type spellings, outermost first. Package segments are never
    /// owner spellings: they would nominate every package-qualified site.
    pub owner_segments: Vec<String>,
}

impl TargetFamilies {
    pub(super) fn empty() -> Self {
        Self {
            equivalent_targets: Vec::new(),
            nominations: Vec::new(),
            gap_keys: Vec::new(),
            completion: ResolutionCompletion::Complete,
        }
    }
}

pub(crate) trait NominalReverseTargetRules: Sync {
    fn add_member_spelling_families(
        &self,
        _unit: &CodeUnit,
        _member_kind: Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind>,
        _bound: &[brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace],
        _families: &mut TargetFamilies,
    ) {
    }
    fn complete_target_families(
        &self,
        operation: &SelectedResolutionOperation<'_, '_>,
        target: SemanticId,
        definitions: &[(SemanticId, SelectedNativeDefinition)],
        families: &mut TargetFamilies,
        cancellation: &CancellationToken,
    ) -> Result<()>;
    fn target_access(
        &self,
        operation: &SelectedResolutionOperation<'_, '_>,
        target: SemanticId,
        unit: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<NominalReverseTargetAccess>;
    #[allow(clippy::too_many_arguments)]
    fn import_inventory(
        &self,
        operation: &SelectedResolutionOperation<'_, '_>,
        mount: u32,
        blob: i64,
        lookup: SemanticId,
        target: SemanticId,
        known_sites: &HashSet<brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId>,
        cancellation: &CancellationToken,
    ) -> Result<Option<ResolutionCompletion>>;
    /// Every placement of the target file: one mount for single-placement
    /// families; a family compiled into several units returns each of them.
    /// The first placement is the primary one. An empty result means the
    /// target is outside the selected source mounts.
    fn target_placements(
        &self,
        operation: &SelectedResolutionOperation<'_, '_>,
        storage_language: &str,
        relative_path: &str,
    ) -> Result<Vec<std::sync::Arc<SelectedResolutionMountRecord>>> {
        Ok(operation
            .ready
            .inventory
            .mount_record_for_path(storage_language, relative_path)?
            .into_iter()
            .collect())
    }
    /// Storage languages whose sources, besides the target's own, may name the
    /// target. Empty for a single-language family.
    fn peer_storage_languages(&self, _target_storage_language: &str) -> Vec<&'static str> {
        Vec::new()
    }
    fn file_evaluator(&self) -> &'static dyn ReverseFileEvaluator<Answer = FactResolutionAnswer>;
    fn target_families(
        &self,
        target: &NominalReverseTarget<'_>,
        facts: &dyn SelectedTypedFactSource,
        cancellation: &CancellationToken,
    ) -> Result<TargetFamilies>;
    fn peer_naming(&self, target: &NominalReverseTarget<'_>) -> PeerNaming;
    fn hierarchy_route(&self, target: &NominalReverseTarget<'_>) -> Option<HierarchyRoute>;
    /// Required: complete inventory of languages that can name this target.
    fn candidate_languages(&self) -> &'static [(Language, &'static str)];
    /// Required: whether an import inspection is needed without root demand.
    fn inspect_imports_without_root(&self, storage_language: &str) -> bool;
}

pub(crate) struct NominalReverseTargetAccess {
    pub(crate) visibility: Option<DeclaredVisibility>,
    pub(crate) owner: Option<SemanticId>,
    pub(crate) boundary: Option<DeclarationAccessBoundary<SemanticId>>,
    pub(crate) completion: ResolutionCompletion,
}

pub(crate) type NominalReverseCandidate = ReverseNomination;

#[derive(Debug)]
#[doc(hidden)]
pub struct NominalReverseCandidateSet {
    pub equivalent_targets: Vec<SemanticId>,
    #[doc(hidden)]
    pub target: ReverseTarget,
    #[doc(hidden)]
    pub candidates: Vec<NominalReverseCandidate>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
    #[doc(hidden)]
    pub peer_language_inventory_open: bool,
    #[doc(hidden)]
    pub evidence: Box<ReverseEvidence>,
}

#[doc(hidden)]
pub enum NominalReverseCandidateOutcome {
    Ready(NominalReverseCandidateSet),
    /// This target has no identity inside the selected source inventory.
    TargetUncovered(String),
    Unavailable(String),
    Cancelled,
}

#[doc(hidden)]
pub type NominalReverseConfirmedReference = ReverseOwnedReference;

#[doc(hidden)]
pub struct NominalReverseConfirmed {
    pub equivalent_targets: Vec<SemanticId>,
    #[doc(hidden)]
    pub target: SemanticId,
    #[doc(hidden)]
    pub references: Vec<NominalReverseConfirmedReference>,
    /// Query-local source declarations for Kotlin convention binding targets.
    pub convention_bound_units: HashMap<SemanticId, CodeUnit>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
    #[doc(hidden)]
    pub candidate_inventory_complete: bool,
    #[doc(hidden)]
    pub peer_language_inventory_open: bool,
    pub(super) evidence: Box<ReverseEvidence>,
    pub(super) selected_target: ReverseTarget,
    pub(super) nominations: Vec<ReverseNomination>,
}

/// Reverse target policy of a nominal language; algorithms stay shared. A
/// language that is not registered here fails loudly at its admission site.
pub(crate) fn nominal_reverse_rules(
    language: Language,
) -> Option<&'static dyn NominalReverseTargetRules> {
    match language {
        Language::Java => Some(&super::jvm_reverse_rows::JavaReverseTargetRules),
        Language::Kotlin => Some(&super::jvm_reverse_rows::KotlinReverseTargetRules),
        Language::Scala => Some(&super::jvm_reverse_rows::ScalaReverseTargetRules),
        _ => None,
    }
}
