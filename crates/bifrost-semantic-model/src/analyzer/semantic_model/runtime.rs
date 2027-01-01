use std::collections::BTreeMap;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::analyzer::semantic_model::ApproximationReasons;

use crate::analyzer::semantic_model::ActivationSelector;

use crate::analyzer::semantic_model::AuthoredProcedureFormal;

use crate::analyzer::semantic_model::AuthoredProcedureFormalPassingMode;

use crate::analyzer::semantic_model::AuthoredProcedureFormalVariadicKind;

use crate::analyzer::semantic_model::CatalogCoordinate;

use crate::analyzer::semantic_model::CatalogMiss;

#[cfg(test)]
use crate::analyzer::semantic_model::CompiledConcurrencyEffect;

#[cfg(test)]
use crate::analyzer::semantic_model::CompiledConditionalResultRefinement;

use crate::analyzer::semantic_model::CompiledPackManifest;

use crate::analyzer::semantic_model::{CompiledProcedureSummary, CompiledSummaryEffect};

use crate::analyzer::semantic_model::CompiledProcedureTarget;

use crate::analyzer::semantic_model::CompiledResultUseObligation;

use crate::analyzer::semantic_model::MemberFact;

use crate::analyzer::semantic_model::SemanticPackSelectorQuery;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::canonical_hash::is_lower_sha256;

use brokk_bifrost_core::analyzer::canonical_hash::write_length_prefixed;

use brokk_bifrost_semantic_api::analyzer::semantic::lexical_definitions::FormalParameterLayout;

use brokk_bifrost_semantic_api::analyzer::semantic::FormalParameterPassingMode;

use brokk_bifrost_semantic_api::analyzer::semantic::lexical_definitions::FormalParameterSlot;

use brokk_bifrost_semantic_api::analyzer::semantic::lexical_definitions::FormalVariadicKind;

use brokk_bifrost_semantic_api::analyzer::semantic::SemanticLocator;

use brokk_bifrost_semantic_api::analyzer::semantic::StableDigest;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::LanguageDialect;

use brokk_bifrost_core::analyzer::model::semantic_pack_realm;

use brokk_bifrost_core::hash::HashMap;

/// The encoding version of the resolved semantic-model runtime.
///
/// Rotating this value rotates every active-set identity a workspace derives
/// from its semantic packs. Java, Kotlin and Scala share one classpath and now
/// one durable index key ([`semantic_pack_realm`]), so the same active pack set
/// resolves a Kotlin or Scala call differently than the label-exact keying did.
/// A recorded identity from before this change must not satisfy the new
/// contract, so the version moves even though no pack changed. Version 8
/// retained no-concurrency-effects claims; version 9 includes directional
/// variadic summary-formal binding; version 10 retained independently
/// accepted review receipts in the active proof identity; version 11 drops
/// them again (#5218), so an identity recorded with a receipt byte does not
/// satisfy the receipt-free contract.
pub const SEMANTIC_MODEL_RUNTIME_REPRESENTATION_VERSION: u32 = 11;

#[doc(hidden)]
pub type DependencyEvidencePublication = (
    Box<[Language]>,
    crate::analyzer::semantic_model::DependencyDiscoveryEvidence,
);

pub use brokk_bifrost_semantic_api::analyzer::semantic_model::runtime::{
    AuthoredActivationBlock, SemanticModelActivationEvidence, VerifiedRawArtifact,
    lockfile_diagnostic_prefix,
};

/// The reviewed proof basis attached to a result-use obligation binding.
///
/// The label is deliberately smaller than the typed basis. Query consumers
/// project the label, while the typed value prevents a language adapter from
/// silently treating an unrelated builtin as the reviewed receiver. Java's
/// existing binder continues to publish its established dispatch basis; a
/// future Java adapter can use this shared carrier after the native-engine
/// refactor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReviewedObligationBasis {
    DispatchAgreement,
    BuiltinReceiverAssumption(ReviewedBuiltinReceiverAssumption),
    LibcStandardDeclaration,
    PythonStandardLibraryFunction,
    /// A JavaScript receiver is proved from an exact literal/template or the
    /// unshadowed builtin `String(...)` constructor result. This is proof from
    /// source and type flow, not an ecosystem-wide receiver assumption.
    ExactLiteralReceiver,
}

impl ReviewedObligationBasis {
    pub const fn label(self) -> &'static str {
        match self {
            Self::DispatchAgreement => "dispatch_agreement",
            Self::BuiltinReceiverAssumption(_) => "builtin_receiver_assumption",
            Self::LibcStandardDeclaration => "libc_standard_declaration",
            Self::PythonStandardLibraryFunction => "python_stdlib_function",
            Self::ExactLiteralReceiver => "exact_literal_receiver",
        }
    }
}

/// A reviewed builtin receiver assumption. The receiver detail remains typed
/// in the runtime and is described by the semantic-pack provenance; only the
/// stable public basis label is projected into RQL rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReviewedBuiltinReceiverAssumption {
    PythonStr,
    RubyString,
    TypeScriptString,
}

impl ReviewedBuiltinReceiverAssumption {
    pub const fn language(self) -> &'static str {
        match self {
            Self::PythonStr => "python",
            Self::RubyString => "ruby",
            Self::TypeScriptString => "typescript",
        }
    }

    pub const fn receiver(self) -> &'static str {
        match self {
            Self::PythonStr => "builtins.str",
            Self::RubyString => "String",
            Self::TypeScriptString => "String",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewedObligationBindFailure {
    NoObligation,
    LanguageMismatch,
    EvidenceUnselected,
    CallShapeMismatch,
    BasisMismatch,
}

/// The result of binding reviewed obligations to one exact call shape.
#[derive(Debug, Clone)]
pub struct ReviewedObligationBinding {
    #[doc(hidden)]
    pub record: std::sync::Arc<crate::analyzer::semantic_model::CompiledProcedureSummary>,
    #[doc(hidden)]
    pub basis: ReviewedObligationBasis,
    #[doc(hidden)]
    pub ordinary_heap_unchanged: bool,
    #[doc(hidden)]
    pub covers_overrides: bool,
}

impl ReviewedObligationBinding {
    pub fn obligations(&self) -> &[CompiledResultUseObligation] {
        &self.record.result_use_obligations
    }

    pub const fn basis(&self) -> ReviewedObligationBasis {
        self.basis
    }

    pub const fn ordinary_heap_unchanged(&self) -> bool {
        self.ordinary_heap_unchanged
    }

    pub const fn covers_overrides(&self) -> bool {
        self.covers_overrides
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SemanticModelControlScope {
    User,
    Workspace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SemanticModelControlAction {
    Enable,
    Disable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticModelPackSelector {
    pub pack_id: String,
    pub version: Option<VersionReq>,
    pub manifest_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticModelActivationControl {
    pub scope: SemanticModelControlScope,
    pub action: SemanticModelControlAction,
    pub selector: SemanticModelPackSelector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemanticModelRuntimeLimits {
    pub max_evidence_rows: usize,
    pub max_controls: usize,
    pub max_catalog_candidates: usize,
    pub max_loaded_shards: usize,
    pub max_records: usize,
    pub max_index_entries: usize,
    pub max_working_bytes: u64,
    pub max_retained_bytes: u64,
    pub max_explanations: usize,
}

impl Default for SemanticModelRuntimeLimits {
    fn default() -> Self {
        Self {
            max_evidence_rows: 4_096,
            max_controls: 4_096,
            max_catalog_candidates: 65_536,
            max_loaded_shards: 16_384,
            max_records: 4_000_000,
            max_index_entries: 16_000_000,
            max_working_bytes: 1 << 30,
            max_retained_bytes: 1 << 30,
            max_explanations: 65_536,
        }
    }
}

/// Standard-library packs that discovery requests without exact toolchain
/// evidence. Every shard selected through one is marked approximate.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApproximateSemanticModelExpectation {
    /// Other toolchain-keyed packs use the version selected by this stdlib.
    pub toolchain: Option<String>,
    pub language: String,
    /// The dependency-pack ecosystem whose discovery recorded the expectation.
    pub ecosystem: String,
    pub selection: ApproximateStandardLibrarySelection,
    /// The release the workspace pins when it is not the pack's (#13869).
    /// Absent when the workspace pins nothing. Names the pinned release in
    /// the activation explanation; the selection itself is unchanged.
    pub pinned_release: Option<String>,
    /// Why the evidence is not exact. Discovery decides; the runtime only
    /// carries it onto the shards the expectation selects.
    pub reasons: ApproximationReasons,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApproximateStandardLibrarySelection {
    /// The pack with this ID in the expectation's ecosystem, whatever
    /// toolchain coordinates it names.
    Pack(String),
    /// Every pack of `pack_ecosystem` whose requirements on `toolchain` admit
    /// each release version in `[floor, ceiling)`. The workspace declares
    /// that every toolchain building it is at least `floor`, and no toolchain
    /// reaches `ceiling`, but the toolchain itself was not observed.
    ToolchainFloor {
        pack_ecosystem: String,
        toolchain: String,
        floor: Version,
        ceiling: Version,
    },
}

impl ApproximateSemanticModelExpectation {
    /// The manifest ecosystem of the packs this expectation selects.
    pub fn pack_ecosystem(&self) -> &str {
        match &self.selection {
            ApproximateStandardLibrarySelection::Pack(_) => &self.ecosystem,
            ApproximateStandardLibrarySelection::ToolchainFloor { pack_ecosystem, .. } => {
                pack_ecosystem
            }
        }
    }
}

/// Canonical catalog `source_kind` string for pre-shipped release entries.
pub const PRE_SHIPPED_SOURCE_KIND: &str = "pre_shipped";

/// Source ID prefix for curated packs installed by independent on-demand
/// dependency acquisition (`install_acquisition_bundle`), kept distinct from
/// startup release slots (`release:...`).
pub const ACQUIRED_RELEASE_SOURCE_PREFIX: &str = "acquired-release:";

/// Source ID prefix for generated productions installed by independent
/// on-demand dependency acquisition (`install_acquisition_bundle`), kept
/// distinct from startup release slots (`release-generated:...`).
pub const ACQUIRED_RELEASE_GENERATED_SOURCE_PREFIX: &str = "acquired-release-generated:";

/// One exact startup-release pack entry verified and installed by the host's
/// release bootstrap (#14481).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SelectedReleasePackEntry {
    pub pack_id: String,
    pub pack_version: String,
    /// Native compiled manifest content SHA-256 (`CompiledPackManifest::content_sha256`).
    pub manifest_digest: String,
    /// Canonical catalog `source_kind` string (e.g. `"pre_shipped"`).
    pub source_kind: String,
    pub source_id: String,
    /// For generated startup productions from a release bundle, the production
    /// digest that proved eligibility against the current runtime cache identity.
    pub generated_production_digest: Option<String>,
}

/// Host-owned exact startup release selection (#14481).
///
/// Distinguishes ambient/library callers with no startup release selection
/// authority (`Unscoped`) from an explicit startup release selection
/// (`Selected`), which may legitimately be empty (for example when a release
/// removes a pack, covers no packs for the workspace's languages, or open-pack
/// acquisition missed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum SemanticModelReleaseSelection {
    /// No startup release selection authority was exercised. Ambient catalog
    /// sources (including `PreShipped`) keep their unscoped behavior.
    #[default]
    Unscoped,
    /// Exact startup release entries selected by the host, stored in canonical
    /// sorted, deduplicated order. Startup `PreShipped` sources not in this
    /// set are excluded before SQL row limits, validation, preparation, and
    /// runtime selection. Local (`Installed`), workspace (`EphemeralWorkspace`,
    /// `WorkspaceProduced`), locally generated (`Generated`), `Embedded`, and
    /// independent explicit dependency acquisition (`acquired-release:` /
    /// `acquired-release-generated:`) routes stay separate and are kept.
    Selected(Vec<SelectedReleasePackEntry>),
}

impl SemanticModelReleaseSelection {
    pub fn selected(mut entries: Vec<SelectedReleasePackEntry>) -> Self {
        entries.sort();
        entries.dedup();
        Self::Selected(entries)
    }

    pub fn empty_selected() -> Self {
        Self::Selected(Vec::new())
    }

    pub fn is_scoped(&self) -> bool {
        matches!(self, Self::Selected(_))
    }

    pub fn entries(&self) -> Option<&[SelectedReleasePackEntry]> {
        match self {
            Self::Unscoped => None,
            Self::Selected(entries) => Some(entries),
        }
    }

    /// Whether `(source_kind, source_id)` belongs to an independent on-demand
    /// dependency acquisition (`install_verified_acquisition_bundle`).
    pub fn is_explicit_acquisition_source(source_kind: &str, source_id: &str) -> bool {
        source_kind == PRE_SHIPPED_SOURCE_KIND
            && (source_id.starts_with(ACQUIRED_RELEASE_SOURCE_PREFIX)
                || source_id.starts_with(ACQUIRED_RELEASE_GENERATED_SOURCE_PREFIX))
    }

    /// Whether `(source_kind, source_id)` belongs to a startup release slot
    /// owned by the host's startup release selection.
    pub fn is_startup_release_source(source_kind: &str, source_id: &str) -> bool {
        source_kind == PRE_SHIPPED_SOURCE_KIND
            && !Self::is_explicit_acquisition_source(source_kind, source_id)
    }

    /// Whether an active startup release selection already owns `pack_id`.
    pub fn owns_pack_id(&self, pack_id: &str) -> bool {
        match self {
            Self::Unscoped => false,
            Self::Selected(entries) => entries.iter().any(|entry| entry.pack_id == pack_id),
        }
    }

    /// Whether a startup-release-owned `generated` alias (`production:<digest>`)
    /// is explicitly selected by this release selection.
    pub fn admits_startup_generated_alias(
        &self,
        pack_id: &str,
        pack_version: &str,
        manifest_digest: &str,
        source_id: &str,
    ) -> bool {
        match self {
            Self::Unscoped => true,
            Self::Selected(entries) => {
                let Some(production_digest) = source_id.strip_prefix("production:") else {
                    return false;
                };
                entries.iter().any(|entry| {
                    entry.pack_id == pack_id
                        && entry.pack_version == pack_version
                        && entry.manifest_digest == manifest_digest
                        && entry.generated_production_digest.as_deref() == Some(production_digest)
                })
            }
        }
    }

    /// Whether a candidate row with this manifest and source identity is
    /// admissible under this release selection.
    ///
    /// `allow_explicit_acquisition` is true only for explicit dependency
    /// queries carrying `package`, `module`, `toolchain`, or
    /// `production_input_digest` coordinates; ambient/broad scans pass `false`
    /// so historical explicit dependency acquisitions never leak into broad
    /// startup scans.
    pub fn admits_source(
        &self,
        pack_id: &str,
        pack_version: &str,
        manifest_digest: &str,
        source_kind: &str,
        source_id: &str,
        allow_explicit_acquisition: bool,
    ) -> bool {
        match self {
            Self::Unscoped => true,
            Self::Selected(entries) => {
                if source_kind != PRE_SHIPPED_SOURCE_KIND {
                    return true;
                }
                if Self::is_explicit_acquisition_source(source_kind, source_id) {
                    return allow_explicit_acquisition && !self.owns_pack_id(pack_id);
                }
                entries.iter().any(|entry| {
                    entry.pack_id == pack_id
                        && entry.pack_version == pack_version
                        && entry.manifest_digest == manifest_digest
                        && entry.source_kind == source_kind
                        && entry.source_id == source_id
                })
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct SemanticModelActivationRequest {
    /// Immutable host authority; never supplied by workspace configuration.
    pub host_activation: std::sync::Arc<super::approval::HostActivationContext>,
    /// Host-owned exact startup release selection; never supplied by workspace
    /// review controls or coordinate evidence (#14481).
    pub release_selection: SemanticModelReleaseSelection,
    pub bifrost_version: Version,
    /// Approximate expectations are never exact workspace evidence.
    pub approximate_standard_libraries: Vec<ApproximateSemanticModelExpectation>,
    pub evidence: Vec<SemanticModelActivationEvidence>,
    pub controls: Vec<SemanticModelActivationControl>,
    pub limits: SemanticModelRuntimeLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticModelActivationStatus {
    Active,
    Disabled,
    Incompatible,
    ApproximateDistributedBlocked,
    ReviewRequired,
    Shadowed,
    Conflict,
    Unavailable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelActivationPhaseMeasurements {
    pub selection_nanos: u64,
    pub decode_hydration_nanos: u64,
    pub matcher_construction_nanos: u64,
    pub catalog_sql_statements: u64,
}

/// Measurements captured when the combined model and overlay budget is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SemanticModelOverlayBudgetExceeded {
    pub loaded_records: usize,
    pub models_retained_bytes: u64,
    pub overlay_working_bytes: u64,
    pub combined_budget_bytes: u64,
}

/// Cost and retained size of the declaration overlay paired with one active
/// semantic-model publication.
///
/// `publication_nanos` covers overlay construction and the wait to enter the
/// publication critical section. It excludes work performed after the
/// immutable snapshot is created. A cached acquisition returns the original
/// measurement rather than timing a lookup as though it rebuilt the overlay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelOverlayMeasurement {
    pub publication_nanos: u64,
    pub retained_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePackExtractionGap {
    pub pack_id: String,
    pub declaration: String,
    pub reason: String,
}

#[doc(hidden)]
pub fn summary_formal_layout(target: &CompiledProcedureTarget) -> Option<FormalParameterLayout> {
    if target.formals.len() != target.parameter_count as usize {
        return None;
    }
    let sentinel = brokk_bifrost_core::analyzer::model::Range {
        start_byte: 0,
        end_byte: 0,
        start_line: 0,
        end_line: 0,
    };
    Some(FormalParameterLayout {
        slots: target
            .formals
            .iter()
            .map(|formal| FormalParameterSlot {
                names: vec![formal.name.clone()],
                declaration_range: sentinel,
                receiver: false,
                passing_mode: match formal.passing_mode {
                    AuthoredProcedureFormalPassingMode::PositionalOnly => {
                        FormalParameterPassingMode::PositionalOnly
                    }
                    AuthoredProcedureFormalPassingMode::PositionalOrNamed => {
                        FormalParameterPassingMode::PositionalOrNamed
                    }
                    AuthoredProcedureFormalPassingMode::NamedOnly => {
                        FormalParameterPassingMode::NamedOnly
                    }
                },
                variadic: formal.variadic_kind.map(|kind| match kind {
                    AuthoredProcedureFormalVariadicKind::Positional => {
                        FormalVariadicKind::Positional
                    }
                    AuthoredProcedureFormalVariadicKind::Keyword => FormalVariadicKind::Keyword,
                    AuthoredProcedureFormalVariadicKind::Both => FormalVariadicKind::Both,
                }),
                default_range: formal.optional.then_some(sentinel),
            })
            .collect(),
        python_binding: None,
    })
}

#[doc(hidden)]
pub fn mapping_reorders_fixed_formals(
    mapping: &[u32],
    formals: &[AuthoredProcedureFormal],
) -> bool {
    // Fixed-arity summaries without declared slots still carry the exact
    // external mapping; only its identity permutation leaves inputs in place.
    if formals.is_empty() {
        return mapping
            .iter()
            .enumerate()
            .any(|(actual, formal)| actual != *formal as usize);
    }
    let first_variadic = formals
        .iter()
        .position(|formal| formal.variadic_kind.is_some());
    let mut previous_fixed_formal = None;
    let mut seen_variadic = false;
    for &formal in mapping {
        let Some(shape) = formals.get(formal as usize) else {
            return true;
        };
        if shape.variadic_kind.is_some() {
            seen_variadic = true;
            continue;
        }
        if seen_variadic
            || first_variadic.is_some_and(|first| formal as usize > first)
            || previous_fixed_formal.is_some_and(|previous| formal <= previous)
        {
            return true;
        }
        previous_fixed_formal = Some(formal);
    }
    false
}

/// Whether a non-transfer claim depends on a fixed formal after a rest slot.
#[doc(hidden)]
pub fn summary_has_non_transfer_post_rest_formal_claim(summary: &CompiledProcedureSummary) -> bool {
    use crate::analyzer::semantic_model::{
        CompiledConcurrencyEffect as C, CompiledSummaryEffect as E, CompiledSummaryInput as I,
        CompiledSummaryOutput as O, CompiledSummaryPort as P,
    };
    let CompiledProcedureSummary {
        id: _,
        model_id: _,
        contract_version: _,
        content_sha256: _,
        target,
        completeness: _,
        ordinary_heap_unchanged: _,
        no_concurrency_effects: _,
        covers_overrides: _,
        normal_continuation_absent: _,
        normal_result_count: _,
        locations: _,
        transfers: _,
        transfer_partitions: _,
        effects,
        concurrency_effects,
        returned_callables,
        declared_effects: _,
        subject_effects: _,
        lifecycle_coverage: _,
        preconditions,
        result_contracts: _,
        result_use_obligations: _,
        conditional_result_refinements,
        conditional_indirect_writes,
        normal_return_refinements,
        normal_return_type_refinements,
        class_decorator_identity: _,
    } = summary;
    let Some(first) = target
        .formals
        .iter()
        .position(|formal| formal.variadic_kind.is_some())
    else {
        return false;
    };
    let post = |ordinal: u32| ordinal as usize > first;
    let input = |value: &I| match value {
        I::Receiver { path: _ } => false,
        I::Parameter { ordinal, path: _ } => post(*ordinal),
    };
    let output = |value: &O| match value {
        O::NormalReturn { path: _ }
        | O::IndexedNormalReturn {
            ordinal: _,
            path: _,
        }
        | O::Receiver { path: _ }
        | O::Capture {
            location: _,
            path: _,
        }
        | O::Heap {
            location: _,
            path: _,
        }
        | O::ExceptionalReturn { path: _ } => false,
    };
    let port = |value: &P| match value {
        P::Input { input: value } => input(value),
        P::Output { output: value } => output(value),
    };
    let concurrency = |effect: &C| match effect {
        C::Unsupported { protocol: _ } => false,
        C::TaskSpawn {
            callable,
            group,
            condition: _,
            timer,
        } => {
            input(callable)
                || group.as_ref().is_some_and(input)
                || timer.as_ref().is_some_and(output)
        }
        C::TaskJoin { group } | C::WaitGroupDone { group } | C::WaitGroupWait { group } => {
            input(group)
        }
        C::OnceDo { once, callable } => input(once) || input(callable),
        C::LockAcquire {
            lock,
            mode: _,
            condition: _,
        }
        | C::LockRelease { lock, mode: _ } => input(lock),
        C::WaitGroupAdd { group, delta } => input(group) || input(delta),
        C::Atomic {
            location,
            operation: _,
        } => input(location),
        C::CondBind { condition, lock } => output(condition) || input(lock),
        C::CondWait { condition }
        | C::CondNotify {
            condition,
            waiters: _,
        } => input(condition),
        C::SyncMap {
            map,
            key,
            operation: _,
        } => input(map) || key.as_ref().is_some_and(input),
        C::TimerStop { timer } | C::TimerReset { timer } => input(timer),
        C::ChannelClose { channel, fresh: _ } | C::ChannelCloseAsync { channel, fresh: _ } => {
            port(channel)
        }
        C::ChannelClosePropagate {
            source,
            target,
            target_fresh: _,
        } => port(source) || port(target),
        C::SubtestRun { callable, group } | C::SubtestCleanup { callable, group } => {
            input(callable) || input(group)
        }
        C::SubtestParallel { receiver } => input(receiver),
    };
    effects.iter().any(|effect| match effect {
        E::Allocation {
            event: _,
            output: value,
        } => output(value),
        E::Call {
            event: _,
            callee: _,
        }
        | E::UnknownCallBoundary { event: _ } => false,
        E::Escape {
            event: _,
            input: value,
        }
        | E::UnknownCall {
            event: _,
            input: value,
        }
        | E::AmbiguousCall {
            event: _,
            input: value,
            candidates: _,
        } => input(value),
        E::Sanitize {
            input: value,
            output: result,
            removes: _,
        } => input(value) || output(result),
    }) || concurrency_effects.iter().any(&concurrency)
        || returned_callables
            .iter()
            .any(|callable| callable.concurrency_effects.iter().any(&concurrency))
        || preconditions
            .as_ref()
            .is_some_and(|claims| claims.iter().any(|claim| input(&claim.input)))
        || conditional_result_refinements
            .iter()
            .any(|claim| post(claim.parameter_ordinal))
        || conditional_indirect_writes
            .iter()
            .any(|claim| post(claim.parameter_ordinal))
        || normal_return_refinements
            .iter()
            .any(|claim| post(claim.parameter_ordinal))
        || normal_return_type_refinements
            .iter()
            .any(|claim| post(claim.parameter_ordinal) || post(claim.class_parameter_ordinal))
    // Locations name capture/heap storage, outputs name results or storage,
    // subject/lifecycle claims name the receiver, and result-contract member
    // preconditions name the returned member's inputs, not this call's.
}

#[doc(hidden)]
pub fn evidence_is_exact_python_distribution_artifact(
    evidence: &SemanticModelActivationEvidence,
) -> bool {
    if evidence.language != "python" || evidence.ecosystem != "python" {
        return false;
    }
    let (Some(package), Some(artifact_sha256)) =
        (evidence.package.as_ref(), evidence.single_raw_sha256())
    else {
        return false;
    };
    if !package.name.starts_with("pkg:pypi/") || package.version.is_some() {
        return false;
    }
    let artifact = crate::analyzer::semantic_model::csmi::CsmiArtifactSelector {
        purl: package.name.clone(),
        version_range: None,
        digests: vec![crate::analyzer::semantic_model::csmi::CsmiArtifactDigest {
            algorithm: crate::analyzer::semantic_model::csmi::CsmiDigestAlgorithm::Sha256,
            coverage: "artifact".to_owned(),
            canonicalization: None,
            value: artifact_sha256.to_owned(),
        }],
    };
    crate::analyzer::semantic_model::csmi::validate_python_artifact(&artifact).is_ok()
}

/// The C# semantic-pack label used by scoped fence dispositions.
pub const CSHARP_SEMANTIC_PACK_LANGUAGE: &str = "csharp";
/// A C# fence never opens another language's rows.
pub const CSHARP_SEMANTIC_PACK_LANGUAGES: &[&str] = &[CSHARP_SEMANTIC_PACK_LANGUAGE];

/// A compact set of affected language labels. Distinct unknown labels widen to
/// all languages, since only one unknown label can be retained without allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
struct RealmSet {
    bits: u16,
    other: Option<&'static str>,
    all: bool,
}

const REALM_LABELS: [&str; 15] = [
    "java",
    "kotlin",
    "scala",
    "rust",
    "go",
    "cpp",
    "javascript",
    "typescript",
    "python",
    "php",
    "ruby",
    "csharp",
    "none",
    "",
    "jvm",
];

impl RealmSet {
    fn label(label: &'static str) -> Self {
        if let Some(index) = REALM_LABELS
            .iter()
            .position(|candidate| *candidate == label)
        {
            Self {
                bits: 1 << index,
                ..Self::default()
            }
        } else {
            Self {
                other: Some(label),
                ..Self::default()
            }
        }
    }

    fn realm(realm: &'static str) -> Self {
        if realm == "jvm" {
            Self {
                bits: 7 | (1 << 14),
                ..Self::default()
            }
        } else {
            Self::label(realm)
        }
    }

    fn union(self, other: Self) -> Self {
        let all = self.all
            || other.all
            || matches!((self.other, other.other), (Some(a), Some(b)) if a != b);
        Self {
            bits: self.bits | other.bits,
            other: if all {
                None
            } else {
                self.other.or(other.other)
            },
            all,
        }
    }

    fn contains(self, language: &str) -> bool {
        self.all
            || REALM_LABELS
                .iter()
                .position(|label| *label == language)
                .is_some_and(|index| self.bits & (1 << index) != 0)
            || self.other == Some(language)
    }

    fn any(self) -> bool {
        self.all || self.bits != 0 || self.other.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum FamilyOpenCause {
    Content,
    IndexUnavailable,
    ReadFailure,
    StaleMembership,
    Cancelled,
}

/// A semantic question is incomplete; content and index gaps retain their scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FamilyOpen {
    cause: FamilyOpenCause,
    content: RealmSet,
    index: RealmSet,
    pub reason: &'static str,
}

impl FamilyOpen {
    pub const fn jvm(reason: &'static str) -> Self {
        Self {
            cause: FamilyOpenCause::ReadFailure,
            content: RealmSet {
                bits: 0,
                other: None,
                all: false,
            },
            index: RealmSet {
                bits: 0,
                other: None,
                all: false,
            },
            reason,
        }
    }

    pub const fn jvm_stale_membership(reason: &'static str) -> Self {
        Self {
            cause: FamilyOpenCause::StaleMembership,
            ..Self::jvm(reason)
        }
    }

    pub fn content(reason: &'static str, languages: &'static [&'static str]) -> Self {
        let content = languages.iter().fold(RealmSet::default(), |set, language| {
            set.union(RealmSet::label(language))
        });
        Self {
            cause: FamilyOpenCause::Content,
            content,
            index: RealmSet::default(),
            reason,
        }
    }

    pub fn content_for_realm(reason: &'static str, language: &str) -> Self {
        use brokk_bifrost_core::analyzer::{
            fq_name::{SegmentKind, segment_interner},
            model::semantic_pack_realm,
        };
        let realm = semantic_pack_realm(language);
        let realm = match realm {
            "jvm" => "jvm",
            "rust" => "rust",
            "go" => "go",
            "cpp" => "cpp",
            "javascript" => "javascript",
            "typescript" => "typescript",
            "python" => "python",
            "php" => "php",
            "ruby" => "ruby",
            "csharp" => "csharp",
            "none" => "none",
            "" => "",
            _ => {
                let interner = segment_interner();
                interner
                    .resolve(interner.intern(realm, SegmentKind::Package))
                    .0
            }
        };
        Self {
            cause: FamilyOpenCause::Content,
            content: RealmSet::realm(realm),
            index: RealmSet::default(),
            reason,
        }
    }

    pub fn index_unavailable(reason: &'static str, language: &str) -> Self {
        let mut open = Self::content_for_realm(reason, language);
        open.cause = FamilyOpenCause::IndexUnavailable;
        open.index = open.content;
        open.content = RealmSet::default();
        open
    }

    pub fn is_index_unavailable(self) -> bool {
        self.index.any()
    }
    pub fn is_index_unavailable_for(self, language: &str) -> bool {
        self.index.contains(language)
    }

    pub const fn jvm_cancelled() -> Self {
        Self {
            cause: FamilyOpenCause::Cancelled,
            ..Self::jvm("JVM catalog cancelled")
        }
    }

    pub fn merge(self, other: Self) -> Self {
        // The order of causes encodes the remedy precedence. Terminal failures
        // cover every language and absorb scoped gaps.
        let winner = if other.cause > self.cause {
            other
        } else {
            self
        };
        if winner.is_cancellation() || winner.is_stale_membership() || winner.is_read_failure() {
            return winner;
        }
        Self {
            cause: winner.cause,
            content: self.content.union(other.content),
            index: self.index.union(other.index),
            reason: winner.reason,
        }
    }

    pub const fn is_stale_membership(self) -> bool {
        matches!(self.cause, FamilyOpenCause::StaleMembership)
    }
    /// Whether a provider read failed, independently of scoped index gaps.
    pub const fn is_read_failure(self) -> bool {
        matches!(self.cause, FamilyOpenCause::ReadFailure)
    }

    pub const fn is_cancellation(self) -> bool {
        matches!(self.cause, FamilyOpenCause::Cancelled)
    }
    pub const fn is_execution_dependent(self) -> bool {
        !matches!(self.cause, FamilyOpenCause::Content)
    }
    pub fn covers(&self, language: &str) -> bool {
        matches!(
            self.cause,
            FamilyOpenCause::ReadFailure
                | FamilyOpenCause::StaleMembership
                | FamilyOpenCause::Cancelled
        ) || self.content.contains(language)
            || self.index.contains(language)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticModelMatchDisposition {
    Empty,
    Unique,
    Conflict,
    /// Candidates may be missing, so the records are only possible
    /// candidates: never a selection, a conflict or an absence.
    Open(FamilyOpen),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcedureSummaryTargetKey<'a> {
    pub language: &'a str,
    pub path: &'a str,
    pub symbol: &'a str,
    pub has_receiver: bool,
    pub parameter_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcedureSummaryDeclarationKey<'a> {
    pub language: &'a str,
    pub path: &'a str,
    pub member: &'a str,
    pub has_receiver: bool,
    pub parameter_count: u32,
}

impl<'a> ProcedureSummaryDeclarationKey<'a> {
    pub fn new(
        language: &'a str,
        path: &'a str,
        member: &'a str,
        has_receiver: bool,
        parameter_count: u32,
    ) -> Self {
        Self {
            language,
            path,
            member,
            has_receiver,
            parameter_count,
        }
    }
}

impl<'a> ProcedureSummaryTargetKey<'a> {
    pub fn new(
        language: &'a str,
        path: &'a str,
        symbol: &'a str,
        has_receiver: bool,
        parameter_count: u32,
    ) -> Self {
        Self {
            language,
            path,
            symbol,
            has_receiver,
            parameter_count,
        }
    }
}

/// Canonical-identity lookup key for a fully-qualified external callee that never
/// materializes to an artifact (#1978). It selects an activated summary by owner
/// FQN and member name rather than by artifact path and parameter-typed symbol,
/// which an unmaterialized callee cannot present. `parameter_count` is the arity;
/// a fixed target must have exactly that many formals, while a variadic target
/// matches when the call has at least its non-variadic formal count. Same-arity
/// overloads that differ only by parameter type are indistinguishable here.
/// Complete query-local evidence about the workspace declarations of a Ruby member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RubyWorkspaceMemberDomains {
    Empty,
    Instance,
    Singleton,
    Both,
}

impl RubyWorkspaceMemberDomains {
    pub const fn bits(self) -> u8 {
        match self {
            Self::Empty => 0,
            Self::Instance => 1,
            Self::Singleton => 2,
            Self::Both => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcedureSummaryMemberKey<'a> {
    pub language: &'a str,
    pub owner: &'a str,
    pub member: &'a str,
    pub has_receiver: bool,
    pub parameter_count: u32,
    pub ruby_is_static: Option<bool>,
    /// Workspace-relative source path of a Ruby workspace source declaration.
    ///
    /// `None` for unmaterialized external targets and all non-Ruby keys, so an
    /// external summary binds canonically by member identity alone.
    pub ruby_workspace_source_path: Option<&'a str>,
    /// Complete workspace owner/member lookup, including an empty result.
    /// Query-local evidence; never a catalog row or persisted model identity.
    pub ruby_workspace_domains: Option<RubyWorkspaceMemberDomains>,
}

impl<'a> ProcedureSummaryMemberKey<'a> {
    pub fn new(
        language: &'a str,
        owner: &'a str,
        member: &'a str,
        has_receiver: bool,
        parameter_count: u32,
    ) -> Self {
        Self {
            language,
            owner,
            member,
            has_receiver,
            parameter_count,
            ruby_is_static: None,
            ruby_workspace_source_path: None,
            ruby_workspace_domains: None,
        }
    }

    pub fn with_ruby_member_domain(mut self, domain: Option<bool>) -> Self {
        self.ruby_is_static = domain;
        self
    }

    pub fn with_ruby_workspace_source_path(mut self, path: Option<&'a str>) -> Self {
        self.ruby_workspace_source_path = path;
        self
    }

    pub fn with_ruby_workspace_domains(mut self, domains: RubyWorkspaceMemberDomains) -> Self {
        self.ruby_workspace_domains = Some(domains);
        self
    }
}

/// Analyzer-minted evidence that one activated authored summary applies to one
/// exact unmaterialized-external call shape.
///
/// The fields stay private so a downstream consumer cannot relabel a fixed
/// summary by manufacturing another actual arity. Flow may derive its own
/// internal summary identity from the proven formal locator and model id, then
/// must still check that identity against the lowered summary it publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmaterializedExternalSummaryCallShapeBinding {
    #[doc(hidden)]
    pub actual_locator: SemanticLocator,
    #[doc(hidden)]
    pub actual_to_formal: Option<Box<[u32]>>,
    #[doc(hidden)]
    pub receiver_binds_first_formal: bool,
    #[doc(hidden)]
    pub formal_locator: SemanticLocator,
    #[doc(hidden)]
    pub model_id: Box<str>,
    #[doc(hidden)]
    pub content: StableDigest,
    #[doc(hidden)]
    pub contract_version: u32,
    #[doc(hidden)]
    pub covers_overrides: bool,
    pub possible_runtime_target: bool,
}

/// A summary port's root for validating an actual-to-formal mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappedSummaryPortKind {
    Parameter(u32),
    Receiver,
    Return,
    UnsupportedMappedRoot,
    OtherAllowed,
}

/// Whether written actuals bind to the same-numbered formals.
pub fn is_identity_actual_to_formal_mapping(mapping: &[u32]) -> bool {
    mapping
        .iter()
        .enumerate()
        .all(|(actual, formal)| usize::try_from(*formal).ok() == Some(actual))
}

/// Check whether mapped call-site readers can translate every summary port.
pub fn mapped_summary_ports_supported(
    ports: impl IntoIterator<Item = MappedSummaryPortKind>,
    has_concurrency_effect: bool,
    formal_count: usize,
    mapping: &[u32],
) -> bool {
    if has_concurrency_effect {
        return false;
    }
    let mut multiplicity = vec![0_usize; formal_count];
    for &formal in mapping {
        let Ok(formal) = usize::try_from(formal) else {
            return false;
        };
        let Some(count) = multiplicity.get_mut(formal) else {
            return false;
        };
        *count = count.saturating_add(1);
    }
    ports.into_iter().all(|port| match port {
        MappedSummaryPortKind::Parameter(ordinal) => usize::try_from(ordinal)
            .ok()
            .and_then(|index| multiplicity.get(index))
            .is_some_and(|count| *count <= 1),
        MappedSummaryPortKind::UnsupportedMappedRoot => false,
        MappedSummaryPortKind::Receiver
        | MappedSummaryPortKind::Return
        | MappedSummaryPortKind::OtherAllowed => true,
    })
}

/// Validate a reduced-form extension alias using its declared arity.
pub fn receiver_first_alias_supported(
    actual: &SemanticLocator,
    formal: &SemanticLocator,
    mapping: &[u32],
) -> bool {
    use brokk_bifrost_semantic_api::analyzer::semantic::SemanticRole;
    use brokk_bifrost_semantic_api::analyzer::semantic::ids::DeclarationSegmentKind;
    if actual.mount() != formal.mount()
        || actual.path() != formal.path()
        || actual.language() != formal.language()
        || actual.role() != SemanticRole::Procedure
        || formal.role() != SemanticRole::Procedure
    {
        return false;
    }
    let actual_segments = actual.declaration().segments();
    let formal_segments = formal.declaration().segments();
    let (Some(actual_last), Some(formal_last)) = (actual_segments.last(), formal_segments.last())
    else {
        return false;
    };
    let formal_count = formal_last.sibling_ordinal();
    actual_segments.len() == formal_segments.len() + 1
        && actual_segments.ends_with(formal_segments)
        && actual_segments.first().is_some_and(|segment| {
            segment.kind() == DeclarationSegmentKind::Namespace
                && segment
                    .name()
                    .is_some_and(|name| name.starts_with("bifrost.call-shape.v1."))
        })
        && actual_last.sibling_ordinal() == formal_count
        && mapping
            .iter()
            .all(|ordinal| *ordinal > 0 && *ordinal < formal_count)
}

/// Validate the declared shape shared by mapped and positional aliases.
pub fn summary_call_shape_alias_supported(
    actual: &SemanticLocator,
    formal: &SemanticLocator,
    mapping: Option<&[u32]>,
) -> bool {
    use brokk_bifrost_semantic_api::analyzer::semantic::SemanticRole;
    if actual.mount() != formal.mount()
        || actual.path() != formal.path()
        || actual.language() != formal.language()
        || actual.role() != SemanticRole::Procedure
        || formal.role() != SemanticRole::Procedure
    {
        return false;
    }
    let actual_segments = actual.declaration().segments();
    let formal_segments = formal.declaration().segments();
    let (Some((actual_last, actual_prefix)), Some((formal_last, formal_prefix))) =
        (actual_segments.split_last(), formal_segments.split_last())
    else {
        return false;
    };
    if actual_last.kind() != formal_last.kind()
        || actual_last.name() != formal_last.name()
        || actual_last.anchor() != formal_last.anchor()
    {
        return false;
    }
    match mapping {
        None => actual_prefix == formal_prefix,
        Some(mapping) => {
            u32::try_from(mapping.len()).ok() == Some(actual_last.sibling_ordinal())
                && (is_identity_actual_to_formal_mapping(mapping)
                    || mapping
                        .iter()
                        .all(|ordinal| *ordinal < formal_last.sibling_ordinal()))
        }
    }
}

/// Check the compiled claim and its resolver-owned call-shape alias.
pub fn compiled_summary_supports_call_shape_binding(
    summary: &CompiledProcedureSummary,
    actual: &SemanticLocator,
    formal: &SemanticLocator,
    actual_to_formal: Option<&[u32]>,
    receiver_binds_first_formal: bool,
) -> bool {
    use crate::analyzer::semantic_model::{
        CompiledSummaryEffect as Effect, CompiledSummaryInput as Input,
        CompiledSummaryOutput as Output,
    };
    let CompiledProcedureSummary {
        id: _,
        model_id: _,
        contract_version: _,
        content_sha256: _,
        target,
        completeness: _,
        ordinary_heap_unchanged: _,
        no_concurrency_effects: _,
        covers_overrides: _,
        normal_continuation_absent: _,
        normal_result_count: _,
        locations: _,
        transfers,
        transfer_partitions: _,
        effects,
        concurrency_effects,
        returned_callables: _,
        declared_effects: _,
        subject_effects: _,
        lifecycle_coverage: _,
        preconditions: _,
        result_contracts: _,
        result_use_obligations: _,
        conditional_result_refinements: _,
        conditional_indirect_writes: _,
        normal_return_refinements: _,
        normal_return_type_refinements: _,
        class_decorator_identity: _,
    } = summary;
    let Some(formal_count) = usize::try_from(target.parameter_count).ok() else {
        return false;
    };
    if formal
        .declaration()
        .segments()
        .last()
        .is_none_or(|segment| segment.sibling_ordinal() != target.parameter_count)
    {
        return false;
    }
    let shape_ok = if receiver_binds_first_formal {
        actual_to_formal
            .is_some_and(|mapping| receiver_first_alias_supported(actual, formal, mapping))
    } else {
        summary_call_shape_alias_supported(actual, formal, actual_to_formal)
    };
    if !shape_ok {
        return false;
    }
    let Some(mapping) = actual_to_formal else {
        return !receiver_binds_first_formal;
    };
    if !receiver_binds_first_formal && is_identity_actual_to_formal_mapping(mapping) {
        return true;
    }
    // Only transfers, effects and concurrency effects lower into this summary.
    let input = |input: &Input| match input {
        Input::Receiver { .. } => MappedSummaryPortKind::Receiver,
        Input::Parameter { ordinal, .. } => MappedSummaryPortKind::Parameter(*ordinal),
    };
    let output = |output: &Output| match output {
        Output::Receiver { .. } => MappedSummaryPortKind::Receiver,
        Output::NormalReturn { .. }
        | Output::IndexedNormalReturn { .. }
        | Output::ExceptionalReturn { .. } => MappedSummaryPortKind::Return,
        Output::Capture { .. } | Output::Heap { .. } => {
            MappedSummaryPortKind::UnsupportedMappedRoot
        }
    };
    let mut ports = Vec::new();
    for transfer in transfers {
        ports.push(input(&transfer.input));
        ports.push(output(&transfer.output));
    }
    for effect in effects {
        match effect {
            Effect::Allocation { output: port, .. } => ports.push(output(port)),
            Effect::Escape { input: port, .. }
            | Effect::UnknownCall { input: port, .. }
            | Effect::AmbiguousCall { input: port, .. } => ports.push(input(port)),
            Effect::Sanitize {
                input: a,
                output: b,
                ..
            } => {
                ports.push(input(a));
                ports.push(output(b));
            }
            Effect::Call { .. } | Effect::UnknownCallBoundary { .. } => {}
        }
    }
    use crate::analyzer::semantic_model::{
        CompiledConcurrencyEffect as C, CompiledSummaryPort as P,
    };
    let port = |value: &P| match value {
        P::Input { input: value } => input(value),
        P::Output { output: value } => output(value),
    };
    for effect in concurrency_effects {
        match effect {
            C::Unsupported { .. } => {}
            C::TaskSpawn {
                callable,
                group,
                timer,
                ..
            } => {
                ports.push(input(callable));
                if let Some(value) = group {
                    ports.push(input(value));
                }
                if let Some(value) = timer {
                    ports.push(output(value));
                }
            }
            C::TaskJoin { group } | C::WaitGroupDone { group } | C::WaitGroupWait { group } => {
                ports.push(input(group))
            }
            C::OnceDo { once, callable } => {
                ports.push(input(once));
                ports.push(input(callable));
            }
            C::LockAcquire { lock, .. } | C::LockRelease { lock, .. } => ports.push(input(lock)),
            C::WaitGroupAdd { group, delta } => {
                ports.push(input(group));
                ports.push(input(delta));
            }
            C::Atomic { location, .. } => ports.push(input(location)),
            C::CondBind { condition, lock } => {
                ports.push(output(condition));
                ports.push(input(lock));
            }
            C::CondWait { condition } | C::CondNotify { condition, .. } => {
                ports.push(input(condition))
            }
            C::SyncMap { map, key, .. } => {
                ports.push(input(map));
                if let Some(value) = key {
                    ports.push(input(value));
                }
            }
            C::TimerStop { timer } | C::TimerReset { timer } => ports.push(input(timer)),
            C::ChannelClose { channel, .. } | C::ChannelCloseAsync { channel, .. } => {
                ports.push(port(channel))
            }
            C::ChannelClosePropagate { source, target, .. } => {
                ports.push(port(source));
                ports.push(port(target));
            }
            C::SubtestRun { callable, group } | C::SubtestCleanup { callable, group } => {
                ports.push(input(callable));
                ports.push(input(group));
            }
            C::SubtestParallel { receiver } => ports.push(input(receiver)),
        }
    }
    mapped_summary_ports_supported(
        ports,
        receiver_binds_first_formal && !concurrency_effects.is_empty(),
        formal_count,
        mapping,
    )
}

/// Flow consumers cannot lower non-identity mapped concurrency effects.
pub fn compiled_summary_supports_flow_mapping(
    summary: &CompiledProcedureSummary,
    actual_to_formal: Option<&[u32]>,
) -> bool {
    summary.concurrency_effects.is_empty()
        || actual_to_formal.is_none_or(is_identity_actual_to_formal_mapping)
}

impl UnmaterializedExternalSummaryCallShapeBinding {
    pub fn actual_locator(&self) -> &SemanticLocator {
        &self.actual_locator
    }

    /// Proven formal ordinal for each actual argument. Generic runtime calls
    /// retain their established positional binding with no explicit map.
    pub fn actual_to_formal(&self) -> Option<&[u32]> {
        self.actual_to_formal.as_deref()
    }

    /// Whether the call's receiver binds formal 0, a reduced-form extension
    /// call. `actual_to_formal` then maps the written arguments to the
    /// formals after it.
    pub const fn receiver_binds_first_formal(&self) -> bool {
        self.receiver_binds_first_formal
    }

    pub fn formal_locator(&self) -> &SemanticLocator {
        &self.formal_locator
    }

    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    pub const fn content(&self) -> StableDigest {
        self.content
    }

    pub const fn contract_version(&self) -> u32 {
        self.contract_version
    }

    pub const fn covers_overrides(&self) -> bool {
        self.covers_overrides
    }
}

/// Applicability coverage is independent of selected model presence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcedureSummaryApplicability {
    Complete,
    Incomplete,
}

#[doc(hidden)]
pub enum ProcedureSummaryAcceptance {
    Reject,
    Accept(Option<Box<[u32]>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleTriggerKey<'a> {
    LanguageConstruct(&'a str),
    Annotation(&'a str),
    MacroInvocation(&'a str),
    GeneratorInvocation(&'a str),
    ResolvedOwner(&'a str),
    ResolvedCall { owner: &'a str, name: &'a str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct RecordAddress {
    #[doc(hidden)]
    pub shard: u32,
    #[doc(hidden)]
    pub record: u32,
}

#[derive(Debug, Default, Clone)]
#[doc(hidden)]
pub struct ProcedureSummaryShapePostings {
    #[doc(hidden)]
    pub fixed: HashMap<(bool, u32), Vec<RecordAddress>>,
    /// Variadic postings keyed by total formal count, including the final rest
    /// formal, for exact declaration lookup.
    #[doc(hidden)]
    pub variadic: BTreeMap<(bool, u32), Vec<RecordAddress>>,
    /// Applicability postings keyed by the minimum number of direct actuals
    /// required by structured fixed formals.
    #[doc(hidden)]
    pub variadic_by_minimum_arity: BTreeMap<(bool, u32), Vec<RecordAddress>>,
    /// Optional-formal postings are keyed by receiver shape, minimum required
    /// actual count, and total formal count for exact external-call binding.
    #[doc(hidden)]
    pub optional_fixed: BTreeMap<(bool, u32, u32), Vec<RecordAddress>>,
    /// Coarse construction hint, split by receiver shape. A true bit says only
    /// that some indexed record authored the claim; matcher precedence and
    /// conflicts still decide the effective candidate index below.
    #[doc(hidden)]
    pub raw_normal_continuation_absence_claim: [bool; 2],
}

#[doc(hidden)]
pub type ProcedureSummaryTargetPostings =
    HashMap<String, HashMap<String, HashMap<String, ProcedureSummaryShapePostings>>>;

#[derive(Debug, Default, Clone)]
#[doc(hidden)]
pub struct NormalContinuationAbsenceMemberCandidates {
    #[doc(hidden)]
    pub receiverless_owners: Vec<String>,
    #[doc(hidden)]
    pub receiver_owners: Vec<String>,
}

impl NormalContinuationAbsenceMemberCandidates {
    fn owners(&self, has_receiver: bool) -> &[String] {
        if has_receiver {
            &self.receiver_owners
        } else {
            &self.receiverless_owners
        }
    }

    #[doc(hidden)]
    pub fn owners_mut(&mut self, has_receiver: bool) -> &mut Vec<String> {
        if has_receiver {
            &mut self.receiver_owners
        } else {
            &mut self.receiverless_owners
        }
    }
}

/// Reusable discovery candidates derived from effective matcher behavior.
///
/// The index deliberately stops at owner/name/receiver. Exact actual arities
/// remain runtime lookups, avoiding an unbounded variadic-arity cache.
///
/// It is keyed by [`semantic_pack_realm`], the same durable key the procedure
/// summary postings it is built from use, so a caller's own language label
/// reaches the candidates a pack declared for any language of that realm.
#[derive(Debug, Default, Clone)]
#[doc(hidden)]
pub struct NormalContinuationAbsenceCandidateIndex {
    #[doc(hidden)]
    pub by_language: HashMap<String, HashMap<String, NormalContinuationAbsenceMemberCandidates>>,
}

impl NormalContinuationAbsenceCandidateIndex {
    #[doc(hidden)]
    pub fn has_language(&self, language: &str) -> bool {
        self.by_language
            .get(semantic_pack_realm(language))
            .is_some_and(|members| !members.is_empty())
    }

    #[doc(hidden)]
    pub fn owners(&self, language: &str, member: &str, has_receiver: bool) -> &[String] {
        self.by_language
            .get(semantic_pack_realm(language))
            .and_then(|members| members.get(member))
            .map(|candidates| candidates.owners(has_receiver))
            .unwrap_or_default()
    }
}

#[doc(hidden)]
pub fn record_address(shard: u32, record: usize) -> Result<RecordAddress, String> {
    Ok(RecordAddress {
        shard,
        record: u32::try_from(record)
            .map_err(|_| "semantic-model record address exceeds u32".to_owned())?,
    })
}

#[doc(hidden)]
pub fn poll_matcher_cancellation(
    cancellation: &CancellationToken,
    records_visited: usize,
) -> Result<(), String> {
    if records_visited.is_multiple_of(1_024) && cancellation.is_cancelled() {
        return Err("semantic-model matcher construction cancelled".to_owned());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn insert_posting<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, Vec<RecordAddress>>,
    key: K,
    key_bytes: usize,
    address: RecordAddress,
    entries: &mut usize,
    working_bytes: &mut u64,
    limits: SemanticModelRuntimeLimits,
) -> Result<(), String> {
    charge_posting_entry(key_bytes, entries, working_bytes, limits)?;
    map.entry(key).or_default().push(address);
    Ok(())
}

#[doc(hidden)]
pub fn charge_posting_entry(
    key_bytes: usize,
    entries: &mut usize,
    working_bytes: &mut u64,
    limits: SemanticModelRuntimeLimits,
) -> Result<(), String> {
    charge_index_entry(
        key_bytes
            .saturating_add(size_of::<RecordAddress>())
            .saturating_add(32),
        entries,
        working_bytes,
        limits,
    )
}

#[doc(hidden)]
pub fn procedure_summary_minimum_actual_count(target: &CompiledProcedureTarget) -> u32 {
    if target.formals.is_empty() {
        return target.parameter_count.saturating_sub(1);
    }
    u32::try_from(
        target
            .formals
            .iter()
            .filter(|formal| !formal.optional && formal.variadic_kind.is_none())
            .count(),
    )
    .expect("validated procedure formal count fits u32")
}

#[doc(hidden)]
pub fn charge_index_entry(
    retained_bytes: usize,
    entries: &mut usize,
    working_bytes: &mut u64,
    limits: SemanticModelRuntimeLimits,
) -> Result<(), String> {
    *entries = entries
        .checked_add(1)
        .ok_or_else(|| "semantic-model index-entry accounting overflowed".to_owned())?;
    if *entries > limits.max_index_entries {
        return Err("semantic-model index-entry budget exceeded".to_owned());
    }
    *working_bytes = working_bytes
        .checked_add(retained_bytes as u64)
        .ok_or_else(|| "semantic-model working-byte accounting overflowed".to_owned())?;
    if *working_bytes > limits.max_working_bytes {
        return Err("semantic-model working-byte budget exceeded".to_owned());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn insert_procedure_posting(
    shapes: &mut ProcedureSummaryShapePostings,
    target: &CompiledProcedureTarget,
    key_bytes: usize,
    address: RecordAddress,
    entries: &mut usize,
    working_bytes: &mut u64,
    limits: SemanticModelRuntimeLimits,
) -> Result<(), String> {
    let key = (target.has_receiver, target.parameter_count);
    if target.variadic {
        charge_posting_entry(key_bytes, entries, working_bytes, limits)?;
        shapes.variadic.entry(key).or_default().push(address);
        charge_posting_entry(
            key_bytes.saturating_add(size_of::<u32>()),
            entries,
            working_bytes,
            limits,
        )?;
        shapes
            .variadic_by_minimum_arity
            .entry((
                target.has_receiver,
                procedure_summary_minimum_actual_count(target),
            ))
            .or_default()
            .push(address);
        Ok(())
    } else {
        insert_posting(
            &mut shapes.fixed,
            key,
            key_bytes,
            address,
            entries,
            working_bytes,
            limits,
        )
    }
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn insert_member_name(
    map: &mut HashMap<String, HashMap<String, Vec<RecordAddress>>>,
    fact: &MemberFact,
    name: &str,
    address: RecordAddress,
    entries: &mut usize,
    working_bytes: &mut u64,
    limits: SemanticModelRuntimeLimits,
) -> Result<(), String> {
    let names = map.entry(fact.owner.clone()).or_default();
    insert_posting(
        names,
        name.to_owned(),
        fact.owner.len() + name.len(),
        address,
        entries,
        working_bytes,
        limits,
    )
}

/// Callee summary IDs referenced by an authored call effect.
pub fn compiled_summary_callee_ids(
    summary: &CompiledProcedureSummary,
) -> impl Iterator<Item = &str> {
    summary.effects.iter().flat_map(|effect| {
        let callees: &[String] = match effect {
            CompiledSummaryEffect::Call { callee, .. } => std::slice::from_ref(callee),
            CompiledSummaryEffect::AmbiguousCall { candidates, .. } => candidates,
            _ => &[],
        };
        callees.iter().map(String::as_str)
    })
}

pub fn compiled_summary_has_callee_dependencies(summary: &CompiledProcedureSummary) -> bool {
    compiled_summary_callee_ids(summary).next().is_some()
}

/// Whether two activated records make all the same consumer-observable claims.
/// Identity fields (`id`, `model_id`, `content_sha256`) and the target spelling
/// are excluded, because they differ between records that nevertheless behave
/// identically.
///
/// This is what makes a posting with several records still a unique answer. The
/// canonical member key (#1978) is (language, owner, member, receiver, arity),
/// so it cannot tell same-arity overloads apart: `String.valueOf(int)`,
/// `String.valueOf(char[])`, and `String.valueOf(Object)` share one key, and a
/// standard-library summary pack legitimately ships all three. When their claims
/// are identical, either choice yields the same propagation, so refusing would
/// fail a policy closed over an ambiguity that does not change any answer. A
/// genuine disagreement still resolves to `Conflict` and still fails closed.
#[doc(hidden)]
pub fn procedure_claims_agree(
    left: &CompiledProcedureSummary,
    right: &CompiledProcedureSummary,
) -> bool {
    crate::analyzer::semantic_model::compiled_flow_claims_agree(left, right)
        && left.completeness == right.completeness
        && left.ordinary_heap_unchanged == right.ordinary_heap_unchanged
        && left.no_concurrency_effects == right.no_concurrency_effects
        && left.covers_overrides == right.covers_overrides
        && left.normal_continuation_absent == right.normal_continuation_absent
        && left.normal_result_count == right.normal_result_count
        && left.locations == right.locations
        && left.transfers == right.transfers
        && left.effects == right.effects
        && left.concurrency_effects == right.concurrency_effects
        && left.declared_effects == right.declared_effects
        && left.preconditions == right.preconditions
        && left.result_contracts == right.result_contracts
        && left.result_use_obligations == right.result_use_obligations
        && left.conditional_result_refinements == right.conditional_result_refinements
        && left.conditional_indirect_writes == right.conditional_indirect_writes
        && left.normal_return_refinements == right.normal_return_refinements
        && left.normal_return_type_refinements == right.normal_return_type_refinements
        && left.class_decorator_identity == right.class_decorator_identity
        && left.target.formals == right.target.formals
}

#[doc(hidden)]
pub fn fixed_and_variadic_postings<'a>(
    shapes: &'a ProcedureSummaryShapePostings,
    has_receiver: bool,
    parameter_count: u32,
) -> impl Iterator<Item = &'a Vec<RecordAddress>> + 'a {
    shapes
        .fixed
        .get(&(has_receiver, parameter_count))
        .into_iter()
        .chain(
            shapes
                .variadic_by_minimum_arity
                .range((has_receiver, 0)..=(has_receiver, parameter_count))
                .map(|(_, posting)| posting),
        )
}

#[doc(hidden)]
pub fn procedure_declaration_claims_agree(
    left: &CompiledProcedureSummary,
    right: &CompiledProcedureSummary,
) -> bool {
    left.target.variadic == right.target.variadic
        && left.target.formals == right.target.formals
        && procedure_claims_agree(left, right)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticModelRuntimeLifecycle {
    Cached,
    Built,
    Uncached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum EvidenceRank {
    Language,
    NamedCoordinate,
    VersionedCoordinate,
    ExactArtifact,
}

#[doc(hidden)]
pub fn runtime_request_key(request: &SemanticModelActivationRequest) -> Result<String, String> {
    let CanonicalActivationEvidence {
        evidence,
        approximate_standard_libraries,
    } = validate_and_canonicalize_request(request)?;
    let mut controls = request
        .controls
        .iter()
        .map(|control| {
            let mut hasher = Sha256::new();
            hasher.update([match control.scope {
                SemanticModelControlScope::User => 0,
                SemanticModelControlScope::Workspace => 1,
            }]);
            hasher.update([match control.action {
                SemanticModelControlAction::Enable => 0,
                SemanticModelControlAction::Disable => 1,
            }]);
            hash_key_part(&mut hasher, &control.selector.pack_id);
            hash_optional_key_part(
                &mut hasher,
                control
                    .selector
                    .version
                    .as_ref()
                    .map(ToString::to_string)
                    .as_deref(),
            );
            hash_optional_key_part(&mut hasher, control.selector.manifest_digest.as_deref());
            hasher.finalize().to_vec()
        })
        .collect::<Vec<_>>();
    controls.sort_unstable();
    controls.dedup();
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost.semantic-model.runtime-request.v10\0");
    hasher.update(request.host_activation.identity().as_bytes());
    match &request.release_selection {
        SemanticModelReleaseSelection::Unscoped => {
            hasher.update([0]);
        }
        SemanticModelReleaseSelection::Selected(entries) => {
            hasher.update([1]);
            let mut canonical = entries.clone();
            canonical.sort();
            canonical.dedup();
            hasher.update((canonical.len() as u64).to_be_bytes());
            for entry in &canonical {
                hash_key_part(&mut hasher, &entry.pack_id);
                hash_key_part(&mut hasher, &entry.pack_version);
                hash_key_part(&mut hasher, &entry.manifest_digest);
                hash_key_part(&mut hasher, entry.source_kind.as_str());
                hash_key_part(&mut hasher, &entry.source_id);
                hash_optional_key_part(&mut hasher, entry.generated_production_digest.as_deref());
            }
        }
    }
    hash_key_part(&mut hasher, &request.bifrost_version.to_string());
    hasher.update(
        (crate::analyzer::semantic_model::SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS.len() as u64)
            .to_be_bytes(),
    );
    for schema_version in crate::analyzer::semantic_model::SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS
    {
        hasher.update(schema_version.to_be_bytes());
    }
    for row in &evidence {
        hash_activation_evidence(&mut hasher, row);
    }
    hasher.update((approximate_standard_libraries.len() as u64).to_be_bytes());
    for expectation in &approximate_standard_libraries {
        hash_optional_key_part(&mut hasher, expectation.toolchain.as_deref());
        hash_key_part(&mut hasher, &expectation.language);
        hash_key_part(&mut hasher, &expectation.ecosystem);
        hash_optional_key_part(&mut hasher, expectation.pinned_release.as_deref());
        hasher.update([expectation.reasons.bits()]);
        match &expectation.selection {
            ApproximateStandardLibrarySelection::Pack(pack_id) => {
                hasher.update([0]);
                hash_key_part(&mut hasher, pack_id);
            }
            ApproximateStandardLibrarySelection::ToolchainFloor {
                pack_ecosystem,
                toolchain,
                floor,
                ceiling,
            } => {
                hasher.update([1]);
                hash_key_part(&mut hasher, pack_ecosystem);
                hash_key_part(&mut hasher, toolchain);
                hash_key_part(&mut hasher, &floor.to_string());
                hash_key_part(&mut hasher, &ceiling.to_string());
            }
        }
    }
    for control in controls {
        hasher.update((control.len() as u64).to_be_bytes());
        hasher.update(control);
    }
    for limit in [
        request.limits.max_evidence_rows as u64,
        request.limits.max_controls as u64,
        request.limits.max_catalog_candidates as u64,
        request.limits.max_loaded_shards as u64,
        request.limits.max_records as u64,
        request.limits.max_index_entries as u64,
        request.limits.max_working_bytes,
        request.limits.max_retained_bytes,
        request.limits.max_explanations as u64,
    ] {
        hasher.update(limit.to_be_bytes());
    }
    Ok(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into()))
}

#[doc(hidden)]
pub fn hash_key_part(hasher: &mut Sha256, value: &str) {
    write_length_prefixed(hasher, value.as_bytes());
}

fn hash_optional_key_part(hasher: &mut Sha256, value: Option<&str>) {
    hasher.update([u8::from(value.is_some())]);
    if let Some(value) = value {
        hash_key_part(hasher, value);
    }
}

fn hash_optional_coordinate(hasher: &mut Sha256, coordinate: Option<&CatalogCoordinate>) {
    hasher.update([u8::from(coordinate.is_some())]);
    if let Some(coordinate) = coordinate {
        hash_key_part(hasher, &coordinate.name);
        hash_optional_key_part(
            hasher,
            coordinate
                .version
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
        );
    }
}

#[doc(hidden)]
pub fn hash_activation_evidence(hasher: &mut Sha256, evidence: &SemanticModelActivationEvidence) {
    if let Some(AuthoredActivationBlock::AmbiguousLockedVersions { versions }) =
        &evidence.authored_block
    {
        hasher.update([1]);
        hasher.update([0]);
        hasher.update((versions.len() as u64).to_be_bytes());
        for version in versions {
            hash_key_part(hasher, &version.to_string());
        }
    }
    hash_key_part(hasher, &evidence.language);
    hash_key_part(hasher, &evidence.ecosystem);
    hash_optional_coordinate(hasher, evidence.package.as_ref());
    hash_optional_coordinate(hasher, evidence.module.as_ref());
    hash_optional_coordinate(hasher, evidence.toolchain.as_ref());
    hash_optional_key_part(hasher, evidence.target.as_deref());
    hash_optional_key_part(hasher, evidence.configuration.as_deref());
    hash_optional_key_part(hasher, evidence.production_input_digest.as_deref());
    hasher.update((evidence.verified_raw_artifacts.len() as u64).to_be_bytes());
    for input in &evidence.verified_raw_artifacts {
        hasher.update([input.role as u8]);
        hash_key_part(
            hasher,
            crate::analyzer::semantic_model::dependency::artifact_kind_name(input.kind),
        );
        hash_optional_key_part(hasher, input.module.as_deref());
        hasher.update(input.sha256);
    }
}

#[doc(hidden)]
pub struct CanonicalActivationEvidence {
    pub evidence: Vec<SemanticModelActivationEvidence>,
    pub approximate_standard_libraries: Vec<ApproximateSemanticModelExpectation>,
}

#[doc(hidden)]
pub fn validate_and_canonicalize_request(
    request: &SemanticModelActivationRequest,
) -> Result<CanonicalActivationEvidence, String> {
    if request
        .evidence
        .len()
        .saturating_add(request.approximate_standard_libraries.len())
        > request.limits.max_evidence_rows
    {
        return Err("semantic-model activation evidence budget exceeded".to_owned());
    }
    if request.controls.len() > request.limits.max_controls {
        return Err("semantic-model activation control budget exceeded".to_owned());
    }
    for expectation in &request.approximate_standard_libraries {
        let selection_named = match &expectation.selection {
            ApproximateStandardLibrarySelection::Pack(pack_id) => !pack_id.is_empty(),
            ApproximateStandardLibrarySelection::ToolchainFloor {
                pack_ecosystem,
                toolchain,
                floor,
                ceiling,
            } => !pack_ecosystem.is_empty() && !toolchain.is_empty() && floor < ceiling,
        };
        if expectation.language.is_empty() || expectation.ecosystem.is_empty() || !selection_named {
            return Err(
                "approximate activation expectation must name its language, ecosystem and a pack or nonempty toolchain interval"
                    .to_owned(),
            );
        }
    }
    let mut evidence = request.evidence.clone();
    for row in &evidence {
        if let Some(AuthoredActivationBlock::AmbiguousLockedVersions { versions }) =
            &row.authored_block
            && (versions.len() < 2
                || versions.iter().any(|v| v.is_empty())
                || !versions.windows(2).all(|pair| pair[0] < pair[1]))
        {
            return Err("ambiguous locked versions must be sorted, distinct and contain at least two versions".to_owned());
        }
        if row.language.is_empty() || row.ecosystem.is_empty() {
            return Err("activation evidence language and ecosystem must not be empty".to_owned());
        }
        if row
            .production_input_digest
            .as_deref()
            .is_some_and(|digest| !is_lower_sha256(digest))
        {
            return Err(
                "activation evidence production input digest must be lowercase SHA-256".to_owned(),
            );
        }
    }
    for control in &request.controls {
        if control.selector.pack_id.is_empty() {
            return Err("semantic-model control pack ID must not be empty".to_owned());
        }
        if control
            .selector
            .manifest_digest
            .as_deref()
            .is_some_and(|digest| !is_lower_sha256(digest))
        {
            return Err(
                "semantic-model control manifest digest must be lowercase SHA-256".to_owned(),
            );
        }
    }
    let mut control_actions = BTreeMap::new();
    for control in &request.controls {
        let key = (
            control.scope,
            control.selector.pack_id.as_str(),
            control.selector.version.as_ref().map(ToString::to_string),
            control.selector.manifest_digest.as_deref(),
        );
        if control_actions
            .insert(key, control.action)
            .is_some_and(|previous| previous != control.action)
        {
            return Err("equally specific activation controls conflict".to_owned());
        }
    }
    for row in &mut evidence {
        row.verified_raw_artifacts.sort();
        row.verified_raw_artifacts.dedup();
    }
    evidence.sort();
    evidence.dedup();
    let mut approximate_standard_libraries = request.approximate_standard_libraries.clone();
    approximate_standard_libraries.sort();
    approximate_standard_libraries.dedup();
    Ok(CanonicalActivationEvidence {
        evidence,
        approximate_standard_libraries,
    })
}

#[doc(hidden)]
pub fn evidence_query(
    evidence: &SemanticModelActivationEvidence,
    bifrost_version: Version,
) -> SemanticPackSelectorQuery {
    SemanticPackSelectorQuery {
        verified_raw_artifacts: evidence.verified_raw_artifacts.clone(),
        production_input_digest: evidence.production_input_digest.clone(),
        language: semantic_pack_language(&evidence.language).to_owned(),
        ecosystem: evidence.ecosystem.clone(),
        package: evidence.package.clone(),
        module: evidence.module.clone(),
        toolchain: evidence.toolchain.clone(),
        target: evidence.target.clone(),
        configuration: evidence.configuration.clone(),
        artifact_sha256: evidence.single_raw_sha256(),
        bifrost_version,
    }
}

/// Project a source dialect label onto the language identity that owns shared
/// semantic-pack content. The original evidence row remains untouched so
/// activation diagnostics retain the precise source dialect.
#[doc(hidden)]
pub fn semantic_pack_language(label: &str) -> &str {
    if LanguageDialect::from_config_label(label) == Some(LanguageDialect::TypeScriptTsx) {
        LanguageDialect::TypeScriptTsx.semantic_pack_label()
    } else {
        label
    }
}

/// One version requirement a strict activation satisfied, with the workspace
/// version that satisfied it.
///
/// A pack declares the compatible range its extracted API surface serves, so
/// "this pack activated" no longer implies "the workspace runs the exact build
/// the pack was extracted from". The activation decision must therefore name
/// which requirement admitted the workspace (#3465). The matcher is the only
/// place that decides this, so it is the only place that reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct MatchedVersionRequirement {
    axis: &'static str,
    name: String,
    requirement: String,
    version: Version,
}

impl MatchedVersionRequirement {
    #[doc(hidden)]
    pub fn describe(&self) -> String {
        format!(
            "matched {} {} {} against the pack requirement {}",
            self.axis, self.name, self.version, self.requirement
        )
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct StrictActivationMatch {
    #[doc(hidden)]
    pub evidence_rank: EvidenceRank,
    #[doc(hidden)]
    pub matched_evidence: SemanticModelActivationEvidence,
    #[doc(hidden)]
    pub matching_evidence: Vec<SemanticModelActivationEvidence>,
    #[doc(hidden)]
    pub matched_requirements: Vec<MatchedVersionRequirement>,
}

#[doc(hidden)]
pub fn strict_activation_match(
    manifest: &CompiledPackManifest,
    selectors: &[crate::analyzer::semantic_model::ActivationSelector],
    evidence: &[SemanticModelActivationEvidence],
    bifrost_version: &Version,
    origin: crate::analyzer::semantic_model::model::SemanticPackOrigin,
) -> Option<StrictActivationMatch> {
    if origin == crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated
        && !manifest.producer.has_current_dependency_revision()
    {
        return None;
    }
    if crate::analyzer::semantic_model::catalog::check_catalog_selector_origin(
        origin,
        manifest.extraction.as_ref(),
        selectors,
    )
    .is_err()
    {
        return None;
    }
    if !manifest
        .compatibility
        .matches_engine(manifest.schema_version, bifrost_version)
        .ok()?
    {
        return None;
    }
    let toolchains = manifest
        .compatibility
        .toolchains
        .iter()
        .map(|constraint| {
            VersionReq::parse(&constraint.requirement)
                .ok()
                .map(|requirement| (constraint, requirement))
        })
        .collect::<Option<Vec<_>>>()?;
    let blocked_packages = evidence
        .iter()
        .filter_map(|row| {
            let package = row.package.as_ref()?;
            row.authored_block.as_ref()?;
            Some((
                semantic_pack_language(&row.language),
                row.ecosystem.as_str(),
                package.name.as_str(),
            ))
        })
        .collect::<std::collections::HashSet<_>>();
    // Module-only rows (Go) carry no package, so their duplicates are matched
    // by module name instead. Rows that name a package keep the package index.
    let blocked_modules = evidence
        .iter()
        .filter_map(|row| {
            if row.package.is_some() {
                return None;
            }
            let module = row.module.as_ref()?;
            row.authored_block.as_ref()?;
            Some((
                semantic_pack_language(&row.language),
                row.ecosystem.as_str(),
                module.name.as_str(),
            ))
        })
        .collect::<std::collections::HashSet<_>>();
    let blocked = |selector: &ActivationSelector, row: &SemanticModelActivationEvidence| {
        if origin == crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated
            || (selector.package.is_none() && selector.module.is_none())
        {
            return false;
        }
        let language = semantic_pack_language(&row.language);
        let ecosystem = row.ecosystem.as_str();
        row.authored_block.is_some()
            || selector.package.as_ref().is_some_and(|package| {
                blocked_packages.contains(&(language, ecosystem, package.name.as_str()))
            })
            || row.package.as_ref().is_some_and(|package| {
                blocked_packages.contains(&(language, ecosystem, package.name.as_str()))
            })
            || (row.package.is_none()
                && row.module.as_ref().is_some_and(|module| {
                    blocked_modules.contains(&(language, ecosystem, module.name.as_str()))
                }))
    };
    let scoped = |row: &&SemanticModelActivationEvidence| {
        strict_manifest_language_matches(manifest, row)
            && strict_manifest_ecosystem_matches(manifest, row)
            && strict_manifest_origin_matches(manifest, row, origin)
            && strict_manifest_provenance_matches(manifest, row)
            && toolchains.iter().all(|(constraint, requirement)| {
                strict_toolchain_matches(&constraint.name, requirement, row.toolchain.as_ref())
            })
    };
    let mut matched_requirements = Vec::new();
    let (evidence_rank, matched_evidence, selector) = selectors
        .iter()
        .flat_map(|selector| {
            evidence
                .iter()
                .filter(move |row| {
                    strict_selector_matches(selector, row) && scoped(row) && !blocked(selector, row)
                })
                .map(move |row| (selector_rank(selector), row.clone(), selector))
        })
        .max_by(|left, right| (left.0, &left.1).cmp(&(right.0, &right.1)))?;
    let mut matching_evidence = selectors
        .iter()
        .filter(|selector| selector_rank(selector) == evidence_rank)
        .flat_map(|selector| {
            evidence
                .iter()
                .filter(move |row| {
                    strict_selector_matches(selector, row) && scoped(row) && !blocked(selector, row)
                })
                .cloned()
        })
        .collect::<Vec<_>>();
    matching_evidence.sort();
    matching_evidence.dedup();
    debug_assert!(matching_evidence.contains(&matched_evidence));
    for (constraint, _) in &toolchains {
        let version = matched_evidence
            .toolchain
            .as_ref()
            .and_then(|toolchain| toolchain.version.as_ref())
            .expect("a matched toolchain requirement has a version");
        push_matched_requirement(
            &mut matched_requirements,
            "toolchain",
            &constraint.name,
            &constraint.requirement,
            version,
        );
    }
    for (axis, coordinate_selector, coordinate_evidence) in [
        (
            "package",
            selector.package.as_ref(),
            matched_evidence.package.as_ref(),
        ),
        (
            "module",
            selector.module.as_ref(),
            matched_evidence.module.as_ref(),
        ),
        (
            "toolchain",
            selector.toolchain.as_ref(),
            matched_evidence.toolchain.as_ref(),
        ),
    ] {
        let (Some(coordinate_selector), Some(coordinate_evidence)) =
            (coordinate_selector, coordinate_evidence)
        else {
            continue;
        };
        let (Some(requirement), Some(version)) =
            (&coordinate_selector.version, &coordinate_evidence.version)
        else {
            continue;
        };
        push_matched_requirement(
            &mut matched_requirements,
            axis,
            &coordinate_selector.name,
            requirement,
            version,
        );
    }
    Some(StrictActivationMatch {
        evidence_rank,
        matched_evidence,
        matching_evidence,
        matched_requirements,
    })
}

/// Match a pack against a declared toolchain floor instead of an observed
/// toolchain. The pack activates only when each of its toolchain requirements
/// admits every release in `[floor, ceiling)`, so whichever release builds
/// the workspace, an exact match would also have selected it. A selector that
/// names any other coordinate, target, configuration or artifact needs
/// evidence a floor does not supply, and does not match.
#[doc(hidden)]
pub fn toolchain_floor_activation_match(
    manifest: &CompiledPackManifest,
    selectors: &[ActivationSelector],
    toolchain: &str,
    floor: &Version,
    ceiling: &Version,
    bifrost_version: &Version,
) -> Option<StrictActivationMatch> {
    if !manifest
        .compatibility
        .matches_engine(manifest.schema_version, bifrost_version)
        .ok()?
    {
        return None;
    }
    let admits = |name: &str, requirement: Option<&str>| {
        name == toolchain
            && requirement
                .is_none_or(|requirement| requirement_admits_releases(requirement, floor, ceiling))
    };
    if !manifest
        .compatibility
        .toolchains
        .iter()
        .all(|constraint| admits(&constraint.name, Some(&constraint.requirement)))
    {
        return None;
    }
    let evidence_rank = selectors
        .iter()
        .filter(|selector| {
            selector.package.is_none()
                && selector.module.is_none()
                && selector.targets.is_empty()
                && selector.configurations.is_empty()
                && selector.artifact_sha256.is_none()
                && selector.production_input_digest.is_none()
                && selector.toolchain.as_ref().is_none_or(|coordinate| {
                    admits(&coordinate.name, coordinate.version.as_deref())
                })
        })
        .map(selector_rank)
        .max()?;
    Some(StrictActivationMatch {
        evidence_rank,
        matched_evidence: SemanticModelActivationEvidence {
            authored_block: None,
            language: manifest.language.clone(),
            ecosystem: manifest.ecosystem.clone(),
            package: None,
            module: None,
            toolchain: Some(CatalogCoordinate {
                name: toolchain.to_owned(),
                version: Some(floor.clone()),
            }),
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        },
        matching_evidence: Vec::new(),
        matched_requirements: Vec::new(),
    })
}

/// Whether every release version in `[floor, ceiling)` satisfies
/// `requirement`. Only lower and upper bound comparators are decided; any
/// other operator, and any bound the interval can cross, refuses.
fn requirement_admits_releases(requirement: &str, floor: &Version, ceiling: &Version) -> bool {
    let Ok(requirement) = VersionReq::parse(requirement) else {
        return false;
    };
    requirement
        .comparators
        .iter()
        .all(|comparator| match comparator.op {
            // A lower bound that the floor meets holds for every later release.
            semver::Op::Greater | semver::Op::GreaterEq => VersionReq {
                comparators: vec![comparator.clone()],
            }
            .matches(floor),
            // An upper bound at or above the ceiling holds below the ceiling.
            semver::Op::Less | semver::Op::LessEq => {
                comparator.pre.is_empty()
                    && Version::new(
                        comparator.major,
                        comparator.minor.unwrap_or(0),
                        comparator.patch.unwrap_or(0),
                    ) >= *ceiling
            }
            _ => false,
        })
}

/// Record one satisfied requirement, keeping the first statement of a
/// requirement that a manifest constraint and a shard selector both carry.
fn push_matched_requirement(
    matched: &mut Vec<MatchedVersionRequirement>,
    axis: &'static str,
    name: &str,
    requirement: &str,
    version: &Version,
) {
    if matched.iter().any(|existing| {
        existing.axis == axis && existing.name == name && existing.requirement == requirement
    }) {
        return;
    }
    matched.push(MatchedVersionRequirement {
        axis,
        name: name.to_owned(),
        requirement: requirement.to_owned(),
        version: version.clone(),
    });
}

fn strict_selector_matches(
    selector: &ActivationSelector,
    evidence: &SemanticModelActivationEvidence,
) -> bool {
    strict_coordinate_matches(selector.package.as_ref(), evidence.package.as_ref())
        && strict_coordinate_matches(selector.module.as_ref(), evidence.module.as_ref())
        && strict_coordinate_matches(selector.toolchain.as_ref(), evidence.toolchain.as_ref())
        && strict_value_matches(&selector.targets, evidence.target.as_ref())
        && strict_value_matches(&selector.configurations, evidence.configuration.as_ref())
        && selector_digests_match(selector, evidence)
}

/// Shared by strict activation and the diagnostic requirements path.
pub fn selector_digests_match(
    selector: &ActivationSelector,
    evidence: &SemanticModelActivationEvidence,
) -> bool {
    selector_digest_constraints_match(
        selector,
        &evidence.verified_raw_artifacts,
        evidence.production_input_digest.as_deref(),
    )
}

pub fn selector_digest_constraints_match(
    selector: &ActivationSelector,
    slots: &[VerifiedRawArtifact],
    production: Option<&str>,
) -> bool {
    selector
        .artifact_sha256
        .as_deref()
        .is_none_or(|expected| selector_artifact_sha256_matches(expected, slots))
        && selector
            .production_input_digest
            .as_deref()
            .is_none_or(|expected| selector_production_input_digest_matches(expected, production))
}

fn selector_artifact_sha256_matches(expected: &str, slots: &[VerifiedRawArtifact]) -> bool {
    slots.iter().any(|slot| {
        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&slot.sha256) == expected
    })
}

fn selector_production_input_digest_matches(expected: &str, production: Option<&str>) -> bool {
    production == Some(expected)
}

fn strict_manifest_language_matches(
    manifest: &CompiledPackManifest,
    row: &SemanticModelActivationEvidence,
) -> bool {
    semantic_pack_language(&row.language) == manifest.language
}

fn strict_manifest_ecosystem_matches(
    manifest: &CompiledPackManifest,
    row: &SemanticModelActivationEvidence,
) -> bool {
    row.ecosystem == manifest.ecosystem
}

fn strict_manifest_origin_matches(
    manifest: &CompiledPackManifest,
    row: &SemanticModelActivationEvidence,
    origin: crate::analyzer::semantic_model::model::SemanticPackOrigin,
) -> bool {
    match origin {
        crate::analyzer::semantic_model::model::SemanticPackOrigin::Authored => true,
        crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated => {
            generated_extraction_matches(manifest, row)
        }
    }
}

fn strict_manifest_provenance_matches(
    manifest: &CompiledPackManifest,
    row: &SemanticModelActivationEvidence,
) -> bool {
    manifest
        .provenance
        .rust_artifact_approximation
        .as_ref()
        .is_none_or(|claim| {
            row.package
                .as_ref()
                .and_then(|package| package.version.as_ref())
                .is_some_and(|version| claim.activation_reason(version).is_ok())
        })
}

fn strict_toolchain_matches(
    name: &str,
    requirement: &VersionReq,
    evidence: Option<&CatalogCoordinate>,
) -> bool {
    evidence.is_some_and(|toolchain| {
        toolchain.name == name
            && toolchain
                .version
                .as_ref()
                .is_some_and(|version| requirement.matches(version))
    })
}

fn strict_value_matches(expected: &[String], evidence: Option<&String>) -> bool {
    expected.is_empty() || evidence.is_some_and(|value| expected.contains(value))
}

fn strict_coordinate_matches(
    selector: Option<&crate::analyzer::semantic_model::NameSelector>,
    evidence: Option<&CatalogCoordinate>,
) -> bool {
    match (selector, evidence) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(selector), Some(evidence))
            if !strict_coordinate_names_match(Some(selector), Some(evidence)) =>
        {
            false
        }
        (Some(selector), Some(evidence)) => match (&selector.version, &evidence.version) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(requirement), Some(version)) => {
                coordinate_version_matches(requirement, version).is_ok_and(std::convert::identity)
            }
        },
    }
}

fn generated_extraction_matches(
    manifest: &CompiledPackManifest,
    evidence: &SemanticModelActivationEvidence,
) -> bool {
    let Some(extraction) = &manifest.extraction else {
        return false;
    };
    if evidence.verified_raw_artifacts.is_empty() {
        return false;
    }
    let recomputed = <crate::analyzer::semantic_model::ArtifactExtraction as crate::analyzer::semantic_model::ArtifactExtractionExt>::from_verified_slots(
        extraction.kind,
        &evidence.verified_raw_artifacts,
    );
    // Sysroot authorization receipts are checked independently; recompute the input claim.
    extraction.kind == recomputed.kind && extraction.inputs == recomputed.inputs
}

/// Typed failure retained until the activation diagnostic is rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictActivationMismatchReason {
    StaleGeneratedSelector {
        producer: crate::analyzer::semantic_model::Producer,
    },
    GeneratedExtractionInputNotVerified {
        digest: String,
    },
    SelectorOriginMismatch {
        origin: crate::analyzer::semantic_model::model::SemanticPackOrigin,
    },
    AmbiguousLockedVersions {
        package: String,
        versions: Vec<String>,
        diagnostic: String,
    },
    Other {
        reason: String,
    },
}

impl std::fmt::Display for StrictActivationMismatchReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaleGeneratedSelector { producer } => write!(
                f,
                "StaleGeneratedSelector: obsolete dependency producer {producer:?}"
            ),
            Self::GeneratedExtractionInputNotVerified { digest } => write!(
                f,
                "GeneratedExtractionInputNotVerified: generated extraction input {digest} does not match the matching production's verified raw slots"
            ),
            Self::SelectorOriginMismatch { origin } => write!(
                f,
                "SelectorOriginMismatch: selectors violate recorded {origin:?} provenance"
            ),
            Self::AmbiguousLockedVersions {
                package,
                versions,
                diagnostic,
            } => write!(
                f,
                "package {package} is locked at versions {:?} ({diagnostic}); authored package models do not activate",
                versions.iter().map(ToString::to_string).collect::<Vec<_>>()
            ),
            Self::Other { reason } => f.write_str(reason),
        }
    }
}

pub fn strict_activation_mismatch(
    manifest: &CompiledPackManifest,
    selectors: &[ActivationSelector],
    evidence: &[SemanticModelActivationEvidence],
    origin: crate::analyzer::semantic_model::model::SemanticPackOrigin,
) -> StrictActivationMismatchReason {
    if origin != crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated {
        for row in evidence {
            if semantic_pack_language(&row.language) != manifest.language
                || row.ecosystem != manifest.ecosystem
            {
                continue;
            }
            let Some(AuthoredActivationBlock::AmbiguousLockedVersions { versions }) =
                &row.authored_block
            else {
                continue;
            };
            let blocked = match (&row.package, &row.module) {
                (Some(package), _) => selectors
                    .iter()
                    .any(|selector| {
                        selector
                            .package
                            .as_ref()
                            .is_some_and(|selected| selected.name == package.name)
                            || (selector.module.is_some()
                                && evidence.iter().any(|candidate| {
                                    semantic_pack_language(&candidate.language)
                                        == semantic_pack_language(&row.language)
                                        && candidate.ecosystem == row.ecosystem
                                        && candidate
                                            .package
                                            .as_ref()
                                            .is_some_and(|observed| observed.name == package.name)
                                        && strict_selector_matches(selector, candidate)
                                }))
                    })
                    .then_some(package),
                // Module-only rows (Go) are selected by module name.
                (None, Some(module)) => selectors
                    .iter()
                    .any(|selector| {
                        selector
                            .module
                            .as_ref()
                            .is_some_and(|selected| selected.name == module.name)
                    })
                    .then_some(module),
                (None, None) => None,
            };
            if let Some(blocked) = blocked {
                let prefix = brokk_bifrost_semantic_api::analyzer::semantic_model::runtime::lockfile_diagnostic_prefix(semantic_pack_language(&row.language), &row.ecosystem);
                return StrictActivationMismatchReason::AmbiguousLockedVersions {
                    package: blocked.name.clone(),
                    versions: versions.clone(),
                    diagnostic: format!("{prefix}.lockfile.ambiguous_activation"),
                };
            }
        }
    }
    if origin == crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated
        && !manifest.producer.has_current_dependency_revision()
    {
        return StrictActivationMismatchReason::StaleGeneratedSelector {
            producer: manifest.producer.clone(),
        };
    }
    if crate::analyzer::semantic_model::catalog::check_catalog_selector_origin(
        origin,
        manifest.extraction.as_ref(),
        selectors,
    )
    .is_err()
    {
        return StrictActivationMismatchReason::SelectorOriginMismatch { origin };
    }
    if origin == crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated
        && let Some(extraction) = &manifest.extraction
    {
        let mut matching_rows = evidence
            .iter()
            .filter(|row| {
                semantic_pack_language(&row.language) == manifest.language
                    && row.ecosystem == manifest.ecosystem
                    && selectors
                        .iter()
                        .any(|selector| strict_selector_matches(selector, row))
            })
            .peekable();
        if matching_rows.peek().is_some()
            && matching_rows.all(|row| !generated_extraction_matches(manifest, row))
        {
            return StrictActivationMismatchReason::GeneratedExtractionInputNotVerified {
                digest: extraction.digest().to_owned(),
            };
        }
    }
    StrictActivationMismatchReason::Other {
        reason: strict_activation_mismatch_text(manifest, selectors, evidence),
    }
}

pub fn strict_activation_mismatch_reason(
    manifest: &CompiledPackManifest,
    selectors: &[ActivationSelector],
    evidence: &[SemanticModelActivationEvidence],
    origin: crate::analyzer::semantic_model::model::SemanticPackOrigin,
) -> String {
    strict_activation_mismatch(manifest, selectors, evidence, origin).to_string()
}

/// Explain a failed strict activation match. When the evidence names a
/// required coordinate but an exact version requirement rejects it, the
/// explanation names the workspace version and the pack requirement (#1884).
/// When no evidence row names a coordinate the selector requires at all, the
/// explanation names the missing coordinate and the selector's remaining
/// predicates, so a caller can act on it (#3462). When a row names the
/// coordinate but misses the selector's target, configuration, or artifact
/// digest, the explanation names those predicates (#3464). Otherwise compare
/// each constraint independently on same-language rows, including rows from
/// other ecosystems, to explain why evidence cannot be joined (#9998).
#[doc(hidden)]
fn strict_activation_mismatch_text(
    manifest: &CompiledPackManifest,
    selectors: &[crate::analyzer::semantic_model::ActivationSelector],
    evidence: &[SemanticModelActivationEvidence],
) -> String {
    let scoped = || {
        evidence.iter().filter(|row| {
            strict_manifest_language_matches(manifest, row)
                && strict_manifest_ecosystem_matches(manifest, row)
        })
    };
    for constraint in &manifest.compatibility.toolchains {
        let Ok(requirement) = VersionReq::parse(&constraint.requirement) else {
            continue;
        };
        let satisfied = scoped().any(|row| {
            strict_toolchain_matches(&constraint.name, &requirement, row.toolchain.as_ref())
        });
        if satisfied {
            continue;
        }
        if let Some(toolchain) = scoped()
            .filter_map(|row| row.toolchain.as_ref())
            .find(|toolchain| toolchain.name == constraint.name)
        {
            return match &toolchain.version {
                Some(version) => format!(
                    "workspace toolchain {} {version} does not satisfy the pack requirement {}",
                    constraint.name, constraint.requirement
                ),
                None => format!(
                    "workspace toolchain {} has no exact version and does not satisfy the pack requirement {}",
                    constraint.name, constraint.requirement
                ),
            };
        }
    }
    let mut unmet_predicates = None;
    for selector in selectors {
        for row in scoped() {
            if !strict_coordinate_names_match(selector.package.as_ref(), row.package.as_ref())
                || !strict_coordinate_names_match(selector.module.as_ref(), row.module.as_ref())
                || !strict_coordinate_names_match(
                    selector.toolchain.as_ref(),
                    row.toolchain.as_ref(),
                )
            {
                continue;
            }
            let mut unmet = Vec::new();
            if !strict_value_matches(&selector.targets, row.target.as_ref()) {
                unmet.push(format!("target {}", selector.targets.join(", ")));
            }
            if !strict_value_matches(&selector.configurations, row.configuration.as_ref()) {
                unmet.push(format!(
                    "profile configuration {}",
                    selector.configurations.join(", ")
                ));
            }
            if let Some(expected) = selector.artifact_sha256.as_deref()
                && !selector_artifact_sha256_matches(expected, &row.verified_raw_artifacts)
            {
                unmet.push(format!("artifact sha256 {expected}"));
            }
            if let Some(expected) = selector.production_input_digest.as_deref()
                && !selector_production_input_digest_matches(
                    expected,
                    row.production_input_digest.as_deref(),
                )
            {
                unmet.push(format!("production input digest {expected}"));
            }
            if !unmet.is_empty() {
                unmet_predicates.get_or_insert_with(|| {
                    named_coordinate_unmet_predicates_reason(selector, &unmet)
                });
                continue;
            }
            for (axis, coordinate_selector, coordinate_evidence) in [
                ("package", selector.package.as_ref(), row.package.as_ref()),
                ("module", selector.module.as_ref(), row.module.as_ref()),
                (
                    "toolchain",
                    selector.toolchain.as_ref(),
                    row.toolchain.as_ref(),
                ),
            ] {
                let (Some(coordinate_selector), Some(coordinate_evidence)) =
                    (coordinate_selector, coordinate_evidence)
                else {
                    continue;
                };
                let Some(requirement_source) = &coordinate_selector.version else {
                    continue;
                };
                let Ok(requirement) = VersionReq::parse(requirement_source) else {
                    continue;
                };
                let satisfied = coordinate_evidence
                    .version
                    .as_ref()
                    .is_some_and(|version| requirement.matches(version));
                if !satisfied {
                    return match &coordinate_evidence.version {
                        Some(version) => format!(
                            "workspace {axis} {} {version} does not satisfy the pack requirement {requirement_source}",
                            coordinate_selector.name
                        ),
                        None => format!(
                            "workspace {axis} {} has no exact version and does not satisfy the pack requirement {requirement_source}",
                            coordinate_selector.name
                        ),
                    };
                }
            }
        }
    }
    for selector in selectors {
        let named = scoped().any(|row| {
            strict_coordinate_names_match(selector.package.as_ref(), row.package.as_ref())
                && strict_coordinate_names_match(selector.module.as_ref(), row.module.as_ref())
                && strict_coordinate_names_match(
                    selector.toolchain.as_ref(),
                    row.toolchain.as_ref(),
                )
        });
        if !named && let Some(reason) = missing_activation_evidence_reason(selector) {
            return reason;
        }
    }
    unmet_predicates
        .unwrap_or_else(|| activation_constraint_rows_reason(manifest, selectors, evidence))
}

/// Compare constraints independently: a toolchain row from another ecosystem
/// can explain a rejection, but cannot supply evidence to the package row.
fn activation_constraint_rows_reason(
    manifest: &CompiledPackManifest,
    selectors: &[ActivationSelector],
    evidence: &[SemanticModelActivationEvidence],
) -> String {
    const MAX_ROWS: usize = 4;
    let mut closest = Vec::with_capacity(MAX_ROWS + 1);
    let mut relevant_rows = 0usize;
    for row in evidence.iter().filter(|row| {
        strict_manifest_language_matches(manifest, row)
            && (selectors.iter().any(|selector| {
                [
                    (selector.package.as_ref(), row.package.as_ref()),
                    (selector.module.as_ref(), row.module.as_ref()),
                ]
                .into_iter()
                .any(|(expected, observed)| {
                    expected
                        .zip(observed)
                        .is_some_and(|(expected, observed)| expected.name == observed.name)
                })
            }) || row.toolchain.as_ref().is_some_and(|toolchain| {
                manifest
                    .compatibility
                    .toolchains
                    .iter()
                    .any(|constraint| constraint.name == toolchain.name)
                    || selectors.iter().any(|selector| {
                        selector
                            .toolchain
                            .as_ref()
                            .is_some_and(|expected| expected.name == toolchain.name)
                    })
            }))
    }) {
        // One comparison per relevant row: choose its closest alternative
        // selector without allocating diagnostic strings for rejected rows.
        let best = selectors
            .iter()
            .enumerate()
            .map(|(index, selector)| {
                let mut count = 0;
                visit_unmet_activation_constraints(manifest, selector, row, |_| count += 1);
                (count, index)
            })
            .min();
        let Some((count, selector_index)) = best else {
            continue;
        };
        if count == 0 {
            return "complete activation evidence does not satisfy the manifest and shard selector"
                .to_owned();
        }
        relevant_rows += 1;
        closest.push((count, row, selector_index));
        closest.sort_unstable();
        closest.truncate(MAX_ROWS);
    }
    if closest.is_empty() {
        return "complete activation evidence does not satisfy the manifest and shard selector"
            .to_owned();
    }
    let equally_close = closest.windows(2).any(|pair| pair[0].0 == pair[1].0);
    let rows = closest
        .iter()
        .map(|(count, row, selector_index)| {
            let mut unmet = Vec::new();
            visit_unmet_activation_constraints(
                manifest,
                &selectors[*selector_index],
                row,
                |constraint| unmet.push(constraint.to_string()),
            );
            format!("{row:?} ({count} unmet constraints): {unmet:?}")
        })
        .collect::<Vec<_>>();
    let mut reason = format!(
        "activation constraints must all match one evidence row; evidence rows (closest first{}): {}",
        if equally_close {
            "; rows with equal unmet constraint counts are equally close"
        } else {
            ""
        },
        rows.join("; ")
    );
    let omitted = relevant_rows - closest.len();
    if omitted > 0 {
        use std::fmt::Write;
        write!(reason, "; {omitted} more relevant evidence rows omitted").expect("write to String");
    }
    reason
}

/// Formatting arguments defer string construction until the caller retains a
/// row. Counting and rendering therefore use exactly the same predicates.
fn visit_unmet_activation_constraints(
    manifest: &CompiledPackManifest,
    selector: &ActivationSelector,
    row: &SemanticModelActivationEvidence,
    mut unmet: impl FnMut(std::fmt::Arguments<'_>),
) {
    if !strict_manifest_ecosystem_matches(manifest, row) {
        unmet(format_args!("manifest ecosystem {:?}", manifest.ecosystem));
    }
    if !strict_manifest_provenance_matches(manifest, row) {
        unmet(format_args!(
            "manifest Rust artifact approximation {:?}",
            manifest.provenance.rust_artifact_approximation
        ));
    }
    for constraint in &manifest.compatibility.toolchains {
        if !VersionReq::parse(&constraint.requirement).is_ok_and(|requirement| {
            strict_toolchain_matches(&constraint.name, &requirement, row.toolchain.as_ref())
        }) {
            unmet(format_args!(
                "manifest toolchain {} {} (observed {:?})",
                constraint.name, constraint.requirement, row.toolchain
            ));
        }
    }
    for (axis, expected, observed) in [
        ("package", selector.package.as_ref(), row.package.as_ref()),
        ("module", selector.module.as_ref(), row.module.as_ref()),
        (
            "selector toolchain",
            selector.toolchain.as_ref(),
            row.toolchain.as_ref(),
        ),
    ] {
        if !strict_coordinate_matches(expected, observed) {
            unmet(format_args!("{axis} {expected:?} (observed {observed:?})"));
        }
    }
    for (axis, expected, observed) in [
        ("target", &selector.targets, row.target.as_ref()),
        (
            "configuration",
            &selector.configurations,
            row.configuration.as_ref(),
        ),
    ] {
        if !strict_value_matches(expected, observed) {
            unmet(format_args!("{axis} {expected:?} (observed {observed:?})"));
        }
    }
    if let Some(expected) = selector.artifact_sha256.as_deref()
        && !selector_artifact_sha256_matches(expected, &row.verified_raw_artifacts)
    {
        unmet(format_args!(
            "artifact sha256 {:?} (observed {:?})",
            selector.artifact_sha256, row.verified_raw_artifacts
        ));
    }
    if let Some(expected) = selector.production_input_digest.as_deref()
        && !selector_production_input_digest_matches(
            expected,
            row.production_input_digest.as_deref(),
        )
    {
        unmet(format_args!(
            "production input digest {:?} (observed {:?})",
            selector.production_input_digest, row.production_input_digest
        ));
    }
}

/// Name the selector predicates an evidence row that names the selector's
/// coordinate does not satisfy. A declared toolchain names the coordinate of a
/// pack whose selector also binds the exact artifact it was produced from, and
/// without this the rejection read as the generic statement.
fn named_coordinate_unmet_predicates_reason(
    selector: &ActivationSelector,
    unmet: &[String],
) -> String {
    let named = [
        ("package", &selector.package),
        ("module", &selector.module),
        ("toolchain", &selector.toolchain),
    ]
    .into_iter()
    .filter_map(|(axis, coordinate)| {
        coordinate
            .as_ref()
            .map(|coordinate| format!("{axis} {}", coordinate.name))
    })
    .collect::<Vec<_>>();
    let evidence = if named.is_empty() {
        "the language and ecosystem".to_owned()
    } else {
        named.join(" and ")
    };
    format!(
        "activation evidence names {evidence}, but the shard selector also requires {}",
        unmet.join(", ")
    )
}

/// Name the activation evidence a selector requires when no evidence row names
/// its coordinate, or `None` for a selector that names none.
///
/// A selector may additionally require exact profile configurations, artifact
/// digests, or targets; an evidence row alone does not satisfy those, so the
/// reason lists them beside the missing coordinate.
fn missing_activation_evidence_reason(selector: &ActivationSelector) -> Option<String> {
    let (axis, coordinate) = match (&selector.package, &selector.module, &selector.toolchain) {
        (Some(package), _, _) => ("package", package),
        (_, Some(module), _) => ("module", module),
        (_, _, Some(toolchain)) => ("toolchain", toolchain),
        _ => return None,
    };
    let mut requirements = Vec::new();
    if !selector.targets.is_empty() {
        requirements.push(format!("target {}", selector.targets.join(", ")));
    }
    if !selector.configurations.is_empty() {
        requirements.push(format!(
            "profile configuration {}",
            selector.configurations.join(", ")
        ));
    }
    if let Some(digest) = &selector.production_input_digest {
        requirements.push(format!("production input digest {digest}"));
    }
    if let Some(artifact_sha256) = &selector.artifact_sha256 {
        requirements.push(format!("artifact sha256 {artifact_sha256}"));
    }
    let requirements = if requirements.is_empty() {
        String::new()
    } else {
        format!("; the shard selector requires {}", requirements.join(", "))
    };
    Some(format!(
        "no activation evidence names {axis} {}{requirements}",
        coordinate.name
    ))
}

/// The name half of `strict_coordinate_matches`: whether the evidence names
/// the selector's coordinate at all.
pub(crate) fn strict_coordinate_names_match(
    selector: Option<&crate::analyzer::semantic_model::NameSelector>,
    evidence: Option<&CatalogCoordinate>,
) -> bool {
    match (selector, evidence) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(selector), Some(evidence)) => selector.name == evidence.name,
    }
}

pub(crate) fn coordinate_version_matches(
    requirement: &str,
    version: &Version,
) -> Result<bool, semver::Error> {
    Ok(VersionReq::parse(requirement)?.matches(version))
}

fn selector_rank(selector: &ActivationSelector) -> EvidenceRank {
    if selector.artifact_sha256.is_some() || selector.production_input_digest.is_some() {
        EvidenceRank::ExactArtifact
    } else if [&selector.package, &selector.module, &selector.toolchain]
        .into_iter()
        .flatten()
        .any(|coordinate| coordinate.version.is_some())
    {
        EvidenceRank::VersionedCoordinate
    } else if selector.package.is_some()
        || selector.module.is_some()
        || selector.toolchain.is_some()
    {
        EvidenceRank::NamedCoordinate
    } else {
        EvidenceRank::Language
    }
}

#[doc(hidden)]
pub fn effective_control(
    manifest: &CompiledPackManifest,
    controls: &[SemanticModelActivationControl],
) -> Result<Option<SemanticModelControlAction>, String> {
    let pack_version = Version::parse(&manifest.version)
        .map_err(|error| format!("compiled pack version is invalid: {error}"))?;
    let mut matched = controls
        .iter()
        .filter(|control| {
            control.selector.pack_id == manifest.pack_id
                && control
                    .selector
                    .version
                    .as_ref()
                    .is_none_or(|requirement| requirement.matches(&pack_version))
                && control
                    .selector
                    .manifest_digest
                    .as_ref()
                    .is_none_or(|digest| digest == &manifest.content_sha256)
        })
        .map(|control| {
            let scope = match control.scope {
                SemanticModelControlScope::User => 0,
                SemanticModelControlScope::Workspace => 1,
            };
            let specificity = u8::from(control.selector.version.is_some())
                + 2 * u8::from(control.selector.manifest_digest.is_some());
            (scope, specificity, control.action)
        })
        .collect::<Vec<_>>();
    matched.sort();
    let Some(&(scope, specificity, action)) = matched.last() else {
        return Ok(None);
    };
    if matched
        .iter()
        .rev()
        .take_while(|(other_scope, other_specificity, _)| {
            *other_scope == scope && *other_specificity == specificity
        })
        .any(|(_, _, other_action)| *other_action != action)
    {
        return Err("equally specific activation controls conflict".to_owned());
    }
    Ok(Some(action))
}

#[doc(hidden)]
pub fn catalog_miss_reason(miss: &CatalogMiss) -> String {
    match miss {
        CatalogMiss::IndexReconciliationRequired {
            manifest_digest,
            shard_id,
        } => crate::analyzer::semantic_model::catalog::CatalogError::IndexReconciliationRequired {
            manifest_digest: manifest_digest.clone(),
            shard_id: shard_id.clone(),
        }
        .to_string(),
        CatalogMiss::RetryableLoad { source } => {
            format!("catalog load unavailable; retry: {source}")
        }
        CatalogMiss::NotFound => "catalog candidate disappeared before verified load".to_owned(),
        CatalogMiss::StaleGeneratedSelector { reason, .. }
        | CatalogMiss::SelectorOriginMismatch { reason, .. } => reason.clone(),
        CatalogMiss::Quarantined { reason, .. } | CatalogMiss::Incompatible { reason } => {
            reason.clone()
        }
    }
}

#[cfg(test)]
mod semantic_diagnostic_runtime_tests {

    use crate::analyzer::semantic_model::runtime::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn runtime_request_identity_and_validation_bind_ambiguous_versions() {
        let mut request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            bifrost_version: Version::new(1, 0, 0),
            evidence: vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "rust".into(),
                ecosystem: "cargo".into(),
                package: Some(CatalogCoordinate {
                    name: "zip".into(),
                    version: Some(Version::new(1, 0, 0)),
                }),
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                verified_raw_artifacts: Vec::new(),
                production_input_digest: None,
            }],
            controls: Vec::new(),
            approximate_standard_libraries: Vec::new(),
            limits: Default::default(),
        };
        let before = runtime_request_key(&request).unwrap();
        request.evidence[0].authored_block =
            Some(AuthoredActivationBlock::ambiguous_locked_versions(vec![
                "1.0.0".to_owned(),
                "2.0.0".to_owned(),
            ]));
        assert_ne!(before, runtime_request_key(&request).unwrap());
        for versions in [
            vec!["7.0.8", "7.0.8.1"],
            vec!["1.0.0", "1.0.0.rc1"],
            vec!["1.0.0", "non-semver"],
        ] {
            request.evidence[0].authored_block =
                Some(AuthoredActivationBlock::ambiguous_locked_versions(
                    versions.into_iter().map(str::to_owned).collect(),
                ));
            assert_ne!(before, runtime_request_key(&request).unwrap());
        }
        request.evidence[0].authored_block =
            Some(AuthoredActivationBlock::AmbiguousLockedVersions {
                versions: vec!["2.0.0".to_owned(), "1.0.0".to_owned()],
            });
        assert!(runtime_request_key(&request).is_err());
        for versions in [
            vec!["".to_owned(), "1.0.0".to_owned()],
            vec!["1.0.0".to_owned()],
            vec!["1.0.0".to_owned(), "1.0.0".to_owned()],
        ] {
            request.evidence[0].authored_block =
                Some(AuthoredActivationBlock::AmbiguousLockedVersions { versions });
            assert!(runtime_request_key(&request).is_err());
        }
    }

    #[test]
    fn runtime_request_key_binds_host_approval_even_with_no_evidence_or_models() {
        use crate::analyzer::semantic_model::{
            HostActivationContext, VerifiedFirstPartyReleaseInventory,
        };
        let mut request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            bifrost_version: Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: Vec::new(),
            controls: Vec::new(),
            approximate_standard_libraries: Vec::new(),
            limits: Default::default(),
        };
        let before = runtime_request_key(&request).unwrap();
        request.host_activation = HostActivationContext::from_inventory(
            VerifiedFirstPartyReleaseInventory::compiled_default().unwrap(),
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_ne!(before, runtime_request_key(&request).unwrap());
        request.host_activation = HostActivationContext::library_none();
        assert_eq!(before, runtime_request_key(&request).unwrap());
    }

    #[test]
    fn toolchain_floor_admits_only_requirements_every_later_release_meets() {
        let version = |text| Version::parse(text).unwrap();
        let ceiling = version("2.0.0");
        for (requirement, floor, admitted) in [
            (">=1.26.0, <2.0.0", "1.26.0", true),
            (">=1.26.0, <2.0.0", "1.27.3", true),
            (">=1.26.0", "1.26.0", true),
            (">=1.26.0, <2.0.0", "1.25.0", false),
            // A later release may leave a closed range or an exact pin.
            (">=1.26.0, <1.27.0", "1.26.0", false),
            ("<=1.99.0", "1.26.0", false),
            ("=1.26.0", "1.26.0", false),
            ("^1.26", "1.26.0", false),
            // A prerelease floor does not meet a release lower bound.
            (">=1.26.0, <2.0.0", "1.26.0-rc.1", false),
        ] {
            assert_eq!(
                requirement_admits_releases(requirement, &version(floor), &ceiling),
                admitted,
                "{requirement} from {floor}"
            );
        }
    }

    #[test]
    #[hardwon("#6233: the activation request key ignored approximate stdlib expectations")]
    fn runtime_request_key_binds_canonical_approximate_expectations() {
        let mut request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: Version::parse("0.12.0").unwrap(),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let exact_key = runtime_request_key(&request).unwrap();
        let expectation = ApproximateSemanticModelExpectation {
            pinned_release: None,
            reasons: crate::analyzer::semantic_model::ApproximationReasons::only(
                crate::analyzer::semantic_model::ApproximationReason::TargetUnknown,
            ),
            toolchain: Some("rust".into()),
            language: "rust".to_owned(),
            ecosystem: "cargo".to_owned(),
            selection: ApproximateStandardLibrarySelection::Pack("bifrost.rust-stdlib".to_owned()),
        };
        request
            .approximate_standard_libraries
            .push(expectation.clone());
        let approximate_key = runtime_request_key(&request).unwrap();
        // #13869: approximation causes participate in request identity even
        // when the rest of the selected expectation is identical.
        for reason in [
            crate::analyzer::semantic_model::ApproximationReason::StdlibReleaseDiffers,
            crate::analyzer::semantic_model::ApproximationReason::ToolchainVersionUnknown,
        ] {
            request.approximate_standard_libraries[0].reasons =
                crate::analyzer::semantic_model::ApproximationReasons::only(reason);
            let reason_key = runtime_request_key(&request).unwrap();
            assert_ne!(exact_key, reason_key);
            assert_ne!(approximate_key, reason_key);
        }
        request.approximate_standard_libraries[0].reasons = expectation.reasons;
        request.approximate_standard_libraries[0].toolchain = None;
        assert_ne!(approximate_key, runtime_request_key(&request).unwrap());
        request.approximate_standard_libraries[0].toolchain = Some("rust".into());
        let original_reasons = request.approximate_standard_libraries[0].reasons;
        request.approximate_standard_libraries[0].reasons = original_reasons
            .with(crate::analyzer::semantic_model::ApproximationReason::ToolchainVersionUnknown);
        assert_ne!(approximate_key, runtime_request_key(&request).unwrap());
        request.approximate_standard_libraries[0].reasons = original_reasons;
        assert_ne!(exact_key, approximate_key);
        // #13869: the pinned release is part of the request identity.
        let mut pinned_keys = Vec::new();
        for release in ["1.94.1", "1.99.1"] {
            request.approximate_standard_libraries[0].pinned_release = Some(release.to_owned());
            let pinned_key = runtime_request_key(&request).unwrap();
            assert_ne!(approximate_key, pinned_key);
            assert!(!pinned_keys.contains(&pinned_key));
            pinned_keys.push(pinned_key);
        }
        request.approximate_standard_libraries[0].pinned_release = None;
        assert_eq!(approximate_key, runtime_request_key(&request).unwrap());
        request
            .approximate_standard_libraries
            .push(expectation.clone());
        assert_eq!(approximate_key, runtime_request_key(&request).unwrap());
        let other = ApproximateSemanticModelExpectation {
            pinned_release: None,
            selection: ApproximateStandardLibrarySelection::Pack("test.other-stdlib".to_owned()),
            ..expectation.clone()
        };
        request.approximate_standard_libraries = vec![expectation.clone(), other.clone()];
        let multiple_key = runtime_request_key(&request).unwrap();
        assert_ne!(approximate_key, multiple_key);
        request.approximate_standard_libraries =
            vec![other.clone(), expectation.clone(), other, expectation];
        assert_eq!(multiple_key, runtime_request_key(&request).unwrap());
    }

    #[test]
    #[hardwon("#3815: cached pack activation ignored the supported schema and engine contract")]
    fn runtime_request_key_binds_engine_and_supported_schema_contract() {
        let request = |bifrost_version| SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version,
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let version = Version::parse("0.12.0").unwrap();
        let key = runtime_request_key(&request(version.clone())).unwrap();
        assert_ne!(
            key,
            runtime_request_key(&request(Version::parse("0.13.0").unwrap())).unwrap()
        );
        let _supported_schemas_are_bound_by_runtime_request_key =
            crate::analyzer::semantic_model::SEMANTIC_MODEL_SUPPORTED_SCHEMA_VERSIONS;
    }
}

pub use brokk_bifrost_semantic_api::analyzer::semantic_model::runtime::ReceiverAdjustment;

pub trait ReceiverAdjustmentModelExt: Sized {
    fn from_selected(
        member: &crate::analyzer::semantic_model::MemberFact,
        summary: &CompiledProcedureSummary,
    ) -> Option<Self>;
    fn summary_target(&self) -> ProcedureSummaryTargetKey<'_>;
    fn matches_summary(&self, summary: &CompiledProcedureSummary) -> bool;
}

impl ReceiverAdjustmentModelExt for ReceiverAdjustment {
    fn from_selected(
        member: &crate::analyzer::semantic_model::MemberFact,
        summary: &CompiledProcedureSummary,
    ) -> Option<Self> {
        let crate::analyzer::semantic_model::Locator::Artifact { path, symbol } = &member.locator
        else {
            return None;
        };
        Self::from_validated_selection(
            &member.id,
            path,
            symbol,
            member.callable_family_complete,
            summary,
        )
    }
    fn summary_target(&self) -> ProcedureSummaryTargetKey<'_> {
        let (_, path, symbol, _, _, _) = self.parts();
        ProcedureSummaryTargetKey::new("rust", path, symbol, true, 0)
    }
    fn matches_summary(&self, summary: &CompiledProcedureSummary) -> bool {
        let (_, path, symbol, model, content, version) = self.parts();
        is_complete_receiver_identity_summary(summary)
            && summary.target.path == path
            && summary.target.symbol == symbol
            && summary.model_id == model
            && summary.content_sha256 == content
            && summary.contract_version == version
    }
}

pub use brokk_bifrost_semantic_api::analyzer::semantic_model::runtime::is_complete_receiver_identity_summary;

/// The conflict gate for procedure-summary lookup (#1871). The canonical member
/// key cannot tell same-arity overloads apart, so a posting legitimately carries
/// several records. The #2738 regression pins that conflicting override
/// coverage cannot be resolved to whichever model was indexed first.
#[cfg(test)]
mod procedure_claim_agreement_tests {

    use crate::analyzer::semantic_model::runtime::*;

    use crate::analyzer::semantic_model::CompiledPredicateProofEffect;

    use crate::analyzer::semantic_model::CompiledProcedureSummary;

    use crate::analyzer::semantic_model::CompiledProcedureTarget;

    use crate::analyzer::semantic_model::CompiledResultPredicate;

    use crate::analyzer::semantic_model::CompiledSummaryExitKind;

    use crate::analyzer::semantic_model::CompiledSummaryInput;

    use crate::analyzer::semantic_model::CompiledSummaryOutput;

    use crate::analyzer::semantic_model::CompiledSummaryTransfer;

    use crate::analyzer::semantic_model::Completeness;
    use brokk_bifrost_test_macros::hardwon;

    fn transfer(input: CompiledSummaryInput) -> CompiledSummaryTransfer {
        CompiledSummaryTransfer {
            input,
            exit_kind: CompiledSummaryExitKind::Normal,
            output: CompiledSummaryOutput::NormalReturn { path: None },
            value_transfer: None,
        }
    }

    /// Two records that differ in every identity field but make one claim. This
    /// is the real shape: `String.valueOf(int)` and `String.valueOf(Object)`
    /// share the canonical key and both carry parameter 0 to the return.
    fn overload(id: &str, symbol: &str) -> CompiledProcedureSummary {
        CompiledProcedureSummary {
            id: id.to_owned(),
            model_id: format!("model.{id}"),
            contract_version: 1,
            content_sha256: format!("{id:0>64}"),
            target: CompiledProcedureTarget {
                path: "java.base/java/lang/String.java".to_owned(),
                symbol: symbol.to_owned(),
                has_receiver: true,
                variadic: false,
                parameter_count: 1,
                formals: Vec::new(),
            },
            completeness: Completeness::Complete,
            ordinary_heap_unchanged: false,
            no_concurrency_effects: false,
            covers_overrides: false,
            normal_continuation_absent: false,
            normal_result_count: None,
            locations: Vec::new(),
            transfers: vec![transfer(CompiledSummaryInput::Parameter {
                ordinal: 0,
                path: None,
            })],
            transfer_partitions: Vec::new(),
            effects: Vec::new(),
            concurrency_effects: Vec::new(),
            returned_callables: Vec::new(),
            declared_effects: Vec::new(),
            subject_effects: Vec::new(),
            lifecycle_coverage: Vec::new(),
            preconditions: None,
            result_contracts: Vec::new(),
            result_use_obligations: Vec::new(),
            conditional_result_refinements: Vec::new(),
            conditional_indirect_writes: Vec::new(),
            normal_return_refinements: Vec::new(),
            normal_return_type_refinements: Vec::new(),
            class_decorator_identity: None,
        }
    }

    #[test]
    #[hardwon("#2738: same-key interface contract claims disagreed on override coverage")]
    fn a_different_override_coverage_claim_is_a_disagreement() {
        let left = overload("valueof-int", "java.lang.String.valueOf(int)");
        let mut right = overload(
            "valueof-object",
            "java.lang.String.valueOf(java.lang.Object)",
        );
        right.covers_overrides = true;
        assert!(
            !procedure_claims_agree(&left, &right),
            "override coverage is a trust claim, so conflicting records must refuse"
        );
    }

    #[test]
    fn concurrency_claims_make_same_shape_records_disagree() {
        let left = overload("1", "valueOf(java.lang.Object)");
        let mut right = overload("2", "valueOf(int)");
        right
            .concurrency_effects
            .push(CompiledConcurrencyEffect::TaskSpawn {
                callable: CompiledSummaryInput::Parameter {
                    ordinal: 0,
                    path: None,
                },
                group: None,
                condition: None,
                timer: None,
            });
        assert!(!procedure_claims_agree(&left, &right));
    }

    #[test]
    fn a_different_normal_continuation_claim_is_a_disagreement() {
        let mut left = overload("valueof-int", "java.lang.String.valueOf(int)");
        left.normal_continuation_absent = true;
        let mut right = overload(
            "valueof-object",
            "java.lang.String.valueOf(java.lang.Object)",
        );
        assert!(
            !procedure_claims_agree(&left, &right),
            "an explicit absence claim cannot agree with an omitted claim"
        );

        right.normal_continuation_absent = true;
        assert!(
            procedure_claims_agree(&left, &right),
            "two explicit absence claims make one runtime claim"
        );
    }

    #[test]
    fn receiver_adjustment_authored_fixture_compiles_without_a_new_schema() {
        use crate::analyzer::semantic_model::compiler::{CompilerOptions, compile_source};
        use crate::analyzer::semantic_model::source::SourceFormat;
        let bytes =
            include_bytes!("../../../tests/fixtures/semantic-model-packs/receiver-adjustment.json");
        compile_source(SourceFormat::Json, bytes, &CompilerOptions::default())
            .expect("existing summary schema expresses the reviewed Identity adjustment");
    }

    #[test]
    fn receiver_adjustment_requires_a_complete_same_object_summary() {
        use crate::analyzer::semantic_model::{
            SummaryValuePreservation, SummaryValueTransfer, SummaryValueTransferKind,
            SummaryValueTransferOperation,
        };
        let mut summary = overload("deref", "String.deref");
        summary.target.has_receiver = true;
        summary.target.parameter_count = 0;
        summary.ordinary_heap_unchanged = true;
        summary.no_concurrency_effects = true;
        summary.transfers = vec![transfer(CompiledSummaryInput::Receiver { path: None })];
        summary.transfers[0].value_transfer = Some(SummaryValueTransfer {
            kind: SummaryValueTransferKind::Conversion {
                preservation: SummaryValuePreservation::Identity,
            },
            operation: SummaryValueTransferOperation::None {},
        });
        assert!(is_complete_receiver_identity_summary(&summary));
        let mut member: crate::analyzer::semantic_model::MemberFact =
            serde_json::from_value(serde_json::json!({
                "id": "member.deref", "owner": "type.String", "name": "deref",
                "member_kind": "method", "visibility": "public", "is_static": false,
                "locator": {"kind": "artifact", "path": summary.target.path,
                            "symbol": summary.target.symbol}
            }))
            .expect("test member");
        // A declaration inventory and a complete summary are independent claims.
        for inventory_complete in [false, true] {
            member.callable_family_complete = inventory_complete;
            for summary_complete in [false, true] {
                let mut candidate = summary.clone();
                candidate.completeness = if summary_complete {
                    Completeness::Complete
                } else {
                    Completeness::Partial
                };
                assert_eq!(
                    ReceiverAdjustment::from_selected(&member, &candidate).is_some(),
                    inventory_complete && summary_complete,
                    "inventory={inventory_complete}, summary={summary_complete}"
                );
                assert_eq!(
                    candidate.completeness,
                    if summary_complete {
                        Completeness::Complete
                    } else {
                        Completeness::Partial
                    }
                );
            }
        }
        let mut changed = summary.clone();
        changed.transfers[0].value_transfer.as_mut().unwrap().kind =
            SummaryValueTransferKind::Conversion {
                preservation: SummaryValuePreservation::Preserving,
            };
        assert!(
            !is_complete_receiver_identity_summary(&changed),
            "preserving dependency is not same-object identity"
        );
        let mut changed = summary.clone();
        changed.transfers.push(changed.transfers[0].clone());
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.transfers[0].input = CompiledSummaryInput::Parameter {
            ordinal: 0,
            path: None,
        };
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.transfers[0].exit_kind = CompiledSummaryExitKind::Exceptional;
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.transfers[0].value_transfer = None;
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.effects.push(
            crate::analyzer::semantic_model::CompiledSummaryEffect::UnknownCallBoundary {
                event: "unaccounted-call".into(),
            },
        );
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.normal_result_count = Some(2);
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.ordinary_heap_unchanged = false;
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.no_concurrency_effects = false;
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.completeness = Completeness::Partial;
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.normal_continuation_absent = true;
        assert!(!is_complete_receiver_identity_summary(&changed));
        let mut changed = summary.clone();
        changed.target.variadic = true;
        assert!(!is_complete_receiver_identity_summary(&changed));
    }

    #[test]
    fn a_different_ordinary_heap_unchanged_claim_is_a_disagreement() {
        let left = overload("valueof-int", "java.lang.String.valueOf(int)");
        let mut right = overload(
            "valueof-object",
            "java.lang.String.valueOf(java.lang.Object)",
        );
        right.ordinary_heap_unchanged = true;
        assert!(
            !procedure_claims_agree(&left, &right),
            "heap-preservation certification is a trust claim, so conflicting records must refuse"
        );

        let mut matching = left.clone();
        matching.ordinary_heap_unchanged = true;
        assert!(
            procedure_claims_agree(&matching, &right),
            "identical heap-preservation certifications still make one claim"
        );
    }

    #[test]
    fn a_different_no_concurrency_effects_claim_is_a_disagreement() {
        let left = overload("valueof-int", "java.lang.String.valueOf(int)");
        let mut right = overload(
            "valueof-object",
            "java.lang.String.valueOf(java.lang.Object)",
        );
        right.no_concurrency_effects = true;
        assert!(
            !procedure_claims_agree(&left, &right),
            "the explicit no-concurrency claim changes whether a call boundary is modeled"
        );

        let mut matching = left.clone();
        matching.no_concurrency_effects = true;
        assert!(procedure_claims_agree(&matching, &right));
    }

    #[test]
    fn a_different_conditional_result_refinement_is_a_disagreement() {
        let mut left = overload("valueof-int", "java.lang.String.valueOf(int)");
        left.normal_result_count = Some(1);
        left.conditional_result_refinements = vec![CompiledConditionalResultRefinement {
            result_ordinal: 0,
            outcome: false,
            parameter_ordinal: 0,
            predicate: CompiledResultPredicate::Null,
            proof_effect: CompiledPredicateProofEffect::DoesNotEstablish,
        }];
        let mut right = left.clone();
        right.conditional_result_refinements[0].proof_effect =
            CompiledPredicateProofEffect::Establishes;

        assert!(
            !procedure_claims_agree(&left, &right),
            "opposite conditional proof effects cannot resolve as one modeled answer"
        );

        right = left.clone();
        right.conditional_result_refinements[0].outcome = true;
        assert!(
            !procedure_claims_agree(&left, &right),
            "the boolean result outcome is part of the modeled claim"
        );
    }
}

#[cfg(test)]
mod raw_input_binding_tests {
    use super::*;
    use crate::analyzer::semantic_model::dependency::DependencyArtifactRole;
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18373: configured Cargo row bypassed ambiguous locked versions"
    )]
    fn ambiguous_block_refuses_authored_package_but_preserves_other_selectors() {
        use crate::analyzer::semantic_model::model::SemanticPackOrigin;
        let pack: AuthoredSemanticModelPack = serde_json::from_value(serde_json::json!({
            "schema_version": crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
            "pack_id":"test.ambiguous", "version":"1.0.0", "producer":{"name":"test", "version":"1.0.0"},
            "language":"rust", "ecosystem":"cargo", "compatibility":{}, "provenance":{"source":"test"},
            "license":"MIT", "completeness":"complete", "safety":{"generated_code_only":false,"review_required":false},
            "shards":[{"id":"declarations", "activation":[{"package":{"name":"zip", "version":"=1.0.0"}}],
                "payload":{"kind":"declaration_facts", "types":[{"id":"type.fixture","name":"fixture","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"fixture","symbol":"fixture"}}], "members":[]}}]
        })).unwrap();
        let compiled = crate::analyzer::semantic_model::compiler::compile_pack(
            &pack,
            &CompilerOptions::default(),
        )
        .unwrap();
        let mut row = SemanticModelActivationEvidence {
            authored_block: Some(AuthoredActivationBlock::ambiguous_locked_versions(vec![
                "1.0.0".to_owned(),
                "2.0.0".to_owned(),
            ])),
            language: "rust".into(),
            ecosystem: "cargo".into(),
            package: Some(CatalogCoordinate {
                name: "zip".into(),
                version: Some(Version::new(1, 0, 0)),
            }),
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
        };
        let selectors = &pack.shards[0].activation;
        let version = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        assert!(
            strict_activation_match(
                &compiled.manifest,
                selectors,
                &[row.clone()],
                &version,
                SemanticPackOrigin::Authored
            )
            .is_none()
        );
        assert!(
            strict_activation_mismatch_reason(
                &compiled.manifest,
                selectors,
                &[row.clone()],
                SemanticPackOrigin::Authored
            )
            .contains("rust.lockfile.ambiguous_activation")
        );
        let mut bypass = row.clone();
        bypass.authored_block = None;
        assert!(
            strict_activation_match(
                &compiled.manifest,
                selectors,
                &[bypass, row.clone()],
                &version,
                SemanticPackOrigin::Authored
            )
            .is_none()
        );
        let mut module_selector = selectors.clone();
        let mut module = module_selector[0].package.take().unwrap();
        module.name = "zip_module".into();
        module.version = None;
        module_selector[0].module = Some(module);
        let mut module_row = row.clone();
        module_row.authored_block = None;
        module_row.module = Some(CatalogCoordinate {
            name: "zip_module".into(),
            version: None,
        });
        let rows = [row.clone(), module_row];
        assert!(
            strict_activation_match(
                &compiled.manifest,
                &module_selector,
                &rows,
                &version,
                SemanticPackOrigin::Authored
            )
            .is_none()
        );
        assert!(matches!(
            strict_activation_mismatch(
                &compiled.manifest,
                &module_selector,
                &rows,
                SemanticPackOrigin::Authored
            ),
            StrictActivationMismatchReason::AmbiguousLockedVersions { .. }
        ));
        let mut name_only = selectors.clone();
        name_only[0].package.as_mut().unwrap().version = None;
        assert!(
            strict_activation_match(
                &compiled.manifest,
                &name_only,
                &[row.clone()],
                &version,
                SemanticPackOrigin::Authored
            )
            .is_none()
        );
        let mut language_only = selectors.clone();
        language_only[0].package = None;
        assert!(
            strict_activation_match(
                &compiled.manifest,
                &language_only,
                &[row.clone()],
                &version,
                SemanticPackOrigin::Authored
            )
            .is_some()
        );
        // Module-only Go rows: a blocked row also blocks an unblocked
        // duplicate row for the same module, and the mismatch names the Go
        // lockfile diagnostic.
        let go_pack: AuthoredSemanticModelPack = serde_json::from_value(serde_json::json!({
            "schema_version": crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
            "pack_id":"test.ambiguous-go", "version":"1.0.0", "producer":{"name":"test", "version":"1.0.0"},
            "language":"go", "ecosystem":"go-module", "compatibility":{}, "provenance":{"source":"test"},
            "license":"MIT", "completeness":"complete", "safety":{"generated_code_only":false,"review_required":false},
            "shards":[{"id":"declarations", "activation":[{"module":{"name":"example.com/zip"}}],
                "payload":{"kind":"declaration_facts", "types":[{"id":"type.fixture","name":"fixture","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"fixture","symbol":"fixture"}}], "members":[]}}]
        })).unwrap();
        let go_compiled = crate::analyzer::semantic_model::compiler::compile_pack(
            &go_pack,
            &CompilerOptions::default(),
        )
        .unwrap();
        let go_selectors = &go_pack.shards[0].activation;
        let mut go_blocked = row.clone();
        go_blocked.language = "go".into();
        go_blocked.ecosystem = "go-module".into();
        go_blocked.package = None;
        go_blocked.module = Some(CatalogCoordinate {
            name: "example.com/zip".into(),
            version: Some(Version::new(1, 0, 0)),
        });
        let mut go_duplicate = go_blocked.clone();
        go_duplicate.authored_block = None;
        assert!(
            strict_activation_match(
                &go_compiled.manifest,
                go_selectors,
                std::slice::from_ref(&go_duplicate),
                &version,
                SemanticPackOrigin::Authored
            )
            .is_some(),
            "an unblocked module-only row alone must activate"
        );
        let go_rows = [go_blocked.clone(), go_duplicate];
        assert!(
            strict_activation_match(
                &go_compiled.manifest,
                go_selectors,
                &go_rows,
                &version,
                SemanticPackOrigin::Authored
            )
            .is_none()
        );
        let StrictActivationMismatchReason::AmbiguousLockedVersions {
            package,
            versions,
            diagnostic,
        } = strict_activation_mismatch(
            &go_compiled.manifest,
            go_selectors,
            &go_rows,
            SemanticPackOrigin::Authored,
        )
        else {
            panic!("module-only ambiguity must report AmbiguousLockedVersions");
        };
        assert_eq!(package, "example.com/zip");
        assert_eq!(versions, ["1.0.0", "2.0.0"]);
        assert_eq!(diagnostic, "go.lockfile.ambiguous_activation");
        row.package.as_mut().unwrap().name = "serde".into();
        row.authored_block = None;
        let mut serde_selector = selectors.clone();
        serde_selector[0].package.as_mut().unwrap().name = "serde".into();
        assert!(
            strict_activation_match(
                &compiled.manifest,
                &serde_selector,
                &[row],
                &version,
                SemanticPackOrigin::Authored
            )
            .is_some()
        );
    }

    #[test]
    fn generated_extraction_input_must_belong_to_the_matching_production() {
        let production_digest = "b".repeat(64);
        let extraction_digest = "a".repeat(64);
        let mut pack: AuthoredSemanticModelPack = serde_json::from_value(serde_json::json!({
            "schema_version": crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
            "pack_id":"test.raw-input-binding", "version":"1.0.0",
            "producer":{"name":"test", "version":"1.0.0"},
            "language":"java", "ecosystem":"maven", "compatibility":{},
            "provenance":{"source":"test-only generated input binding"},
            "license":"MIT", "completeness":"complete",
            "safety":{"generated_code_only":false,"review_required":false},
            "shards":[{"id":"declarations", "activation":[{"production_input_digest":production_digest}],
                "payload":{"kind":"declaration_facts", "types":[{"id":"type.fixture","name":"example.Fixture","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"example/Fixture.class","symbol":"example.Fixture"}}], "members":[]}}]
        })).unwrap();
        pack.extraction = Some(ArtifactExtraction::single(
            ArtifactExtractionKind::JavaClassJar,
            &extraction_digest,
        ));
        pack.producer = pack.producer.with_dependency_revision();
        let compiled = crate::analyzer::semantic_model::compiler::compile_generated_pack(
            &pack,
            &CompilerOptions::default(),
        )
        .unwrap();
        let mut evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "java".into(),
            ecosystem: "maven".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: Some(production_digest),
            verified_raw_artifacts: vec![VerifiedRawArtifact::from_sha256(
                DependencyArtifactRole::Binary,
                ArtifactExtractionKind::JavaClassJar,
                &"c".repeat(64),
            )],
        };
        let selectors = pack.shards[0].activation.clone();
        let version = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        assert!(
            strict_activation_match(
                &compiled.manifest,
                &selectors,
                &[evidence.clone()],
                &version,
                crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
            )
            .is_none()
        );
        assert_eq!(
            strict_activation_mismatch(
                &compiled.manifest,
                &selectors,
                &[evidence.clone()],
                crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
            ),
            StrictActivationMismatchReason::GeneratedExtractionInputNotVerified {
                digest: extraction_digest.clone()
            }
        );
        let mut other_production = evidence.clone();
        other_production.production_input_digest = Some("d".repeat(64));
        other_production.verified_raw_artifacts[0].sha256 = [0xaa; 32];
        assert!(
            strict_activation_match(
                &compiled.manifest,
                &selectors,
                &[evidence.clone(), other_production],
                &version,
                crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
            )
            .is_none()
        );
        evidence.verified_raw_artifacts[0].sha256 = [0xaa; 32];
        evidence.authored_block = Some(AuthoredActivationBlock::ambiguous_locked_versions(vec![
            "1.0.0".to_owned(),
            "2.0.0".to_owned(),
        ]));
        assert!(
            strict_activation_match(
                &compiled.manifest,
                &selectors,
                &[evidence.clone()],
                &version,
                crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated,
            )
            .is_some()
        );
        let mut source = VerifiedRawArtifact::from_sha256(
            DependencyArtifactRole::Sources,
            ArtifactExtractionKind::JavaSourceJar,
            &"e".repeat(64),
        );
        source.module = Some("example.module".into());
        evidence.verified_raw_artifacts.push(source);
        evidence.verified_raw_artifacts.sort();
        pack.extraction = Some(<ArtifactExtraction as crate::analyzer::semantic_model::ArtifactExtractionExt>::from_verified_slots(
            ArtifactExtractionKind::JavaClassJar,
            &evidence.verified_raw_artifacts,
        ));
        let aggregate = crate::analyzer::semantic_model::compiler::compile_generated_pack(
            &pack,
            &CompilerOptions::default(),
        )
        .unwrap();
        assert!(
            strict_activation_match(
                &aggregate.manifest,
                &selectors,
                &[evidence.clone()],
                &version,
                crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated
            )
            .is_some()
        );
        evidence.verified_raw_artifacts[1].module = Some("different.module".into());
        assert!(
            strict_activation_match(
                &aggregate.manifest,
                &selectors,
                &[evidence.clone()],
                &version,
                crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated
            )
            .is_none()
        );
        assert!(matches!(
            strict_activation_mismatch(
                &aggregate.manifest,
                &selectors,
                &[evidence],
                crate::analyzer::semantic_model::model::SemanticPackOrigin::Generated
            ),
            StrictActivationMismatchReason::GeneratedExtractionInputNotVerified { .. }
        ));
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#14481: runtime_request_key must canonically bind exact release selection and distinguish Unscoped from Selected([])"
    )]
    #[test]
    fn runtime_request_key_binds_canonical_release_selection() {
        let base_request = || SemanticModelActivationRequest {
            bifrost_version: Version::new(0, 15, 4),
            evidence: vec![SemanticModelActivationEvidence {
                authored_block: None,
                ecosystem: "rust".into(),
                language: "rust".into(),
                package: None,
                module: None,
                toolchain: Some(CatalogCoordinate {
                    name: "rustc".into(),
                    version: Some(Version::parse("1.100.0-nightly").unwrap()),
                }),
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            approximate_standard_libraries: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
            host_activation: std::sync::Arc::new(
                crate::analyzer::semantic_model::HostActivationContext::default(),
            ),
            release_selection: SemanticModelReleaseSelection::Unscoped,
        };
        let entry_a = SelectedReleasePackEntry {
            pack_id: "bifrost.rust-stdlib".into(),
            pack_version: "1.100.0-nightly".into(),
            manifest_digest: "a".repeat(64),
            source_kind: PRE_SHIPPED_SOURCE_KIND.into(),
            source_id: "release:bifrost.rust-stdlib".into(),
            generated_production_digest: None,
        };
        let entry_b = SelectedReleasePackEntry {
            pack_id: "bifrost.rust-stdlib".into(),
            pack_version: "1.100.0-nightly".into(),
            manifest_digest: "b".repeat(64),
            source_kind: PRE_SHIPPED_SOURCE_KIND.into(),
            source_id: "release:bifrost.rust-stdlib".into(),
            generated_production_digest: None,
        };
        let entry_b_generated = SelectedReleasePackEntry {
            pack_id: "bifrost.rust-stdlib".into(),
            pack_version: "1.100.0-nightly".into(),
            manifest_digest: "b".repeat(64),
            source_kind: PRE_SHIPPED_SOURCE_KIND.into(),
            source_id: "release-generated:bifrost.rust-stdlib".into(),
            generated_production_digest: Some("c".repeat(64)),
        };

        let key_unscoped = runtime_request_key(&base_request()).unwrap();

        let mut req_empty = base_request();
        req_empty.release_selection = SemanticModelReleaseSelection::empty_selected();
        let key_empty = runtime_request_key(&req_empty).unwrap();

        let mut req_a = base_request();
        req_a.release_selection = SemanticModelReleaseSelection::selected(vec![entry_a.clone()]);
        let key_a = runtime_request_key(&req_a).unwrap();

        let mut req_b = base_request();
        req_b.release_selection = SemanticModelReleaseSelection::selected(vec![entry_b.clone()]);
        let key_b = runtime_request_key(&req_b).unwrap();

        let mut req_b_gen = base_request();
        req_b_gen.release_selection =
            SemanticModelReleaseSelection::selected(vec![entry_b_generated]);
        let key_b_gen = runtime_request_key(&req_b_gen).unwrap();

        let mut req_ab = base_request();
        req_ab.release_selection =
            SemanticModelReleaseSelection::selected(vec![entry_a.clone(), entry_b.clone()]);
        let key_ab = runtime_request_key(&req_ab).unwrap();

        let mut req_ba_dup = base_request();
        req_ba_dup.release_selection = SemanticModelReleaseSelection::selected(vec![
            entry_b.clone(),
            entry_a.clone(),
            entry_b,
        ]);
        let key_ba_dup = runtime_request_key(&req_ba_dup).unwrap();

        assert_ne!(key_unscoped, key_empty);
        assert_ne!(key_unscoped, key_a);
        assert_ne!(key_empty, key_a);
        assert_ne!(key_a, key_b);
        assert_ne!(key_b, key_b_gen);
        assert_eq!(key_ab, key_ba_dup);
    }
}

#[cfg(test)]
mod family_open_merge_tests {
    use super::{FamilyOpen, REALM_LABELS, RealmSet};

    #[test]
    fn coverage_union_and_associativity() {
        let mut cases = vec![
            FamilyOpen::jvm("read"),
            FamilyOpen::jvm_stale_membership("stale"),
            FamilyOpen::jvm_cancelled(),
        ];
        for label in REALM_LABELS
            .into_iter()
            .chain(["custom-a", "custom-b", "custom-c"])
        {
            cases.push(FamilyOpen::content_for_realm("content", label));
            cases.push(FamilyOpen::index_unavailable("index", label));
        }
        cases.push(FamilyOpen::content("exact", &["java"]));
        let mut all = FamilyOpen::content("all", &[]);
        all.content = RealmSet {
            all: true,
            ..RealmSet::default()
        };
        cases.push(all);
        let mut all_index = FamilyOpen::index_unavailable("all index", "rust");
        all_index.index = RealmSet {
            all: true,
            ..RealmSet::default()
        };
        cases.push(all_index);
        let languages: Vec<_> = REALM_LABELS
            .into_iter()
            .chain(["custom-a", "custom-b", "custom-c", "custom-d"])
            .collect();
        for &a in &cases {
            for &b in &cases {
                let merged = a.merge(b);
                let terminal = merged.is_cancellation()
                    || merged.is_stale_membership()
                    || merged.is_read_failure();
                let winner = if b.cause > a.cause { b } else { a };
                assert_eq!(merged.reason, winner.reason);
                if terminal {
                    assert_eq!(merged, winner);
                }
                for &language in &languages {
                    let expected = a.covers(language) || b.covers(language);
                    let index_expected = a.is_index_unavailable_for(language)
                        || b.is_index_unavailable_for(language);
                    assert!(
                        !expected || merged.covers(language),
                        "{a:?} {b:?} {language}"
                    );
                    if !terminal {
                        assert!(
                            !index_expected || merged.is_index_unavailable_for(language),
                            "{a:?} {b:?} {language}"
                        );
                    } else {
                        assert!(!merged.is_index_unavailable_for(language));
                    }
                    if !(merged.content.all && !a.content.all && !b.content.all
                        || merged.index.all && !a.index.all && !b.index.all)
                    {
                        assert_eq!(merged.covers(language), expected, "{a:?} {b:?} {language}");
                    }
                    if !terminal && (!merged.index.all || a.index.all || b.index.all) {
                        assert_eq!(
                            merged.is_index_unavailable_for(language),
                            index_expected,
                            "{a:?} {b:?} {language}"
                        );
                    }
                }
                for &c in &cases {
                    let left = merged.merge(c);
                    let right = a.merge(b.merge(c));
                    for &language in &languages {
                        assert_eq!(
                            left.covers(language),
                            right.covers(language),
                            "{a:?} {b:?} {c:?} {language}"
                        );
                        assert_eq!(
                            left.is_index_unavailable_for(language),
                            right.is_index_unavailable_for(language),
                            "{a:?} {b:?} {c:?} {language}"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod rest_formal_mapping_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22119: variadic actuals must not occupy fixed formal indices"
    )]
    fn positional_summary_claims_require_fixed_slot_identity() {
        let fixed = || serde_json::json!({"name":"fixed"});
        let rest = |kind| serde_json::json!({"name":"rest","variadic_kind":kind});
        let shapes = [
            (
                vec![rest("positional"), fixed(), fixed(), fixed(), fixed()],
                vec![
                    (vec![0], false),
                    (vec![0, 1], true),
                    (vec![0, 4], true),
                    (vec![0, 0, 0, 0, 4], true),
                    (vec![0, 0, 0, 0, 0], false),
                    (vec![4], true),
                ],
            ),
            (
                vec![fixed(), rest("positional"), rest("keyword")],
                vec![
                    (vec![0, 1, 1], false),
                    (vec![0, 1, 1, 2], false),
                    (vec![1, 0], true),
                ],
            ),
            (
                vec![fixed(), rest("positional"), fixed()],
                vec![
                    (vec![0, 1, 1], false),
                    (vec![0, 1, 2], true),
                    (vec![0, 2], true),
                    (vec![1, 0], true),
                ],
            ),
            (
                vec![fixed(), fixed()],
                vec![
                    (vec![0, 1], false),
                    (vec![0], false),
                    (vec![1, 0], true),
                    (vec![1], false),
                    (vec![0, 0], true),
                    (vec![99], true),
                ],
            ),
            (
                vec![],
                vec![(vec![0, 1], false), (vec![1, 0], true), (vec![0, 2], true)],
            ),
        ];
        for (shape, cases) in shapes {
            let formals: Vec<AuthoredProcedureFormal> =
                serde_json::from_value(serde_json::Value::Array(shape)).unwrap();
            for (mapping, expected) in cases {
                assert_eq!(
                    mapping_reorders_fixed_formals(&mapping, &formals),
                    expected,
                    "{mapping:?} {formals:?}"
                );
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22119: post-rest non-transfer claims cannot use positional actuals"
    )]
    fn post_rest_claims_and_optional_fixed_gaps() {
        let fixed = || serde_json::json!({"name":"fixed"});
        let rest = serde_json::json!({"name":"rest", "variadic_kind":"positional"});
        let shape: Vec<AuthoredProcedureFormal> =
            serde_json::from_value(serde_json::json!([fixed(), rest, fixed()])).unwrap();
        assert!(!mapping_reorders_fixed_formals(&[0, 1, 1], &shape));
        assert!(mapping_reorders_fixed_formals(&[0, 1, 1, 2], &shape));
        let plain: Vec<AuthoredProcedureFormal> =
            serde_json::from_value(serde_json::json!([fixed(), fixed(), fixed()])).unwrap();
        assert!(!mapping_reorders_fixed_formals(&[0, 2], &plain));
        assert!(mapping_reorders_fixed_formals(&[2, 0], &plain));
        let mut summary: CompiledProcedureSummary = serde_json::from_value(serde_json::json!({
            "id":"x", "model_id":"x", "contract_version":1, "content_sha256":"0", "target": {"path":"x", "symbol":"x", "has_receiver":false, "parameter_count":3, "formals":shape},
            "completeness":"complete", "locations":[], "transfers":[], "effects":[]
        })).unwrap();
        assert!(!summary_has_non_transfer_post_rest_formal_claim(&summary));
        summary.transfers = serde_json::from_value(serde_json::json!([{ "input":{"kind":"parameter", "ordinal":2}, "exit_kind":"normal", "output":{"kind":"normal_return"} }])).unwrap();
        assert!(!summary_has_non_transfer_post_rest_formal_claim(&summary));
        summary.effects = serde_json::from_value(serde_json::json!([{ "kind":"escape", "event":"e", "input":{"kind":"parameter", "ordinal":0} }])).unwrap();
        assert!(!summary_has_non_transfer_post_rest_formal_claim(&summary));
        summary.effects = serde_json::from_value(serde_json::json!([{ "kind":"escape", "event":"e", "input":{"kind":"parameter", "ordinal":2} }])).unwrap();
        assert!(summary_has_non_transfer_post_rest_formal_claim(&summary));
        summary.effects.clear();
        summary.preconditions = Some(serde_json::from_value(serde_json::json!([{ "input":{"kind":"parameter", "ordinal":2}, "predicate":"non_null" }])).unwrap());
        assert!(summary_has_non_transfer_post_rest_formal_claim(&summary));
        summary.preconditions = None;
        summary.normal_return_refinements = serde_json::from_value(
            serde_json::json!([{ "parameter_ordinal":2, "predicate":"non_null" }]),
        )
        .unwrap();
        assert!(summary_has_non_transfer_post_rest_formal_claim(&summary));
        summary.normal_return_refinements.clear();
        summary.locations =
            serde_json::from_value(serde_json::json!([{ "id":"local", "location_kind":"heap" }]))
                .unwrap();
        assert!(!summary_has_non_transfer_post_rest_formal_claim(&summary));
        summary.locations.clear();
        summary.concurrency_effects = serde_json::from_value(
            serde_json::json!([{ "kind":"task_join", "group":{"kind":"parameter", "ordinal":2} }]),
        )
        .unwrap();
        assert!(summary_has_non_transfer_post_rest_formal_claim(&summary));
        summary.target.formals.clear();
        assert!(!summary_has_non_transfer_post_rest_formal_claim(&summary));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22120: unsupported mapped summary ports must not close a call"
    )]
    fn mapped_summary_port_compatibility_rejects_unsupported_shapes() {
        use MappedSummaryPortKind::*;
        assert!(is_identity_actual_to_formal_mapping(&[0, 1, 2]));
        assert!(!is_identity_actual_to_formal_mapping(&[0, 2]));
        assert!(mapped_summary_ports_supported(
            [Parameter(0), Parameter(2), Return],
            false,
            3,
            &[0, 2]
        ));
        assert!(!mapped_summary_ports_supported(
            [UnsupportedMappedRoot],
            false,
            3,
            &[0, 2]
        ));
        assert!(!mapped_summary_ports_supported(
            [Parameter(0)],
            true,
            3,
            &[0, 2]
        ));
        assert!(!mapped_summary_ports_supported(
            [Parameter(2)],
            false,
            3,
            &[0, 2, 2]
        ));
        assert!(!mapped_summary_ports_supported(
            [Parameter(3)],
            false,
            3,
            &[0, 2]
        ));
        assert!(!mapped_summary_ports_supported([Return], false, 3, &[0, 3]));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22120: mapped aliases must not admit untranslatable summary claims"
    )]
    fn compiled_mapped_aliases_check_ports_and_receiver_arity() {
        use brokk_bifrost_semantic_api::analyzer::semantic::ids::DeclarationSegmentKind;
        use brokk_bifrost_semantic_api::analyzer::semantic::{
            DeclarationLocator, DeclarationSegment, SemanticLanguage, SemanticRole, SourceAnchor,
            SourcePosition, SourceSpan, WorkspaceMountId, WorkspaceRelativePath,
        };
        let span =
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap();
        let anchor = SourceAnchor::new(span, 0);
        let mount = WorkspaceMountId::hash_bytes(b"22120");
        let path = WorkspaceRelativePath::new("external.cs").unwrap();
        let language = SemanticLanguage::Standard(Language::CSharp);
        let segment = |arity| {
            DeclarationSegment::named(DeclarationSegmentKind::Function, "M", anchor, arity).unwrap()
        };
        let locator = |segments| {
            SemanticLocator::new(
                mount,
                path.clone(),
                language,
                DeclarationLocator::new(segments).unwrap(),
                SemanticRole::Procedure,
                anchor,
            )
        };
        let formal = locator(vec![segment(3)]);
        let mapped = locator(vec![segment(2)]);
        let receiver = locator(vec![
            DeclarationSegment::named(
                DeclarationSegmentKind::Namespace,
                "bifrost.call-shape.v1.test",
                anchor,
                0,
            )
            .unwrap(),
            segment(3),
        ]);
        let mut summary: CompiledProcedureSummary = serde_json::from_value(serde_json::json!({
            "id":"x", "model_id":"x", "contract_version":1, "content_sha256":"0", "target": {"path":"x", "symbol":"x", "has_receiver":false, "parameter_count":3},
            "completeness":"complete", "locations":[], "transfers":[{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}], "effects":[]
        })).unwrap();
        assert!(compiled_summary_supports_call_shape_binding(
            &summary,
            &mapped,
            &formal,
            Some(&[0, 2]),
            false
        ));
        summary.transfers[0].output =
            serde_json::from_value(serde_json::json!({"kind":"capture","location":"c"})).unwrap();
        assert!(!compiled_summary_supports_call_shape_binding(
            &summary,
            &mapped,
            &formal,
            Some(&[0, 2]),
            false
        ));
        summary.transfers[0].output =
            serde_json::from_value(serde_json::json!({"kind":"heap","location":"h"})).unwrap();
        assert!(!compiled_summary_supports_call_shape_binding(
            &summary,
            &mapped,
            &formal,
            Some(&[0, 2]),
            false
        ));
        summary.transfers[0].output =
            serde_json::from_value(serde_json::json!({"kind":"normal_return"})).unwrap();
        assert!(receiver_first_alias_supported(&receiver, &formal, &[1, 2]));
        assert!(receiver_first_alias_supported(&receiver, &formal, &[2, 1]));
        assert!(receiver_first_alias_supported(&receiver, &formal, &[1, 1]));
        assert!(receiver_first_alias_supported(&receiver, &formal, &[1]));
        assert!(receiver_first_alias_supported(
            &receiver,
            &formal,
            &[1, 2, 2]
        ));
        assert!(!receiver_first_alias_supported(&receiver, &formal, &[0, 1]));
        assert!(compiled_summary_supports_call_shape_binding(
            &summary,
            &receiver,
            &formal,
            Some(&[1, 2]),
            true
        ));
        assert!(compiled_summary_supports_call_shape_binding(
            &summary,
            &receiver,
            &formal,
            Some(&[1, 1]),
            true
        ));
        assert!(compiled_summary_supports_call_shape_binding(
            &summary,
            &receiver,
            &formal,
            Some(&[1; 7]),
            true
        ));
        summary.effects = serde_json::from_value(serde_json::json!([{"kind":"escape","event":"e","input":{"kind":"parameter","ordinal":1}}])).unwrap();
        assert!(!compiled_summary_supports_call_shape_binding(
            &summary,
            &receiver,
            &formal,
            Some(&[1, 1]),
            true
        ));
        summary.effects.clear();

        summary.concurrency_effects = serde_json::from_value(
            serde_json::json!([{"kind":"task_join","group":{"kind":"parameter","ordinal":2}}]),
        )
        .unwrap();
        assert!(compiled_summary_supports_call_shape_binding(
            &summary,
            &mapped,
            &formal,
            Some(&[0, 2]),
            false
        ));
        assert!(!compiled_summary_supports_call_shape_binding(
            &summary,
            &mapped,
            &formal,
            Some(&[2, 2]),
            false
        ));
        assert!(!compiled_summary_supports_call_shape_binding(
            &summary,
            &receiver,
            &formal,
            Some(&[1, 2]),
            true
        ));
        assert!(!compiled_summary_supports_flow_mapping(
            &summary,
            Some(&[0, 2])
        ));
        assert!(compiled_summary_supports_flow_mapping(&summary, None));
        assert!(compiled_summary_supports_flow_mapping(
            &summary,
            Some(&[0, 1, 2])
        ));
        summary.concurrency_effects = serde_json::from_value(serde_json::json!([{"kind":"cond_bind","condition":{"kind":"heap","location":"h"},"lock":{"kind":"parameter","ordinal":0}}])).unwrap();
        assert!(!compiled_summary_supports_call_shape_binding(
            &summary,
            &mapped,
            &formal,
            Some(&[0, 2]),
            false
        ));
        summary.concurrency_effects.clear();
        assert!(compiled_summary_supports_flow_mapping(
            &summary,
            Some(&[0, 2])
        ));
    }
}
