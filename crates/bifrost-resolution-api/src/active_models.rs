use crate::model_catalog::CatalogRowReaderStoreExt;
use brokk_bifrost_semantic::analyzer::semantic::service::TypeRefRetentionExt;
use brokk_bifrost_semantic::analyzer::semantic::{
    ReceiverAdjustmentRetention, SemanticModelActivationEvidenceRetention,
};
mod constructor_cache;
mod declaration_contracts;
mod rows;
use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::CatalogError;
use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::rows::SemanticPayloadFamily;
use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
use brokk_bifrost_store_api::catalog_params as named_params;
use brokk_bifrost_store_api::model_catalog::{CatalogRowError, CatalogValueType};
#[doc(hidden)]
pub use constructor_cache::{ConstructorIndex, ConstructorIndexKey};
#[doc(hidden)]
pub use declaration_contracts::{
    DeclarationContractBatch, DeclarationContractSignature,
    authored_owner_representative_with_contracts, declaration_contracts_agree,
};
#[doc(hidden)]
pub use rows::shard_record_order_key;

use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::canonical_hash::{CanonicalHasher, parse_lower_sha256};

use crate::model_catalog::CatalogPackSourceKind;
use crate::model_catalog::{ActivationCatalogReader, CatalogRowReader, RequestRowReaderSource};
use brokk_bifrost_core::analyzer::model::CallableArity;
use brokk_bifrost_semantic::analyzer::semantic::SemanticLocator;
use brokk_bifrost_semantic::analyzer::semantic::StableDigest;
use brokk_bifrost_semantic::analyzer::semantic::{
    authored_procedure_target_identity, authored_procedure_target_identity_for_pack,
    split_ruby_member_domain,
};
use brokk_bifrost_semantic_model::analyzer::semantic_model::CollectionFlowsPayload;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledClassDecoratorIdentity;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledConcurrencyEffect;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledConditionalIndirectWrite;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledConditionalResultRefinement;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledDeclaredEffect;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledNormalReturnRefinement;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledNormalReturnTypeRefinement;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledOperationPrecondition;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledPackManifest;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledProcedureSummary;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledProcedureTarget;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledResultContract;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledResultUseObligation;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledShard;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledSummaryEffect;
use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledSummaryInput;
use brokk_bifrost_semantic_model::analyzer::semantic_model::DeclarationGuard;
use brokk_bifrost_semantic_model::analyzer::semantic_model::DeferredYieldsPayload;
use brokk_bifrost_semantic_model::analyzer::semantic_model::GeneratorRule;
use brokk_bifrost_semantic_model::analyzer::semantic_model::RelationFact;
use brokk_bifrost_semantic_model::analyzer::semantic_model::RuleTrigger;
use brokk_bifrost_semantic_model::analyzer::semantic_model::RuntimeValuesPayload;
use brokk_bifrost_semantic_model::analyzer::semantic_model::TypeFact;
use brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRef;
use brokk_bifrost_semantic_model::analyzer::semantic_model::{MemberFact, ModelProvider};

use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::model::LanguageDialect;
use brokk_bifrost_core::analyzer::model::semantic_pack_realm;
use brokk_bifrost_core::hash::map_with_capacity;
use brokk_bifrost_core::hash::{HashMap, HashSet};

use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::*;
use serde::Deserialize;
use serde::Serialize;

use std::cmp::Ordering;

use std::sync::Arc;

/// Name prefix of the leading namespace segment that `qualify_call_shape`
/// adds to the locator of a call that is not written as plain positional
/// arguments.
pub const CALL_SHAPE_NAMESPACE_PREFIX: &str = "bifrost.call-shape.v1.";

/// Whether every argument, apart from one trailing literal Ruby block, is
/// `Direct(Positional)` without a keyword name: the written shapes whose
/// binding to formals needs no mapping. The block occupies the next positional
/// slot of the call's arity and binds as it always did, so it does not make a
/// call non-positional.
pub fn call_arguments_are_plain_positional(arguments: &[SemanticCallArgument]) -> bool {
    let (ordinary, _literal_block) = SemanticCallArgument::split_trailing_ruby_block(arguments);
    SemanticCallArgument::written_positional_prefix(ordinary) == ordinary.len()
}

/// Two call-shape bindings share one actual locator but disagree on how that
/// call binds its formals. The locator names the written call shape, so this
/// is a producer or pack-data defect, not a call-site choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictingCallShapeBindings {
    pub actual_locator: SemanticLocator,
    pub first: (Option<Box<[u32]>>, bool),
    pub second: (Option<Box<[u32]>>, bool),
}

impl std::fmt::Display for ConflictingCallShapeBindings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "call-shape bindings at {:?} disagree: (actual_to_formal, receiver_binds_first_formal) {:?} versus {:?}",
            self.actual_locator, self.first, self.second
        )
    }
}

impl std::error::Error for ConflictingCallShapeBindings {}

/// Collapse the bindings of calls that share one actual locator, keeping one
/// per locator. Calls with equal locators have equal written shapes, so their
/// bindings must agree on the mapping, the receiver binding and the formal
/// locator. Differing ones are an error rather than a first-wins choice. When a
/// possible-runtime-target binding and an exact one collide on a locator, the
/// possible one is kept, so the weaker evidence wins.
pub fn dedup_call_shape_bindings<T>(
    applicable: &mut Vec<(T, UnmaterializedExternalSummaryCallShapeBinding)>,
) -> Result<(), Box<ConflictingCallShapeBindings>> {
    applicable.sort_unstable_by(|left, right| {
        left.1
            .actual_locator()
            .cmp(right.1.actual_locator())
            .then_with(|| {
                right
                    .1
                    .possible_runtime_target
                    .cmp(&left.1.possible_runtime_target)
            })
    });
    for pair in applicable.windows(2) {
        let (first, second) = (&pair[0].1, &pair[1].1);
        if first.actual_locator() == second.actual_locator()
            && (first.actual_to_formal() != second.actual_to_formal()
                || first.receiver_binds_first_formal() != second.receiver_binds_first_formal()
                || first.formal_locator() != second.formal_locator())
        {
            let describe = |binding: &UnmaterializedExternalSummaryCallShapeBinding| {
                (
                    binding
                        .actual_to_formal()
                        .map(|mapping| mapping.to_vec().into_boxed_slice()),
                    binding.receiver_binds_first_formal(),
                )
            };
            return Err(Box::new(ConflictingCallShapeBindings {
                actual_locator: first.actual_locator().clone(),
                first: describe(first),
                second: describe(second),
            }));
        }
    }
    applicable.dedup_by(|left, right| left.1.actual_locator() == right.1.actual_locator());
    Ok(())
}

impl ActivatedProcedureSummary {
    /// Prove that this activated record applies to the resolver-owned exact
    /// call shape. This is an applicability proof, not a consumer-specific
    /// winner selection: consumers may impose stricter conflict semantics.
    pub fn bind_unmaterialized_call_shape(
        &self,
        target: &UnmaterializedExternalTarget,
    ) -> Option<UnmaterializedExternalSummaryCallShapeBinding> {
        let content = parse_lower_sha256(&self.record.content_sha256)?;
        if !(target.admits_authored_summary() || target.is_possible_ruby_singleton())
            || self.record.model_id != format!("{}#{}", self.shard.manifest.pack_id, self.record.id)
            || self.record.contract_version == 0
            || !target
                .language()
                .accepts_semantic_pack_language(&self.shard.manifest.language)
            || self.record.target.has_receiver != target.has_receiver()
            || self.matched_target_locator.as_ref() != Some(target.locator())
            || self.matched_call_arguments.as_deref() != target.call_arguments()
            || target.locator_for_arity(target.arity()) != *target.locator()
            // A call-shape qualified locator names a call that no plain
            // positional binding can read, so it must carry its mapping.
            || (target.is_call_shape_qualified() && self.actual_to_formal.is_none())
            || authored_procedure_target_identity_for_pack(
                &self.shard.manifest.language,
                self.shard.manifest.schema_version,
                &self.record.target.path,
                &self.record.target.symbol,
            )
            .is_none_or(|(owner, member)| {
                (owner != target.owner_fqn()
                    && self.matched_owner_identity.as_deref() != Some(target.owner_fqn()))
                    || member != target.member()
            })
            || !python_artifact_applies_to_target(&self.shard, target)
        {
            return None;
        }
        Some(UnmaterializedExternalSummaryCallShapeBinding {
            actual_locator: target.locator().clone(),
            actual_to_formal: self.actual_to_formal.clone(),
            receiver_binds_first_formal: target.receiver_is_first_argument(),
            formal_locator: target.formal_summary_locator(self.record.target.parameter_count),
            model_id: self.record.model_id.clone().into_boxed_str(),
            content: StableDigest::from_array(content),
            contract_version: self.record.contract_version,
            covers_overrides: self.record.covers_overrides,
            possible_runtime_target: target.is_possible_runtime_target(),
        })
    }

    /// Whether this exact activated record explicitly claims that no normal
    /// continuation exists.
    pub fn normal_continuation_absent(&self) -> bool {
        self.record.normal_continuation_absent
    }

    /// The namespaced effects the activated pack declares for this procedure
    /// (#2437), in the compiler's canonical order (sorted by id).
    pub fn declared_effects(&self) -> &[CompiledDeclaredEffect] {
        &self.record.declared_effects
    }

    /// Reviewed task, synchronization, and atomic semantics for this exact
    /// procedure. Inputs are formal ports that consumers project to call-site
    /// receiver and argument values.
    pub fn concurrency_effects(&self) -> &[CompiledConcurrencyEffect] {
        &self.record.concurrency_effects
    }

    /// Whether this exact activated record explicitly claims that the call has
    /// no synchronization or concurrent retention effects.
    pub fn no_concurrency_effects(&self) -> bool {
        self.record.no_concurrency_effects
    }

    /// Reviewed predicates required of this exact procedure invocation's
    /// receiver and parameters. `None` means the operation was not reviewed;
    /// `Some([])` means it was reviewed and has no input preconditions.
    pub fn preconditions(&self) -> Option<&[CompiledOperationPrecondition]> {
        self.record.preconditions.as_deref()
    }

    /// The reviewed relationships among this procedure's normal result ports,
    /// in deterministic ordinal order.
    pub fn result_contracts(&self) -> &[CompiledResultContract] {
        &self.record.result_contracts
    }

    pub fn result_use_obligations(&self) -> &[CompiledResultUseObligation] {
        &self.record.result_use_obligations
    }

    /// Reviewed JDK result-use claims for an exact resolver-owned call whose
    /// selected declaration artifact is one of this shard's activating rows.
    /// A model name, release version, or source toolchain alone is insufficient.
    /// Dispatch coverage remains a separate consumer obligation.
    pub fn bind_reviewed_jdk_result_use_obligations(
        &self,
        target: &UnmaterializedExternalTarget,
    ) -> Option<&[CompiledResultUseObligation]> {
        if self.record.result_use_obligations.is_empty()
            || self.shard.manifest.language != "java"
            || self.shard.manifest.ecosystem != "jdk"
            || !target.has_resolver_owned_call_shape()
        {
            return None;
        }
        let selected = target.selected_jdk_artifact()?;
        if self
            .shard
            .matching_evidence
            .binary_search(selected)
            .is_err()
        {
            return None;
        }
        self.bind_unmaterialized_call_shape(target)?;
        Some(&self.record.result_use_obligations)
    }

    /// Bind reviewed result-use obligations to one exact call shape for any
    /// language adapter. The caller supplies the activation row selected by
    /// that adapter; this method verifies that the row is one of this shard's
    /// actual matching evidence and that the analyzer-minted call shape agrees
    /// with the authored summary. Dispatch-arm agreement remains a consumer
    /// operation over these bindings, so the same proof can serve Java later
    /// without changing the existing Java adapter today.
    pub fn bind_reviewed_result_use_obligations(
        &self,
        target: ReviewedObligationTarget<'_>,
    ) -> Result<ReviewedObligationBinding, ReviewedObligationBindFailure> {
        if self.record.result_use_obligations.is_empty() {
            return Err(ReviewedObligationBindFailure::NoObligation);
        }
        if !target
            .target
            .language()
            .accepts_semantic_pack_language(&self.shard.manifest.language)
        {
            return Err(ReviewedObligationBindFailure::LanguageMismatch);
        }
        if self
            .shard
            .matching_evidence
            .binary_search(target.evidence)
            .is_err()
        {
            return Err(ReviewedObligationBindFailure::EvidenceUnselected);
        }
        if let ReviewedObligationBasis::BuiltinReceiverAssumption(assumption) = target.basis
            && (target.target.language().semantic_pack_label() != assumption.language()
                || !target.target.has_receiver()
                || target.target.owner_fqn() != assumption.receiver())
        {
            return Err(ReviewedObligationBindFailure::BasisMismatch);
        }
        if matches!(
            target.basis,
            ReviewedObligationBasis::PythonStandardLibraryFunction
        ) && (target.target.language().semantic_pack_label() != "python"
            || !target.target.has_resolver_owned_call_shape()
            || target.target.has_receiver()
            || target.evidence.language != "python"
            || target.evidence.ecosystem != "python"
            || target
                .evidence
                .toolchain
                .as_ref()
                .map(|toolchain| toolchain.name.as_str())
                != Some("cpython"))
        {
            return Err(ReviewedObligationBindFailure::BasisMismatch);
        }
        if matches!(target.basis, ReviewedObligationBasis::ExactLiteralReceiver)
            && (target.target.language() != LanguageDialect::Standard(Language::JavaScript)
                || !target.target.has_receiver()
                || target.target.owner_fqn() != "String")
        {
            return Err(ReviewedObligationBindFailure::BasisMismatch);
        }
        if self.bind_unmaterialized_call_shape(target.target).is_none() {
            return Err(ReviewedObligationBindFailure::CallShapeMismatch);
        }
        Ok(ReviewedObligationBinding {
            record: Arc::clone(&self.record),
            basis: target.basis,
            ordinary_heap_unchanged: self.record.ordinary_heap_unchanged,
            covers_overrides: self.record.covers_overrides,
        })
    }

    /// Bind reviewed result-use obligations to an artifact-backed external
    /// declaration. The declaration locator is resolver-owned evidence, so it
    /// supplies the path and member shape that an unmaterialized target cannot
    /// carry. Callers still select the exact generated external artifact
    /// before invoking this method.
    pub fn bind_reviewed_result_use_obligations_for_declaration(
        &self,
        target: ProcedureSummaryDeclarationKey<'_>,
        evidence: &SemanticModelActivationEvidence,
        basis: ReviewedObligationBasis,
    ) -> Result<ReviewedObligationBinding, ReviewedObligationBindFailure> {
        if self.record.result_use_obligations.is_empty() {
            return Err(ReviewedObligationBindFailure::NoObligation);
        }
        let Some(language) = LanguageDialect::from_config_label(target.language) else {
            return Err(ReviewedObligationBindFailure::LanguageMismatch);
        };
        if !language.accepts_semantic_pack_language(&self.shard.manifest.language) {
            return Err(ReviewedObligationBindFailure::LanguageMismatch);
        }
        if self
            .shard
            .matching_evidence
            .binary_search(evidence)
            .is_err()
        {
            return Err(ReviewedObligationBindFailure::EvidenceUnselected);
        }
        let record_target = &self.record.target;
        if record_target.path != target.path
            || record_target.has_receiver != target.has_receiver
            || record_target.parameter_count != target.parameter_count
            || authored_procedure_target_identity_for_pack(
                &self.shard.manifest.language,
                self.shard.manifest.schema_version,
                &record_target.path,
                &record_target.symbol,
            )
            .is_none_or(|(_, member)| member != target.member)
        {
            return Err(ReviewedObligationBindFailure::CallShapeMismatch);
        }
        Ok(ReviewedObligationBinding {
            record: Arc::clone(&self.record),
            basis,
            ordinary_heap_unchanged: self.record.ordinary_heap_unchanged,
            covers_overrides: self.record.covers_overrides,
        })
    }

    /// Outcome-sensitive predicate effects this reviewed summary attributes to
    /// its boolean normal results.
    pub fn conditional_result_refinements(&self) -> &[CompiledConditionalResultRefinement] {
        &self.record.conditional_result_refinements
    }

    /// Outcome-sensitive one-step indirect writes attributed to this
    /// procedure's normal return.
    pub fn conditional_indirect_writes(&self) -> &[CompiledConditionalIndirectWrite] {
        &self.record.conditional_indirect_writes
    }

    /// Predicates this reviewed summary establishes for actual arguments on
    /// the call's normal continuation.
    pub fn normal_return_refinements(&self) -> &[CompiledNormalReturnRefinement] {
        &self.record.normal_return_refinements
    }

    /// Reviewed class assertions this summary establishes for actual
    /// arguments on the call's normal continuation.
    pub fn normal_return_type_refinements(&self) -> &[CompiledNormalReturnTypeRefinement] {
        &self.record.normal_return_type_refinements
    }

    /// Reviewed identity claims for a class decorator or decorator factory.
    /// Omission means that the activated summary makes no such claim.
    pub fn class_decorator_identity(&self) -> Option<&CompiledClassDecoratorIdentity> {
        self.record.class_decorator_identity.as_ref()
    }

    /// Whether the activated pack declares the named effect for this procedure.
    pub fn declares_effect(&self, id: &str) -> bool {
        self.record
            .declared_effects
            .iter()
            .any(|effect| effect.id == id)
    }

    /// Project the same activation provenance declaration rows expose for this
    /// exact summary record. Consumers that trust `covers_overrides` must keep
    /// the authored record and active pack identity beside that decision.
    pub fn provenance(
        &self,
        active: &ResolvedActiveSemanticModels,
    ) -> brokk_bifrost_semantic_model::analyzer::semantic_model::SemanticModelProvenance {
        let mut provenance = crate::model_provenance::activated_record_provenance(
            active,
            &self.shard,
            &self.record.id,
        );
        provenance.completeness = match self.record.completeness {
            brokk_bifrost_semantic_model::analyzer::semantic_model::Completeness::Partial
            | brokk_bifrost_semantic_model::analyzer::semantic_model::Completeness::Fenced => {
                brokk_bifrost_semantic_model::analyzer::semantic_model::SemanticModelCompleteness::Partial
            }
            brokk_bifrost_semantic_model::analyzer::semantic_model::Completeness::Complete => {
                brokk_bifrost_semantic_model::analyzer::semantic_model::SemanticModelCompleteness::Complete
            }
        };
        provenance
    }
}

use brokk_bifrost_semantic::analyzer::semantic::ids::{
    DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, SemanticArtifactKey,
    SemanticLanguage, SemanticRole,
};
use brokk_bifrost_semantic::analyzer::semantic::ir::SemanticCallArgument;
use brokk_bifrost_semantic::analyzer::semantic::oracle::dispatch::*;
use brokk_bifrost_semantic_model::analyzer::semantic_model::SemanticModelActivationEvidence;

/// A target carrier for one reviewed result-use binding.
///
/// `evidence` is the exact activation row selected for the summary shard. It
/// is carried separately from the unmaterialized call target because Python's
/// builtin assumption is type-flow evidence rather than resolver-owned
/// installed-artifact evidence. The same carrier supports a future adapter
/// that selects a JVM, npm, or another language-specific artifact.
#[derive(Debug, Clone, Copy)]
pub struct ReviewedObligationTarget<'a> {
    pub target: &'a UnmaterializedExternalTarget,
    pub evidence: &'a SemanticModelActivationEvidence,
    pub basis: ReviewedObligationBasis,
}

impl<'a> ReviewedObligationTarget<'a> {
    pub const fn new(
        target: &'a UnmaterializedExternalTarget,
        evidence: &'a SemanticModelActivationEvidence,
        basis: ReviewedObligationBasis,
    ) -> Self {
        Self {
            target,
            evidence,
            basis,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelActivationExplanation {
    pub manifest_digest: String,
    pub pack_id: Option<String>,
    pub shard_id: String,
    pub source_kind: CatalogPackSourceKind,
    pub source_id: String,
    pub status: SemanticModelActivationStatus,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticModelActivationReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_activation:
        Option<Box<brokk_bifrost_semantic_model::analyzer::semantic_model::HostActivationMetadata>>,

    /// Best-effort external projection publication failures, visible to activation clients.
    #[serde(
        default,
        deserialize_with = "deserialize_publication_diagnostics",
        serialize_with = "serialize_publication_diagnostics"
    )]
    pub publication_diagnostics: PublicationDiagnostics,
    pub explanations: Vec<SemanticModelActivationExplanation>,
    pub suppressed_explanations: usize,
    pub catalog_candidates: usize,
    pub loaded_shards: usize,
    pub loaded_records: usize,
    /// Individually identified declaration gaps carried by active packs.
    #[serde(default)]
    pub extraction_gaps: usize,
    /// Declarations a loaded shard publishes that the pinned activation
    /// coordinates prove absent, so the matcher never indexed them (#1899).
    #[serde(default)]
    pub guard_excluded_records: usize,
    pub index_entries: usize,
    pub working_bytes: u64,
    pub retained_bytes: u64,
    pub phase_measurements: SemanticModelActivationPhaseMeasurements,
    /// Runtime-only rejection measurements; never written to the catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_budget_exceeded: Option<SemanticModelOverlayBudgetExceeded>,
}

/// Shared runtime diagnostics for an activation and its report snapshots.
#[derive(Debug, Clone, Default)]
pub struct PublicationDiagnostics(Arc<std::sync::Mutex<Vec<String>>>);

impl std::ops::Deref for PublicationDiagnostics {
    type Target = std::sync::Mutex<Vec<String>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl PartialEq for PublicationDiagnostics {
    fn eq(&self, other: &Self) -> bool {
        if Arc::ptr_eq(&self.0, &other.0) {
            return true;
        }
        let left = self.lock().expect("publication diagnostics lock").clone();
        let right = other.lock().expect("publication diagnostics lock").clone();
        left == right
    }
}

impl Eq for PublicationDiagnostics {}

fn serialize_publication_diagnostics<S: serde::Serializer>(
    diagnostics: &PublicationDiagnostics,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde::Serialize::serialize(
        &*diagnostics.lock().expect("publication diagnostics lock"),
        serializer,
    )
}

fn deserialize_publication_diagnostics<'de, D>(
    deserializer: D,
) -> Result<PublicationDiagnostics, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let diagnostics = Vec::<String>::deserialize(deserializer)?;
    Ok(PublicationDiagnostics(Arc::new(std::sync::Mutex::new(
        diagnostics,
    ))))
}

/// A database-local key is meaningful only together with its publishing database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogShardRowIdentity {
    pub shard_key: i64,
    pub database: CatalogShardDatabase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogShardDatabase {
    Durable,
    Session,
}

#[derive(Debug, Clone)]
pub struct ActiveSemanticModelShardMetadata {
    /// Named approximate std expectation that selected this activation.
    /// Floor-only requests carry no standard-library link.
    pub standard_library_selection: Option<
        brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximateStandardLibrarySelection,
    >,
    /// One or more activation inputs are approximate, and why. The single
    /// source of the approximate bit: [`Self::approximate`] is its view.
    pub approximation:
        Option<brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReasons>,
    /// This activation used the stdlib's assumed Rust version. The version is
    /// in matched_evidence.toolchain; an observed pin leaves this false even
    /// when dependency-artifact provenance is independently approximate.
    pub assumed_rust_toolchain: bool,
    /// Shared with the catalog's decoded-manifest memo and with every other
    /// shard of the same pack (#3101). Its completeness is the catalog claim;
    /// use [`Self::completeness`] for the authority of this activation.
    pub manifest: Arc<CompiledPackManifest>,
    /// Verified full-manifest private declaration IDs; absent means unknown.
    pub hidden_ids:
        Option<Arc<brokk_bifrost_semantic_model::analyzer::semantic_model::model::HiddenOwnerSet>>,
    pub descriptor: brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledShardDescriptor,
    pub selectors: Vec<brokk_bifrost_semantic_model::analyzer::semantic_model::ActivationSelector>,
    /// Present on catalog activations; standalone decoded test fixtures have no SQL reader.
    pub row_store: Option<CatalogShardRowIdentity>,
    /// Decoded shards keep their exact presence bit and debug-check it against
    /// catalog_semantic_payload_families. Row-backed shards read that family
    /// row: child rows cannot distinguish absent and present-empty payloads.
    pub has_callable_values: bool,
    pub source_kind: CatalogPackSourceKind,
    pub source_id: String,
    pub matched_evidence: SemanticModelActivationEvidence,
    /// Every evidence row that satisfies a highest-rank selector. The legacy
    /// representative above remains the ordinary matcher input; an exact
    /// call-artifact proof must select its own row from this complete set.
    pub matching_evidence: Vec<SemanticModelActivationEvidence>,
    pub evidence_rank: EvidenceRank,
    pub source_rank: u8,
    /// Coordinates alone selected this extraction, and an extraction of the
    /// exact artifact behind every row it matched is also active (#9474). Its
    /// records then contribute as curated facts to that exact extraction.
    pub extraction_deferred: bool,
}

impl ActiveSemanticModelShardMetadata {
    /// Content digest plus audit revision: the member identity every model-set
    /// key uses (#14077). `descriptor.semantic_sha256` stays the verified
    /// content digest.
    pub fn identity(&self) -> String {
        brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::shard_identity(
            &self.descriptor.semantic_sha256,
            self.manifest.provenance.revision.as_deref(),
        )
    }

    /// The shard was selected without exact activation evidence.
    pub fn approximate(&self) -> bool {
        self.approximation.is_some()
    }

    /// A release-approximate Rust std inventory cannot certify absence in the
    /// workspace's toolchain. Target-only approximation keeps its old contract.
    pub fn stdlib_release_inventory_incomplete(&self) -> bool {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReason;
        self.manifest.language == "rust"
            && self.standard_library_selection.is_some()
            && self.approximation.is_some_and(|reasons| {
                reasons.contains(ApproximationReason::StdlibReleaseDiffers)
                    || reasons.contains(ApproximationReason::ToolchainVersionUnknown)
            })
    }

    /// Completeness granted by this activation, without modifying the shared
    /// catalog manifest. A different stdlib release cannot close its inventory.
    pub fn completeness(
        &self,
    ) -> brokk_bifrost_semantic_model::analyzer::semantic_model::Completeness {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::Completeness;
        if self.stdlib_release_inventory_incomplete() {
            Completeness::Partial
        } else {
            self.manifest.completeness
        }
    }

    /// Exhaustive field classification for #13869. New declaration fields must
    /// be classified here before a release-approximate view can compile.
    /// Presence and signature shape stay approximate; whole sets and private
    /// representation cannot certify absence in another release.
    fn withdraw_stdlib_inventory(&self, fact: &mut TypeFact) {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::{
            TypeInteriorMutability, TypeStorageExclusivity, TypeValueSemantics,
        };
        if !self.stdlib_release_inventory_incomplete() {
            return;
        }
        let TypeFact {
            alias_target: _,
            id: _,
            name: _,
            type_kind: _,
            visibility: _,
            tuple_fields,
            is_abstract: _,
            is_sealed: _,
            is_final: _,
            callable_surface_complete,
            jvm_inventory,
            jvm_hierarchy_only: _,
            has_explicit_type_terms: _,
            type_parameters: _,
            enclosing_type_parameters: _,
            type_parameter_kinds: _,
            type_parameter_constraints: _,
            declaration_type_parameter_bounds,
            type_parameter_defaults: _,
            implemented_traits: _,
            implemented_traits_complete,
            generic_trait_impls_complete,
            generic_trait_impls: _,
            underlying_type: _,
            value_semantics,
            ambient_use: _,
            embedded_types: _,
            hierarchy: _,
            runtime_bases,
            aliases: _,
            extension_surfaces: _,
            guard: _,
            rust_stability: _,
            locator: _,
        } = fact;
        *tuple_fields = None;
        *callable_surface_complete = false;
        *jvm_inventory = None;
        *implemented_traits_complete = false;
        *generic_trait_impls_complete = false;
        *runtime_bases = None;
        // A known bound list certifies the absence of `?Sized` (implicit Sized),
        // which another release need not share; return to unknown.
        *declaration_type_parameter_bounds = None;
        if let Some(fact) = value_semantics {
            let TypeValueSemantics {
                copy: _,
                move_semantics: _,
                drop_glue,
                drop_effects,
                drop_review: _,
                interior_mutability,
                storage_exclusivity,
            } = fact;
            *drop_glue = None;
            *drop_effects = None;
            *interior_mutability = interior_mutability.take().and_then(|claim| match claim {
                TypeInteriorMutability::Present => Some(TypeInteriorMutability::Present),
                TypeInteriorMutability::Absent
                | TypeInteriorMutability::DependsOnTypeArguments { which: _ } => None,
            });
            *storage_exclusivity = storage_exclusivity.take().and_then(|claim| match claim {
                TypeStorageExclusivity::Shared => Some(TypeStorageExclusivity::Shared),
                TypeStorageExclusivity::Exclusive
                | TypeStorageExclusivity::DependsOnTypeArguments { which: _ } => None,
            });
        }
    }

    fn withdraw_stdlib_member_inventory(&self, fact: &mut MemberFact) {
        if !self.stdlib_release_inventory_incomplete() {
            return;
        }
        let MemberFact {
            implemented_trait: _,
            self_form: _,
            id: _,
            owner: _,
            name: _,
            member_kind: _,
            visibility: _,
            is_static: _,
            is_abstract: _,
            is_virtual: _,
            non_overridable: _,
            implicit_operation: _,
            explicit_operation: _,
            ambient_use: _,
            value_type: _,
            proxied_type: _,
            callable_family_complete,
            target_independent: _,
            inherent_impl_self_arguments: _,
            inherent_impl_bounds: _,
            exact_return_classes,
            signature: _,
            receiver: _,
            extension_receiver: _,
            extension_receiver_constraints: _,
            aliases: _,
            guard: _,
            rust_stability: _,
            locator: _,
        } = fact;
        *callable_family_complete = false;
        exact_return_classes.clear();
    }

    /// The extraction authority this activation grants. Readers use this,
    /// never the manifest's claim.
    pub fn extraction(
        &self,
    ) -> Option<&brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction> {
        self.manifest
            .extraction
            .as_ref()
            .filter(|_| !self.extraction_deferred)
    }
}

#[derive(Debug)]
pub struct ActiveSemanticModelShard {
    pub metadata: Arc<ActiveSemanticModelShardMetadata>,
    pub decoded: Option<CompiledShard>,
}

/// Metadata projection never requires a decoded payload.
impl std::ops::Deref for ActiveSemanticModelShard {
    type Target = ActiveSemanticModelShardMetadata;

    fn deref(&self) -> &Self::Target {
        &self.metadata
    }
}

/// Payload rule shared by active JVM shards and pinned catalog rows, whose
/// metadata stores the canonical catalog payload name.
#[doc(hidden)]
pub fn jvm_request_owns_payload(payload_kind: &str) -> bool {
    payload_kind
        != brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::payload_kind_name(
            brokk_bifrost_semantic_model::analyzer::semantic_model::PayloadKind::GeneratorRules,
        )
}

impl ActiveSemanticModelShard {
    /// Whether this shard can contribute JVM declaration inventory.
    pub fn is_jvm_declaration_provider(&self) -> bool {
        semantic_pack_realm(&self.manifest.language) == "jvm"
            && self.descriptor.payload_kind
                == brokk_bifrost_semantic_model::analyzer::semantic_model::PayloadKind::DeclarationFacts
    }

    /// The request owner supplies JVM-family shard rows: a JVM-realm shard
    /// whose source kind the request's external selection admits. Generator
    /// rules are a build-time-only payload: overlay construction generates
    /// their facts at activation, outside any request, so they stay with the
    /// activation owner whatever their source kind (#9559).
    pub fn request_owned(&self) -> bool {
        semantic_pack_realm(&self.manifest.language) == "jvm"
            && jvm_request_owns_payload(
                brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::payload_kind_name(
                    self.descriptor.payload_kind,
                ),
            )
            && matches!(
                self.source_kind,
                CatalogPackSourceKind::Generated
                    | CatalogPackSourceKind::Installed
                    | CatalogPackSourceKind::PreShipped
                    | CatalogPackSourceKind::Embedded
            )
    }

    /// Resolver inventory providers are scoped for the JVM projection only.
    /// Other realms retain their semantic pack identity.
    pub fn inventory_provider_id(&self) -> String {
        if semantic_pack_realm(&self.manifest.language) == "jvm" {
            super::model_catalog::jvm_external_provider_id(&self.manifest.semantic_sha256)
        } else {
            self.manifest.semantic_sha256.clone()
        }
    }

    /// Payload readers must make their dependency on decoded data explicit.
    pub fn decoded(&self) -> &CompiledShard {
        self.decoded
            .as_ref()
            .expect("semantic-model shard payload is decoded")
    }

    /// A positive declaration does not assert that its source enumerates the
    /// owner's complete member family. Behavior payloads have no TypeFact and
    /// cannot enter this declaration inventory.
    pub fn admits_jvm_owner_declaration(&self, owner: &TypeFact) -> bool {
        owner.jvm_hierarchy_only.is_none()
            && owner.guard.is_none()
            && matches!(self.manifest.language.as_str(), "java" | "kotlin" | "scala")
    }

    /// Whether this selected source can independently enumerate JVM owners.
    /// Installed sources additionally require an artifact or source owner locator.
    pub fn source_independently_enumerates_jvm_owners(&self) -> bool {
        matches!(
            self.source_kind,
            CatalogPackSourceKind::Generated
                | CatalogPackSourceKind::WorkspaceProduced
                | CatalogPackSourceKind::Installed
        )
    }

    pub fn independently_enumerates_jvm_owner(&self, owner: &TypeFact) -> bool {
        (!matches!(self.manifest.language.as_str(), "java" | "kotlin" | "scala")
            || crate::jvm_external_inventory::effective_jvm_completeness(self)
                == brokk_bifrost_semantic_model::analyzer::semantic_model::Completeness::Complete)
            && owner.guard.is_none()
            && self.source_independently_enumerates_jvm_owners()
            && (self.source_kind != CatalogPackSourceKind::Installed
                || matches!(
                    owner.locator,
                    brokk_bifrost_semantic_model::analyzer::semantic_model::Locator::Artifact { .. }
                        | brokk_bifrost_semantic_model::analyzer::semantic_model::Locator::Source { .. }
                ))
    }

    /// Whether a record is applicable without a selected operation's guard
    /// context. Activation evidence is insufficient to prove a file's own
    /// language version, so every substantive guard stays open here.
    #[doc(hidden)]
    pub fn guard_proves_applicable(&self, guard: Option<&DeclarationGuard>) -> bool {
        guard.is_none_or(|guard| {
            !guard.uninterpreted
                && guard.min_toolchain_version.is_none()
                && guard.max_toolchain_version_exclusive.is_none()
                && guard.required_targets.is_empty()
                && guard.excluded_targets.is_empty()
        })
    }

    /// Whether the evidence this shard activated against proves the guarded
    /// record absent.
    ///
    /// This is the only place a declaration leaves an activated pack. An
    /// unguarded record, and a guard whose constraints the pinned coordinates
    /// satisfy or say nothing about, both stay active (#1899).
    pub fn guard_excludes(&self, guard: Option<&DeclarationGuard>) -> bool {
        guard.is_some_and(|guard| {
            guard.excludes(
                self.matched_evidence
                    .toolchain
                    .as_ref()
                    .and_then(|toolchain| toolchain.version.as_ref()),
                self.matched_evidence.target.as_deref(),
            )
        })
    }
}

/// The shards an activation evaluated and deliberately left out: an
/// incompatible selector, a disabled control, review not granted (including
/// the silent skip of a language-wide pack), or a shadowed duplicate. It is
/// complete, unlike the report, whose explanations are capped. Failures (an
/// unavailable load, a conflicting control) are not exclusions: they leave the
/// activation incomplete, so a pinned shard they cover answers Open.
#[derive(Debug, Clone)]
pub struct ActivationExclusions {
    shards: std::collections::BTreeSet<(String, String)>,
    digest: [u8; 32],
}

impl ActivationExclusions {
    /// Keys are (manifest digest, shard id). The digest is computed once here,
    /// because the JVM request reader keys its membership check by it.
    pub fn new(shards: std::collections::BTreeSet<(String, String)>) -> Self {
        let mut hash = CanonicalHasher::new(b"activation-exclusions-v1");
        for (manifest, shard) in &shards {
            hash.field("manifest", manifest.as_bytes());
            hash.field("shard", shard.as_bytes());
        }
        Self {
            digest: hash.finish(),
            shards,
        }
    }

    /// The key of one excluded shard; `contains` checks the same pair, read
    /// from the catalog's membership rows.
    pub fn key(
        manifest: &CompiledPackManifest,
        descriptor: &brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledShardDescriptor,
    ) -> (String, String) {
        (
            manifest.content_sha256.clone(),
            descriptor.shard_id.as_str().to_owned(),
        )
    }

    pub fn contains(&self, manifest_digest: &str, shard_id: &str) -> bool {
        self.shards
            .contains(&(manifest_digest.to_owned(), shard_id.to_owned()))
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn is_empty(&self) -> bool {
        self.shards.is_empty()
    }

    pub fn retained_bytes(&self) -> u64 {
        self.shards
            .iter()
            .map(|(manifest, shard)| {
                (std::mem::size_of::<(String, String)>()
                    + 64
                    + manifest.capacity()
                    + shard.capacity()) as u64
            })
            .sum()
    }
}

impl Default for ActivationExclusions {
    fn default() -> Self {
        Self::new(Default::default())
    }
}

/// One closed presence question about a selected activation's own rows. The
/// memo key pairs it with the activation's `active_model_set_hash`. A question
/// answered through a request owner is never memoized: a hit would skip the
/// request reader's per-read currentness guard.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PresenceQuestion {
    /// [`ResolvedActiveSemanticModels::declares_type_root`].
    TypeRoot(Box<str>),
    /// [`ResolvedActiveSemanticModels::has_receiverless_procedure_summary_member`].
    ReceiverlessSummaryMember {
        realm: Box<str>,
        owner: Box<str>,
        member: Box<str>,
    },
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for PresenceQuestion {
    fn retained_bytes(&self) -> usize {
        // Each boxed string's inline pointer is already part of `Self`.
        let heap = |text: &str| brokk_bifrost_core::allocation_size::allocation_size(text.len());
        std::mem::size_of::<Self>()
            + match self {
                Self::TypeRoot(root) => heap(root),
                Self::ReceiverlessSummaryMember {
                    realm,
                    owner,
                    member,
                } => heap(realm) + heap(owner) + heap(member),
            }
    }
}

pub type PresenceMemoKey = (Arc<str>, PresenceQuestion);

/// Weak handle to the owner-budgeted region of closed presence answers.
/// Holding a weak region avoids a reference cycle when the activation itself
/// is retained inside the same [`brokk_bifrost_core::retention_budget::RetentionBudget`].
pub struct PresenceMemoHandle {
    model_set_hash: Arc<str>,
    region: brokk_bifrost_core::retention_budget::WeakBudgetRegion<PresenceMemoKey, bool>,
}

impl std::fmt::Debug for PresenceMemoHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresenceMemoHandle")
            .field("model_set_hash", &self.model_set_hash)
            .finish_non_exhaustive()
    }
}

impl PresenceMemoHandle {
    fn retained_bytes(&self) -> u64 {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        (std::mem::size_of::<Self>()
            + self
                .model_set_hash
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<Arc<str>>())) as u64
    }
}

struct ConstructorIndexHandle {
    id: u64,
    flights: constructor_cache::ProviderFlights,
    region: brokk_bifrost_core::retention_budget::WeakBudgetRegion<
        ConstructorIndexKey,
        ConstructorIndex,
    >,
}

impl std::fmt::Debug for ConstructorIndexHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConstructorIndexHandle")
            .field("id", &self.id)
            .finish()
    }
}

impl ConstructorIndexHandle {
    fn retained_bytes(&self) -> u64 {
        (std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>()) as u64
    }

    fn new(
        region: &brokk_bifrost_core::retention_budget::BudgetRegion<
            ConstructorIndexKey,
            ConstructorIndex,
        >,
    ) -> Self {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert_ne!(id, 0, "constructor index identity exhausted");
        Self {
            id,
            flights: constructor_cache::ProviderFlights::default(),
            region: region.downgrade(),
        }
    }
}

type PrivateMembers = HashMap<(usize, String), Vec<Arc<MemberFact>>>;

/// The one owner of activation retention accounting: every field that
/// contributes to [`Self::retained_bytes`] is private, and each mutator calls
/// `sync_retained_bytes`, so `report.retained_bytes` is always the full total.
#[derive(Debug, Default)]
pub struct ResolvedActiveSemanticModels {
    host_activation: Arc<brokk_bifrost_semantic_model::analyzer::semantic_model::HostActivationContext>,
    /// Activation-local content-keyed bits for composed-search table relevance.
    pub search_fill_relevance: Arc<std::sync::Mutex<HashMap<String, bool>>>,
    /// Optional weak handle to the owner-budgeted region of closed row-backed
    /// presence answers ([`PresenceQuestion`]); decoded-only sets need no SQL.
    presence_memo: Option<Arc<PresenceMemoHandle>>,
    constructor_index: Option<Arc<ConstructorIndexHandle>>,
    /// Pure digest of the immutable physical request-owned shard view.
    pub request_view_digest: std::sync::OnceLock<[u8; 32]>,
    preparation_failures: Vec<
        brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::RecordedPreparationFailure,
    >,
    #[doc(hidden)]
    pub charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    #[cfg(any(test, feature = "test-support"))]
    test_question_reader: Option<TestQuestionReader>,
    pub active_model_set_hash: String,
    #[doc(hidden)]
    pub source_reader: Option<Arc<dyn ActivationCatalogReader>>,
    #[doc(hidden)]
    request_source: Option<Arc<dyn RequestRowReaderSource>>,
    pub shards: Vec<Arc<ActiveSemanticModelShard>>,
    // Only visible owners whose public hierarchy was redacted. These originals
    // are reached through the provider-bound hierarchy capability.
    original_hierarchy_owners: Arc<std::collections::HashMap<(usize, String), Arc<TypeFact>>>,
    private_members: Arc<PrivateMembers>,
    /// Each shard's `inventory_provider_id`, by position. An id is a digest of
    /// the shard's manifest, and every typed source gates its providers several
    /// times, so hashing them on each gate dominated JVM point resolution (#15340).
    inventory_provider_ids: Arc<[String]>,
    pub indexes: MatcherIndexes,
    pub extraction_gaps: Vec<Arc<ActivePackExtractionGap>>,
    pub extraction_gaps_by_declaration: HashMap<String, Vec<usize>>,
    /// The manifest `semantic_sha256` of every active artifact extraction
    /// whose accounting names each loss as a warning-grade, declaration-scoped
    /// gap (`pack_is_activation_ready`, with no rejected source entry). A
    /// partial pack listed here lost nothing about a declaration that no
    /// extraction gap names. An activation built without accounting lists
    /// none, which proves nothing.
    pub packs_naming_every_loss: HashSet<String>,
    /// JVM generated pack semantic digests whose completeness requires a receipt.
    pub packs_requiring_loss_receipt: HashSet<String>,
    excluded_shards: ActivationExclusions,
    /// The activation's bytes before it adds the fields it owns: shards,
    /// indexes and host activation, as the builder measured them.
    base_retained_bytes: u64,
    /// Its `retained_bytes` is [`Self::retained_bytes`], never the base.
    report: SemanticModelActivationReport,
}

impl Clone for ResolvedActiveSemanticModels {
    /// Cloned collections carry their own capacities, so the clone re-measures.
    fn clone(&self) -> Self {
        let mut clone = Self {
            host_activation: self.host_activation.clone(),
            search_fill_relevance: self.search_fill_relevance.clone(),
            presence_memo: self.presence_memo.clone(),
            constructor_index: self
                .constructor_index
                .as_ref()
                .and_then(|handle| handle.region.upgrade())
                .map(|region| Arc::new(ConstructorIndexHandle::new(&region))),
            request_view_digest: self.request_view_digest.clone(),
            preparation_failures: self.preparation_failures.clone(),
            charge: self.charge.clone(),
            #[cfg(any(test, feature = "test-support"))]
            test_question_reader: self.test_question_reader.clone(),
            active_model_set_hash: self.active_model_set_hash.clone(),
            source_reader: self.source_reader.clone(),
            request_source: self.request_source.clone(),
            shards: self.shards.clone(),
            original_hierarchy_owners: self.original_hierarchy_owners.clone(),
            private_members: self.private_members.clone(),
            inventory_provider_ids: self.inventory_provider_ids.clone(),
            indexes: self.indexes.clone(),
            extraction_gaps: self.extraction_gaps.clone(),
            extraction_gaps_by_declaration: self.extraction_gaps_by_declaration.clone(),
            packs_naming_every_loss: self.packs_naming_every_loss.clone(),
            packs_requiring_loss_receipt: self.packs_requiring_loss_receipt.clone(),
            excluded_shards: self.excluded_shards.clone(),
            base_retained_bytes: self.base_retained_bytes,
            report: self.report.clone(),
        };
        clone.sync_retained_bytes();
        clone
    }
}

// A test-only extra owner at the existing SQL row-reader boundary. It can fail
// one question after binding while preserving real rows from another reader.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
struct TestQuestionReader(Arc<dyn CatalogRowReader + Send + Sync>);

#[cfg(any(test, feature = "test-support"))]
impl std::fmt::Debug for TestQuestionReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestQuestionReader")
    }
}

pub struct RowOwners {
    pub readers: Vec<Arc<dyn CatalogRowReader + Send + Sync>>,
    pub jvm_open: Option<FamilyOpen>,
    pub jvm_binding: Option<crate::model_catalog::ReaderBinding>,
    /// Positions in `readers`; one reader may own both parts.
    activation_index: Option<usize>,
    request_index: Option<usize>,
}

/// [`ResolvedActiveSemanticModels::activation_owned`]: the build-time questions,
/// answered by [`ResolvedActiveSemanticModels::activation_row_owners`].
pub struct ActivationOwned<'a>(&'a ResolvedActiveSemanticModels);

impl<'a> ActivationOwned<'a> {
    pub fn types_with_id(&self, id: &str) -> SemanticModelMatch<TypeFact> {
        self.0
            .types_with_id_owned(id, || self.0.activation_row_owners())
    }

    pub fn members_with_id(&self, id: &str) -> SemanticModelMatch<MemberFact> {
        self.0
            .members_with_id_owned(id, || self.0.activation_row_owners())
    }

    pub fn relations_with_id(&self, id: &str) -> SemanticModelMatch<RelationFact> {
        self.0
            .relations_with_id_owned(id, || self.0.activation_row_owners())
    }

    pub fn all_type_records_with_id(
        &self,
        id: &str,
    ) -> FamilyRows<impl Iterator<Item = ActivatedSemanticModelRecord<TypeFact>> + 'a> {
        let active = self.0;
        active.all_type_records_with_id_owned(id, || active.activation_row_owners())
    }

    pub fn all_member_records_with_id(
        &self,
        id: &str,
    ) -> FamilyRows<impl Iterator<Item = ActivatedSemanticModelRecord<MemberFact>> + 'a> {
        let active = self.0;
        active.all_member_records_with_id_owned(id, || active.activation_row_owners())
    }
}

/// Select the owner of a shard independently of reader availability. An open
/// request part therefore never transfers its shards to the activation.
pub fn shard_owner_index(
    shard: &ActiveSemanticModelShard,
    activation_index: Option<usize>,
    request_index: Option<usize>,
) -> Option<usize> {
    if shard.request_owned() {
        request_index
    } else {
        activation_index
    }
}

impl RowOwners {
    /// Whether the reader at `index` answers for `shard`. Every shard has one
    /// owner, so a row read through any other reader is dropped. With the JVM
    /// part open no reader answers for request-owned shards.
    pub fn owns(&self, index: usize, shard: &ActiveSemanticModelShard) -> bool {
        shard_owner_index(shard, self.activation_index, self.request_index) == Some(index)
    }
}

impl brokk_bifrost_core::retention_budget::SelfCharged for ResolvedActiveSemanticModels {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        &self.charge
    }
}

fn hidden_inventory_retained_bytes(shards: &[Arc<ActiveSemanticModelShard>]) -> u64 {
    let mut seen = std::collections::HashSet::new();
    shards
        .iter()
        .filter_map(|shard| shard.hidden_ids.as_ref())
        .filter(|ids| seen.insert(Arc::as_ptr(ids)))
        .map(|ids| ids.retained_bytes() as u64)
        .sum()
}

fn projected_hierarchy_bytes(shards: &[Arc<ActiveSemanticModelShard>]) -> u64 {
    let mut bytes = 0u64;
    for shard in shards {
        if shard.manifest.schema_version < 48 {
            continue;
        }
        let Some((types, members, relations)) = shard
            .decoded
            .as_ref()
            .and_then(|shard| shard.payload().declaration_facts())
        else {
            continue;
        };
        // The public payload clones the three Arc vectors when any record is
        // redacted; private maps retain only pointers and owner keys. Charge a
        // conservative bound before allocating either representation.
        bytes = bytes.saturating_add(
            ((types.len() + members.len() + relations.len()) * std::mem::size_of::<usize>() * 2)
                as u64,
        );
        for fact in types {
            if fact.jvm_hierarchy_only.is_some() {
                bytes = bytes.saturating_add((fact.id.len() * 2 + 256) as u64);
                continue;
            }
            let mut affected = shard.hidden_ids.is_none()
                && (fact.callable_surface_complete
                    || fact
                        .jvm_inventory
                        .as_ref()
                        .is_some_and(|inventory| inventory.callables_complete));
            for edge in fact.hierarchy.iter().chain(
                fact.jvm_inventory
                    .iter()
                    .flat_map(|inventory| &inventory.supertypes),
            ) {
                affected |= shard.hidden_ids.as_ref().is_none_or(|hidden| {
                    brokk_bifrost_semantic_model::analyzer::semantic_model::model::hierarchy_target_is_hidden(&edge.target, hidden)
                });
            }
            affected |= fact.jvm_inventory.as_ref().is_some_and(|inventory| {
                inventory.nested_types.iter().any(|nested| {
                    shard
                        .hidden_ids
                        .as_ref()
                        .is_none_or(|hidden| hidden.fqns.contains(&nested.owner_fqn))
                })
            });
            if affected {
                bytes = bytes.saturating_add(
                    (serde_json::to_vec(fact.as_ref())
                        .expect("type fact serializes")
                        .len() as u64)
                        .saturating_mul(3)
                        .saturating_add(std::mem::size_of::<TypeFact>() as u64)
                        .saturating_add(fact.id.capacity() as u64)
                        .saturating_add(128),
                );
            }
        }
        for member in members {
            // Includes a potential private map bucket and its owner key.
            bytes = bytes.saturating_add((member.owner.len() * 2 + 128) as u64);
        }
    }
    bytes
}

enum RubySummaryDomainMatch {
    Match,
    WrongDomain,
    Unknown,
    Ambiguous,
}

fn ruby_summary_domain_match(
    explicit: Option<bool>,
    domains: u8,
    selected: Option<bool>,
    qualified: bool,
    workspace_domains: Option<
        brokk_bifrost_semantic_model::analyzer::semantic_model::RubyWorkspaceMemberDomains,
    >,
) -> RubySummaryDomainMatch {
    let expected = match explicit {
        Some(domain) => Some(domain),
        None if !qualified && domains == 0 => None, // Legacy module-level summaries.
        None if domains == 3 => return RubySummaryDomainMatch::Ambiguous,
        None => match domains
            | match workspace_domains {
                Some(workspace) => workspace.bits(),
                None => return RubySummaryDomainMatch::Unknown,
            } {
            0 => return RubySummaryDomainMatch::Unknown,
            1 => Some(false),
            2 => Some(true),
            _ => return RubySummaryDomainMatch::Ambiguous,
        },
    };
    match (expected, selected) {
        (Some(_), None) => RubySummaryDomainMatch::Unknown,
        (Some(expected), Some(actual)) if expected != actual => RubySummaryDomainMatch::WrongDomain,
        _ => RubySummaryDomainMatch::Match,
    }
}

fn finish_ruby_summary_domain_match(
    matched: &mut ProcedureSummaryMatch,
    domain_open: Option<FamilyOpen>,
    conflict: bool,
    unknown: bool,
) {
    let mut open = match matched.disposition {
        SemanticModelMatchDisposition::Open(open) => Some(open),
        _ => None,
    };
    if let Some(domain_open) = domain_open {
        open = Some(open.map_or(domain_open, |previous| previous.merge(domain_open)));
    }
    if unknown {
        let unknown =
            FamilyOpen::content_for_realm("Ruby summary member domain is not proven", "ruby");
        open = Some(open.map_or(unknown, |previous| previous.merge(unknown)));
    }
    if let Some(open) = open {
        matched.disposition = SemanticModelMatchDisposition::Open(open);
        matched.applicability = ProcedureSummaryApplicability::Incomplete;
    } else if conflict {
        // Grammar conflicts can have fewer than two surviving records. Their
        // effects cannot be coalesced into an exact summary.
        matched.disposition = SemanticModelMatchDisposition::Conflict;
        matched.applicability = ProcedureSummaryApplicability::Incomplete;
    }
}

impl ResolvedActiveSemanticModels {
    pub fn with_host_activation(
        mut self,
        host: Arc<brokk_bifrost_semantic_model::analyzer::semantic_model::HostActivationContext>,
    ) -> Self {
        self.host_activation = host;
        self
    }
    pub fn host_activation(
        &self,
    ) -> &Arc<brokk_bifrost_semantic_model::analyzer::semantic_model::HostActivationContext> {
        &self.host_activation
    }

    /// Construct an activation before installing its optional request owner.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        active_model_set_hash: String,
        source_reader: Option<Arc<dyn ActivationCatalogReader>>,
        shards: Vec<Arc<ActiveSemanticModelShard>>,
        mut indexes: MatcherIndexes,
        extraction_gaps: Vec<Arc<ActivePackExtractionGap>>,
        extraction_gaps_by_declaration: HashMap<String, Vec<usize>>,
        excluded_shards: ActivationExclusions,
        report: SemanticModelActivationReport,
    ) -> Self {
        // Normalize the activation-owned payload, never the shared catalog.
        // Direct decoded readers and SQL materialization must expose the same view.
        let shards: Vec<_> = shards
            .into_iter()
            .map(|shard| {
                if !shard.stdlib_release_inventory_incomplete() || shard.decoded.is_none() {
                    return shard;
                }
                let mut decoded = shard.decoded.clone();
                if let Some(decoded) = &mut decoded {
                    decoded.withdraw_declaration_completeness();
                    if let brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledPayload::DeclarationFacts {
                        types,
                        members,
                        ..
                    } = &mut decoded.payload
                    {
                        for fact in types {
                            shard.metadata.withdraw_stdlib_inventory(Arc::make_mut(fact));
                        }
                        for member in members {
                            shard.metadata.withdraw_stdlib_member_inventory(Arc::make_mut(member));
                        }
                    }
                }
                Arc::new(ActiveSemanticModelShard {
                    metadata: Arc::clone(&shard.metadata),
                    decoded,
                })
            })
            .collect();
        let mut originals = std::collections::HashMap::new();
        let mut private_members: HashMap<(usize, String), Vec<Arc<MemberFact>>> =
            HashMap::default();
        let mut position_maps = HashMap::default();
        let projection_bytes = projected_hierarchy_bytes(&shards);
        let shards: Vec<_> = shards.into_iter().enumerate().map(|(index, shard)| {
            if shard.manifest.schema_version < 48 || shard.decoded.is_none() { return shard; }
            let mut decoded = shard.decoded.clone().expect("decoded shard checked");
            let mut changed = false;
            if let brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledPayload::DeclarationFacts { types, members, relations, .. } = &mut decoded.payload {
                let hidden: HashSet<String> = types.iter().filter(|fact| fact.jvm_hierarchy_only.is_some()).map(|fact| fact.id.clone()).collect();
                let mut hidden_record_ids = hidden.clone();
                for member in members.iter().filter(|member| hidden.contains(&member.owner)) {
                    hidden_record_ids.insert(member.id.clone());
                    private_members.entry((index, member.owner.clone())).or_default().push(Arc::clone(member));
                }
                for fact in types.iter().filter(|fact| hidden.contains(&fact.id)) {
                    originals.insert((index, fact.id.clone()), Arc::clone(fact));
                    if let Some(inventory) = &fact.jvm_inventory {
                        hidden_record_ids.extend(inventory.additional_members.iter().map(|member| member.id.clone()));
                    }
                }
                let keep_relation = |relation: &Arc<RelationFact>| !hidden_record_ids.contains(&relation.from) && !hidden_record_ids.contains(&relation.to) && shard.hidden_ids.as_ref().is_some_and(|ids| !ids.contains(&relation.from) && !ids.contains(&relation.to));
                let type_map = types.iter().any(|fact| hidden.contains(&fact.id)).then(|| retained_positions(types.iter().map(|fact| !hidden.contains(&fact.id))));
                let member_map = members.iter().any(|member| hidden.contains(&member.owner)).then(|| retained_positions(members.iter().map(|member| !hidden.contains(&member.owner))));
                let relation_map = relations.iter().any(|relation| !keep_relation(relation)).then(|| retained_positions(relations.iter().map(&keep_relation)));
                if type_map.is_some() || member_map.is_some() || relation_map.is_some() {
                    position_maps.insert(index, DeclarationPositionMaps { types: type_map, members: member_map, relations: relation_map });
                    types.retain(|fact| !hidden.contains(&fact.id));
                    members.retain(|member| !hidden.contains(&member.owner));
                    relations.retain(keep_relation);
                    changed = true;
                }
                for fact in types {
                    if fact.jvm_hierarchy_only.is_some() { continue; }
                    let mut projected = fact.as_ref().clone();
                    let projected_changed = if let Some(hidden) = &shard.hidden_ids {
                        brokk_bifrost_semantic_model::analyzer::semantic_model::model::redact_hidden_type_fact(&mut projected, hidden)
                    } else {
                        let mut missing = brokk_bifrost_semantic_model::analyzer::semantic_model::model::HiddenOwnerSet::default();
                        if let Some(inventory) = &projected.jvm_inventory {
                            missing.fqns.extend(inventory.nested_types.iter().map(|nested| nested.owner_fqn.clone()));
                        }
                        for edge in projected.hierarchy.iter().chain(projected.jvm_inventory.iter().flat_map(|inventory| &inventory.supertypes)) {
                            brokk_bifrost_semantic::analyzer::semantic::common::visit_type_refs(std::iter::once(&edge.target), |part| match part {
                                TypeRef::Declared { id, .. } => { missing.ids.insert(id.clone()); },
                                TypeRef::Named { name, .. } => { missing.fqns.insert(name.clone()); },
                                _ => {}
                            });
                        }
                        let redacted = brokk_bifrost_semantic_model::analyzer::semantic_model::model::redact_hidden_type_fact(&mut projected, &missing);
                        let was_complete = projected.callable_surface_complete || projected.jvm_inventory.as_ref().is_some_and(|inventory| inventory.callables_complete);
                        projected.callable_surface_complete = false;
                        if let Some(inventory) = &mut projected.jvm_inventory { inventory.callables_complete = false; }
                        redacted || was_complete
                    };
                    if projected_changed {
                        originals.insert((index, fact.id.clone()), Arc::clone(fact));
                        *fact = Arc::new(projected);
                        changed = true;
                    }
                }
            }
            if changed { Arc::new(ActiveSemanticModelShard { metadata: Arc::clone(&shard.metadata), decoded: Some(decoded) }) } else { shard }
        }).collect();
        indexes.remap_declaration_positions(&position_maps);
        let inventory_provider_ids: Vec<_> = shards
            .iter()
            .map(|shard| shard.inventory_provider_id())
            .collect();
        // Provider-local owner order is meaningful within a single realm.
        // Request ownership is JVM-only (see `request_owned`).
        let mut provider_realms = HashMap::default();
        for (shard, provider) in shards.iter().zip(&inventory_provider_ids) {
            let realm = semantic_pack_realm(&shard.manifest.language);
            if let Some(previous) = provider_realms.insert(provider, realm) {
                assert_eq!(previous, realm, "inventory provider spans semantic realms");
            }
        }
        let hidden_inventory_bytes = hidden_inventory_retained_bytes(&shards);
        let mut active = Self {
            host_activation: Default::default(),
            active_model_set_hash,
            #[cfg(any(test, feature = "test-support"))]
            test_question_reader: None,
            source_reader,
            shards,
            original_hierarchy_owners: Arc::new(originals),
            private_members: Arc::new(private_members),
            inventory_provider_ids: inventory_provider_ids.into(),
            indexes,
            extraction_gaps,
            extraction_gaps_by_declaration,
            packs_naming_every_loss: HashSet::default(),
            packs_requiring_loss_receipt: HashSet::default(),
            excluded_shards,
            base_retained_bytes: report
                .retained_bytes
                .saturating_add(projection_bytes)
                .saturating_add(hidden_inventory_bytes),
            report,
            charge: Default::default(),
            request_source: None,
            request_view_digest: Default::default(),
            search_fill_relevance: Default::default(),
            presence_memo: Default::default(),
            constructor_index: None,
            preparation_failures: Vec::new(),
        };
        active.sync_retained_bytes();
        active
    }

    pub fn preparation_failures(
        &self,
    ) -> &[brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::RecordedPreparationFailure]
{
        &self.preparation_failures
    }

    pub fn set_preparation_failures(
        &mut self,
        failures: Vec<
            brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::RecordedPreparationFailure,
        >,
    ) {
        self.preparation_failures = failures;
        self.sync_retained_bytes();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn push_preparation_failure(
        &mut self,
        failure: brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::RecordedPreparationFailure,
    ) {
        self.preparation_failures.push(failure);
        self.sync_retained_bytes();
    }

    /// Transplant another activation's report in a fixture. The report's total
    /// becomes this activation's base, then the owned fields are added again.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_report_for_test(&mut self, report: SemanticModelActivationReport) {
        self.base_retained_bytes = report.retained_bytes;
        self.report = report;
        self.sync_retained_bytes();
    }

    pub fn excluded_shards(&self) -> &ActivationExclusions {
        &self.excluded_shards
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_excluded_shards(&mut self, excluded_shards: ActivationExclusions) {
        self.excluded_shards = excluded_shards;
        self.sync_retained_bytes();
    }

    /// Every defining provider in this activation, including metadata-only shards.
    pub fn model_provider_selection(
        &self,
    ) -> brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::ModelProviderSelection
    {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::{
            ModelProvider, ModelProviderSelection,
        };
        ModelProviderSelection::new(self.shards.iter().map(|shard| ModelProvider {
            pack_id: shard.manifest.pack_id.clone(),
            pack_version: shard.manifest.version.clone(),
            pack_digest: shard.manifest.semantic_sha256.clone(),
        }))
    }

    /// Whether the activation owner answers for `shard`: always for an
    /// activation-owned shard, and for a request-owned one only while the
    /// request source reads through the activation reader (or there is none).
    pub fn activation_owns(&self, shard: &ActiveSemanticModelShard) -> bool {
        let request_index = self
            .request_source()
            .is_none_or(|source| source.reads_through_activation())
            .then_some(0);
        shard_owner_index(shard, Some(0), request_index) == Some(0)
    }

    /// Each shard with its inventory provider id.
    pub fn shards_with_inventory_provider_ids(
        &self,
    ) -> impl Iterator<Item = (&ActiveSemanticModelShard, &str)> {
        assert_eq!(self.shards.len(), self.inventory_provider_ids.len());
        self.shards
            .iter()
            .zip(self.inventory_provider_ids.iter())
            .map(|(shard, id)| {
                debug_assert_eq!(*id, shard.inventory_provider_id());
                (shard.as_ref(), id.as_str())
            })
    }

    /// Admit request-owned inventory only after publication by this request.
    /// Ownership is conservative: any request-owned shard naming an id gates it.
    pub fn gate_inventory_providers(&self, providers: &mut Vec<String>) -> Option<FamilyOpen> {
        let owned = self
            .shards_with_inventory_provider_ids()
            .filter(|(shard, _)| shard.request_owned())
            .map(|(_, id)| id)
            .collect::<std::collections::HashSet<_>>();
        if owned.is_empty() {
            return None;
        }
        let bound = self
            .request_source()
            .ok_or_else(|| FamilyOpen::jvm("JVM inventory request owner unavailable"))
            .and_then(|source| source.jvm_reader(self));
        match bound {
            Ok(owner) => {
                providers.retain(|id| {
                    !owned.contains(id.as_str())
                        || owner.certified_providers.contains(id)
                        || owner.uncertified_providers.contains(id)
                });
                None
            }
            Err(open) => {
                providers.retain(|id| !owned.contains(id.as_str()));
                Some(open)
            }
        }
    }

    pub fn shard_row_reader(
        &self,
        shard: &ActiveSemanticModelShard,
    ) -> Result<Arc<dyn CatalogRowReader + Send + Sync>, FamilyOpen> {
        if shard.request_owned()
            && let Some(source) = self.request_source()
        {
            return source.jvm_reader(self).map(|owner| owner.reader);
        }
        Ok(self
            .source_reader
            .as_ref()
            .expect("row-backed set has activation reader")
            .clone())
    }

    /// Admit a distinct JVM request owner only for a JVM question.
    pub fn request_jvm_open(&self, language: &str) -> Option<FamilyOpen> {
        if semantic_pack_realm(language) != "jvm" {
            return None;
        }
        self.request_source()
            .filter(|source| !source.reads_through_activation())
            .and_then(|source| source.jvm_reader(self).err())
    }

    pub fn question_row_owners(&self, realm: Option<&str>) -> RowOwners {
        let activation_owns_realm = realm != Some("jvm")
            || self.shards.iter().any(|shard| {
                semantic_pack_realm(&shard.manifest.language) == "jvm" && !shard.request_owned()
            });
        let mut readers: Vec<Arc<dyn CatalogRowReader + Send + Sync>> = Vec::new();
        let mut activation_index = None;
        if activation_owns_realm
            && self.shards.iter().any(|shard| self.activation_owns(shard))
            && let Some(reader) = &self.source_reader
        {
            activation_index = Some(readers.len());
            readers.push(reader.clone());
        }
        let mut jvm_open = None;
        let mut jvm_binding = None;
        let mut request_index = None;
        // The request owner is consulted even when the activation holds no
        // request-owned shard: its bind is also the check that the request's
        // JVM selection matches the activation, so a selection the activation
        // lacks answers Open instead of a complete empty answer.
        if realm.is_none() || realm == Some("jvm") {
            let jvm = self
                .request_source()
                .map(|source| {
                    source.jvm_reader(self).map(|owner| {
                        jvm_binding = Some(owner.binding);
                        owner.reader
                    })
                })
                .unwrap_or_else(|| {
                    Ok(self
                        .source_reader
                        .as_ref()
                        .expect("row-backed set has activation reader")
                        .clone())
                });
            match jvm {
                Ok(reader) => {
                    request_index = Some(
                        readers
                            .iter()
                            .position(|existing| {
                                Arc::as_ptr(existing) as *const ()
                                    == Arc::as_ptr(&reader) as *const ()
                            })
                            .unwrap_or_else(|| {
                                readers.push(reader);
                                readers.len() - 1
                            }),
                    );
                }
                Err(open) => jvm_open = Some(open),
            }
        }
        RowOwners {
            readers,
            jvm_open,
            jvm_binding,
            activation_index,
            request_index,
        }
    }

    /// The owners of a read made outside any request, at activation or overlay
    /// build: the activation reader alone. It answers for the shards the
    /// activation owns, which is every shard while the request source reads
    /// through the activation. With a real request owner the request-owned
    /// shards are not part of such a read at all, so they are excluded rather
    /// than Open, and the request owner is never consulted (#9559).
    pub fn activation_row_owners(&self) -> RowOwners {
        let reader = self
            .source_reader
            .as_ref()
            .expect("row-backed set has activation reader");
        let has_owned_shards = self.shards.iter().any(|shard| self.activation_owns(shard));
        let owns_request_shards = self
            .request_source()
            .is_none_or(|source| source.reads_through_activation());
        RowOwners {
            readers: if has_owned_shards {
                vec![reader.clone()]
            } else {
                Vec::new()
            },
            jvm_open: None,
            jvm_binding: None,
            activation_index: has_owned_shards.then_some(0),
            request_index: (has_owned_shards && owns_request_shards).then_some(0),
        }
    }

    /// The questions overlay construction asks, answered on the activation
    /// owner only.
    pub fn activation_owned(&self) -> ActivationOwned<'_> {
        ActivationOwned(self)
    }

    /// The activation's own reader, for the callable-value and Go source reads
    /// that are not catalog row questions.
    #[doc(hidden)]
    pub fn activation_reader(&self) -> Option<&dyn ActivationCatalogReader> {
        self.source_reader.as_deref()
    }

    #[doc(hidden)]
    pub fn install_request_source(
        &mut self,
        source: Option<Arc<dyn RequestRowReaderSource>>,
    ) -> Result<(), CatalogError> {
        let through_activation = source
            .as_ref()
            .is_none_or(|source| source.reads_through_activation());
        debug_assert!(
            through_activation
                || self.shards.iter().all(|shard| {
                    shard_owner_index(shard, Some(0), Some(1)) != Some(1) || shard.decoded.is_none()
                }),
            "distinct request owner has decoded shards: {:?}",
            self.shards
                .iter()
                .filter(|shard| {
                    shard_owner_index(shard, Some(0), Some(1)) == Some(1) && shard.decoded.is_some()
                })
                .map(|shard| &shard.manifest.pack_id)
                .collect::<Vec<_>>()
        );
        let was_distinct = self
            .request_source
            .as_ref()
            .is_some_and(|source| !source.reads_through_activation());
        if (!through_activation || was_distinct)
            && let Some(reader) = &self.source_reader
        {
            let request_index = through_activation.then_some(0);
            let keys = self
                .shards
                .iter()
                .filter(|shard| shard_owner_index(shard, Some(0), request_index) == Some(0))
                .filter_map(|shard| shard.row_store)
                .collect::<Vec<_>>();
            let replacement = reader.reopen_with_shard_keys(&keys)?;
            self.source_reader = Some(replacement);
        }
        self.request_source = source;
        Ok(())
    }

    /// Replace only the request source with its already-bound equivalent.
    /// Unlike installation, freezing preserves the activation reader snapshot.
    #[doc(hidden)]
    pub fn with_frozen_request_source(&self, source: Arc<dyn RequestRowReaderSource>) -> Self {
        assert_eq!(
            source.reads_through_activation(),
            self.request_source()
                .is_none_or(|source| source.reads_through_activation())
        );
        let mut frozen = self.clone();
        frozen.constructor_index = self.constructor_index.clone();
        frozen.request_source = Some(source);
        frozen.sync_retained_bytes();
        frozen
    }

    #[doc(hidden)]
    pub fn attach_constructor_index(
        &mut self,
        region: &brokk_bifrost_core::retention_budget::BudgetRegion<
            ConstructorIndexKey,
            ConstructorIndex,
        >,
    ) {
        self.constructor_index = Some(Arc::new(ConstructorIndexHandle::new(region)));
        self.sync_retained_bytes();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn constructor_index_waiters_for_test(&self) -> usize {
        self.constructor_index
            .as_ref()
            .map_or(0, |index| index.flights.waiting())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn constructor_index_postings_for_test(
        &self,
        owner: &ActivatedSemanticModelRecord<TypeFact>,
    ) -> Option<usize> {
        let position = self
            .shards
            .iter()
            .position(|shard| Arc::ptr_eq(shard, &owner.shard))?;
        let handle = self.constructor_index.as_ref()?;
        let region = handle.region.upgrade()?;
        let key = (handle.id, self.inventory_provider_ids[position].clone());
        Some(region.get(&key)?.posting_count)
    }

    /// Attach the owner-budgeted region that caches this activation's closed
    /// row-backed [`PresenceQuestion`] answers.
    #[doc(hidden)]
    pub fn attach_presence_memo(
        &mut self,
        region: &brokk_bifrost_core::retention_budget::BudgetRegion<PresenceMemoKey, bool>,
    ) {
        self.presence_memo = Some(Arc::new(PresenceMemoHandle {
            model_set_hash: Arc::from(self.active_model_set_hash.as_str()),
            region: region.downgrade(),
        }));
        self.sync_retained_bytes();
    }

    /// Add a row-question owner without changing the immutable selected model
    /// set. Only fixture construction may install this failure-injection seam.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_with_question_reader(
        &self,
        reader: Arc<dyn CatalogRowReader + Send + Sync>,
    ) -> Self {
        let mut active = self.clone();
        active.test_question_reader = Some(TestQuestionReader(reader));
        active.presence_memo = None;
        active.sync_retained_bytes();
        active
    }

    pub fn request_source(&self) -> Option<&Arc<dyn RequestRowReaderSource>> {
        self.request_source.as_ref()
    }

    pub fn active_model_set_hash(&self) -> &str {
        &self.active_model_set_hash
    }

    pub fn shards(&self) -> Vec<Arc<ActiveSemanticModelShard>> {
        self.shards.clone()
    }

    /// Project candidate names for result-contract source binding, in shard
    /// and payload order. Callers deduplicate the projected inventory.
    pub fn result_contract_name_inventory(
        &self,
    ) -> FamilyRows<Vec<(String, String, bool, CallableArity)>> {
        let mut result = FamilyRows::complete(Vec::new());
        for shard in &self.shards {
            let targets = if shard.decoded.is_none()
                && shard.descriptor.payload_kind
                    == brokk_bifrost_semantic_model::analyzer::semantic_model::PayloadKind::ProcedureSummaries
            {
                match self.shard_summary_targets(
                    shard,
                    "SUMMARY_CONTRACT_TARGETS_BY_SHARD",
                    statements::SUMMARY_CONTRACT_TARGETS_BY_SHARD,
                ) {
                    Ok(targets) => Some(targets),
                    Err(open) => {
                        let previous = result.jvm_open.get_or_insert(open);
                        *previous = previous.merge(open);
                        continue;
                    }
                }
            } else {
                None
            };
            let rows = targets.map(|targets| {
                targets
                    .into_iter()
                    .filter_map(|record| {
                        let (_, member) = authored_procedure_target_identity_for_pack(
                            &shard.manifest.language,
                            shard.manifest.schema_version,
                            &record.1.path,
                            &record.1.symbol,
                        )?;
                        Some((
                            shard.manifest.language.clone(),
                            member.to_owned(),
                            record.1.has_receiver,
                            record.1.callable_arity(),
                        ))
                    })
                    .collect()
            });
            result.rows.extend(query_or_posting(
                rows,
                shard
                    .decoded
                    .as_ref()
                    .and_then(|decoded| decoded.payload().procedure_summaries())
                    .into_iter()
                    .flatten()
                    .filter_map(|summary| {
                        if summary.result_contracts.is_empty()
                            && (summary.completeness
                                == brokk_bifrost_semantic_model::analyzer::semantic_model::Completeness::Complete
                                || summary.normal_continuation_absent)
                        {
                            return None;
                        }
                        let (_, member) = authored_procedure_target_identity_for_pack(
                            &shard.manifest.language,
                            shard.manifest.schema_version,
                            &summary.target.path,
                            &summary.target.symbol,
                        )?;
                        Some((
                            shard.manifest.language.clone(),
                            member.to_owned(),
                            summary.target.has_receiver,
                            summary.target.callable_arity(),
                        ))
                    }),
            ));
        }
        result
    }

    /// Stream the authored-target census one summary-bearing shard at a time,
    /// in activation and canonical payload order. Present-empty summary payloads
    /// still invoke the visitor; absent payloads do not. Every shard that
    /// answers is visited; `Err` means a JVM-family shard's targets were open
    /// and the census is partial.
    pub fn visit_procedure_summary_targets(
        &self,
        visit: impl FnMut(&str, &str, &mut dyn Iterator<Item = (&str, &CompiledProcedureTarget)>),
    ) -> Result<(), FamilyOpen> {
        self.visit_procedure_summary_targets_filtered(None, visit)
    }

    /// Visit only shards of the exact language; other shard readers are never opened.
    pub fn visit_procedure_summary_targets_for_language(
        &self,
        language: &str,
        visit: impl FnMut(&str, &str, &mut dyn Iterator<Item = (&str, &CompiledProcedureTarget)>),
    ) -> Result<(), FamilyOpen> {
        self.visit_procedure_summary_targets_filtered(Some(language), visit)
    }

    fn visit_procedure_summary_targets_filtered(
        &self,
        language: Option<&str>,
        mut visit: impl FnMut(&str, &str, &mut dyn Iterator<Item = (&str, &CompiledProcedureTarget)>),
    ) -> Result<(), FamilyOpen> {
        let mut open = None;
        for shard in &self.shards {
            if language.is_some_and(|language| shard.manifest.language != language) {
                continue;
            }
            if let Some(decoded) = &shard.decoded {
                if let Some(summaries) = decoded.payload().procedure_summaries() {
                    let mut targets = summaries
                        .iter()
                        .map(|summary| (summary.id.as_str(), &summary.target));
                    visit(
                        &shard.manifest.content_sha256,
                        &shard.manifest.language,
                        &mut targets,
                    );
                }
            } else if shard.descriptor.payload_kind
                == brokk_bifrost_semantic_model::analyzer::semantic_model::PayloadKind::ProcedureSummaries
            {
                let records = match self.shard_summary_targets(
                    shard,
                    "SUMMARY_TARGETS_BY_SHARD",
                    statements::SUMMARY_TARGETS_BY_SHARD,
                ) {
                    Ok(records) => records,
                    Err(shard_open) => {
                        open = Some(open.map_or(shard_open, |previous: FamilyOpen| {
                            previous.merge(shard_open)
                        }));
                        continue;
                    }
                };
                let mut targets = records.iter().map(|record| (record.0.as_str(), &record.1));
                visit(
                    &shard.manifest.content_sha256,
                    &shard.manifest.language,
                    &mut targets,
                );
            }
        }
        open.map_or(Ok(()), Err)
    }

    /// Close selected root IDs over same-shard dependencies in canonical payload order.
    /// Missing IDs stay absent for the consumers' existing diagnostics. M2c's row
    /// reader answers this query with shard-local ID lookups. A shard-bound
    /// read is complete or open as a whole.
    pub fn procedure_summary_family<'a>(
        &self,
        shard: &ActiveSemanticModelShard,
        roots: impl IntoIterator<Item = &'a str>,
    ) -> Result<Arc<[Arc<CompiledProcedureSummary>]>, FamilyOpen> {
        if shard.decoded.is_none() {
            let selected = self
                .shards
                .iter()
                .find(|s| std::ptr::eq(s.as_ref(), shard))
                .expect("summary shard belongs to this active set");
            let roots = roots.into_iter().collect::<Vec<_>>();
            return crate::model_catalog::semantic_catalog_question(
                "SUMMARY_BY_ID",
                (&shard.row_store, &roots),
                (self.shard_row_reader(shard)?.as_ref() as &dyn CatalogRowReader)
                    .procedure_summary_family(selected, roots.iter().copied()),
            );
        }
        let payload = shard
            .decoded()
            .payload()
            .procedure_summaries()
            .expect("a selected procedure-summary shard has a summary payload");
        let by_id = payload
            .iter()
            .map(|summary| (summary.id.as_str(), summary))
            .collect::<HashMap<_, _>>();
        let mut pending = roots
            .into_iter()
            .filter_map(|id| by_id.get(id).map(|summary| summary.id.as_str()))
            .collect::<Vec<_>>();
        let mut visited = HashSet::default();
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            let Some(summary) = by_id.get(id) else {
                continue;
            };
            for effect in &summary.effects {
                match effect {
                    brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledSummaryEffect::Call {
                        callee, ..
                    } => pending.push(callee),
                    brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledSummaryEffect::AmbiguousCall {
                        candidates,
                        ..
                    } => pending.extend(candidates.iter().map(String::as_str)),
                    _ => {}
                }
            }
        }
        Ok(payload
            .iter()
            .filter(|summary| visited.contains(summary.id.as_str()))
            .cloned()
            .collect())
    }

    /// Preserve the consumers' legacy whole-shard summary ordering without
    /// retaining that whole payload in an owned summary family. The order is
    /// open when any compared shard's read is open.
    #[doc(hidden)]
    pub fn procedure_summary_shard_order(
        &self,
        selected: &ActiveSemanticModelShard,
    ) -> Result<usize, FamilyOpen> {
        if self.has_row_backed_shards() {
            let selected = self
                .shards
                .iter()
                .find(|s| std::ptr::eq(s.as_ref(), selected))
                .expect("summary shard belongs to this active set");
            let read_keys = |shard: &Arc<ActiveSemanticModelShard>, statement: &str| {
                let identity = shard.row_store.expect("summary shard has catalog identity");
                let source = match identity.database {
                    CatalogShardDatabase::Durable => "durable",
                    CatalogShardDatabase::Session => "session",
                };
                let reader = self.shard_row_reader(shard)?;
                crate::model_catalog::semantic_catalog_question(
                    "SUMMARY_SHARD_FIRST/SUMMARY_SHARD_SEQUENCE", identity,
                    reader.owned_rows(
                        statement,
                        named_params! { ":source_db": source, ":shard_key": identity.shard_key },
                        &CancellationToken::new(),
                    ).map_err(CatalogError::from).and_then(|rows| rows.iter().map(|row| {
                        Ok((row.get::<_, String>("model_id").map_err(|error| CatalogError::from(reader.row_error("read summary shard order", error)))?,
                            row.get::<_, String>("record_id").map_err(|error| CatalogError::from(reader.row_error("read summary shard order", error)))?))
                    }).collect::<Result<Vec<_>, CatalogError>>()),
                )
            };
            let selected_first = read_keys(selected, statements::SUMMARY_SHARD_FIRST)?;
            let mut selected_sequence = None;
            let mut rank = 0;
            for shard in self.shards.iter().filter(|shard| {
                shard.descriptor.payload_kind
                    == brokk_bifrost_semantic_model::analyzer::semantic_model::PayloadKind::ProcedureSummaries
            }) {
                let order = shard.manifest.language.cmp(&selected.manifest.language);
                let order = if order.is_eq() {
                    let first = read_keys(shard, statements::SUMMARY_SHARD_FIRST)?;
                    let order = first.cmp(&selected_first);
                    if order.is_eq() {
                        let full = match &selected_sequence {
                            Some(full) => full,
                            None => selected_sequence
                                .insert(read_keys(selected, statements::SUMMARY_SHARD_SEQUENCE)?),
                        };
                        read_keys(shard, statements::SUMMARY_SHARD_SEQUENCE)?.cmp(full)
                    } else {
                        order
                    }
                } else {
                    order
                };
                rank += usize::from(order.is_lt());
            }
            return Ok(rank);
        }
        let selected_payload = selected
            .decoded()
            .payload()
            .procedure_summaries()
            .expect("a selected procedure-summary shard has a summary payload");
        Ok(self
            .shards
            .iter()
            .filter_map(|shard| {
                shard
                    .decoded()
                    .payload()
                    .procedure_summaries()
                    .map(|payload| (shard, payload))
            })
            .filter(|(shard, payload)| {
                shard
                    .manifest
                    .language
                    .cmp(&selected.manifest.language)
                    .then_with(|| {
                        payload
                            .iter()
                            .map(|summary| (&summary.model_id, &summary.id))
                            .cmp(
                                selected_payload
                                    .iter()
                                    .map(|summary| (&summary.model_id, &summary.id)),
                            )
                    })
                    .is_lt()
            })
            .count())
    }

    /// Runtime-value contracts are carried by the same activated shard as
    /// their selectors and declaration facts.  Keep the shard alongside the
    /// payload so callers retain activation and provenance evidence.
    pub fn runtime_values(
        &self,
    ) -> FamilyRows<Vec<(Arc<RuntimeValuesPayload>, Arc<ActiveSemanticModelShard>)>> {
        self.shard_payloads(|shard| match &shard.decoded {
            Some(decoded) => Ok(decoded.runtime_values().cloned()),
            None => self.shard_payload::<RuntimeValuesPayload>(
                shard,
                "RUNTIME_VALUES",
                statements::RUNTIME_VALUES,
            ),
        })
    }

    /// One payload per shard that has one, in activation order. A shard whose
    /// read is open contributes nothing and makes the result open.
    fn shard_payloads<P>(
        &self,
        payload: impl Fn(&ActiveSemanticModelShard) -> Result<Option<Arc<P>>, FamilyOpen>,
    ) -> FamilyRows<Vec<(Arc<P>, Arc<ActiveSemanticModelShard>)>> {
        let mut result = FamilyRows::complete(Vec::new());
        for shard in &self.shards {
            match payload(shard) {
                Ok(Some(payload)) => result.rows.push((payload, Arc::clone(shard))),
                Ok(None) => {}
                Err(open) => {
                    let previous = result.jvm_open.get_or_insert(open);
                    *previous = previous.merge(open);
                }
            }
        }
        result
    }

    /// Portable records retain their catalog shard and provenance. Catalog
    /// activation alone does not authorize their target-scoped runtime claims;
    /// consumers must also evaluate the portable activation and producer evidence.
    pub fn runtime_contracts(
        &self,
    ) -> FamilyRows<
        Vec<(
            Arc<brokk_bifrost_semantic_model::analyzer::semantic_model::RuntimeContractsPayload>,
            Arc<ActiveSemanticModelShard>,
        )>,
    > {
        self.shard_payloads(|shard| match &shard.decoded {
            Some(decoded) => Ok(decoded.runtime_contracts().cloned()),
            None => self.shard_payload::<brokk_bifrost_semantic_model::analyzer::semantic_model::RuntimeContractsPayload>(
                shard,
                "RUNTIME_CONTRACTS",
                statements::RUNTIME_CONTRACTS,
            ),
        })
    }

    /// Collection-flow contracts are carried by the same activated shard as
    /// their selectors and declaration facts. Keeping the shard alongside the
    /// typed payload preserves activation and provenance evidence for exact
    /// callable lookup.
    pub fn collection_flows(
        &self,
    ) -> FamilyRows<Vec<(Arc<CollectionFlowsPayload>, Arc<ActiveSemanticModelShard>)>> {
        self.shard_payloads(|shard| match &shard.decoded {
            Some(decoded) => Ok(decoded.collection_flows().cloned()),
            None => {
                if !self.has_family(shard, SemanticPayloadFamily::CollectionFlows)? {
                    return Ok(None);
                }
                let flows = self.shard_records(
                    shard,
                    "COLLECTION_FLOWS_BY_SHARD",
                    statements::COLLECTION_FLOWS_BY_SHARD,
                )?;
                Ok(Some(Arc::new(CollectionFlowsPayload {
                    flows: flows.into_iter().map(Arc::unwrap_or_clone).collect(),
                })))
            }
        })
    }

    /// Deferred-yield contracts retain their activation shard so consumers can
    /// pair exact endpoint identities with the evidence that activated them.
    pub fn deferred_yields(
        &self,
    ) -> FamilyRows<Vec<(Arc<DeferredYieldsPayload>, Arc<ActiveSemanticModelShard>)>> {
        self.shard_payloads(|shard| match &shard.decoded {
            Some(decoded) => Ok(decoded.deferred_yields().cloned()),
            None => {
                if !self.has_family(shard, SemanticPayloadFamily::DeferredYields)? {
                    return Ok(None);
                }
                let yields = self.shard_records(
                    shard,
                    "DEFERRED_YIELDS_BY_SHARD",
                    statements::DEFERRED_YIELDS_BY_SHARD,
                )?;
                Ok(Some(Arc::new(DeferredYieldsPayload {
                    yields: yields.into_iter().map(Arc::unwrap_or_clone).collect(),
                })))
            }
        })
    }

    /// Rule enumeration is bounded by the active generator rules, not declarations.
    /// Generator-rule shards are activation-owned, so this reads only the
    /// activation reader and serves overlay construction as well.
    pub fn generator_rules(&self) -> FamilyRows<Vec<ActivatedSemanticModelRecord<GeneratorRule>>> {
        self.try_generator_rules(|_| true)
            .unwrap_or_else(|error| panic!("active semantic question RULES_BY_SHARD: {error:?}"))
    }

    #[doc(hidden)]
    pub fn try_generator_rules(
        &self,
        selects_language: impl Fn(&str) -> bool,
    ) -> Result<FamilyRows<Vec<ActivatedSemanticModelRecord<GeneratorRule>>>, CatalogError> {
        let mut result = FamilyRows::complete(Vec::new());
        for shard in self.shards.iter() {
            if !selects_language(&shard.manifest.language) {
                continue;
            }
            let records = match &shard.decoded {
                Some(decoded) => decoded
                    .payload()
                    .generator_rules()
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect::<Vec<_>>(),
                None if shard.descriptor.payload_kind
                    == brokk_bifrost_semantic_model::analyzer::semantic_model::PayloadKind::GeneratorRules =>
                {
                    let mut mark_open = |open| {
                        let previous = result.jvm_open.get_or_insert(open);
                        *previous = previous.merge(open);
                        Vec::new()
                    };
                    match self.try_shard_records(shard, statements::RULES_BY_SHARD) {
                        Ok(records) => records,
                        Err(CatalogError::FamilyOpen(open)) => mark_open(open),
                        Err(CatalogError::Cancelled) => mark_open(FamilyOpen::jvm_cancelled()),
                        Err(error) => return Err(error),
                    }
                }
                None => Vec::new(),
            };
            result.rows.extend(
                records
                    .into_iter()
                    .map(|record| ActivatedSemanticModelRecord::decoded(record, Arc::clone(shard))),
            );
        }
        Ok(result)
    }

    pub fn activation_report(&self) -> &SemanticModelActivationReport {
        &self.report
    }

    pub fn extraction_gaps(&self) -> Vec<Arc<ActivePackExtractionGap>> {
        self.extraction_gaps.clone()
    }

    pub fn gapped(&self, declaration: &str) -> Option<Arc<ActivePackExtractionGap>> {
        self.extraction_gaps_by_declaration
            .get(declaration)
            .and_then(|indexes| indexes.first())
            .map(|index| Arc::clone(&self.extraction_gaps[*index]))
    }

    pub fn gapped_member_surface(
        &self,
        owner: &str,
        member: &str,
    ) -> Option<Arc<ActivePackExtractionGap>> {
        let member_declaration = format!("{owner}.{member}");
        self.gapped(&member_declaration)
            .or_else(|| self.gapped(owner))
    }

    /// Every byte this activation retains: the one total the retention budget
    /// charges and the report states.
    pub fn retained_bytes(&self) -> u64 {
        debug_assert_eq!(
            self.report.retained_bytes,
            Self::total_retained_bytes(
                self.base_retained_bytes,
                &self.inventory_provider_ids,
                &self.excluded_shards,
                &self.preparation_failures,
                self.presence_memo.as_deref(),
            )
            .saturating_add(
                self.constructor_index
                    .as_deref()
                    .map_or(0, ConstructorIndexHandle::retained_bytes)
            ),
            "a mutator left report.retained_bytes stale"
        );
        self.report.retained_bytes
    }

    /// Full activation retention before a request reader is attached, using
    /// the same accounting formula as [`Self::retained_bytes`].
    pub fn projected_retained_bytes(
        base_retained_bytes: u64,
        shards: &[Arc<ActiveSemanticModelShard>],
        excluded_shards: &ActivationExclusions,
    ) -> u64 {
        let inventory_provider_ids: Vec<String> = shards
            .iter()
            .map(|shard| shard.inventory_provider_id())
            .collect();
        Self::total_retained_bytes(
            base_retained_bytes
                .saturating_add(hidden_inventory_retained_bytes(shards))
                .saturating_add(projected_hierarchy_bytes(shards)),
            &inventory_provider_ids,
            excluded_shards,
            &Vec::new(),
            None,
        )
    }

    fn total_retained_bytes(
        base_retained_bytes: u64,
        inventory_provider_ids: &[String],
        excluded_shards: &ActivationExclusions,
        preparation_failures: &Vec<
            brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::RecordedPreparationFailure,
        >,
        presence_memo: Option<&PresenceMemoHandle>,
    ) -> u64 {
        let provider_ids = inventory_provider_ids
            .iter()
            .map(|id| (std::mem::size_of::<String>() + id.capacity()) as u64)
            .sum::<u64>();
        base_retained_bytes
            .saturating_add(provider_ids)
            .saturating_add(excluded_shards.retained_bytes())
            // The activation and its carried publication inputs each own a copy.
            .saturating_add(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::preparation_failures_retained_bytes(preparation_failures).saturating_mul(2))
            .saturating_add(presence_memo.map_or(0, PresenceMemoHandle::retained_bytes))
    }

    fn sync_retained_bytes(&mut self) {
        self.report.retained_bytes = Self::total_retained_bytes(
            self.base_retained_bytes,
            &self.inventory_provider_ids,
            &self.excluded_shards,
            &self.preparation_failures,
            self.presence_memo.as_deref(),
        )
        .saturating_add(
            self.constructor_index
                .as_deref()
                .map_or(0, ConstructorIndexHandle::retained_bytes),
        );
    }

    pub fn types_with_id(&self, id: &str) -> SemanticModelMatch<TypeFact> {
        self.types_with_id_owned(id, || self.question_row_owners(None))
    }

    fn types_with_id_owned(
        &self,
        id: &str,
        owners: impl FnOnce() -> RowOwners,
    ) -> SemanticModelMatch<TypeFact> {
        let posting = self.indexes.types_by_id.get(id);
        if self.has_row_backed_shards() {
            return resolve_records(self.type_question(
                owners(),
                "TYPES_BY_ID",
                statements::TYPES_BY_ID,
                id,
                named_params! { ":id": id },
                posting,
            ));
        }
        self.type_match(posting)
    }

    /// Whether an active pack declares a type named `root` or below the dotted
    /// root `root`. Decoded shards answer from the root set built with the matcher
    /// postings; row-backed shards from one indexed range over the declaration
    /// names, cached under the owner's retention budget when attached. An open
    /// family contributes nothing and is never cached, so the answer never claims
    /// a declaration it did not read.
    pub fn declares_type_root(&self, root: &str) -> bool {
        if self.indexes.type_roots.contains(root) {
            return true;
        }
        if !self.has_row_backed_shards() {
            return false;
        }
        self.memoized_presence(PresenceQuestion::TypeRoot(root.into()), || {
            self.read_row_backed_declares_type_root(root)
        })
    }

    /// Answer `question` from the attached presence memo, or read it. `read`
    /// returns the answer and whether it is closed; only a closed answer is
    /// retained. Callers memoize only activation-owned reads; a closed
    /// activation row read records no read receipt (only an open or cancelled
    /// one does, and is not retained), so a hit records exactly what the read
    /// it replaces would have.
    fn memoized_presence(
        &self,
        question: PresenceQuestion,
        read: impl FnOnce() -> (bool, bool),
    ) -> bool {
        let Some((model_set_hash, region)) = self.presence_memo.as_deref().and_then(|memo| {
            memo.region
                .upgrade()
                .map(|region| (&memo.model_set_hash, region))
        }) else {
            return read().0;
        };
        let key = (Arc::clone(model_set_hash), question);
        if let Some(known) = region.get(&key) {
            return *known;
        }
        match read() {
            (answer, true) => *region.insert(key, answer),
            (answer, false) => answer,
        }
    }

    fn read_row_backed_declares_type_root(&self, root: &str) -> (bool, bool) {
        let low = format!("{root}.");
        let high = format!("{root}/");
        let decode_guard =
            |row: &crate::model_catalog::OwnedCatalogRow<'_>|
             -> Result<Option<DeclarationGuard>, CatalogRowError> {
            let Some(raw) = row.get::<_, Option<String>>("guard_json")? else {
                return Ok(None);
            };
            serde_json::from_str::<DeclarationGuard>(&raw)
                .map(Some)
                .map_err(|error| {
                    CatalogRowError::conversion(
                        row.column_index("guard_json").expect("guard JSON column"),
                        "guard_json",
                        CatalogValueType::Text,
                        Box::new(error),
                    )
                })
        };
        let probe = self.merged_question::<Option<DeclarationGuard>>(
            "TYPE_ROOT_PRESENT",
            statements::TYPE_ROOT_PRESENT,
            self.activation_row_owners(),
            root,
            named_params! { ":root": root, ":low": low, ":high": high },
            None,
            |_, _| None,
            decode_guard,
        );
        let all_row_backed = self.shards.iter().all(|shard| shard.decoded.is_none());
        if probe.rows.is_empty() && all_row_backed {
            return (false, probe.jvm_open.is_none());
        }
        if probe
            .rows
            .iter()
            .any(|row| !row.shard.guard_excludes(row.record.as_ref().as_ref()))
        {
            return (true, probe.jvm_open.is_none());
        }
        // The LIMIT 1 witness was either excluded by its declaration guard or
        // belonged to a decoded shard discarded by merged_question in a mixed
        // activation; scan the full root range so any unexcluded row-backed
        // declaration still counts as present.
        let all = self.merged_question::<Option<DeclarationGuard>>(
            "TYPE_ROOT_PRESENT_ALL",
            statements::TYPE_ROOT_PRESENT_ALL,
            self.activation_row_owners(),
            root,
            named_params! { ":root": root, ":low": low, ":high": high },
            None,
            |_, _| None,
            decode_guard,
        );
        let declared = all
            .rows
            .iter()
            .any(|row| !row.shard.guard_excludes(row.record.as_ref().as_ref()));
        (declared, probe.jvm_open.is_none() && all.jvm_open.is_none())
    }

    pub fn types_named(&self, name: &str) -> SemanticModelMatch<TypeFact> {
        let posting = self.indexes.types_by_name.get(name);
        if self.has_row_backed_shards() {
            let records = self.type_question(
                self.question_row_owners(None),
                "TYPES_BY_NAME",
                statements::TYPES_BY_NAME,
                name,
                named_params! { ":name": name },
                posting,
            );
            // Catalog names also contain terminal spellings. This raw matcher
            // indexes only the canonical name and explicit aliases, including
            // repeated postings when an alias repeats the canonical name.
            return resolve_records(records.map(|records| {
                records
                    .into_iter()
                    .flat_map(|r| {
                        let count = if r.shard.decoded.is_none() {
                            usize::from(r.record.name == name)
                                + r.record
                                    .aliases
                                    .iter()
                                    .filter(|alias| alias.as_str() == name)
                                    .count()
                        } else {
                            1
                        };
                        std::iter::repeat_n(r, count)
                    })
                    .collect()
            }));
        }
        self.type_match(posting)
    }

    /// All active postings, without rank selection or value deduplication.
    /// Exhaustive runtime claims must retain each contributor's provenance.
    /// The caller charges its query budget before retaining each record.
    #[doc(hidden)]
    pub fn all_type_records_named<'a>(
        &'a self,
        name: &str,
    ) -> FamilyRows<impl Iterator<Item = ActivatedSemanticModelRecord<TypeFact>> + 'a> {
        self.all_type_records_named_owned(name, || self.question_row_owners(None))
    }

    fn all_type_records_named_owned<'a>(
        &'a self,
        name: &str,
        owners: impl FnOnce() -> RowOwners,
    ) -> FamilyRows<impl Iterator<Item = ActivatedSemanticModelRecord<TypeFact>> + 'a> {
        let posting = self.indexes.types_by_name.get(name);
        let rows = self.has_row_backed_shards().then(|| {
            self.type_question(
                owners(),
                "TYPES_BY_NAME",
                statements::TYPES_BY_NAME,
                name,
                named_params! { ":name": name },
                posting,
            )
            .map(|rows| {
                rows::distinct_addresses(
                    rows.into_iter()
                        .filter(|r| {
                            r.record.name == name
                                || r.record.aliases.iter().any(|alias| alias == name)
                        })
                        .collect(),
                )
            })
        });
        query_or_posting_rows(rows, self.all_type_records(posting))
    }

    /// Provider selection is realm-local: request-owned shards are JVM-only,
    /// and activation construction asserts each inventory provider has one
    /// realm. Filter both decoded and row results while preserving their order.
    pub fn all_type_records_named_in_family<'a>(
        &'a self,
        name: &str,
        language: &str,
    ) -> FamilyRows<impl Iterator<Item = ActivatedSemanticModelRecord<TypeFact>> + 'a> {
        let realm = semantic_pack_realm(language).to_owned();
        let question_realm = realm.clone();
        let mut answer = self
            .all_type_records_named_owned(name, move || {
                self.question_row_owners(Some(&question_realm))
            })
            .map(|rows| {
                rows.filter(move |row| semantic_pack_realm(&row.shard.manifest.language) == realm)
            });
        // Without row-backed shards no row question runs, but a distinct JVM
        // request owner must still admit the selection the answer relies on.
        if !self.has_row_backed_shards() {
            answer.jvm_open = self.request_jvm_open(language);
        }
        answer
    }

    #[doc(hidden)]
    pub fn all_type_records_with_id<'a>(
        &'a self,
        id: &str,
    ) -> FamilyRows<impl Iterator<Item = ActivatedSemanticModelRecord<TypeFact>> + 'a> {
        self.all_type_records_with_id_owned(id, || self.question_row_owners(None))
    }

    fn all_type_records_with_id_owned<'a>(
        &'a self,
        id: &str,
        owners: impl FnOnce() -> RowOwners,
    ) -> FamilyRows<impl Iterator<Item = ActivatedSemanticModelRecord<TypeFact>> + 'a> {
        let posting = self.indexes.types_by_id.get(id);
        let rows = self.has_row_backed_shards().then(|| {
            self.type_question(
                owners(),
                "TYPES_BY_ID",
                statements::TYPES_BY_ID,
                id,
                named_params! { ":id": id },
                posting,
            )
            .map(rows::distinct_addresses)
        });
        query_or_posting_rows(rows, self.all_type_records(posting))
    }

    /// Unranked decoded postings for selected composition, including mixed
    /// active sets whose other languages use catalog rows.
    #[doc(hidden)]
    pub fn decoded_type_records_with_id<'a>(
        &'a self,
        id: &str,
    ) -> impl Iterator<Item = ActivatedSemanticModelRecord<TypeFact>> + 'a {
        self.all_type_records(self.indexes.types_by_id.get(id))
    }

    #[doc(hidden)]
    pub fn decoded_type_records_named<'a>(
        &'a self,
        name: &str,
    ) -> impl Iterator<Item = ActivatedSemanticModelRecord<TypeFact>> + 'a {
        self.all_type_records(self.indexes.types_by_name.get(name))
    }

    #[doc(hidden)]
    pub fn decoded_member_records_with_id<'a>(
        &'a self,
        id: &str,
    ) -> impl Iterator<Item = ActivatedSemanticModelRecord<MemberFact>> + 'a {
        self.all_records(self.indexes.members_by_id.get(id), |shard, index| {
            &shard
                .decoded()
                .payload()
                .declaration_facts()
                .expect("member posting")
                .1[index]
        })
    }

    #[doc(hidden)]
    pub fn decoded_member_ids_by_owner(&self, owner: &str) -> Vec<String> {
        let mut addresses = self
            .indexes
            .members_by_owner_name
            .get(owner)
            .into_iter()
            .flat_map(|names| names.values())
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        addresses.sort_unstable_by_key(|address| (address.shard, address.record));
        addresses.dedup();
        self.all_records(Some(&addresses), |shard, index| {
            &shard
                .decoded()
                .payload()
                .declaration_facts()
                .expect("member posting")
                .1[index]
        })
        .map(|record| record.record.id.clone())
        .collect()
    }

    #[doc(hidden)]
    pub fn decoded_relation_records_with_id<'a>(
        &'a self,
        id: &str,
    ) -> impl Iterator<Item = ActivatedSemanticModelRecord<RelationFact>> + 'a {
        self.all_records(self.indexes.relations_by_id.get(id), |shard, index| {
            &shard
                .decoded()
                .payload()
                .declaration_facts()
                .expect("relation posting")
                .2[index]
        })
    }

    #[doc(hidden)]
    pub fn decoded_relation_records_from<'a>(
        &'a self,
        owner: &str,
    ) -> impl Iterator<Item = ActivatedSemanticModelRecord<RelationFact>> + 'a {
        self.all_records(self.indexes.relations_by_from.get(owner), |shard, index| {
            &shard
                .decoded()
                .payload()
                .declaration_facts()
                .expect("relation posting")
                .2[index]
        })
    }

    fn all_type_records<'a>(
        &'a self,
        posting: Option<&'a Vec<RecordAddress>>,
    ) -> impl Iterator<Item = ActivatedSemanticModelRecord<TypeFact>> + 'a {
        self.all_records(posting, |shard, index| {
            &shard
                .decoded()
                .payload()
                .declaration_facts()
                .expect("type posting addresses declarations")
                .0[index]
        })
    }

    /// #6542: extraction authority is independent of delivery/evidence rank.
    #[doc(hidden)]
    pub fn all_member_records_with_id<'a>(
        &'a self,
        id: &str,
    ) -> FamilyRows<impl Iterator<Item = ActivatedSemanticModelRecord<MemberFact>> + 'a> {
        self.all_member_records_with_id_owned(id, || self.question_row_owners(None))
    }

    fn all_member_records_with_id_owned<'a>(
        &'a self,
        id: &str,
        owners: impl FnOnce() -> RowOwners,
    ) -> FamilyRows<impl Iterator<Item = ActivatedSemanticModelRecord<MemberFact>> + 'a> {
        let posting = self.indexes.members_by_id.get(id);
        let rows = self.has_row_backed_shards().then(|| {
            self.member_question(
                owners(),
                "MEMBERS_BY_ID",
                statements::MEMBERS_BY_ID,
                id,
                named_params! { ":id": id },
                posting,
            )
            .map(rows::distinct_addresses)
        });
        query_or_posting_rows(
            rows,
            self.all_records(posting, |shard, index| {
                &shard
                    .decoded()
                    .payload()
                    .declaration_facts()
                    .expect("member posting addresses declarations")
                    .1[index]
            }),
        )
    }

    fn all_records<'a, T: 'a>(
        &'a self,
        posting: Option<&'a Vec<RecordAddress>>,
        record: impl Fn(&'a ActiveSemanticModelShard, usize) -> &'a Arc<T> + 'a,
    ) -> impl Iterator<Item = ActivatedSemanticModelRecord<T>> + 'a {
        // Aliases index adjacent copies of one address. Distinct contributors
        // remain distinct even when their values happen to agree.
        let mut addresses = posting
            .into_iter()
            .flat_map(|posting| {
                posting
                    .iter()
                    .enumerate()
                    .filter(move |(index, address)| *index == 0 || **address != posting[*index - 1])
                    .map(|(_, address)| address)
            })
            .collect::<Vec<_>>();
        addresses.sort_by(|left, right| {
            rows::shard_record_order_key(&self.shards[left.shard as usize], i64::from(left.record))
                .cmp(&rows::shard_record_order_key(
                    &self.shards[right.shard as usize],
                    i64::from(right.record),
                ))
        });
        addresses.into_iter().map(move |address| {
            let shard = &self.shards[address.shard as usize];
            ActivatedSemanticModelRecord::decoded(
                Arc::clone(record(shard, address.record as usize)),
                Arc::clone(shard),
            )
        })
    }

    /// Declaration-keyed activation postings; never scans an unrelated contract.
    pub fn declaration_contract_signature<E>(
        &self,
        id: &str,
        provider: &ModelProvider,
        visit: &mut dyn FnMut() -> Result<(), E>,
    ) -> Result<Option<DeclarationContractSignature>, E> {
        self.indexes
            .declaration_contracts
            .signature(self, id, provider, visit)
    }

    #[doc(hidden)]
    pub fn decoded_contract_providers(&self, id: &str) -> impl Iterator<Item = &ModelProvider> {
        self.indexes.declaration_contracts.decoded_providers(id)
    }

    /// Declaration-keyed decoded contributions, including providers whose
    /// other shards are catalog-backed. Row contributions are read separately.
    #[doc(hidden)]
    pub fn decoded_declaration_contract_signature<E>(
        &self,
        id: &str,
        provider: &ModelProvider,
        visit: &mut dyn FnMut() -> Result<(), E>,
    ) -> Result<DeclarationContractSignature, E> {
        self.indexes
            .declaration_contracts
            .decoded_signature(self, id, provider, visit)
    }

    /// Read and rank one declaration group for query-local reuse.
    #[doc(hidden)]
    pub fn type_declaration_group<E: From<FamilyOpen>>(
        &self,
        id: &str,
        language: &str,
        visit: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<TypeDeclarationGroup, E> {
        let candidates = self.all_type_records_with_id(id);
        if let Some(open) = candidates.open_for_language(language) {
            return Err(open.into());
        }
        let mut records = Vec::new();
        let mut selected = None;
        let mut multiple_providers = false;
        for candidate in candidates.rows.filter(|candidate| {
            semantic_pack_realm(&candidate.shard.manifest.language) == semantic_pack_realm(language)
        }) {
            visit()?;
            multiple_providers |= records
                .first()
                .is_some_and(|first| !same_type_provider(first, &candidate));
            let rank = (candidate.shard.evidence_rank, candidate.shard.source_rank);
            if selected.as_ref().is_none_or(|(best, _)| rank > *best) {
                selected = Some((rank, Arc::clone(&candidate.record)));
            }
            records.push(candidate);
        }
        Ok(TypeDeclarationGroup {
            multiple_providers,
            records,
            selected: selected.map(|(_, record)| record),
            join: None,
        })
    }

    /// Decide a single claimant without retaining its group.
    #[doc(hidden)]
    pub fn type_declaration_admitted<E: From<FamilyOpen>>(
        &self,
        record: &ActivatedSemanticModelRecord<TypeFact>,
        visit: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<bool, E> {
        let mut group =
            self.type_declaration_group(&record.record.id, &record.shard.manifest.language, visit)?;
        self.type_declaration_admitted_after_group_scan(record, &mut group, visit)
    }

    /// Decide one claimant while replaying the original per-visit budget charges.
    #[doc(hidden)]
    pub fn type_declaration_admitted_in_group<E: From<FamilyOpen>>(
        &self,
        record: &ActivatedSemanticModelRecord<TypeFact>,
        group: &mut TypeDeclarationGroup,
        visit: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<bool, E> {
        for _ in &group.records {
            visit()?;
        }
        self.type_declaration_admitted_after_group_scan(record, group, visit)
    }

    /// Decide the claimant whose group construction already charged its scan.
    #[doc(hidden)]
    pub fn type_declaration_admitted_after_group_scan<E: From<FamilyOpen>>(
        &self,
        record: &ActivatedSemanticModelRecord<TypeFact>,
        group: &mut TypeDeclarationGroup,
        visit: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<bool, E> {
        let multiple_providers = group.multiple_providers
            || group
                .records
                .first()
                .is_some_and(|first| !same_type_provider(first, record));
        if multiple_providers && record.shard.extraction().is_none() {
            for _ in &group.records {
                visit()?;
            }
            let joined = if let Some((joined, visits)) = group.join {
                for _ in 0..visits {
                    visit()?;
                }
                joined
            } else {
                let mut visits = 0;
                let mut dominance_visits = 0;
                let joined = authored_owner_representative_with_contracts::<E>(
                    &group.records,
                    |provider, visit| {
                        self.declaration_contract_signature(&record.record.id, provider, visit)
                    },
                    &mut || {
                        visit()?;
                        visits += 1;
                        Ok(())
                    },
                    &mut dominance_visits,
                )?
                .is_some();
                // Comparisons ran once; only the other join work is replayed.
                group.join = Some((joined, visits - dominance_visits));
                joined
            };
            if joined {
                return Ok(true);
            }
        }
        Ok(group.selected.as_ref().is_some_and(|selected| {
            brokk_bifrost_semantic_model::analyzer::semantic_model::type_declarations_equivalent(
                &record.record,
                selected,
            )
        }))
    }

    pub fn members_with_id(&self, id: &str) -> SemanticModelMatch<MemberFact> {
        self.members_with_id_owned(id, || self.question_row_owners(None))
    }

    fn members_with_id_owned(
        &self,
        id: &str,
        owners: impl FnOnce() -> RowOwners,
    ) -> SemanticModelMatch<MemberFact> {
        let posting = self.indexes.members_by_id.get(id);
        if self.has_row_backed_shards() {
            return resolve_records(self.member_question(
                owners(),
                "MEMBERS_BY_ID",
                statements::MEMBERS_BY_ID,
                id,
                named_params! { ":id": id },
                posting,
            ));
        }
        self.member_match(posting)
    }

    pub fn members_named(&self, owner: &str, name: &str) -> SemanticModelMatch<MemberFact> {
        let posting = self
            .indexes
            .members_by_owner_name
            .get(owner)
            .and_then(|names| names.get(name));
        if self.has_row_backed_shards() {
            let records = self.member_question(
                self.question_row_owners(None),
                "MEMBERS_BY_OWNER_NAME",
                statements::MEMBERS_BY_OWNER_NAME,
                (owner, name),
                named_params! { ":owner": owner, ":name": name },
                posting,
            );
            return resolve_records(records.map(|records| {
                records
                    .into_iter()
                    .flat_map(|r| {
                        let count = if r.shard.decoded.is_none() {
                            usize::from(r.record.name == name)
                                + r.record
                                    .aliases
                                    .iter()
                                    .filter(|alias| alias.as_str() == name)
                                    .count()
                        } else {
                            1
                        };
                        std::iter::repeat_n(r, count)
                    })
                    .collect()
            }));
        }
        self.member_match(posting)
    }

    pub fn relations_with_id(&self, id: &str) -> SemanticModelMatch<RelationFact> {
        self.relations_with_id_owned(id, || self.question_row_owners(None))
    }

    fn relations_with_id_owned(
        &self,
        id: &str,
        owners: impl FnOnce() -> RowOwners,
    ) -> SemanticModelMatch<RelationFact> {
        let posting = self.indexes.relations_by_id.get(id);
        if self.has_row_backed_shards() {
            return self.relation_question(
                owners(),
                "RELATIONS_BY_ID",
                statements::RELATIONS_BY_ID,
                id,
                posting,
            );
        }
        self.relation_match(posting)
    }

    pub fn relations_from(&self, from: &str) -> SemanticModelMatch<RelationFact> {
        let posting = self.indexes.relations_by_from.get(from);
        if self.has_row_backed_shards() {
            return self.relation_question(
                self.question_row_owners(None),
                "RELATIONS_FROM",
                statements::RELATIONS_FROM,
                from,
                posting,
            );
        }
        self.relation_match(posting)
    }

    pub fn relations_to(&self, to: &str) -> SemanticModelMatch<RelationFact> {
        let posting = self.indexes.relations_by_to.get(to);
        if self.has_row_backed_shards() {
            return self.relation_question(
                self.question_row_owners(None),
                "RELATIONS_TO",
                statements::RELATIONS_TO,
                to,
                posting,
            );
        }
        self.relation_match(posting)
    }

    /// Generator triggers apply only to code in the supplied language family.
    pub fn rules_for(
        &self,
        realm: &str,
        trigger: RuleTriggerKey<'_>,
    ) -> SemanticModelMatch<GeneratorRule> {
        let posting = match trigger {
            RuleTriggerKey::LanguageConstruct(value) => {
                self.indexes.rules_by_language_construct.get(value)
            }
            RuleTriggerKey::Annotation(value) => self.indexes.rules_by_annotation.get(value),
            RuleTriggerKey::MacroInvocation(value) => self.indexes.rules_by_macro.get(value),
            RuleTriggerKey::GeneratorInvocation(value) => {
                self.indexes.rules_by_generator.get(value)
            }
            RuleTriggerKey::ResolvedOwner(value) => self.indexes.rules_by_owner.get(value),
            RuleTriggerKey::ResolvedCall { owner, name } => self
                .indexes
                .rules_by_call
                .get(owner)
                .and_then(|names| names.get(name)),
        };
        let scoped_posting = posting.map(|addresses| {
            addresses
                .iter()
                .copied()
                .filter(|address| {
                    semantic_pack_realm(&self.shards[address.shard as usize].manifest.language)
                        == realm
                })
                .collect::<Vec<_>>()
        });
        let posting = scoped_posting.as_ref();
        if self.has_row_backed_shards() {
            let (family, key) = match trigger {
                RuleTriggerKey::LanguageConstruct(value) => ("language-construct", value),
                RuleTriggerKey::Annotation(value) => ("annotation", value),
                RuleTriggerKey::MacroInvocation(value) => ("macro", value),
                RuleTriggerKey::GeneratorInvocation(value) => ("generator", value),
                RuleTriggerKey::ResolvedOwner(value) => ("owner", value),
                RuleTriggerKey::ResolvedCall { owner, name } => {
                    return self.rule_question_for_realm(
                        Some(realm),
                        "RULES_BY_CALL",
                        statements::RULES_BY_CALL,
                        (owner, name),
                        named_params! { ":owner": owner, ":member": name },
                        posting,
                    );
                }
            };
            return self.rule_question_for_realm(
                Some(realm),
                "RULES_BY_TRIGGER",
                statements::RULES_BY_TRIGGER,
                (family, key),
                named_params! { ":family": family, ":key": key },
                posting,
            );
        }
        self.rule_match(posting)
    }

    pub fn rules_with_id(&self, id: &str) -> SemanticModelMatch<GeneratorRule> {
        let posting = self.indexes.rules_by_id.get(id);
        if self.has_row_backed_shards() {
            return self.rule_question(
                "RULES_BY_ID",
                statements::RULES_BY_ID,
                id,
                named_params! { ":id": id },
                posting,
            );
        }
        self.rule_match(posting)
    }

    pub fn rules_with_id_for_realm(
        &self,
        realm: &str,
        id: &str,
    ) -> SemanticModelMatch<GeneratorRule> {
        self.try_rules_with_id_for_realm(realm, id)
            .unwrap_or_else(|error| {
                panic!("active semantic question RULES_BY_ID, key {id:?}: {error:?}")
            })
    }

    #[doc(hidden)]
    pub fn try_rules_with_id_for_realm(
        &self,
        realm: &str,
        id: &str,
    ) -> Result<SemanticModelMatch<GeneratorRule>, CatalogError> {
        let posting = self.indexes.rules_by_id.get(id).map(|addresses| {
            addresses
                .iter()
                .copied()
                .filter(|address| {
                    semantic_pack_realm(&self.shards[address.shard as usize].manifest.language)
                        == realm
                })
                .collect::<Vec<_>>()
        });
        if self.has_row_backed_shards() {
            return self.try_rule_question_for_realm(
                Some(realm),
                statements::RULES_BY_ID,
                named_params! { ":id": id },
                posting.as_ref(),
            );
        }
        Ok(self.rule_match(posting.as_ref()))
    }

    pub fn procedure_summaries_for(
        &self,
        target: ProcedureSummaryTargetKey<'_>,
    ) -> ProcedureSummaryMatch {
        let shapes = self
            .indexes
            .procedure_summaries_by_target
            .get(semantic_pack_realm(target.language))
            .and_then(|paths| paths.get(target.path))
            .and_then(|symbols| symbols.get(target.symbol));
        if self.has_row_backed_shards() {
            return self.exact_summary_question(target, shapes);
        }
        resolve_exact_procedure_postings(
            &self.shards,
            shapes,
            target.has_receiver,
            target.parameter_count,
        )
    }

    /// Select an activated summary for an unmaterialized external callee by its
    /// canonical identity (#1978).
    /// #6542: summaries use authored owner spellings, whereas structural
    /// targets use artifact identities. Join those spellings per lookup, using
    /// only explicit extraction aliases. No composed facts or provenance are
    /// persisted, and the temporary postings die with this summary query.
    fn procedure_shapes_for_member(
        &self,
        language: &str,
        owner: &str,
        member: &str,
    ) -> Option<std::borrow::Cow<'_, ProcedureSummaryShapePostings>> {
        let realm = semantic_pack_realm(language);
        let owners = self.indexes.procedure_summaries_by_member.get(realm)?;
        let direct = owners.get(owner).and_then(|members| members.get(member));
        let mut names = std::collections::HashSet::new();
        let declarations = self.all_type_records_named(owner);
        debug_assert!(
            declarations.jvm_open.is_none(),
            "a decoded-only active set has no catalog part to open"
        );
        for declaration in declarations.rows {
            if declaration.shard.extraction().is_some()
                && semantic_pack_realm(&declaration.shard.manifest.language) == realm
            {
                names.insert(declaration.record.name.clone());
                names.extend(declaration.record.aliases.iter().cloned());
            }
        }
        names.remove(owner);
        let mut names = names.into_iter().collect::<Vec<_>>();
        names.sort_unstable();
        let mut additional = names
            .into_iter()
            .filter_map(|name| owners.get(&name).and_then(|members| members.get(member)))
            .collect::<Vec<_>>();
        if additional.is_empty() {
            return direct.map(std::borrow::Cow::Borrowed);
        }
        additional.extend(direct);
        let mut combined = ProcedureSummaryShapePostings::default();
        for shapes in additional {
            for (key, posting) in &shapes.fixed {
                combined.fixed.entry(*key).or_default().extend(posting);
            }
            for (key, posting) in &shapes.variadic {
                combined.variadic.entry(*key).or_default().extend(posting);
            }
            for (key, posting) in &shapes.variadic_by_minimum_arity {
                combined
                    .variadic_by_minimum_arity
                    .entry(*key)
                    .or_default()
                    .extend(posting);
            }
            for (key, posting) in &shapes.optional_fixed {
                combined
                    .optional_fixed
                    .entry(*key)
                    .or_default()
                    .extend(posting);
            }
            for (target, source) in combined
                .raw_normal_continuation_absence_claim
                .iter_mut()
                .zip(shapes.raw_normal_continuation_absence_claim)
            {
                *target |= source;
            }
        }
        Some(std::borrow::Cow::Owned(combined))
    }

    fn ruby_member_domains(&self, owner_name: &str, member_name: &str) -> (u8, Option<FamilyOpen>) {
        let mut domains = 0u8;
        let types = self.all_type_records_named_in_family(owner_name, "ruby");
        let mut open = types.open_for_language("ruby");
        for owner in types
            .rows
            .filter(|owner| owner.shard.manifest.language == "ruby")
        {
            let owner_id = owner.record.id.as_str();
            let posting = self
                .indexes
                .members_by_owner_name
                .get(owner_id)
                .and_then(|names| names.get(member_name));
            let members = self.member_question(
                self.question_row_owners(Some("ruby")),
                "MEMBERS_BY_OWNER_NAME",
                statements::MEMBERS_BY_OWNER_NAME,
                (owner_id, member_name),
                named_params! { ":owner": owner_id, ":name": member_name },
                posting,
            );
            if let Some(member_open) = members.open_for_language("ruby") {
                open = Some(open.map_or(member_open, |previous| previous.merge(member_open)));
            }
            for member in members.rows {
                if member.shard.manifest.content_sha256 == owner.shard.manifest.content_sha256
                    && member.shard.manifest.language == "ruby" && member.record.name == member_name
                    && member.record.member_kind == brokk_bifrost_semantic_model::analyzer::semantic_model::model::MemberKind::Method {
                    domains |= if member.record.is_static { 2 } else { 1 };
                }
            }
        }
        (domains, open)
    }

    /// Read declarations for a release measurement, without asserting that any
    /// one record applies to a call. In particular Ruby's two member domains
    /// are retained independently. Do not use this as a call-binding proof.
    #[doc(hidden)]
    pub fn procedure_summary_declarations_for_member(
        &self,
        target: ProcedureSummaryMemberKey<'_>,
    ) -> Result<Vec<ActivatedSemanticModelRecord<CompiledProcedureSummary>>, FamilyOpen> {
        let owners = self.summary_owner_spellings(target)?;
        let FamilyRows { rows, jvm_open } =
            self.applicable_summary_records(target, &owners, &[target.parameter_count]);
        match jvm_open {
            Some(open) => Err(open),
            None => Ok(rows),
        }
    }

    pub fn procedure_summaries_for_member(
        &self,
        target: ProcedureSummaryMemberKey<'_>,
    ) -> ProcedureSummaryMatch {
        if target.language != "ruby" {
            return self.applicable_member_summaries(target, &[target.parameter_count], |_, _| {
                ProcedureSummaryAcceptance::Accept(None)
            });
        }
        let (domains, open) = self.ruby_member_domains(target.owner, target.member);
        let ambiguous = std::cell::Cell::new(false);
        let unknown = std::cell::Cell::new(false);
        let spellings = std::cell::Cell::new(0u8);
        let mut matched = self.applicable_member_summaries(
            target,
            &[target.parameter_count],
            |shard, summary| {
                if let Some(source_path) = target.ruby_workspace_source_path
                    && brokk_bifrost_core::path_utils::workspace_relative_slash_path(
                        std::path::Path::new(&summary.target.path),
                    ) != source_path
                {
                    // A summary may bind a Ruby workspace source declaration
                    // only when it names that declaration's own path. An
                    // external summary of a shadowed owner must not bind the
                    // workspace body.
                    return ProcedureSummaryAcceptance::Reject;
                }
                let explicit = (shard.manifest.schema_version >= brokk_bifrost_semantic_model::analyzer::semantic_model::model::RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION)
                    .then(|| split_ruby_member_domain(&summary.target.symbol))
                    .flatten();
                let domain_match = ruby_summary_domain_match(
                    explicit.map(|(_, _, domain)| domain), domains, target.ruby_is_static,
                    brokk_bifrost_semantic::analyzer::semantic::split_qualified_member(&summary.target.symbol).is_some(),
                    target.ruby_workspace_domains,
                );
                if !matches!(domain_match, RubySummaryDomainMatch::WrongDomain) {
                    spellings.set(spellings.get() | if explicit.is_some() { 2 } else { 1 });
                }
                match domain_match {
                    RubySummaryDomainMatch::Match => {}
                    RubySummaryDomainMatch::WrongDomain => return ProcedureSummaryAcceptance::Reject,
                    RubySummaryDomainMatch::Unknown => {
                        unknown.set(true);
                        return ProcedureSummaryAcceptance::Reject;
                    }
                    RubySummaryDomainMatch::Ambiguous => {
                        ambiguous.set(true);
                        return ProcedureSummaryAcceptance::Reject;
                    }
                }
                ProcedureSummaryAcceptance::Accept(None)
            },
        );
        finish_ruby_summary_domain_match(
            &mut matched,
            open,
            ambiguous.get() || spellings.get() == 3,
            unknown.get() && spellings.get() != 3,
        );
        matched
    }

    /// Restrict the shared language realm to the target's exact manifest
    /// language before evidence ranking and claim deduplication.
    pub fn procedure_summaries_for_member_in_language(
        &self,
        target: ProcedureSummaryMemberKey<'_>,
    ) -> ProcedureSummaryMatch {
        self.applicable_member_summaries(target, &[target.parameter_count], |shard, summary| {
            let domain_matches = target.ruby_is_static.is_none_or(|domain| {
                shard.manifest.language != "ruby"
                    || shard.manifest.schema_version < brokk_bifrost_semantic_model::analyzer::semantic_model::model::RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION
                    || split_ruby_member_domain(&summary.target.symbol)
                        .is_none_or(|(_, _, is_static)| is_static == domain)
            });
            if shard.manifest.language == target.language && domain_matches {
                ProcedureSummaryAcceptance::Accept(None)
            } else {
                ProcedureSummaryAcceptance::Reject
            }
        })
    }

    /// Whether the member has a summary on the call's receiver side that a
    /// call writing `actual_counts` arguments does not select. A spread hides
    /// how many arguments it writes, so such a sibling (a fixed-arity summary
    /// beside a variadic one) may be the one the call reaches. The probe
    /// ignores the acceptance filter on purpose: a spread may stand for any
    /// count, so any unselected row keeps the answer open. It reads the
    /// member's summaries once, through the lookup both the SQL-row and the
    /// in-memory catalog answer, and returns the typed cause when that read
    /// or the owner spellings are open or cancelled.
    #[doc(hidden)]
    pub fn member_has_unselected_summary(
        &self,
        key: ProcedureSummaryMemberKey<'_>,
        actual_counts: &[u32],
    ) -> Result<bool, FamilyOpen> {
        let owners = self.summary_owner_spellings(key)?;
        let FamilyRows {
            rows: records,
            jvm_open,
        } = self.summary_member_records(key, &owners);
        if let Some(open) = jvm_open {
            return Err(open);
        }
        let mut selected = vec![false; records.len()];
        for index in rows::selected_summary_rows(&records, &owners, actual_counts) {
            selected[index] = true;
        }
        Ok(selected.contains(&false))
    }

    /// Select summaries for an exact unmaterialized external target, applying
    /// Python distribution artifact evidence before evidence ranking and claim
    /// deduplication. The member-only lookup remains available for callers
    /// that need shape-based model-presence discovery.
    pub fn procedure_summaries_for_external_target(
        &self,
        target: &UnmaterializedExternalTarget,
    ) -> ProcedureSummaryMatch {
        self.procedure_summaries_for_external_target_inner(target, false)
    }

    /// Conditional summary selection for a resolver-proved unshadowed Ruby
    /// singleton declaration. This grants no runtime-target or closure proof.
    pub fn procedure_summaries_for_possible_ruby_singleton(
        &self,
        target: &UnmaterializedExternalTarget,
    ) -> ProcedureSummaryMatch {
        self.procedure_summaries_for_external_target_inner(target, true)
    }

    fn procedure_summaries_for_external_target_inner(
        &self,
        target: &UnmaterializedExternalTarget,
        possible: bool,
    ) -> ProcedureSummaryMatch {
        if !target.admits_authored_summary() && !(possible && target.is_possible_ruby_singleton()) {
            let mut unknown = empty_procedure_match();
            unknown.applicability = ProcedureSummaryApplicability::Incomplete;
            return unknown;
        }
        let (ruby_domains, ruby_open) = if target.language().language() == Language::Ruby {
            self.ruby_member_domains(target.owner_fqn(), target.member())
        } else {
            (0, None)
        };
        let ruby_ambiguous = std::cell::Cell::new(false);
        let ruby_unknown = std::cell::Cell::new(false);
        let ruby_spellings = std::cell::Cell::new(0u8);
        let key = ProcedureSummaryMemberKey::new(
            target.language().semantic_pack_label(),
            target.owner_fqn(),
            target.member(),
            target.has_receiver(),
            target.arity(),
        );
        let mut parameter_counts = vec![target.arity()];
        if let Some(formal_count) = target.python_formal_parameter_count() {
            parameter_counts.push(formal_count);
        }
        let incomplete = std::cell::Cell::new(false);
        let best_unsupported_rank = std::cell::Cell::new(None::<(EvidenceRank, u8)>);
        let rejected_artifact = std::cell::Cell::new(false);
        let mut matched =
            self.applicable_member_summaries(key, &parameter_counts, |shard, summary| {
                if shard.manifest.language == "ruby" {
                    let Some(is_static) = target.ruby_is_static else {
                        incomplete.set(true);
                        ruby_unknown.set(true);
                        return ProcedureSummaryAcceptance::Reject;
                    };
                    let explicit = (shard.manifest.schema_version >= brokk_bifrost_semantic_model::analyzer::semantic_model::model::RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION)
                        .then(|| split_ruby_member_domain(&summary.target.symbol))
                        .flatten();
                    let domain_match = ruby_summary_domain_match(
                        explicit.map(|(_, _, domain)| domain), ruby_domains, Some(is_static),
                        brokk_bifrost_semantic::analyzer::semantic::split_qualified_member(&summary.target.symbol).is_some(),
                        // Ruby instance-domain proofs require owner-absence proof.
                        ((target.has_resolver_owned_call_shape() && target.ruby_is_static.is_some()) || (possible && target.is_possible_ruby_singleton()))
                            .then_some(brokk_bifrost_semantic_model::analyzer::semantic_model::RubyWorkspaceMemberDomains::Empty),
                    );
                    if !matches!(domain_match, RubySummaryDomainMatch::WrongDomain) {
                        ruby_spellings.set(ruby_spellings.get() | if explicit.is_some() { 2 } else { 1 });
                    }
                    match domain_match {
                        RubySummaryDomainMatch::Match => {}
                        RubySummaryDomainMatch::WrongDomain => return ProcedureSummaryAcceptance::Reject,
                        RubySummaryDomainMatch::Unknown => {
                            incomplete.set(true);
                            ruby_unknown.set(true);
                            return ProcedureSummaryAcceptance::Reject;
                        }
                        RubySummaryDomainMatch::Ambiguous => {
                            ruby_ambiguous.set(true);
                            return ProcedureSummaryAcceptance::Reject;
                        }
                    }
                }
                let artifact_applies = python_artifact_applies_to_target(shard, target);
                if python_shard_requires_distribution_artifact(shard, target) && !artifact_applies {
                    rejected_artifact.set(true);
                }
                let binding = if !artifact_applies {
                    MappedBindingDecision::Inapplicable
                } else if let Some(mapping) = procedure_summary_actual_to_formal(shard, summary, target) {
                    let written_count_matches = !target.receiver_is_first_argument()
                        || mapping.as_deref().is_some_and(|map| target.call_arguments().is_some_and(|args| args.len() == map.len()));
                    if !written_count_matches || !brokk_bifrost_semantic_model::analyzer::semantic_model::compiled_summary_supports_call_shape_binding(
                        summary, target.locator(), &target.formal_summary_locator(summary.target.parameter_count), mapping.as_deref(), target.receiver_is_first_argument(),
                    ) || (possible && (!summary.target.formals.is_empty() || summary.effects.iter().any(|effect| matches!(effect,
                        brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledSummaryEffect::Call { .. }
                        | brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledSummaryEffect::AmbiguousCall { .. }
                    )))) {
                        MappedBindingDecision::UnsupportedBinding
                    } else {
                        MappedBindingDecision::Accepted(mapping)
                    }
                } else if !summary.target.formals.is_empty()
                    || target.receiver_is_first_argument()
                    || !target.written_shape_is_plain_positional()
                    || python_shard_requires_distribution_artifact(shard, target)
                {
                    MappedBindingDecision::UnsupportedBinding
                } else {
                    MappedBindingDecision::Inapplicable
                };
                match binding {
                    MappedBindingDecision::Inapplicable => ProcedureSummaryAcceptance::Reject,
                    MappedBindingDecision::UnsupportedBinding => {
                        let rank = (shard.evidence_rank, shard.source_rank);
                        best_unsupported_rank.set(std::cmp::max(best_unsupported_rank.get(), Some(rank)));
                        ProcedureSummaryAcceptance::Reject
                    }
                    MappedBindingDecision::Accepted(mapping) => ProcedureSummaryAcceptance::Accept(mapping),
                }
            });
        for record in &mut matched.records {
            record.matched_owner_identity = Some(target.owner_fqn().to_owned());
            record.matched_target_locator = Some(target.locator().clone());
            record.matched_call_arguments = target
                .call_arguments()
                .map(|arguments| arguments.to_vec().into_boxed_slice());
        }
        // A spread writes an unknown number of arguments, so a summary the
        // written count did not select may be the one the call reaches.
        let spreads = target.call_arguments().is_some_and(|arguments| {
            arguments.iter().any(|argument| {
                matches!(
                    argument.expansion,
                    brokk_bifrost_semantic::analyzer::semantic::CallArgumentExpansion::Spread(_)
                )
            })
        });
        let spread_probe =
            spreads.then(|| self.member_has_unselected_summary(key, &parameter_counts));
        let domain_open = match (ruby_open, spread_probe.and_then(Result::err)) {
            (Some(ruby), Some(spread)) => Some(ruby.merge(spread)),
            (open, None) | (None, open) => open,
        };
        let winning_rank = matched
            .records
            .first()
            .map(|record| (record.shard.evidence_rank, record.shard.source_rank));
        let blocked_by_unsupported = best_unsupported_rank
            .get()
            .is_some_and(|rank| winning_rank.is_none_or(|best| rank >= best));
        if blocked_by_unsupported {
            matched.records.clear();
            if !matches!(matched.disposition, SemanticModelMatchDisposition::Open(_)) {
                matched.disposition = SemanticModelMatchDisposition::Empty;
            }
        }
        finish_ruby_summary_domain_match(
            &mut matched,
            domain_open,
            ruby_ambiguous.get() || ruby_spellings.get() == 3,
            ruby_unknown.get() && ruby_spellings.get() != 3,
        );
        if incomplete.get()
            || blocked_by_unsupported
            || (matched.records.is_empty() && rejected_artifact.get())
            || spread_probe == Some(Ok(true))
        {
            matched.applicability = ProcedureSummaryApplicability::Incomplete;
        }
        matched
    }

    /// Select reviewed-JDK candidates only after pinning the exact artifact
    /// that the Java resolver proved for this call. Filtering before rank and
    /// claim deduplication keeps equal summaries from two JDK installations
    /// from collapsing into the wrong artifact's representative.
    pub fn procedure_summaries_for_selected_jdk_artifact(
        &self,
        target: &UnmaterializedExternalTarget,
    ) -> ProcedureSummaryMatch {
        if !target.has_resolver_owned_call_shape()
            || target.language()
                != brokk_bifrost_semantic::analyzer::semantic::SemanticLanguage::Standard(
                    brokk_bifrost_core::analyzer::Language::Java,
                )
        {
            return empty_procedure_match();
        }
        let Some(selected) = target.selected_jdk_artifact() else {
            return empty_procedure_match();
        };
        let shapes = self
            .indexes
            .procedure_summaries_by_member
            .get(semantic_pack_realm("java"))
            .and_then(|owners| owners.get(target.owner_fqn()))
            .and_then(|members| members.get(target.member()));
        let accepts = |shard: &ActiveSemanticModelShard, record: &CompiledProcedureSummary| {
            if shard.manifest.language == "java"
                && shard.manifest.ecosystem == "jdk"
                && shard.matching_evidence.binary_search(selected).is_ok()
                && !record.result_use_obligations.is_empty()
            {
                ProcedureSummaryAcceptance::Accept(None)
            } else {
                ProcedureSummaryAcceptance::Reject
            }
        };
        let mut matched = if self.has_row_backed_shards() {
            let key = ProcedureSummaryMemberKey::new(
                "java",
                target.owner_fqn(),
                target.member(),
                target.has_receiver(),
                target.arity(),
            );
            resolve_procedure_records(
                self.applicable_summary_records(
                    key,
                    &[target.owner_fqn().to_owned()],
                    &[target.arity()],
                ),
                procedure_claims_agree,
                accepts,
            )
        } else {
            resolve_applicable_procedure_postings_where(
                &self.shards,
                shapes,
                target.has_receiver(),
                target.arity(),
                accepts,
            )
        };
        for record in &mut matched.records {
            record.matched_target_locator = Some(target.locator().clone());
            record.matched_call_arguments = target
                .call_arguments()
                .map(|arguments| arguments.to_vec().into_boxed_slice());
        }
        matched
    }

    /// Cheap candidate filter before resolving a receiver's exact owner. This
    /// does not prove a binding: callers must still select the exact member.
    #[doc(hidden)]
    pub fn has_normal_return_type_refinement_candidate(
        &self,
        language: &str,
        member: &str,
        has_receiver: bool,
        parameter_count: u32,
    ) -> FamilyPresence {
        if self.has_row_backed_shards() {
            return self.refinement_candidate_question(
                language,
                member,
                has_receiver,
                parameter_count,
            );
        }
        let present = self
            .indexes
            .procedure_summaries_by_member
            .get(semantic_pack_realm(language))
            .into_iter()
            .flat_map(|owners| owners.values())
            .filter_map(|members| members.get(member))
            .any(|shapes| {
                resolve_applicable_procedure_postings(
                    &self.shards,
                    Some(shapes),
                    has_receiver,
                    parameter_count,
                )
                .records
                .iter()
                .any(|selected| !selected.normal_return_type_refinements().is_empty())
            });
        if present {
            FamilyPresence::Present
        } else {
            FamilyPresence::Absent
        }
    }

    /// Select an activated summary from an exact external declaration locator
    /// when the resolver proves the artifact path and member declaration but
    /// cannot publish a canonical owner FQN. Unlike member lookup, path and
    /// the declaration segment jointly identify the authored target without
    /// reconstructing a source spelling.
    pub fn procedure_summaries_for_declaration(
        &self,
        target: ProcedureSummaryDeclarationKey<'_>,
    ) -> ProcedureSummaryMatch {
        let symbols = self
            .indexes
            .procedure_summaries_by_target
            .get(semantic_pack_realm(target.language))
            .and_then(|paths| paths.get(target.path));
        if self.has_row_backed_shards() {
            return self.declaration_summary_question(target, symbols);
        }
        let mut symbols = symbols
            .into_iter()
            .flat_map(|symbols| symbols.iter())
            .collect::<Vec<_>>();
        // Hash buckets do not define declaration order. A symbol was first
        // published at its earliest posting, before shape traversal.
        symbols.sort_by_key(|(_, shapes)| summary_symbol_publication_order(shapes));
        let postings = symbols
            .into_iter()
            .filter(|(symbol, _)| {
                authored_procedure_target_identity(target.path, symbol)
                    .is_some_and(|(_, member)| member == target.member)
            })
            .flat_map(|(_, shapes)| {
                fixed_and_variadic_postings(shapes, target.has_receiver, target.parameter_count)
            });
        resolve_procedure_postings(&self.shards, postings, procedure_declaration_claims_agree)
    }

    /// Whether this active set has any member whose exact matcher behavior can
    /// prove an absent normal continuation for at least one call arity.
    ///
    /// This is a discovery hint only. A consumer must still call
    /// [`Self::proves_normal_continuation_absent`] for the exact owner and
    /// actual arity before changing control flow.
    pub fn has_normal_continuation_absence_candidates(&self, language: &str) -> FamilyPresence {
        let present = if self.has_row_backed_shards() {
            match self.absence_candidate_question(language) {
                Ok(candidates) => candidates.has_language(language),
                Err(open) => return FamilyPresence::Open(open),
            }
        } else {
            self.indexes
                .normal_continuation_absence_candidates
                .has_language(language)
        };
        if present {
            FamilyPresence::Present
        } else {
            FamilyPresence::Absent
        }
    }

    /// Candidate owners for one external member spelling and receiver shape.
    ///
    /// An owner appears only when the activated matcher uniquely selects an
    /// explicit absence claim at some applicable arity. The returned slice is
    /// stable for this immutable active set and sorted for deterministic
    /// traversal. It does not prove any particular call shape.
    pub fn normal_continuation_absence_candidate_owners(
        &self,
        language: &str,
        member: &str,
        has_receiver: bool,
    ) -> Result<Vec<String>, FamilyOpen> {
        if self.has_row_backed_shards() {
            return Ok(self
                .absence_candidate_question(language)?
                .owners(language, member, has_receiver)
                .to_vec());
        }
        Ok(self
            .indexes
            .normal_continuation_absence_candidates
            .owners(language, member, has_receiver)
            .to_vec())
    }

    /// Whether exact active-model agreement proves that the external procedure
    /// has no normal continuation.
    ///
    /// Overall summary completeness is not an extra gate: the claim is an
    /// explicit, independently validated axis. Empty and conflicting matches
    /// fail closed.
    pub fn proves_normal_continuation_absent(&self, target: ProcedureSummaryMemberKey<'_>) -> bool {
        procedure_match_proves_normal_continuation_absent(
            &self.procedure_summaries_for_member(target),
        )
    }

    /// Whether an activated receiverless procedure summary names this exact
    /// language/owner/member identity, at any arity.
    ///
    /// Java uses this only after its structured name-resolution ladder has
    /// established that an unshadowed method qualifier is a type name. The
    /// query lets the implicit `java.lang` tier resolve in summary-only test
    /// projects where no classpath declaration index exists; it never turns a
    /// source spelling into an owner by itself.
    #[doc(hidden)]
    pub fn has_receiverless_procedure_summary_member(
        &self,
        language: &str,
        owner: &str,
        member: &str,
    ) -> FamilyPresence {
        let present =
            if self.has_row_backed_shards() {
                let realm = semantic_pack_realm(language);
                let owners = self.question_row_owners(Some(realm));
                // A JVM question bound (or failed to bind) a request owner. Its
                // reader guards currentness on every row read, so a memo hit
                // could answer from a reader that has since gone stale.
                let request_owned = owners.jvm_binding.is_some() || owners.jvm_open.is_some();
                let question = PresenceQuestion::ReceiverlessSummaryMember {
                    realm: realm.into(),
                    owner: owner.into(),
                    member: member.into(),
                };
                let mut open = None;
                let read = || {
                    let records = self.summary_member_records_with_owners(
                        ProcedureSummaryMemberKey::new(language, owner, member, false, 0),
                        &[owner.to_owned()],
                        owners,
                    );
                    // A present record is present even when other rows may be
                    // missing, but only a fully read answer is retained.
                    let closed = records.jvm_open.is_none();
                    open = records.jvm_open;
                    (!records.rows.is_empty(), closed)
                };
                let present = if request_owned {
                    read().0
                } else {
                    self.memoized_presence(question, read)
                };
                match open {
                    Some(open) if !present => return FamilyPresence::Open(open),
                    _ => present,
                }
            } else {
                self.indexes
                    .procedure_summaries_by_member
                    .get(semantic_pack_realm(language))
                    .and_then(|owners| owners.get(owner))
                    .and_then(|members| members.get(member))
                    .is_some_and(|shapes| {
                        shapes.fixed.iter().chain(shapes.variadic.iter()).any(
                            |((has_receiver, _), postings)| !has_receiver && !postings.is_empty(),
                        )
                    })
            };
        if present {
            FamilyPresence::Present
        } else {
            FamilyPresence::Absent
        }
    }

    fn type_match(&self, posting: Option<&Vec<RecordAddress>>) -> SemanticModelMatch<TypeFact> {
        resolve_posting(&self.shards, posting, |shard, record| {
            shard
                .decoded()
                .payload()
                .declaration_facts()
                .and_then(|(types, _, _)| types.get(record))
        })
    }

    fn member_match(&self, posting: Option<&Vec<RecordAddress>>) -> SemanticModelMatch<MemberFact> {
        resolve_posting(&self.shards, posting, |shard, record| {
            shard
                .decoded()
                .payload()
                .declaration_facts()
                .and_then(|(_, members, _)| members.get(record))
        })
    }

    fn relation_match(
        &self,
        posting: Option<&Vec<RecordAddress>>,
    ) -> SemanticModelMatch<RelationFact> {
        resolve_posting(&self.shards, posting, |shard, record| {
            shard
                .decoded()
                .payload()
                .declaration_facts()
                .and_then(|(_, _, relations)| relations.get(record))
        })
    }

    fn rule_match(
        &self,
        posting: Option<&Vec<RecordAddress>>,
    ) -> SemanticModelMatch<GeneratorRule> {
        resolve_posting(&self.shards, posting, |shard, record| {
            shard.decoded().payload().generator_rules()?.get(record)
        })
    }
}

pub fn python_artifact_applies_to_target(
    shard: &ActiveSemanticModelShard,
    target: &UnmaterializedExternalTarget,
) -> bool {
    if !python_shard_requires_distribution_artifact(shard, target) {
        return true;
    }
    target.selected_python_artifact().is_some_and(|selected| {
        evidence_is_exact_python_distribution_artifact(selected)
            && shard.matching_evidence.binary_search(selected).is_ok()
            && target
                .selected_python_model_manifest_sha256()
                .is_some_and(|digest| digest == shard.manifest.content_sha256)
    })
}

/// Whether a member of this PyPI shard applies only through the selected
/// distribution artifact. A shard that installed-wheel evidence activated is
/// bound to those exact bytes. A shard that a workspace pin activated (an
/// artifact-less `pkg:pypi/<name>` row with a version, from a lock or
/// requirements file) is bound to that name and version, which the owner
/// accepted as exact evidence (#14581); its members apply the way a
/// standard-library pack's do.
pub fn python_shard_requires_distribution_artifact(
    shard: &ActiveSemanticModelShard,
    target: &UnmaterializedExternalTarget,
) -> bool {
    target.language().semantic_pack_label() == "python"
        && shard.manifest.language == "python"
        && shard.selectors.as_slice().iter().any(|selector| {
            selector
                .package
                .as_ref()
                .is_some_and(|package| package.name.starts_with("pkg:pypi/"))
        })
        && shard.matching_evidence.iter().any(|evidence| {
            !evidence.verified_raw_artifacts.is_empty()
                || evidence.production_input_digest.is_some()
        })
}

enum MappedBindingDecision {
    Inapplicable,
    UnsupportedBinding,
    Accepted(Option<Box<[u32]>>),
}

pub fn procedure_summary_actual_to_formal(
    shard: &ActiveSemanticModelShard,
    summary: &CompiledProcedureSummary,
    target: &UnmaterializedExternalTarget,
) -> Option<Option<Box<[u32]>>> {
    if target.receiver_is_first_argument() {
        return receiver_first_actual_to_formal(summary, target).map(Some);
    }
    if python_shard_requires_distribution_artifact(shard, target) {
        if target.python_formal_parameter_count() != Some(summary.target.parameter_count)
            || target.python_formal_call_shape_accepts_arity(target.arity()) != Some(true)
        {
            return None;
        }
        let external_mapping = target.python_actual_to_formal()?;
        if summary.target.formals.is_empty() {
            // Empty formals preserve the legacy positional summary contract:
            // Python default omission is callable, but this summary cannot
            // prove the omitted formal's default-aware transfer semantics.
            if summary.target.variadic || target.arity() != summary.target.parameter_count {
                return None;
            }
        }
        let summary_mapping = if summary.target.formals.is_empty() {
            None
        } else {
            if summary.target.formals.len() != summary.target.parameter_count as usize
                || target.python_defaulted_formals().is_none_or(|defaults| {
                    defaults.len() != summary.target.formals.len()
                        || defaults
                            .iter()
                            .zip(&summary.target.formals)
                            .any(|(defaulted, formal)| *defaulted != formal.optional)
                })
            {
                return None;
            }
            let layout = summary_formal_layout(&summary.target)?;
            let summary_mapping =
                brokk_bifrost_semantic::analyzer::semantic::call_binding::bind_semantic_call_arguments(
                    target.call_arguments()?,
                    &layout,
                )?;
            if summary_mapping.as_ref() != external_mapping {
                return None;
            }
            Some(summary_mapping)
        };
        let mapping = summary_mapping
            .as_deref()
            .unwrap_or(external_mapping.as_ref());
        let reordered = mapping_reorders_fixed_formals(mapping, &summary.target.formals);
        // The retained mapping reaches summary transfers. Other formal-input
        // consumers do not yet carry it, so keep their claims incomplete when
        // a keyword call reorders those inputs.
        let mapped_claims_supported = (!reordered
            && !summary_has_non_transfer_post_rest_formal_claim(summary))
            || summary_claims_only_transfers(summary);
        mapped_claims_supported.then(|| Some(mapping.to_vec().into_boxed_slice()))
    } else if !summary.target.formals.is_empty() {
        let layout = summary_formal_layout(&summary.target)?;
        let mapping =
            brokk_bifrost_semantic::analyzer::semantic::call_binding::bind_semantic_call_arguments(
                target.call_arguments()?,
                &layout,
            )?;
        if mapping.len() != target.arity() as usize {
            return None;
        }
        let reordered = mapping_reorders_fixed_formals(&mapping, &summary.target.formals);
        let mapped_claims_supported = (!reordered
            && !summary_has_non_transfer_post_rest_formal_claim(summary))
            || summary_claims_only_transfers(summary);
        mapped_claims_supported.then_some(Some(mapping))
    } else if let Some(mapping) = target.python_actual_to_formal() {
        // A Python target selected through a model declaration is a typed
        // call-mapping alias of its formal locator, which flow accepts only
        // with the mapping. A summary that names no formals, as one with no
        // parameters must (`__init__(self)`), still needs it (#11329).
        if !summary.target.accepts_parameter_count(target.arity())
            || mapping
                .iter()
                .any(|formal| *formal >= summary.target.parameter_count)
        {
            return None;
        }
        let reordered = mapping_reorders_fixed_formals(mapping, &summary.target.formals);
        let mapped_claims_supported = (!reordered
            && !summary_has_non_transfer_post_rest_formal_claim(summary))
            || summary_claims_only_transfers(summary);
        mapped_claims_supported.then(|| Some(mapping.to_vec().into_boxed_slice()))
    } else {
        summary_without_formals_actual_to_formal(summary, target)
    }
}

/// Bind a call to a summary that names no formals. Such a summary is selected
/// by written argument count and speaks for every call that writes that many
/// arguments, so a call can be placed only where its position is known:
/// - a plain positional call binds positionally (`Some(None)`);
/// - any other call binds by identity (`Some(Some(0..arity))`) when its
///   leading positional run covers every formal the summary reads, because
///   each such argument is written at its formal's position. Identity entries
///   at or past that run are placeholders that no admitted claim reads;
/// - otherwise the call is refused (`None`) and the matcher reports it
///   incomplete (#22098).
///
/// A call that writes a `&blk` block pass is refused. A spread has an unknown
/// width, so it is admitted only when the summary's variadic tail absorbs it:
/// the summary is variadic and the positional run already covers every fixed
/// formal. Otherwise the call is refused. Even then the caller reports the
/// answer incomplete when the member has a summary the written count did not
/// select (`member_has_unselected_summary`), because the spread may stand for
/// the arguments of that sibling. A call may write more arguments than
/// the summary has formals only into a variadic tail, so the identity map can
/// be longer than the summary's formals; entries past the fixed formals are
/// placeholders that no admitted claim reads. Whenever this returns
/// `Some(Some(..))` the call is not plain positional, so its locator is
/// call-shape qualified and carries the mapping.
fn summary_without_formals_actual_to_formal(
    summary: &CompiledProcedureSummary,
    target: &UnmaterializedExternalTarget,
) -> Option<Option<Box<[u32]>>> {
    summary_without_formals_actual_to_formal_with_fact(summary, target, || {
        // The locator language is the call language for C# externals: only C# calls them.
        brokk_bifrost_semantic::analyzer::semantic::languages::language_knowledge(
            target.language().language(),
        )
        .is_some_and(|knowledge| knowledge.unclassified_call_argument_is_one_actual())
    })
}

fn summary_without_formals_actual_to_formal_with_fact(
    summary: &CompiledProcedureSummary,
    target: &UnmaterializedExternalTarget,
    unclassified_is_one: impl Fn() -> bool,
) -> Option<Option<Box<[u32]>>> {
    use brokk_bifrost_semantic::analyzer::semantic::{ArgumentDomain, CallArgumentExpansion};
    let arity = target.arity();
    if !summary.target.accepts_parameter_count(arity) {
        return None;
    }
    if target.written_shape_is_plain_positional() {
        return Some(None);
    }
    let (ordinary, literal_block) =
        SemanticCallArgument::split_trailing_ruby_block(target.call_arguments()?);
    let placed = SemanticCallArgument::written_positional_prefix(ordinary);
    // The arity is the written count, with or without a trailing literal
    // block, which sits past the prefix.
    let written = ordinary.len() + usize::from(literal_block.is_some());
    if ordinary.len() != arity as usize && written != arity as usize {
        return None;
    }
    let placed = u32::try_from(placed).ok()?;
    let fixed = summary.target.minimum_parameter_count();
    let tail_absorbs = summary.target.variadic && placed >= fixed;
    let width_known = |argument: &SemanticCallArgument| match &argument.expansion {
        CallArgumentExpansion::Direct(
            ArgumentDomain::Positional
            | ArgumentDomain::Keyword
            | ArgumentDomain::PositionalOrKeyword,
        ) => true,
        CallArgumentExpansion::Spread(
            ArgumentDomain::Positional | ArgumentDomain::PositionalOrKeyword,
        ) => tail_absorbs,
        CallArgumentExpansion::Direct(ArgumentDomain::LanguageDefined(_))
        | CallArgumentExpansion::Spread(_)
        | CallArgumentExpansion::LastFormal => false,
        CallArgumentExpansion::Unclassified => unclassified_is_one(),
    };
    // The tail is not a formal a claim may read, so claims past `fixed` do not
    // count against the positional run.
    (ordinary[placed as usize..].iter().all(width_known)
        && !summary_names_formal_from(summary, placed.min(fixed)))
    .then(|| Some((0..arity).collect()))
}

/// Whether any claim of `summary` reads a formal at or past ordinal `from`.
/// Destructures the summary exhaustively, so a new claim kind must say whether
/// it names a formal. Claims that cannot say which formal they read (a
/// concurrency effect, an all-inputs partition) name every formal. Result
/// contracts and obligations, locations, declared effects, receiver-only
/// effects and decorator identity name no formal.
fn summary_names_formal_from(summary: &CompiledProcedureSummary, from: u32) -> bool {
    let CompiledProcedureSummary {
        id: _,
        model_id: _,
        contract_version: _,
        content_sha256: _,
        target: _,
        completeness: _,
        ordinary_heap_unchanged: _,
        no_concurrency_effects: _,
        covers_overrides: _,
        normal_continuation_absent: _,
        normal_result_count: _,
        locations: _,
        transfers,
        transfer_partitions,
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
    let input_names = |input: &CompiledSummaryInput| matches!(input, CompiledSummaryInput::Parameter { ordinal, .. } if *ordinal >= from);
    transfers.iter().any(|transfer| input_names(&transfer.input))
        || transfer_partitions.iter().any(|partition| match &partition.source {
            brokk_bifrost_semantic_model::analyzer::semantic_model::model::TransferPartitionSource::AllInputs => true,
            brokk_bifrost_semantic_model::analyzer::semantic_model::model::TransferPartitionSource::InputParameter { ordinal } => *ordinal >= from,
            brokk_bifrost_semantic_model::analyzer::semantic_model::model::TransferPartitionSource::InputReceiver
            | brokk_bifrost_semantic_model::analyzer::semantic_model::model::TransferPartitionSource::InputCapture { .. } => false,
        })
        || effects.iter().any(|effect| match effect {
            CompiledSummaryEffect::Escape { input, .. }
            | CompiledSummaryEffect::UnknownCall { input, .. }
            | CompiledSummaryEffect::AmbiguousCall { input, .. }
            | CompiledSummaryEffect::Sanitize { input, .. } => input_names(input),
            CompiledSummaryEffect::Allocation { .. }
            | CompiledSummaryEffect::Call { .. }
            | CompiledSummaryEffect::UnknownCallBoundary { .. } => false,
        })
        || !concurrency_effects.is_empty()
        || returned_callables
            .iter()
            .any(|callable| !callable.concurrency_effects.is_empty())
        || preconditions
            .iter()
            .flatten()
            .any(|precondition| input_names(&precondition.input))
        || conditional_result_refinements
            .iter()
            .any(|refinement| refinement.parameter_ordinal >= from)
        || conditional_indirect_writes
            .iter()
            .any(|write| write.parameter_ordinal >= from)
        || normal_return_refinements
            .iter()
            .any(|refinement| refinement.parameter_ordinal >= from)
        || normal_return_type_refinements.iter().any(|refinement| {
            refinement.parameter_ordinal >= from || refinement.class_parameter_ordinal >= from
        })
}

/// Whether every formal-input claim of `summary` is a transfer. Only summary
/// transfers read a retained call mapping; the other claim kinds project
/// formals positionally, so a mapped call keeps them unbound.
fn summary_claims_only_transfers(summary: &CompiledProcedureSummary) -> bool {
    summary.locations.is_empty()
        && summary.effects.is_empty()
        && summary.concurrency_effects.is_empty()
        && summary.preconditions.as_ref().is_none_or(Vec::is_empty)
        && summary.result_contracts.is_empty()
        && summary.result_use_obligations.is_empty()
        && summary.conditional_result_refinements.is_empty()
        && summary.conditional_indirect_writes.is_empty()
        && summary.normal_return_refinements.is_empty()
        && summary.normal_return_type_refinements.is_empty()
        && summary.class_decorator_identity.is_none()
}

/// The formal each written argument of a reduced-form extension call binds.
/// The receiver binds formal 0, so the written arguments bind the formals
/// after it, by the same slot matcher a static call uses.
fn receiver_first_actual_to_formal(
    summary: &CompiledProcedureSummary,
    target: &UnmaterializedExternalTarget,
) -> Option<Box<[u32]>> {
    if !summary_claims_only_transfers(summary) {
        return None;
    }
    let arguments = target.call_arguments()?;
    let written = if summary.target.formals.is_empty() {
        let written_count = summary.target.parameter_count.checked_sub(1)?;
        if summary.target.variadic
            || arguments.len() != written_count as usize
            || arguments.iter().any(|argument| {
                argument.keyword.is_some()
                    || argument.expansion
                        != brokk_bifrost_semantic::analyzer::semantic::CallArgumentExpansion::Direct(
                            brokk_bifrost_semantic::analyzer::semantic::ArgumentDomain::Positional,
                        )
            })
        {
            return None;
        }
        (0..written_count).collect::<Box<[u32]>>()
    } else {
        let mut layout = summary_formal_layout(&summary.target)?;
        if layout.slots.is_empty() {
            return None;
        }
        layout.slots.remove(0);
        brokk_bifrost_semantic::analyzer::semantic::call_binding::bind_semantic_call_arguments(
            arguments, &layout,
        )?
    };
    Some(written.iter().map(|formal| formal + 1).collect())
}

/// Rows of one catalog question, in publication order, with any open part.
/// Content gaps affect their declared languages; read failures and cancellation
/// affect every language. Affected rows are only possible candidates.
#[derive(Debug)]
pub struct FamilyRows<R> {
    pub rows: R,
    pub jvm_open: Option<FamilyOpen>,
}

impl<R> FamilyRows<R> {
    /// Rows from decoded postings only, which are never open.
    pub fn complete(rows: R) -> Self {
        Self {
            rows,
            jvm_open: None,
        }
    }

    /// The open part affecting a consumer that keeps only `language`'s rows.
    pub fn open_for_language(&self, language: &str) -> Option<FamilyOpen> {
        self.jvm_open.filter(|open| open.covers(language))
    }

    /// Require all rows relevant to the caller's language.
    pub fn complete_for_language(self, language: &str) -> Result<R, FamilyOpen> {
        if let Some(open) = self.open_for_language(language) {
            return Err(open);
        }
        Ok(self.rows)
    }

    pub fn map<S>(self, rows: impl FnOnce(R) -> S) -> FamilyRows<S> {
        FamilyRows {
            rows: rows(self.rows),
            jvm_open: self.jvm_open,
        }
    }
}

fn same_type_provider(
    a: &ActivatedSemanticModelRecord<TypeFact>,
    b: &ActivatedSemanticModelRecord<TypeFact>,
) -> bool {
    a.shard.manifest.pack_id == b.shard.manifest.pack_id
        && a.shard.manifest.version == b.shard.manifest.version
        && a.shard.manifest.semantic_sha256 == b.shard.manifest.semantic_sha256
}

/// Query-local declaration group; it must only be used with its original ID and realm.
#[doc(hidden)]
pub struct TypeDeclarationGroup {
    multiple_providers: bool,
    records: Vec<ActivatedSemanticModelRecord<TypeFact>>,
    selected: Option<Arc<TypeFact>>,
    join: Option<(bool, usize)>,
}

/// A presence question that cannot infer absence from a partial row set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyPresence {
    Present,
    Absent,
    Open(FamilyOpen),
}

#[derive(Debug)]
pub struct SemanticModelMatch<T> {
    pub records: Vec<ActivatedSemanticModelRecord<T>>,
    pub disposition: SemanticModelMatchDisposition,
    pub candidates_examined: usize,
    pub fallback_candidates_examined: usize,
}

mod activated_fact_seal {
    pub trait Sealed {}
}

/// Only the model fact families may cross the activated-reader boundary.
#[doc(hidden)]
pub trait ActivatedFact: activated_fact_seal::Sealed + Clone {
    fn activation_view(record: Arc<Self>, shard: &ActiveSemanticModelShardMetadata) -> Arc<Self>;
}

impl activated_fact_seal::Sealed for TypeFact {}
impl ActivatedFact for TypeFact {
    fn activation_view(
        mut record: Arc<Self>,
        shard: &ActiveSemanticModelShardMetadata,
    ) -> Arc<Self> {
        if shard.stdlib_release_inventory_incomplete() {
            shard.withdraw_stdlib_inventory(Arc::make_mut(&mut record));
        }
        record
    }
}
impl activated_fact_seal::Sealed for MemberFact {}
impl ActivatedFact for MemberFact {
    fn activation_view(
        mut record: Arc<Self>,
        shard: &ActiveSemanticModelShardMetadata,
    ) -> Arc<Self> {
        if shard.stdlib_release_inventory_incomplete() {
            shard.withdraw_stdlib_member_inventory(Arc::make_mut(&mut record));
        }
        record
    }
}
macro_rules! identity_activation_fact {
    ($($fact:ty),* $(,)?) => {$(
        impl activated_fact_seal::Sealed for $fact {}
        impl ActivatedFact for $fact {
            fn activation_view(record: Arc<Self>, _: &ActiveSemanticModelShardMetadata) -> Arc<Self> { record }
        }
    )*};
}
identity_activation_fact!(
    RelationFact,
    GeneratorRule,
    CompiledProcedureSummary,
    brokk_bifrost_semantic_model::analyzer::semantic_model::RuntimeValuesPayload,
    brokk_bifrost_semantic_model::analyzer::semantic_model::RuntimeContractsPayload,
    brokk_bifrost_semantic_model::analyzer::semantic_model::CollectionFlowsPayload,
    brokk_bifrost_semantic_model::analyzer::semantic_model::DeferredYieldsPayload,
    brokk_bifrost_semantic_model::analyzer::semantic_model::CollectionFlowFact,
    brokk_bifrost_semantic_model::analyzer::semantic_model::DeferredYieldFact,
    Option<DeclarationGuard>
);
#[cfg(any(test, feature = "test-support"))]
identity_activation_fact!(serde_json::Value);

/// Read-only projection: callers cannot replace a fact or its activation.
#[derive(Debug, Clone)]
pub struct ActivatedSemanticModelRecordView<T> {
    pub record: Arc<T>,
    pub shard: Arc<ActiveSemanticModelShard>,
}

#[derive(Debug, Clone)]
pub struct ActivatedSemanticModelRecord<T> {
    view: ActivatedSemanticModelRecordView<T>,
}
impl<T> std::ops::Deref for ActivatedSemanticModelRecord<T> {
    type Target = ActivatedSemanticModelRecordView<T>;
    fn deref(&self) -> &Self::Target {
        &self.view
    }
}
impl<T> ActivatedSemanticModelRecord<T> {
    // Only stored decoded postings use this path. ResolvedActiveSemanticModels
    // builds their normalized payload once, preserving shared alias identity.
    fn decoded(record: Arc<T>, shard: Arc<ActiveSemanticModelShard>) -> Self {
        Self {
            view: ActivatedSemanticModelRecordView { record, shard },
        }
    }
    pub fn into_record(self) -> Arc<T> {
        self.view.record
    }
    pub fn into_parts(self) -> (Arc<T>, Arc<ActiveSemanticModelShard>) {
        (self.view.record, self.view.shard)
    }
}
impl<T: ActivatedFact> ActivatedSemanticModelRecord<T> {
    pub fn new(record: Arc<T>, shard: Arc<ActiveSemanticModelShard>) -> Self {
        let record = T::activation_view(record, &shard.metadata);
        Self::decoded(record, shard)
    }
    fn deserialize(json: &str) -> Result<T, serde_json::Error>
    where
        T: serde::de::DeserializeOwned,
    {
        serde_json::from_str(json)
    }
    /// The sole catalog JSON-to-fact constructor. Raw deserialization stays
    /// here, before the fact can be returned with activation attribution.
    pub(crate) fn decode_json(
        json: &str,
        metadata: &ActiveSemanticModelShardMetadata,
    ) -> Result<Arc<T>, serde_json::Error>
    where
        T: serde::de::DeserializeOwned,
    {
        let record = Self::deserialize(json)?;
        Ok(T::activation_view(Arc::new(record), metadata))
    }
    pub fn from_json(
        json: &str,
        shard: Arc<ActiveSemanticModelShard>,
    ) -> Result<Self, serde_json::Error>
    where
        T: serde::de::DeserializeOwned,
    {
        let record = Self::decode_json(json, &shard.metadata)?;
        Ok(Self::decoded(record, shard))
    }
}

#[derive(Debug, Clone)]
#[cfg_attr(not(any(test, feature = "test-support")), non_exhaustive)]
pub struct ActivatedProcedureSummary {
    pub record: Arc<CompiledProcedureSummary>,
    pub shard: Arc<ActiveSemanticModelShard>,
    pub actual_to_formal: Option<Box<[u32]>>,
    pub matched_target_locator: Option<SemanticLocator>,
    #[doc(hidden)]
    pub matched_owner_identity: Option<String>,
    pub matched_call_arguments:
        Option<Box<[brokk_bifrost_semantic::analyzer::semantic::SemanticCallArgument]>>,
}

#[derive(Debug)]
pub struct ProcedureSummaryMatch {
    pub applicability: ProcedureSummaryApplicability,
    pub records: Vec<ActivatedProcedureSummary>,
    pub disposition: SemanticModelMatchDisposition,
    pub candidates_examined: usize,
    pub fallback_candidates_examined: usize,
}

/// Identity of the inputs used to build retained matcher postings. The curated
/// component can be carried by a request without reading through its row handle.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MatcherPostingAdmission {
    pub all: [u8; 32],
    pub curated: [u8; 32],
}

impl MatcherPostingAdmission {
    pub fn agrees_with(self, admitted: Self) -> bool {
        self == admitted
    }
}

const MATCHER_POSTING_BUILD_VERSION: u32 = 1;

/// Recompute this from the request's admitted selected shards, in build order.
/// A row key is local to one catalog and is deliberately not an identity here.
pub fn matcher_posting_admission(
    active: &[Arc<ActiveSemanticModelShard>],
) -> MatcherPostingAdmission {
    fn option(hasher: &mut CanonicalHasher, value: Option<&str>) {
        hasher.value(&[u8::from(value.is_some())]);
        if let Some(value) = value {
            hasher.value(value.as_bytes());
        }
    }
    fn coordinate(
        hasher: &mut CanonicalHasher,
        value: Option<&brokk_bifrost_semantic_model::analyzer::semantic_model::CatalogCoordinate>,
    ) {
        hasher.value(&[u8::from(value.is_some())]);
        if let Some(value) = value {
            hasher.value(value.name.as_bytes());
            option(
                hasher,
                value
                    .version
                    .as_ref()
                    .map(|version| version.to_string())
                    .as_deref(),
            );
        }
    }
    fn evidence(hasher: &mut CanonicalHasher, value: &SemanticModelActivationEvidence) {
        hasher.value(&[u8::from(value.authored_block.is_some())]);
        if let Some(brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::AuthoredActivationBlock::AmbiguousLockedVersions { versions }) = &value.authored_block {
            hasher.value(&[0]);
            hasher.value(&(versions.len() as u64).to_be_bytes());
            for version in versions { hasher.value(version.to_string().as_bytes()); }
        }
        hasher.value(value.language.as_bytes());
        hasher.value(value.ecosystem.as_bytes());
        coordinate(hasher, value.package.as_ref());
        coordinate(hasher, value.module.as_ref());
        coordinate(hasher, value.toolchain.as_ref());
        option(hasher, value.target.as_deref());
        option(hasher, value.configuration.as_deref());
        option(hasher, value.production_input_digest.as_deref());
        for input in &value.verified_raw_artifacts {
            hasher.field("raw-role", &[input.role as u8]);
            hasher.field(
                "raw-kind",
                brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::artifact_kind_name(
                    input.kind,
                )
                .as_bytes(),
            );
            option(hasher, input.module.as_deref());
            hasher.field("raw-sha256", &input.sha256);
        }
    }
    fn digest(active: &[Arc<ActiveSemanticModelShard>], curated_only: bool) -> [u8; 32] {
        let mut hasher = CanonicalHasher::new(b"bifrost.matcher-posting-admission.v2");
        hasher.field(
            "build-version",
            &MATCHER_POSTING_BUILD_VERSION.to_be_bytes(),
        );
        let selected = active
            .iter()
            .filter(|shard| {
                !curated_only
                    || matches!(
                        shard.source_kind,
                        CatalogPackSourceKind::Installed
                            | CatalogPackSourceKind::PreShipped
                            | CatalogPackSourceKind::Embedded
                    )
            })
            .collect::<Vec<_>>();
        hasher.sequence("shards", &selected, |hasher, shard| {
            hasher.value(shard.manifest.semantic_sha256.as_bytes());
            hasher.value(shard.descriptor.shard_id.as_bytes());
            hasher.value(shard.descriptor.semantic_sha256.as_bytes());
            hasher.value(shard.source_kind.as_str().as_bytes());
            hasher.value(&[shard.evidence_rank as u8, shard.source_rank]);
            // `build` skips a shard without a decoded payload, so whether the
            // shard contributes postings at all is part of the projection.
            if shard.assumed_rust_toolchain {
                hasher.value(b"assumed-rust-toolchain");
            }
            hasher.value(&[
                u8::from(shard.approximate()),
                u8::from(shard.extraction_deferred),
                u8::from(shard.decoded.is_some()),
            ]);
            evidence(hasher, &shard.matched_evidence);
            hasher.sequence("matching-evidence", &shard.matching_evidence, evidence);
        });
        hasher.finish()
    }
    MatcherPostingAdmission {
        all: digest(active, false),
        curated: digest(active, true),
    }
}

#[derive(Debug, Default, Clone)]
pub struct MatcherIndexes {
    declaration_contracts: declaration_contracts::DeclarationContractIndex,
    admission: MatcherPostingAdmission,
    types_by_id: HashMap<String, Vec<RecordAddress>>,
    types_by_name: HashMap<String, Vec<RecordAddress>>,
    /// First dotted segment of every decoded Rust pack type name or alias.
    type_roots: std::collections::HashSet<Box<str>>,
    members_by_id: HashMap<String, Vec<RecordAddress>>,
    members_by_owner_name: HashMap<String, HashMap<String, Vec<RecordAddress>>>,
    relations_by_id: HashMap<String, Vec<RecordAddress>>,
    relations_by_from: HashMap<String, Vec<RecordAddress>>,
    relations_by_to: HashMap<String, Vec<RecordAddress>>,
    rules_by_id: HashMap<String, Vec<RecordAddress>>,
    rules_by_language_construct: HashMap<String, Vec<RecordAddress>>,
    rules_by_annotation: HashMap<String, Vec<RecordAddress>>,
    rules_by_macro: HashMap<String, Vec<RecordAddress>>,
    rules_by_generator: HashMap<String, Vec<RecordAddress>>,
    rules_by_owner: HashMap<String, Vec<RecordAddress>>,
    rules_by_call: HashMap<String, HashMap<String, Vec<RecordAddress>>>,
    procedure_summaries_by_target: ProcedureSummaryTargetPostings,
    /// Parallel to `procedure_summaries_by_target`, keyed by canonical identity
    /// (language, owner FQN, member, has_receiver, applicable arity) instead of
    /// (language, path, parameter-typed symbol). It binds an activated summary
    /// to a fully-qualified external callee that never materializes to an
    /// artifact, whose path and parameter types are unrecoverable (#1978).
    procedure_summaries_by_member: ProcedureSummaryTargetPostings,
    normal_continuation_absence_candidates: NormalContinuationAbsenceCandidateIndex,
}

fn retained_positions(keep: impl Iterator<Item = bool>) -> Vec<Option<u32>> {
    let mut next = 0u32;
    keep.map(|keep| {
        if keep {
            let position = next;
            next += 1;
            Some(position)
        } else {
            None
        }
    })
    .collect()
}

#[derive(Default)]
struct DeclarationPositionMaps {
    types: Option<Vec<Option<u32>>>,
    members: Option<Vec<Option<u32>>>,
    relations: Option<Vec<Option<u32>>>,
}

impl MatcherIndexes {
    fn remap_declaration_positions(&mut self, changes: &HashMap<usize, DeclarationPositionMaps>) {
        if changes.is_empty() {
            return;
        }
        fn remap(
            map: &mut HashMap<String, Vec<RecordAddress>>,
            changes: &HashMap<usize, DeclarationPositionMaps>,
            select: impl Fn(&DeclarationPositionMaps) -> Option<&Vec<Option<u32>>>,
        ) {
            map.retain(|_, postings| {
                postings.retain_mut(|address| {
                    let Some(positions) = changes.get(&(address.shard as usize)).and_then(&select)
                    else {
                        return true;
                    };
                    match positions.get(address.record as usize).copied().flatten() {
                        Some(position) => {
                            address.record = position;
                            true
                        }
                        None => false,
                    }
                });
                !postings.is_empty()
            });
        }
        remap(&mut self.types_by_id, changes, |m| m.types.as_ref());
        remap(&mut self.types_by_name, changes, |m| m.types.as_ref());
        remap(&mut self.members_by_id, changes, |m| m.members.as_ref());
        for map in self.members_by_owner_name.values_mut() {
            remap(map, changes, |m| m.members.as_ref());
        }
        remap(&mut self.relations_by_id, changes, |m| m.relations.as_ref());
        remap(&mut self.relations_by_from, changes, |m| {
            m.relations.as_ref()
        });
        remap(&mut self.relations_by_to, changes, |m| m.relations.as_ref());
    }

    pub fn admission(&self) -> MatcherPostingAdmission {
        self.admission
    }

    pub fn build(
        active: &[Arc<ActiveSemanticModelShard>],
        limits: SemanticModelRuntimeLimits,
        cancellation: &CancellationToken,
        report: &mut SemanticModelActivationReport,
    ) -> Result<Self, String> {
        let mut indexes = Self {
            declaration_contracts: Default::default(),
            admission: matcher_posting_admission(active),
            types_by_id: map_with_capacity(active.len()),
            types_by_name: map_with_capacity(active.len()),
            type_roots: Default::default(),
            members_by_id: map_with_capacity(active.len()),
            members_by_owner_name: map_with_capacity(active.len()),
            relations_by_id: map_with_capacity(active.len()),
            relations_by_from: map_with_capacity(active.len()),
            relations_by_to: map_with_capacity(active.len()),
            rules_by_id: map_with_capacity(active.len()),
            rules_by_language_construct: map_with_capacity(active.len()),
            rules_by_annotation: map_with_capacity(active.len()),
            rules_by_macro: map_with_capacity(active.len()),
            rules_by_generator: map_with_capacity(active.len()),
            rules_by_owner: map_with_capacity(active.len()),
            rules_by_call: map_with_capacity(active.len()),
            procedure_summaries_by_target: map_with_capacity(active.len()),
            procedure_summaries_by_member: map_with_capacity(active.len()),
            normal_continuation_absence_candidates:
                NormalContinuationAbsenceCandidateIndex::default(),
        };
        let mut entries = 0usize;
        let mut working_bytes = 0u64;
        let mut records_visited = 0usize;
        let mut contract_charged_bytes = 0u64;
        let mut guard_excluded_records = 0usize;

        for (shard_index, active_shard) in active.iter().enumerate() {
            indexes
                .declaration_contracts
                .add_shard(shard_index, active_shard, |bytes| {
                    poll_matcher_cancellation(cancellation, records_visited)?;
                    records_visited += 1;
                    contract_charged_bytes = contract_charged_bytes.saturating_add(bytes as u64);
                    charge_index_entry(bytes, &mut entries, &mut working_bytes, limits)
                })?;
            if active_shard.decoded.is_none() {
                continue;
            }
            let shard_index = u32::try_from(shard_index)
                .map_err(|_| "semantic-model shard address exceeds u32".to_owned())?;
            if let Some((types, members, relations)) =
                active_shard.decoded().payload().declaration_facts()
            {
                let hidden_ids: std::collections::HashSet<_> = types
                    .iter()
                    .filter(|fact| fact.jvm_hierarchy_only.is_some())
                    .map(|fact| fact.id.as_str())
                    .collect();
                let hidden_relation_ids: std::collections::HashSet<_> = hidden_ids
                    .iter()
                    .copied()
                    .chain(
                        members
                            .iter()
                            .filter(|member| hidden_ids.contains(member.owner.as_str()))
                            .map(|member| member.id.as_str()),
                    )
                    .chain(
                        types
                            .iter()
                            .filter(|owner| hidden_ids.contains(owner.id.as_str()))
                            .flat_map(|owner| {
                                owner.jvm_inventory.iter().flat_map(|inventory| {
                                    inventory
                                        .additional_members
                                        .iter()
                                        .map(|member| member.id.as_str())
                                })
                            }),
                    )
                    .collect();
                for (record_index, fact) in types.iter().enumerate() {
                    if hidden_ids.contains(fact.id.as_str()) {
                        continue;
                    }
                    poll_matcher_cancellation(cancellation, records_visited)?;
                    records_visited += 1;
                    if active_shard.guard_excludes(fact.guard.as_ref()) {
                        guard_excluded_records += 1;
                        continue;
                    }
                    let address = record_address(shard_index, record_index)?;
                    insert_posting(
                        &mut indexes.types_by_id,
                        fact.id.clone(),
                        fact.id.len(),
                        address,
                        &mut entries,
                        &mut working_bytes,
                        limits,
                    )?;
                    insert_posting(
                        &mut indexes.types_by_name,
                        fact.name.clone(),
                        fact.name.len(),
                        address,
                        &mut entries,
                        &mut working_bytes,
                        limits,
                    )?;
                    // Only Rust packs declare Rust import roots.
                    if active_shard.manifest.language == "rust" {
                        for name in std::iter::once(&fact.name).chain(&fact.aliases) {
                            let root = name.split_once('.').map_or(name.as_str(), |(root, _)| root);
                            if !indexes.type_roots.contains(root) {
                                charge_index_entry(
                                    root.len().saturating_add(size_of::<Box<str>>()),
                                    &mut entries,
                                    &mut working_bytes,
                                    limits,
                                )?;
                                indexes.type_roots.insert(root.into());
                            }
                        }
                    }
                    for alias in &fact.aliases {
                        insert_posting(
                            &mut indexes.types_by_name,
                            alias.clone(),
                            alias.len(),
                            address,
                            &mut entries,
                            &mut working_bytes,
                            limits,
                        )?;
                    }
                }
                for (record_index, fact) in members.iter().enumerate() {
                    if hidden_ids.contains(fact.owner.as_str()) {
                        continue;
                    }
                    poll_matcher_cancellation(cancellation, records_visited)?;
                    records_visited += 1;
                    if active_shard.guard_excludes(fact.guard.as_ref()) {
                        guard_excluded_records += 1;
                        continue;
                    }
                    let address = record_address(shard_index, record_index)?;
                    insert_posting(
                        &mut indexes.members_by_id,
                        fact.id.clone(),
                        fact.id.len(),
                        address,
                        &mut entries,
                        &mut working_bytes,
                        limits,
                    )?;
                    insert_member_name(
                        &mut indexes.members_by_owner_name,
                        fact,
                        &fact.name,
                        address,
                        &mut entries,
                        &mut working_bytes,
                        limits,
                    )?;
                    for alias in &fact.aliases {
                        insert_member_name(
                            &mut indexes.members_by_owner_name,
                            fact,
                            alias,
                            address,
                            &mut entries,
                            &mut working_bytes,
                            limits,
                        )?;
                    }
                }
                for (record_index, fact) in relations.iter().enumerate() {
                    if hidden_relation_ids.contains(fact.from.as_str())
                        || hidden_relation_ids.contains(fact.to.as_str())
                        || (active_shard.manifest.schema_version >= 48
                            && active_shard.hidden_ids.as_ref().is_none_or(|ids| {
                                ids.contains(&fact.from) || ids.contains(&fact.to)
                            }))
                    {
                        continue;
                    }
                    poll_matcher_cancellation(cancellation, records_visited)?;
                    records_visited += 1;
                    let address = record_address(shard_index, record_index)?;
                    for (map, key) in [
                        (&mut indexes.relations_by_id, &fact.id),
                        (&mut indexes.relations_by_from, &fact.from),
                        (&mut indexes.relations_by_to, &fact.to),
                    ] {
                        insert_posting(
                            map,
                            key.clone(),
                            key.len(),
                            address,
                            &mut entries,
                            &mut working_bytes,
                            limits,
                        )?;
                    }
                }
            }
            if let Some(rules) = active_shard.decoded().payload().generator_rules() {
                for (record_index, rule) in rules.iter().enumerate() {
                    poll_matcher_cancellation(cancellation, records_visited)?;
                    records_visited += 1;
                    let address = record_address(shard_index, record_index)?;
                    insert_posting(
                        &mut indexes.rules_by_id,
                        rule.id.clone(),
                        rule.id.len(),
                        address,
                        &mut entries,
                        &mut working_bytes,
                        limits,
                    )?;
                    insert_rule_trigger(
                        &mut indexes,
                        &rule.trigger,
                        address,
                        &mut entries,
                        &mut working_bytes,
                        limits,
                    )?;
                }
            }
            if let Some(summaries) = active_shard.decoded().payload().procedure_summaries() {
                for (record_index, summary) in summaries.iter().enumerate() {
                    poll_matcher_cancellation(cancellation, records_visited)?;
                    records_visited += 1;
                    let address = record_address(shard_index, record_index)?;
                    let key_bytes = active_shard
                        .manifest
                        .language
                        .len()
                        .saturating_add(summary.target.path.len())
                        .saturating_add(summary.target.symbol.len())
                        .saturating_add(size_of::<bool>())
                        .saturating_add(size_of::<u32>());
                    let paths = indexes
                        .procedure_summaries_by_target
                        .entry(semantic_pack_realm(&active_shard.manifest.language).to_owned())
                        .or_default();
                    let symbols = paths.entry(summary.target.path.clone()).or_default();
                    let shapes = symbols.entry(summary.target.symbol.clone()).or_default();
                    insert_procedure_posting(
                        shapes,
                        &summary.target,
                        key_bytes,
                        address,
                        &mut entries,
                        &mut working_bytes,
                        limits,
                    )?;
                    // #1978: also index by canonical identity so an unmaterialized
                    // external callee -- which cannot present the authored path or
                    // parameter-typed symbol -- can still find this summary. A bare
                    // symbol is a module-level target, so its owner is the module the
                    // authored path names (#2610).
                    if let Some((owner, member)) = authored_procedure_target_identity_for_pack(
                        &active_shard.manifest.language,
                        active_shard.manifest.schema_version,
                        &summary.target.path,
                        &summary.target.symbol,
                    ) {
                        let member_key_bytes = active_shard
                            .manifest
                            .language
                            .len()
                            .saturating_add(owner.len())
                            .saturating_add(member.len())
                            .saturating_add(size_of::<bool>())
                            .saturating_add(size_of::<u32>());
                        let owners = indexes
                            .procedure_summaries_by_member
                            .entry(semantic_pack_realm(&active_shard.manifest.language).to_owned())
                            .or_default();
                        let members = owners.entry(owner.into_owned()).or_default();
                        let shapes = members.entry(member.to_owned()).or_default();
                        insert_procedure_posting(
                            shapes,
                            &summary.target,
                            member_key_bytes,
                            address,
                            &mut entries,
                            &mut working_bytes,
                            limits,
                        )?;
                        if !summary.target.formals.is_empty()
                            && summary.target.formals.iter().any(|formal| formal.optional)
                        {
                            let minimum_actual_count = u32::try_from(
                                summary
                                    .target
                                    .formals
                                    .iter()
                                    .filter(|formal| !formal.optional)
                                    .count(),
                            )
                            .expect("validated formal count fits u32");
                            let formal_count = summary.target.parameter_count;
                            charge_posting_entry(
                                member_key_bytes.saturating_add(size_of::<u32>() * 2),
                                &mut entries,
                                &mut working_bytes,
                                limits,
                            )?;
                            shapes
                                .optional_fixed
                                .entry((
                                    summary.target.has_receiver,
                                    minimum_actual_count,
                                    formal_count,
                                ))
                                .or_default()
                                .push(address);
                        }
                        shapes.raw_normal_continuation_absence_claim
                            [usize::from(summary.target.has_receiver)] |=
                            summary.normal_continuation_absent;
                    }
                }
            }
        }

        indexes.normal_continuation_absence_candidates =
            build_normal_continuation_absence_candidates(
                active,
                &indexes.procedure_summaries_by_member,
                cancellation,
                &mut entries,
                &mut working_bytes,
                limits,
            )?;

        let shard_bytes = active
            .iter()
            .try_fold(0u64, |total, active_shard| {
                total.checked_add(active_shard.descriptor.raw_size)
            })
            .ok_or_else(|| "semantic-model retained-byte accounting overflowed".to_owned())?;
        // Contract bytes were charged before each allocation, like every other index.
        debug_assert!(indexes.declaration_contracts.retained_bytes() <= contract_charged_bytes);
        if working_bytes > limits.max_working_bytes {
            return Err("semantic-model working-byte budget exceeded".to_owned());
        }
        let retained_bytes = working_bytes
            .checked_add(shard_bytes)
            .ok_or_else(|| "semantic-model retained-byte accounting overflowed".to_owned())?;
        // `max_retained_bytes` is enforced by the activation against
        // `ResolvedActiveSemanticModels::retained_bytes()`, so a retained-byte
        // refusal always reports that single full attempted total.
        report.index_entries = entries;
        report.working_bytes = working_bytes;
        report.retained_bytes = retained_bytes;
        report.guard_excluded_records = guard_excluded_records;
        Ok(indexes)
    }
}

// The schema/reader integration test enumerates the actual postings, including
// empty families. This hook never participates in product resolution.
#[cfg(any(test, feature = "test-support"))]
impl MatcherIndexes {
    #[doc(hidden)]
    pub fn parity_postings(&self) -> Vec<(&'static str, Vec<String>, &[RecordAddress])> {
        let mut result = Vec::new();
        for (family, map) in [
            ("types_id", &self.types_by_id),
            ("types_name", &self.types_by_name),
            ("members_id", &self.members_by_id),
            ("relations_id", &self.relations_by_id),
            ("relations_from", &self.relations_by_from),
            ("relations_to", &self.relations_by_to),
            ("rules_id", &self.rules_by_id),
            ("rules_construct", &self.rules_by_language_construct),
            ("rules_annotation", &self.rules_by_annotation),
            ("rules_macro", &self.rules_by_macro),
            ("rules_generator", &self.rules_by_generator),
            ("rules_owner", &self.rules_by_owner),
        ] {
            for (key, records) in map {
                result.push((family, vec![key.clone()], records.as_slice()));
            }
        }
        for (family, map) in [
            ("members_owner_name", &self.members_by_owner_name),
            ("rules_call", &self.rules_by_call),
        ] {
            for (owner, names) in map {
                for (name, records) in names {
                    result.push((
                        family,
                        vec![owner.clone(), name.clone()],
                        records.as_slice(),
                    ));
                }
            }
        }
        for (family, languages) in [
            ("summaries_target", &self.procedure_summaries_by_target),
            ("summaries_member", &self.procedure_summaries_by_member),
        ] {
            for (language, owners) in languages {
                for (owner, names) in owners {
                    for (name, shapes) in names {
                        for (kind, postings) in [
                            ("variadic", &shapes.variadic),
                            ("minimum", &shapes.variadic_by_minimum_arity),
                        ] {
                            for ((receiver, arity), records) in postings {
                                result.push((
                                    family,
                                    vec![
                                        language.clone(),
                                        owner.clone(),
                                        name.clone(),
                                        kind.into(),
                                        u8::from(*receiver).to_string(),
                                        arity.to_string(),
                                    ],
                                    records.as_slice(),
                                ));
                            }
                        }
                        for ((receiver, arity), records) in &shapes.fixed {
                            result.push((
                                family,
                                vec![
                                    language.clone(),
                                    owner.clone(),
                                    name.clone(),
                                    "fixed".into(),
                                    u8::from(*receiver).to_string(),
                                    arity.to_string(),
                                ],
                                records.as_slice(),
                            ));
                        }
                        for ((receiver, minimum, arity), records) in &shapes.optional_fixed {
                            result.push((
                                family,
                                vec![
                                    language.clone(),
                                    owner.clone(),
                                    name.clone(),
                                    "optional".into(),
                                    u8::from(*receiver).to_string(),
                                    minimum.to_string(),
                                    arity.to_string(),
                                ],
                                records.as_slice(),
                            ));
                        }
                    }
                }
            }
        }
        result
    }

    #[doc(hidden)]
    pub fn parity_raw_absence_claims(&self) -> Vec<(String, String, String, bool)> {
        let mut result = Vec::new();
        for (language, owners) in &self.procedure_summaries_by_member {
            for (owner, members) in owners {
                for (member, shapes) in members {
                    for receiver in [false, true] {
                        if shapes.raw_normal_continuation_absence_claim[usize::from(receiver)] {
                            result.push((
                                language.clone(),
                                owner.clone(),
                                member.clone(),
                                receiver,
                            ));
                        }
                    }
                }
            }
        }
        result
    }

    #[doc(hidden)]
    pub fn parity_absence_candidates(&self) -> &NormalContinuationAbsenceCandidateIndex {
        &self.normal_continuation_absence_candidates
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub enum EffectiveProcedureClaims {
    #[default]
    Empty,
    Unique {
        rank: (EvidenceRank, u8),
        representative: RecordAddress,
    },
    Conflict {
        rank: (EvidenceRank, u8),
    },
}

impl EffectiveProcedureClaims {
    fn absorb_with(
        &mut self,
        address: RecordAddress,
        lookup: &impl Fn(RecordAddress) -> (Arc<CompiledProcedureSummary>, (EvidenceRank, u8)),
    ) {
        let (_, rank) = lookup(address);
        match *self {
            Self::Empty => {
                *self = Self::Unique {
                    rank,
                    representative: address,
                };
            }
            Self::Unique {
                rank: effective_rank,
                representative,
            } => match rank.cmp(&effective_rank) {
                Ordering::Less => {}
                Ordering::Greater => {
                    *self = Self::Unique {
                        rank,
                        representative: address,
                    };
                }
                Ordering::Equal => {
                    if !procedure_claims_agree(&lookup(representative).0, &lookup(address).0) {
                        *self = Self::Conflict { rank };
                    }
                }
            },
            Self::Conflict {
                rank: effective_rank,
            } if rank > effective_rank => {
                *self = Self::Unique {
                    rank,
                    representative: address,
                };
            }
            Self::Conflict { .. } => {}
        }
    }
}

pub fn indexed_procedure_summary(
    active: &[Arc<ActiveSemanticModelShard>],
    address: RecordAddress,
) -> Arc<CompiledProcedureSummary> {
    active[address.shard as usize]
        .decoded()
        .payload()
        .procedure_summaries()
        .expect("procedure-summary index address must resolve to its payload kind")
        .get(address.record as usize)
        .expect("procedure-summary index address must resolve to its record")
        .clone()
}

pub fn absorb_procedure_posting(
    effective: &mut EffectiveProcedureClaims,
    active: &[Arc<ActiveSemanticModelShard>],
    posting: &[RecordAddress],
    cancellation: &CancellationToken,
    addresses_visited: &mut usize,
) -> Result<(), String> {
    absorb_procedure_posting_with(
        effective,
        &|address| {
            let shard = &active[address.shard as usize];
            (
                indexed_procedure_summary(active, address),
                (shard.evidence_rank, shard.source_rank),
            )
        },
        posting,
        cancellation,
        addresses_visited,
    )
}

fn absorb_procedure_posting_with(
    effective: &mut EffectiveProcedureClaims,
    lookup: &impl Fn(RecordAddress) -> (Arc<CompiledProcedureSummary>, (EvidenceRank, u8)),
    posting: &[RecordAddress],
    cancellation: &CancellationToken,
    addresses_visited: &mut usize,
) -> Result<(), String> {
    for &address in posting {
        poll_matcher_cancellation(cancellation, *addresses_visited)?;
        *addresses_visited = addresses_visited.saturating_add(1);
        effective.absorb_with(address, lookup);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn build_normal_continuation_absence_candidates(
    active: &[Arc<ActiveSemanticModelShard>],
    postings: &ProcedureSummaryTargetPostings,
    cancellation: &CancellationToken,
    entries: &mut usize,
    working_bytes: &mut u64,
    limits: SemanticModelRuntimeLimits,
) -> Result<NormalContinuationAbsenceCandidateIndex, String> {
    build_absence_candidates_with(
        postings,
        cancellation,
        entries,
        working_bytes,
        limits,
        &|address| {
            let shard = &active[address.shard as usize];
            (
                indexed_procedure_summary(active, address),
                (shard.evidence_rank, shard.source_rank),
            )
        },
    )
}

fn build_absence_candidates_with(
    postings: &ProcedureSummaryTargetPostings,
    cancellation: &CancellationToken,
    entries: &mut usize,
    working_bytes: &mut u64,
    limits: SemanticModelRuntimeLimits,
    lookup: &impl Fn(RecordAddress) -> (Arc<CompiledProcedureSummary>, (EvidenceRank, u8)),
) -> Result<NormalContinuationAbsenceCandidateIndex, String> {
    let mut candidates = NormalContinuationAbsenceCandidateIndex::default();
    let mut addresses_visited = 0usize;
    for (language, owners) in postings {
        for (owner, members) in owners {
            for (member, shapes) in members {
                for has_receiver in [false, true] {
                    if !shapes.raw_normal_continuation_absence_claim[usize::from(has_receiver)] {
                        continue;
                    }
                    // This pass runs only once per immutable active set. Poll
                    // every hinted target and arity so cancellation can never
                    // publish a partially derived candidate inventory.
                    poll_matcher_cancellation(cancellation, 0)?;

                    // A fixed record exists only at A, while a variadic record
                    // begins at its required fixed-formal count and remains
                    // applicable. The candidate set changes at each fixed A,
                    // immediately after it disappears, or at a variadic minimum.
                    let mut representative_arities = Vec::new();
                    for &(receiver, arity) in shapes.fixed.keys() {
                        if receiver != has_receiver {
                            continue;
                        }
                        representative_arities.push(arity);
                        if let Some(successor) = arity.checked_add(1) {
                            representative_arities.push(successor);
                        }
                    }
                    for &(receiver, minimum_actual_count) in shapes.variadic_by_minimum_arity.keys()
                    {
                        if receiver != has_receiver {
                            continue;
                        }
                        representative_arities.push(minimum_actual_count);
                    }
                    representative_arities.sort_unstable();
                    representative_arities.dedup();

                    // Sorting the shape boundaries costs O(S log S). The
                    // merge below then visits every applicable variadic and
                    // fixed posting address once, rather than rescanning the
                    // full variadic prefix at every boundary.
                    let mut variadic_postings = shapes
                        .variadic_by_minimum_arity
                        .range((has_receiver, 0)..=(has_receiver, u32::MAX))
                        .peekable();
                    let mut effective_variadic = EffectiveProcedureClaims::default();
                    let mut effective = false;
                    for arity in representative_arities {
                        poll_matcher_cancellation(cancellation, 0)?;
                        while let Some((shape, _posting)) = variadic_postings.peek() {
                            if shape.1 > arity {
                                break;
                            }
                            let (_shape, posting) = variadic_postings
                                .next()
                                .expect("peeked variadic posting must remain available");
                            absorb_procedure_posting_with(
                                &mut effective_variadic,
                                lookup,
                                posting,
                                cancellation,
                                &mut addresses_visited,
                            )?;
                        }

                        // Fixed claims apply only at this exact arity. Start
                        // from the accumulated variadic state so a successor
                        // boundary removes the fixed claims without rescanning
                        // any already-applicable variadic posting.
                        let mut effective_at_arity = effective_variadic;
                        if let Some(posting) = shapes.fixed.get(&(has_receiver, arity)) {
                            absorb_procedure_posting_with(
                                &mut effective_at_arity,
                                lookup,
                                posting,
                                cancellation,
                                &mut addresses_visited,
                            )?;
                        }
                        if matches!(effective_at_arity, EffectiveProcedureClaims::Unique { representative, .. } if lookup(representative).0.normal_continuation_absent)
                        {
                            effective = true;
                            break;
                        }
                    }
                    if !effective {
                        continue;
                    }

                    let retained_bytes = language
                        .len()
                        .saturating_add(member.len())
                        .saturating_add(owner.len())
                        .saturating_add(size_of::<String>().saturating_mul(3))
                        .saturating_add(size_of::<bool>())
                        .saturating_add(64);
                    charge_index_entry(retained_bytes, entries, working_bytes, limits)?;
                    candidates
                        .by_language
                        .entry(language.clone())
                        .or_default()
                        .entry(member.clone())
                        .or_default()
                        .owners_mut(has_receiver)
                        .push(owner.clone());
                }
            }
        }
    }
    for members in candidates.by_language.values_mut() {
        for candidates in members.values_mut() {
            candidates.receiverless_owners.sort_unstable();
            candidates.receiver_owners.sort_unstable();
        }
    }
    Ok(candidates)
}

#[allow(clippy::too_many_arguments)]
pub fn insert_rule_trigger(
    indexes: &mut MatcherIndexes,
    trigger: &RuleTrigger,
    address: RecordAddress,
    entries: &mut usize,
    working_bytes: &mut u64,
    limits: SemanticModelRuntimeLimits,
) -> Result<(), String> {
    let (map, value) = match trigger {
        RuleTrigger::LanguageConstruct { construct } => {
            (&mut indexes.rules_by_language_construct, construct)
        }
        RuleTrigger::Annotation { name } => (&mut indexes.rules_by_annotation, name),
        RuleTrigger::AnnotatedField { annotation, .. } => {
            (&mut indexes.rules_by_annotation, annotation)
        }
        RuleTrigger::MacroInvocation { name } => (&mut indexes.rules_by_macro, name),
        RuleTrigger::GeneratorInvocation { name } => (&mut indexes.rules_by_generator, name),
        RuleTrigger::ResolvedOwner { owner } => (&mut indexes.rules_by_owner, owner),
        RuleTrigger::ResolvedCall { owner, name } => {
            let names = indexes.rules_by_call.entry(owner.clone()).or_default();
            return insert_posting(
                names,
                name.clone(),
                owner.len() + name.len(),
                address,
                entries,
                working_bytes,
                limits,
            );
        }
    };
    insert_posting(
        map,
        value.clone(),
        value.len(),
        address,
        entries,
        working_bytes,
        limits,
    )
}

pub fn resolve_posting<T: Eq, F>(
    shards: &[Arc<ActiveSemanticModelShard>],
    posting: Option<&Vec<RecordAddress>>,
    mut resolve: F,
) -> SemanticModelMatch<T>
where
    F: FnMut(&ActiveSemanticModelShard, usize) -> Option<&Arc<T>>,
{
    let posting = posting.map(Vec::as_slice).unwrap_or_default();
    let mut best_ranks = HashMap::default();
    for address in posting {
        let shard = &shards[address.shard as usize];
        let rank = (shard.evidence_rank, shard.source_rank);
        best_ranks
            .entry(semantic_pack_realm(&shard.manifest.language).to_owned())
            .and_modify(|best| *best = std::cmp::max(*best, rank))
            .or_insert(rank);
    }
    let mut ordered = posting.iter().collect::<Vec<_>>();
    ordered.sort_by(|left, right| {
        rows::shard_record_order_key(&shards[left.shard as usize], i64::from(left.record)).cmp(
            &rows::shard_record_order_key(&shards[right.shard as usize], i64::from(right.record)),
        )
    });
    let candidates = ordered
        .iter()
        .filter(|address| {
            let shard = &shards[address.shard as usize];
            best_ranks.get(semantic_pack_realm(&shard.manifest.language))
                == Some(&(shard.evidence_rank, shard.source_rank))
        })
        .map(|address| {
            let shard = &shards[address.shard as usize];
            ActivatedSemanticModelRecord::decoded(
                Arc::clone(
                    resolve(shard, address.record as usize)
                        .expect("semantic-model index address must resolve to its record kind"),
                ),
                Arc::clone(shard),
            )
        });
    resolve_ranked_records(candidates, &best_ranks, posting.len())
}

/// Keep decoded-only callers lazy, without allocating a result vector. The row
/// branch already contains the ordered merge of both sources for this question.
#[doc(hidden)]
pub fn query_or_posting<T>(
    rows: Option<Vec<T>>,
    mut posting: impl Iterator<Item = T>,
) -> impl Iterator<Item = T> {
    let mut rows = rows.map(Vec::into_iter);
    std::iter::from_fn(move || match &mut rows {
        Some(rows) => rows.next(),
        None => posting.next(),
    })
}

/// [`query_or_posting`] for a catalog question that carries its open part.
fn query_or_posting_rows<T>(
    rows: Option<FamilyRows<Vec<T>>>,
    posting: impl Iterator<Item = T>,
) -> FamilyRows<impl Iterator<Item = T>> {
    let jvm_open = rows.as_ref().and_then(|rows| rows.jvm_open);
    FamilyRows {
        rows: query_or_posting(rows.map(|rows| rows.rows), posting),
        jvm_open,
    }
}

/// Interleave publication-ordered answers from the two backings. Equal keys
/// keep the decoded contributor first, matching a stable publication sort.
#[doc(hidden)]
pub fn merge_ordered_semantic_results<T>(
    decoded: impl IntoIterator<Item = T>,
    rows: impl IntoIterator<Item = T>,
    compare: impl Fn(&T, &T) -> std::cmp::Ordering,
) -> Vec<T> {
    ordered_semantic_results(decoded, rows, compare).collect()
}

/// Lazily merge source-ordered decoded and resident rows, retaining ties.
pub fn ordered_semantic_results<T>(
    decoded: impl IntoIterator<Item = T>,
    rows: impl IntoIterator<Item = T>,
    compare: impl Fn(&T, &T) -> std::cmp::Ordering,
) -> impl Iterator<Item = T> {
    let mut decoded = decoded.into_iter().peekable();
    let mut rows = rows.into_iter().peekable();
    std::iter::from_fn(move || match (decoded.peek(), rows.peek()) {
        (Some(left), Some(right)) if compare(left, right).is_le() => decoded.next(),
        (Some(_), Some(_)) | (None, Some(_)) => rows.next(),
        (Some(_), None) => decoded.next(),
        (None, None) => None,
    })
}

/// Shared evidence selection for decoded postings and query-owned catalog rows.
#[doc(hidden)]
pub fn resolve_records<T: Eq>(
    candidates: FamilyRows<Vec<ActivatedSemanticModelRecord<T>>>,
) -> SemanticModelMatch<T> {
    let FamilyRows {
        rows: candidates,
        jvm_open,
    } = candidates;
    let mut best_ranks = HashMap::default();
    for candidate in &candidates {
        let shard = &candidate.shard;
        let rank = (shard.evidence_rank, shard.source_rank);
        best_ranks
            .entry(semantic_pack_realm(&shard.manifest.language).to_owned())
            .and_modify(|best| *best = std::cmp::max(*best, rank))
            .or_insert(rank);
    }
    let candidates_examined = candidates.len();
    let mut matched = resolve_ranked_records(candidates, &best_ranks, candidates_examined);
    if let Some(open) = jvm_open {
        matched.disposition = SemanticModelMatchDisposition::Open(open);
    }
    matched
}

fn resolve_ranked_records<T: Eq>(
    candidates: impl IntoIterator<Item = ActivatedSemanticModelRecord<T>>,
    best_ranks: &HashMap<String, (EvidenceRank, u8)>,
    candidates_examined: usize,
) -> SemanticModelMatch<T> {
    let mut records = Vec::new();
    for candidate in candidates {
        let shard = &candidate.shard;
        if best_ranks.get(semantic_pack_realm(&shard.manifest.language))
            != Some(&(shard.evidence_rank, shard.source_rank))
        {
            continue;
        }
        let record = &candidate.record;
        if !records
            .iter()
            .any(|candidate: &ActivatedSemanticModelRecord<T>| {
                semantic_pack_realm(&candidate.shard.manifest.language)
                    == semantic_pack_realm(&shard.manifest.language)
                    && candidate.record.as_ref() == record.as_ref()
                    && !(candidate.shard.matched_evidence.ecosystem == "jdk"
                        && shard.matched_evidence.ecosystem == "jdk"
                        && candidate.shard.matched_evidence.verified_raw_artifacts
                            != shard.matched_evidence.verified_raw_artifacts)
            })
        {
            records.push(ActivatedSemanticModelRecord::decoded(
                Arc::clone(record),
                Arc::clone(shard),
            ));
        }
    }
    SemanticModelMatch {
        disposition: match records.len() {
            0 => SemanticModelMatchDisposition::Empty,
            1 => SemanticModelMatchDisposition::Unique,
            _ => SemanticModelMatchDisposition::Conflict,
        },
        records,
        candidates_examined,
        fallback_candidates_examined: 0,
    }
}

fn summary_symbol_publication_order(shapes: &ProcedureSummaryShapePostings) -> (u32, u32) {
    shapes
        .fixed
        .values()
        .chain(shapes.variadic.values())
        .flatten()
        .map(|address| (address.shard, address.record))
        .min()
        .expect("an indexed summary symbol has a publication")
}

pub fn resolve_exact_procedure_postings(
    shards: &[Arc<ActiveSemanticModelShard>],
    shapes: Option<&ProcedureSummaryShapePostings>,
    has_receiver: bool,
    formal_parameter_count: u32,
) -> ProcedureSummaryMatch {
    let Some(shapes) = shapes else {
        return empty_procedure_match();
    };
    let key = (has_receiver, formal_parameter_count);
    resolve_procedure_postings(
        shards,
        [shapes.fixed.get(&key), shapes.variadic.get(&key)]
            .into_iter()
            .flatten(),
        procedure_declaration_claims_agree,
    )
}

pub fn resolve_applicable_procedure_postings(
    shards: &[Arc<ActiveSemanticModelShard>],
    shapes: Option<&ProcedureSummaryShapePostings>,
    has_receiver: bool,
    actual_parameter_count: u32,
) -> ProcedureSummaryMatch {
    resolve_applicable_procedure_postings_where(
        shards,
        shapes,
        has_receiver,
        actual_parameter_count,
        |_, _| ProcedureSummaryAcceptance::Accept(None),
    )
}

pub fn resolve_applicable_procedure_postings_where(
    shards: &[Arc<ActiveSemanticModelShard>],
    shapes: Option<&ProcedureSummaryShapePostings>,
    has_receiver: bool,
    actual_parameter_count: u32,
    accepts_record: impl Fn(
        &ActiveSemanticModelShard,
        &CompiledProcedureSummary,
    ) -> ProcedureSummaryAcceptance,
) -> ProcedureSummaryMatch {
    resolve_applicable_procedure_postings_where_for_counts(
        shards,
        shapes,
        has_receiver,
        &[actual_parameter_count],
        accepts_record,
    )
}

pub fn resolve_applicable_procedure_postings_where_for_counts(
    shards: &[Arc<ActiveSemanticModelShard>],
    shapes: Option<&ProcedureSummaryShapePostings>,
    has_receiver: bool,
    actual_parameter_counts: &[u32],
    accepts_record: impl Fn(
        &ActiveSemanticModelShard,
        &CompiledProcedureSummary,
    ) -> ProcedureSummaryAcceptance,
) -> ProcedureSummaryMatch {
    let Some(shapes) = shapes else {
        return empty_procedure_match();
    };
    let mut parameter_counts = actual_parameter_counts.to_vec();
    parameter_counts.sort_unstable();
    parameter_counts.dedup();
    let mut postings = Vec::new();
    for actual_parameter_count in parameter_counts {
        postings.extend(fixed_and_variadic_postings(
            shapes,
            has_receiver,
            actual_parameter_count,
        ));
        postings.extend(
            shapes
                .optional_fixed
                .range(
                    (has_receiver, 0, actual_parameter_count)
                        ..=(has_receiver, actual_parameter_count, u32::MAX),
                )
                .map(|(_key, posting)| posting),
        );
    }
    resolve_procedure_postings_where(shards, postings, procedure_claims_agree, accepts_record)
}

pub fn procedure_match_proves_normal_continuation_absent(matched: &ProcedureSummaryMatch) -> bool {
    matched.disposition == SemanticModelMatchDisposition::Unique
        && matches!(
            matched.records.as_slice(),
            [summary] if summary.normal_continuation_absent()
        )
}

pub fn empty_procedure_match() -> ProcedureSummaryMatch {
    ProcedureSummaryMatch {
        applicability: ProcedureSummaryApplicability::Complete,
        records: Vec::new(),
        disposition: SemanticModelMatchDisposition::Empty,
        candidates_examined: 0,
        fallback_candidates_examined: 0,
    }
}

pub fn resolve_procedure_postings<'posting>(
    shards: &[Arc<ActiveSemanticModelShard>],
    postings: impl IntoIterator<Item = &'posting Vec<RecordAddress>>,
    claims_agree: fn(&CompiledProcedureSummary, &CompiledProcedureSummary) -> bool,
) -> ProcedureSummaryMatch {
    resolve_procedure_postings_where(shards, postings, claims_agree, |_, _| {
        ProcedureSummaryAcceptance::Accept(None)
    })
}

pub fn resolve_procedure_postings_where<'posting>(
    shards: &[Arc<ActiveSemanticModelShard>],
    postings: impl IntoIterator<Item = &'posting Vec<RecordAddress>>,
    claims_agree: fn(&CompiledProcedureSummary, &CompiledProcedureSummary) -> bool,
    accepts_record: impl Fn(
        &ActiveSemanticModelShard,
        &CompiledProcedureSummary,
    ) -> ProcedureSummaryAcceptance,
) -> ProcedureSummaryMatch {
    let mut addresses = postings.into_iter().flatten().copied().collect::<Vec<_>>();
    addresses.sort_by(|left, right| {
        rows::shard_record_order_key(&shards[left.shard as usize], i64::from(left.record)).cmp(
            &rows::shard_record_order_key(&shards[right.shard as usize], i64::from(right.record)),
        )
    });
    let candidates = addresses.into_iter().map(|address| {
        let shard = &shards[address.shard as usize];
        let record = &shard
            .decoded()
            .payload()
            .procedure_summaries()
            .expect("procedure-summary index address must resolve to its payload kind")
            [address.record as usize];
        ActivatedSemanticModelRecord::decoded(Arc::clone(record), Arc::clone(shard))
    });
    resolve_procedure_records(
        FamilyRows::complete(candidates),
        claims_agree,
        accepts_record,
    )
}

/// Keep rank, duplicate claims and acceptance order identical for both backings.
#[doc(hidden)]
pub fn activated_procedure_summary_flow_claims_agree(
    left: &ActivatedProcedureSummary,
    right: &ActivatedProcedureSummary,
) -> bool {
    left.actual_to_formal == right.actual_to_formal
        && left.shard.completeness() == right.shard.completeness()
        && left.shard.approximate() == right.shard.approximate()
        && brokk_bifrost_semantic_model::analyzer::semantic_model::compiled_flow_claims_agree(
            &left.record,
            &right.record,
        )
}

pub fn resolve_procedure_records(
    candidates: FamilyRows<
        impl IntoIterator<Item = ActivatedSemanticModelRecord<CompiledProcedureSummary>>,
    >,
    claims_agree: fn(&CompiledProcedureSummary, &CompiledProcedureSummary) -> bool,
    accepts_record: impl Fn(
        &ActiveSemanticModelShard,
        &CompiledProcedureSummary,
    ) -> ProcedureSummaryAcceptance,
) -> ProcedureSummaryMatch {
    let mut candidates_examined = 0usize;
    let mut best_rank = None;
    let mut records = Vec::<ActivatedProcedureSummary>::new();
    let FamilyRows {
        rows: candidates,
        jvm_open,
    } = candidates;
    for candidate in candidates {
        candidates_examined = candidates_examined.saturating_add(1);
        let (record, shard) = candidate.into_parts();
        let actual_to_formal = match accepts_record(&shard, &record) {
            ProcedureSummaryAcceptance::Reject => continue,
            ProcedureSummaryAcceptance::Accept(mapping) => mapping,
        };
        let rank = (shard.evidence_rank, shard.source_rank);
        if best_rank.is_some_and(|best| rank < best) {
            continue;
        }
        if best_rank.is_none_or(|best| rank > best) {
            best_rank = Some(rank);
            records.clear();
        }
        if records.iter().any(|candidate| {
            claims_agree(&candidate.record, &record)
                && candidate.actual_to_formal == actual_to_formal
                && candidate.shard.completeness() == shard.completeness()
                && candidate.shard.approximate() == shard.approximate()
        }) {
            continue;
        }
        records.push(ActivatedProcedureSummary {
            record: Arc::clone(&record),
            shard: Arc::clone(&shard),
            actual_to_formal,
            matched_target_locator: None,
            matched_owner_identity: None,
            matched_call_arguments: None,
        });
    }
    ProcedureSummaryMatch {
        applicability: match jvm_open {
            None => ProcedureSummaryApplicability::Complete,
            Some(_) => ProcedureSummaryApplicability::Incomplete,
        },
        disposition: match (jvm_open, records.len()) {
            (Some(open), _) => SemanticModelMatchDisposition::Open(open),
            (None, 0) => SemanticModelMatchDisposition::Empty,
            (None, 1) => SemanticModelMatchDisposition::Unique,
            (None, _) => SemanticModelMatchDisposition::Conflict,
        },
        records,
        candidates_examined,
        fallback_candidates_examined: 0,
    }
}

macro_rules! owner_provider_member_rows {
    () => {
        r#"SELECT m.source_db,m.shard_key,m.record_id,m.record_json,0 AS origin,m.record_key AS position
                      FROM active_catalog_declaration_members m
                      WHERE :hidden=0 AND m.source_db=:source AND m.shard_key=:shard AND m.owner_id=:owner
                        AND json_extract(m.record_json,'$.guard') IS NULL
                      UNION ALL
                      SELECT p.source_db,p.shard_key,json_extract(m.value,'$.id'),m.value,0,CAST(m.key AS INTEGER)
                      FROM active_jvm_hierarchy_payloads p,
                           json_each(p.record_json,'$.__jvm_hierarchy_payload.members') m
                      WHERE :hidden=1 AND p.source_db=:source AND p.shard_key=:shard
                        AND p.record_id=char(1)||:owner AND json_extract(m.value,'$.owner')=:owner
                        AND json_extract(m.value,'$.guard') IS NULL
                      UNION ALL
                      SELECT p.source_db,p.shard_key,json_extract(extra.value,'$.id'),extra.value,1,CAST(extra.key AS INTEGER)
                      FROM active_jvm_hierarchy_payloads p,
                           json_each(p.record_json,'$.__jvm_hierarchy_payload.type.jvm_inventory.additional_members') extra
                      WHERE :hidden=1 AND p.source_db=:source AND p.shard_key=:shard
                        AND p.record_id=char(1)||:owner
                        AND json_extract(extra.value,'$.owner')=:owner
                        AND json_extract(extra.value,'$.guard') IS NULL
                      UNION ALL
                      SELECT t.source_db,t.shard_key,json_extract(extra.value,'$.id'),extra.value,1,CAST(extra.key AS INTEGER)
                      FROM active_catalog_declaration_types t,
                           json_each(t.record_json,'$.jvm_inventory.additional_members') extra
                      WHERE :hidden=0 AND t.source_db=:source AND t.shard_key=:shard AND t.record_id=:owner
                        AND json_extract(extra.value,'$.guard') IS NULL
                        AND json_extract(extra.value,'$.owner')=:owner
                    "#
    };
}

/// Read a hierarchy-only owner in the selected provider. Record IDs are local
/// to a provider; this capability never searches a hidden declaration by name.
pub fn hierarchy_only_owners(
    active: &ResolvedActiveSemanticModels,
    provider_id: &str,
    record_id: &str,
    language: &str,
) -> Result<Vec<ActivatedSemanticModelRecord<TypeFact>>, FamilyOpen> {
    Ok(
        provider_hierarchy_owners(active, provider_id, record_id, language)?
            .into_iter()
            .filter(|owner| owner.record.jvm_hierarchy_only.is_some())
            .collect(),
    )
}

/// Original, provider-bound type facts for certified internal hierarchy traversal.
/// Visible facts can differ from the public projection when they point at a
/// private ancestor. Neither this question nor its results are name-indexed.
pub fn provider_hierarchy_owners(
    active: &ResolvedActiveSemanticModels,
    provider_id: &str,
    record_id: &str,
    language: &str,
) -> Result<Vec<ActivatedSemanticModelRecord<TypeFact>>, FamilyOpen> {
    // Older catalogs have no private hierarchy payload. Reuse the ordinary
    // set-wide indexed question, then enforce the exact provider boundary.
    let provider_shards: Vec<_> = active
        .shards
        .iter()
        .enumerate()
        .filter(|(index, _)| active.inventory_provider_ids[*index] == provider_id)
        .collect();
    if provider_shards.is_empty() {
        if let Some(open) = active.request_jvm_open(language) {
            return Err(open);
        }
        return Ok(Vec::new());
    }
    if provider_shards
        .iter()
        .all(|(_, shard)| shard.manifest.schema_version < 48)
    {
        let answer = active.all_type_records_with_id(record_id);
        if let Some(open) = answer.jvm_open {
            return Err(open);
        }
        let result: Vec<_> = answer
            .rows
            .filter(|owner| owner.shard.inventory_provider_id() == provider_id)
            .collect();
        if result.len() > 1 {
            return Err(FamilyOpen::jvm("duplicate provider hierarchy owner"));
        }
        return Ok(result);
    }
    if provider_shards
        .iter()
        .any(|(_, shard)| shard.request_owned() && !active.activation_owns(shard))
    {
        let mut providers = vec![provider_id.to_owned()];
        if let Some(open) = active.gate_inventory_providers(&mut providers) {
            return Err(open);
        }
        if providers.is_empty() {
            return Err(FamilyOpen::jvm("JVM hierarchy provider is not certified"));
        }
    }
    let mut result = Vec::new();
    let mut row_shards = Vec::new();
    for (shard_index, shard) in &provider_shards {
        if let Some(decoded) = &shard.decoded {
            if let Some(original) = active
                .original_hierarchy_owners
                .get(&(*shard_index, record_id.to_owned()))
            {
                if !shard.guard_excludes(original.guard.as_ref()) {
                    result.push(ActivatedSemanticModelRecord::decoded(
                        Arc::clone(original),
                        Arc::clone(shard),
                    ));
                }
            } else if let Some((types, _, _)) = decoded.payload().declaration_facts() {
                result.extend(
                    types
                        .iter()
                        .filter(|fact| {
                            fact.id == record_id && !shard.guard_excludes(fact.guard.as_ref())
                        })
                        .map(|fact| {
                            ActivatedSemanticModelRecord::decoded(
                                Arc::clone(fact),
                                Arc::clone(shard),
                            )
                        }),
                );
            }
        } else {
            row_shards.push((*shard_index, *shard));
        }
    }
    if !row_shards.is_empty() {
        let owners = active.question_row_owners(Some("jvm"));
        if let Some(open) = owners.jvm_open
            && row_shards.iter().any(|(_, shard)| shard.request_owned())
        {
            return Err(open);
        }
        for (reader_index, reader) in owners.readers.iter().enumerate() {
            let selected: Vec<_> = row_shards
                .iter()
                .filter(|(_, shard)| owners.owns(reader_index, shard))
                .collect();
            if selected.is_empty() {
                continue;
            }
            let manifests = serde_json::to_string(
                &selected
                    .iter()
                    .map(|(_, shard)| shard.manifest.content_sha256.as_str())
                    .collect::<std::collections::BTreeSet<_>>(),
            )
            .expect("manifest digests serialize");
            let rows = crate::model_catalog::semantic_catalog_question(
                "JVM_PROVIDER_HIERARCHY_OWNER",
                record_id,
                (reader.as_ref() as &dyn CatalogRowReader).raw_rows(
                    statements::JVM_PROVIDER_HIERARCHY_OWNER,
                    named_params! { ":id": record_id, ":manifests": manifests },
                    &active.shards,
                    |row| {
                        let json: String = row.get("record_json")?;
                        let fact: TypeFact = serde_json::from_str(&json).map_err(|error| {
                            CatalogRowError::conversion(
                                row.column_index("record_json").expect("record JSON column"),
                                "record_json",
                                CatalogValueType::Text,
                                Box::new(error),
                            )
                        })?;
                        Ok((fact, row.get::<_, i64>("private")? != 0))
                    },
                ),
            )?;
            let mut grouped: std::collections::HashMap<
                usize,
                (Option<TypeFact>, Option<TypeFact>),
            > = std::collections::HashMap::new();
            for row in rows {
                let Some((shard_index, shard)) = selected
                    .iter()
                    .find(|(_, shard)| Arc::ptr_eq(&shard.metadata, &row.shard))
                else {
                    continue;
                };
                let (fact, private) = Arc::unwrap_or_clone(row.record);
                if fact.id != record_id {
                    return Err(FamilyOpen::jvm("provider hierarchy owner ID mismatch"));
                }
                let entry = grouped.entry(*shard_index).or_default();
                let slot = if private { &mut entry.1 } else { &mut entry.0 };
                if slot.replace(fact).is_some() {
                    return Err(FamilyOpen::jvm("duplicate provider hierarchy owner row"));
                }
                let _ = shard;
            }
            for (shard_index, (public, private)) in grouped {
                let shard = &active.shards[shard_index];
                let fact = match (public, private) {
                    (Some(public), Some(private)) => {
                        if !compatible_private_owner(&public, &private) {
                            return Err(FamilyOpen::jvm(
                                "disagreeing provider hierarchy owner rows",
                            ));
                        }
                        private
                    }
                    (Some(public), None) => public,
                    (None, Some(private)) if private.jvm_hierarchy_only.is_some() => private,
                    (None, Some(_)) => {
                        return Err(FamilyOpen::jvm("private visible owner has no public row"));
                    }
                    (None, None) => unreachable!(),
                };
                if !shard.guard_excludes(fact.guard.as_ref()) {
                    result.push(ActivatedSemanticModelRecord::new(
                        Arc::new(fact),
                        Arc::clone(shard),
                    ));
                }
            }
        }
    }
    if result.len() > 1 {
        return Err(FamilyOpen::jvm("duplicate provider hierarchy owner"));
    }
    Ok(result)
}

// The public copy may withdraw hierarchy and completeness, but every other
// field must identify the same owner. A hidden-only owner has no public row.
fn compatible_private_owner(public: &TypeFact, private: &TypeFact) -> bool {
    if private.jvm_hierarchy_only.is_some() || public.jvm_hierarchy_only.is_some() {
        return false;
    }
    fn retained_in_order<T: PartialEq>(visible: &[T], original: &[T]) -> bool {
        let mut original = original.iter();
        visible
            .iter()
            .all(|item| original.by_ref().any(|candidate| candidate == item))
    }
    if !retained_in_order(&public.hierarchy, &private.hierarchy)
        || (public.callable_surface_complete && !private.callable_surface_complete)
    {
        return false;
    }
    let mut normalized = private.clone();
    normalized.hierarchy = public.hierarchy.clone();
    normalized.callable_surface_complete = public.callable_surface_complete;
    match (&mut normalized.jvm_inventory, &public.jvm_inventory) {
        (Some(original), Some(projected)) => {
            if !retained_in_order(&projected.supertypes, &original.supertypes)
                || !retained_in_order(&projected.nested_types, &original.nested_types)
                || (projected.supertypes_complete && !original.supertypes_complete)
                || (projected.callables_complete && !original.callables_complete)
                || (projected.values_complete && !original.values_complete)
                || (projected.types_complete && !original.types_complete)
            {
                return false;
            }
            original.supertypes = projected.supertypes.clone();
            original.nested_types = projected.nested_types.clone();
            original.supertypes_complete = projected.supertypes_complete;
            original.callables_complete = projected.callables_complete;
            original.values_complete = projected.values_complete;
            original.types_complete = projected.types_complete;
        }
        (None, None) => {}
        _ => return false,
    }
    &normalized == public
}

/// Prove a constructor family is confined to this owner shard and unguarded.
/// Missing selected shards or request certification leave the proof open.
pub fn owner_constructor_family_confined(
    active: &ResolvedActiveSemanticModels,
    owner: &ActivatedSemanticModelRecord<TypeFact>,
    cancellation: &CancellationToken,
) -> Result<bool, FamilyOpen> {
    if cancellation.is_cancelled() {
        return Err(FamilyOpen::jvm_cancelled());
    }
    let Some(owner_index) = active
        .shards
        .iter()
        .position(|shard| Arc::ptr_eq(shard, &owner.shard))
    else {
        return Err(FamilyOpen::jvm(
            "JVM hierarchy owner is not in this activation",
        ));
    };
    let provider = &active.inventory_provider_ids[owner_index];
    let selected: Vec<_> = active
        .shards
        .iter()
        .enumerate()
        .filter(|(index, _)| &active.inventory_provider_ids[*index] == provider)
        .collect();
    let mut membership = std::collections::HashMap::new();
    let mut manifest_counts = std::collections::HashMap::<&str, usize>::new();
    for (_, shard) in &selected {
        if cancellation.is_cancelled() {
            return Err(FamilyOpen::jvm_cancelled());
        }
        *manifest_counts
            .entry(shard.manifest.content_sha256.as_str())
            .or_default() += 1;
        let key = (
            shard.manifest.content_sha256.as_str(),
            shard.descriptor.shard_id.as_str(),
        );
        if membership.insert(key, &shard.descriptor).is_some() {
            return Err(FamilyOpen::jvm(
                "constructor provider membership is ambiguous",
            ));
        }
    }
    let mut checked_manifests = std::collections::HashSet::new();
    for (_, shard) in &selected {
        if !checked_manifests.insert(shard.manifest.content_sha256.as_str()) {
            continue;
        }
        if manifest_counts
            .get(shard.manifest.content_sha256.as_str())
            .copied()
            != Some(shard.manifest.shards.len())
        {
            return Err(FamilyOpen::jvm(
                "constructor provider shard membership is incomplete",
            ));
        }
        for descriptor in &shard.manifest.shards {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            let key = (
                shard.manifest.content_sha256.as_str(),
                descriptor.shard_id.as_str(),
            );
            match membership.get(&key) {
                None => {
                    return Err(FamilyOpen::jvm(
                        "constructor provider shard is not selected",
                    ));
                }
                Some(candidate) if *candidate != descriptor => {
                    return Err(FamilyOpen::jvm(
                        "constructor provider membership is ambiguous",
                    ));
                }
                Some(_) => {}
            }
        }
    }
    // The provider's request-owned rows require the binder witness even when
    // a source claims to read through activation. That claim is not proof of
    // which reader actually supplies the selected rows.
    let needs_witness = selected.iter().any(|(_, shard)| shard.request_owned());
    // A sealed main-catalog snapshot can replace the exact request reader only
    // when every contributing row is durable. Session and decoded shards keep
    // the stricter exact-reader rule.
    let durable_only = selected.iter().all(|(_, shard)| {
        constructor_cache::durable_shard(
            shard.decoded.is_some(),
            shard.row_store.map(|identity| identity.database),
        )
    });
    type Witness = (
        crate::model_catalog::JvmConfinementKey,
        crate::model_catalog::ReaderBinding,
        Arc<dyn CatalogRowReader + Send + Sync>,
    );
    let read_witness = || -> Result<Option<Witness>, FamilyOpen> {
        if !needs_witness {
            return Ok(None);
        }
        let source = active
            .request_source()
            .ok_or_else(|| FamilyOpen::jvm("constructor reader witness unavailable"))?;
        let reader = source.jvm_reader(active)?;
        let witness = reader
            .confinement_key(provider)
            .ok_or_else(|| FamilyOpen::jvm("constructor reader witness unavailable"))?;
        Ok(Some((witness, reader.binding, reader.reader)))
    };
    let same_witness = |left: &Option<Witness>, right: &Option<Witness>| match (left, right) {
        (None, None) => true,
        (
            Some((left_key, left_binding, left_reader)),
            Some((right_key, right_binding, right_reader)),
        ) => {
            left_key == right_key
                && left_binding == right_binding
                && Arc::ptr_eq(left_reader, right_reader)
        }
        _ => false,
    };
    let handle = active
        .constructor_index
        .as_ref()
        .ok_or_else(|| FamilyOpen::jvm("constructor index budget unavailable"))?;
    let region = handle
        .region
        .upgrade()
        .ok_or_else(|| FamilyOpen::jvm("constructor index budget unavailable"))?;
    let key = (handle.id, provider.clone());
    let certify = || -> Result<(), FamilyOpen> {
        if cancellation.is_cancelled() {
            return Err(FamilyOpen::jvm_cancelled());
        }
        if selected.iter().any(|(_, shard)| shard.request_owned()) {
            let mut providers = vec![provider.clone()];
            if let Some(open) = active.gate_inventory_providers(&mut providers) {
                return Err(open);
            }
            if providers.is_empty() {
                return Err(FamilyOpen::jvm("constructor provider is not certified"));
            }
        }
        Ok(())
    };
    let cached = |witness: &Option<Witness>| -> Result<Option<bool>, FamilyOpen> {
        let Some(index) = region.get(&key) else {
            return Ok(None);
        };
        if cancellation.is_cancelled() {
            return Err(FamilyOpen::jvm_cancelled());
        }
        let compatible = match (&index.witness, &index.request_reader, witness) {
            (None, None, None) => true,
            (Some(previous), Some(reader), Some((current, _, current_reader))) => {
                (previous == current
                    && reader
                        .upgrade()
                        .is_some_and(|reader| Arc::ptr_eq(&reader, current_reader)))
                    || (durable_only && previous.equivalent_durable_snapshot(current))
            }
            _ => false,
        };
        if !index.matches(&active.shards, active.source_reader.as_ref()) || !compatible {
            return Ok(None);
        }
        if !same_witness(&read_witness()?, witness) {
            return Err(FamilyOpen::jvm("constructor reader snapshot changed"));
        }
        if cancellation.is_cancelled() {
            return Err(FamilyOpen::jvm_cancelled());
        }
        Ok(Some(index.owners.get(&owner.record.id).is_none_or(
            |(index, guarded)| *index == owner_index && !guarded,
        )))
    };
    certify()?;
    let witness = read_witness()?;
    let reusable = witness
        .as_ref()
        .is_none_or(|(key, _, _)| key.permits_cross_request_reuse());
    if reusable && let Some(answer) = cached(&witness)? {
        return Ok(answer);
    }
    // Only reusable misses share a flight. A request-local proof has no cache
    // result to hand to another request and need not wait for its scan.
    let _flight = if reusable {
        Some(handle.flights.acquire(provider, cancellation)?)
    } else {
        None
    };
    certify()?;
    let current = read_witness()?;
    if !same_witness(&current, &witness) {
        return Err(FamilyOpen::jvm("constructor reader snapshot changed"));
    }
    let witness = current;
    let reusable = witness
        .as_ref()
        .is_none_or(|(key, _, _)| key.permits_cross_request_reuse());
    if reusable && let Some(answer) = cached(&witness)? {
        return Ok(answer);
    }
    let index = constructor_cache::read_provider(
        active,
        &selected,
        cancellation,
        witness.as_ref().map(|(key, _, _)| key.clone()),
        witness.as_ref().map(|(_, binding, _)| *binding),
        witness.as_ref().map(|(_, _, reader)| reader),
    )?;
    if cancellation.is_cancelled() {
        return Err(FamilyOpen::jvm_cancelled());
    }
    if !index.matches(&active.shards, active.source_reader.as_ref())
        || !same_witness(&read_witness()?, &witness)
    {
        return Err(FamilyOpen::jvm("constructor reader snapshot changed"));
    }
    let confined = index
        .owners
        .get(&owner.record.id)
        .is_none_or(|(index, guarded)| *index == owner_index && !guarded);
    // Refused admission only limits reuse. The completed index still answers
    // this request after the same final snapshot and cancellation checks.
    // A pinned but nonreplayable authority supports this bounded proof only.
    // It cannot publish or consume a cross-request index.
    let _admission = reusable.then(|| region.insert(key, index));
    if cancellation.is_cancelled() {
        return Err(FamilyOpen::jvm_cancelled());
    }
    if !same_witness(&read_witness()?, &witness) {
        return Err(FamilyOpen::jvm("constructor reader snapshot changed"));
    }
    if cancellation.is_cancelled() {
        return Err(FamilyOpen::jvm_cancelled());
    }
    Ok(confined)
}

/// Inspect the unfiltered inventory of one hidden owner before using its
/// callable family as exact evidence. Guards count even when the current
/// activation excludes them. `None` means the raw member bound was exceeded.
/// The hidden-owner validation contract confines these members to one shard;
/// this question refuses visible owners, for which that guarantee is absent.
pub fn owner_has_guarded_named_member_bounded(
    active: &ResolvedActiveSemanticModels,
    owner: &ActivatedSemanticModelRecord<TypeFact>,
    name: &str,
    limit: usize,
    cancellation: &CancellationToken,
) -> Result<Option<bool>, FamilyOpen> {
    if cancellation.is_cancelled() {
        return Err(FamilyOpen::jvm_cancelled());
    }
    if owner.record.jvm_hierarchy_only.is_none() {
        // The selected visible owner is likewise provider-scoped. Inspect its
        // original member records before guard filtering: a disabled field is
        // still a possible rival when certifying a negative value lookup.
        let originals = provider_hierarchy_owners(
            active,
            &owner.shard.inventory_provider_id(),
            &owner.record.id,
            &owner.shard.manifest.language,
        )?;
        let [original] = originals.as_slice() else {
            return Err(FamilyOpen::jvm("visible owner is not unique"));
        };
        if !Arc::ptr_eq(&original.shard, &owner.shard) || original.record != owner.record {
            return Err(FamilyOpen::jvm("visible owner is not the scoped original"));
        }
        let relevant = |member: &MemberFact| {
            member.guard.is_some()
                && (member.name == name || member.aliases.iter().any(|alias| alias == name))
        };
        let extras = owner
            .record
            .jvm_inventory
            .iter()
            .flat_map(|inventory| &inventory.additional_members);
        let mut seen = 0usize;
        let mut found = false;
        for member in extras {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            if seen >= limit {
                return Ok(None);
            }
            seen += 1;
            if member.owner != owner.record.id {
                return Err(FamilyOpen::jvm("visible member has a different owner"));
            }
            found |= relevant(member);
        }
        if let Some(decoded) = &owner.shard.decoded {
            for member in decoded
                .payload()
                .declaration_facts()
                .into_iter()
                .flat_map(|(_, members, _)| members.iter())
                .filter(|member| member.owner == owner.record.id)
            {
                if cancellation.is_cancelled() {
                    return Err(FamilyOpen::jvm_cancelled());
                }
                if seen >= limit {
                    return Ok(None);
                }
                seen += 1;
                found |= relevant(member);
            }
            return Ok(Some(found));
        }
        let identity = owner
            .shard
            .row_store
            .expect("row-backed owner has catalog coordinates");
        let source = match identity.database {
            CatalogShardDatabase::Durable => "durable",
            CatalogShardDatabase::Session => "session",
        };
        let cap = i64::try_from(limit.saturating_sub(seen).saturating_add(1)).unwrap_or(i64::MAX);
        let reader = active.shard_row_reader(&owner.shard)?;
        let rows = crate::model_catalog::semantic_catalog_question(
            "GUARDED_VISIBLE_OWNER_MEMBERS", &owner.record.id,
            reader.owned_rows("SELECT record_json FROM active_catalog_declaration_members WHERE source_db=:source AND shard_key=:shard AND owner_id=:owner LIMIT :cap",
                named_params! { ":source": source, ":shard": identity.shard_key, ":owner": owner.record.id, ":cap": cap }, cancellation),
        )?;
        for row in rows.iter() {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            if seen >= limit {
                return Ok(None);
            }
            seen += 1;
            let json: String = row
                .get("record_json")
                .map_err(|_| FamilyOpen::jvm("invalid visible member row"))?;
            let member: MemberFact = serde_json::from_str(&json)
                .map_err(|_| FamilyOpen::jvm("invalid visible member record"))?;
            if member.owner != owner.record.id {
                return Err(FamilyOpen::jvm("visible member has a different owner"));
            }
            found |= relevant(&member);
        }
        return Ok(Some(found));
    }
    if owner.shard.manifest.schema_version < 48 {
        return Err(FamilyOpen::jvm(
            "guarded member owner lacks hidden shard confinement",
        ));
    }
    let Some(shard_index) = active
        .shards
        .iter()
        .position(|shard| Arc::ptr_eq(shard, &owner.shard))
    else {
        return Err(FamilyOpen::jvm(
            "JVM hierarchy owner is not in this activation",
        ));
    };
    if owner.shard.request_owned() && !active.activation_owns(&owner.shard) {
        let mut providers = vec![owner.shard.inventory_provider_id()];
        if let Some(open) = active.gate_inventory_providers(&mut providers) {
            return Err(open);
        }
        if providers.is_empty() {
            return Err(FamilyOpen::jvm("JVM hierarchy provider is not certified"));
        }
    }
    let relevant = |member: &MemberFact| {
        member.owner == owner.record.id
            && member.guard.is_some()
            && (member.name == name || member.aliases.iter().any(|alias| alias == name))
    };
    if owner.shard.decoded.is_some() {
        if !active
            .original_hierarchy_owners
            .get(&(shard_index, owner.record.id.clone()))
            .is_some_and(|original| Arc::ptr_eq(original, &owner.record))
        {
            return Err(FamilyOpen::jvm("hidden owner is not the scoped original"));
        }
        let members = active
            .private_members
            .get(&(shard_index, owner.record.id.clone()))
            .into_iter()
            .flatten()
            .map(AsRef::as_ref)
            .chain(
                owner
                    .record
                    .jvm_inventory
                    .iter()
                    .flat_map(|inventory| &inventory.additional_members),
            );
        let mut found = false;
        for (index, member) in members.enumerate() {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            if index >= limit {
                return Ok(None);
            }
            if member.owner != owner.record.id {
                return Err(FamilyOpen::jvm("hidden member has a different owner"));
            }
            found |= relevant(member);
        }
        if cancellation.is_cancelled() {
            return Err(FamilyOpen::jvm_cancelled());
        }
        return Ok(Some(found));
    }
    let identity = owner
        .shard
        .row_store
        .expect("row-backed owner has catalog coordinates");
    let source = match identity.database {
        CatalogShardDatabase::Durable => "durable",
        CatalogShardDatabase::Session => "session",
    };
    // One marker row proves the exact private payload exists even when its
    // member vectors are empty. A second marker detects duplicate payloads.
    let cap = i64::try_from(limit.saturating_add(2)).unwrap_or(i64::MAX);
    let reader = active.shard_row_reader(&owner.shard)?;
    let rows = crate::model_catalog::semantic_catalog_question(
        "GUARDED_SCOPED_OWNER_MEMBERS", &owner.record.id,
        reader.owned_rows(r#"WITH scoped AS MATERIALIZED (
               SELECT p.record_json FROM active_jvm_hierarchy_payloads p
               WHERE p.source_db=:source AND p.shard_key=:shard AND p.record_id=char(1)||:owner
             )
             SELECT 0 AS marker, json_extract(record_json,'$.__jvm_hierarchy_payload.type') AS record_json FROM scoped
             UNION ALL
             SELECT 1, m.value FROM scoped p, json_each(p.record_json,'$.__jvm_hierarchy_payload.members') m
             UNION ALL
             SELECT 1, m.value FROM scoped p, json_each(p.record_json,'$.__jvm_hierarchy_payload.type.jvm_inventory.additional_members') m
             LIMIT :cap"#,
             named_params! { ":source": source, ":shard": identity.shard_key,
                ":owner": owner.record.id, ":cap": cap }, cancellation),
    )?;
    let mut marker_count = 0usize;
    let mut member_count = 0usize;
    let mut found = false;
    for row in rows.iter() {
        if cancellation.is_cancelled() {
            return Err(FamilyOpen::jvm_cancelled());
        }
        let marker: i64 = row
            .get("marker")
            .map_err(|_| FamilyOpen::jvm("invalid scoped member marker"))?;
        if marker == 0 {
            marker_count += 1;
            let json: String = row
                .get("record_json")
                .map_err(|_| FamilyOpen::jvm("invalid hidden owner payload"))?;
            let original: TypeFact = serde_json::from_str(&json)
                .map_err(|_| FamilyOpen::jvm("invalid hidden owner payload"))?;
            if &original != owner.record.as_ref() {
                return Err(FamilyOpen::jvm("hidden owner payload changed"));
            }
            continue;
        }
        if marker != 1 {
            return Err(FamilyOpen::jvm("invalid scoped member marker"));
        }
        if member_count >= limit {
            return Ok(None);
        }
        member_count += 1;
        let json: String = row
            .get("record_json")
            .map_err(|_| FamilyOpen::jvm("invalid guarded member row"))?;
        let member: MemberFact = serde_json::from_str(&json)
            .map_err(|_| FamilyOpen::jvm("invalid guarded member record"))?;
        if member.owner != owner.record.id {
            return Err(FamilyOpen::jvm("hidden member has a different owner"));
        }
        found |= relevant(&member);
    }
    if marker_count != 1 {
        return Err(FamilyOpen::jvm(
            "hidden owner payload is missing or duplicated",
        ));
    }
    if cancellation.is_cancelled() {
        return Err(FamilyOpen::jvm_cancelled());
    }
    Ok(Some(found))
}

/// Check the exact visible contributors that survived normal guard filtering.
/// Each (pack digest, record ID) must resolve to one surviving member. Any
/// remaining guard refuses an exact family; `None` means the bound was reached.
/// Questions are batched per owning reader, never once per contributor.
pub fn surviving_provider_members_guarded_bounded(
    active: &ResolvedActiveSemanticModels,
    contributors: &[(&str, &str)],
    limit: usize,
    cancellation: &CancellationToken,
) -> Result<Option<bool>, FamilyOpen> {
    if cancellation.is_cancelled() {
        return Err(FamilyOpen::jvm_cancelled());
    }
    let requested: std::collections::BTreeSet<_> = contributors.iter().copied().collect();
    if requested.len() > limit {
        return Ok(None);
    }
    if requested.is_empty() {
        return Ok(Some(false));
    }
    let mut answers = requested
        .iter()
        .map(|&(pack, id)| ((pack.to_owned(), id.to_owned()), (0usize, false)))
        .collect::<std::collections::BTreeMap<_, _>>();
    let digests: std::collections::HashSet<_> = requested.iter().map(|(pack, _)| *pack).collect();
    let relevant: Vec<_> = active
        .shards
        .iter()
        .enumerate()
        .filter(|(_, shard)| digests.contains(shard.manifest.semantic_sha256.as_str()))
        .collect();
    if digests.iter().any(|digest| {
        !relevant
            .iter()
            .any(|(_, shard)| shard.manifest.semantic_sha256 == *digest)
    }) {
        return Err(FamilyOpen::jvm("member provider is not selected"));
    }
    if relevant
        .iter()
        .any(|(_, shard)| shard.request_owned() && !active.activation_owns(shard))
    {
        let mut providers = relevant
            .iter()
            .map(|(index, _)| active.inventory_provider_ids[*index].clone())
            .collect::<Vec<_>>();
        let expected: std::collections::HashSet<_> = providers.iter().cloned().collect();
        if let Some(open) = active.gate_inventory_providers(&mut providers) {
            return Err(open);
        }
        if expected.iter().any(|id| !providers.contains(id)) {
            return Err(FamilyOpen::jvm("member provider is not certified"));
        }
    }
    let mut scanned = 0usize;
    for &(pack, id) in &requested {
        for record in active.decoded_member_records_with_id(id) {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            if record.shard.manifest.semantic_sha256 != pack
                || record.shard.guard_excludes(record.record.guard.as_ref())
            {
                continue;
            }
            if record.record.id != id {
                return Err(FamilyOpen::jvm("member posting identity mismatch"));
            }
            scanned += 1;
            if scanned > limit {
                return Ok(None);
            }
            let answer = answers
                .get_mut(&(pack.to_owned(), id.to_owned()))
                .expect("requested contributor");
            answer.0 += 1;
            answer.1 |= record.record.guard.is_some();
        }
    }
    if relevant.iter().any(|(_, shard)| shard.decoded.is_none()) {
        let owners = active.question_row_owners(Some("jvm"));
        if let Some(open) = owners.jvm_open
            && relevant
                .iter()
                .any(|(_, shard)| shard.request_owned() && shard.decoded.is_none())
        {
            return Err(open);
        }
        for (_, shard) in &relevant {
            if shard.decoded.is_none()
                && !(0..owners.readers.len()).any(|index| owners.owns(index, shard))
            {
                return Err(FamilyOpen::jvm("member provider reader is unavailable"));
            }
        }
        let pairs = serde_json::to_string(&requested).expect("member contributors serialize");
        for (reader_index, reader) in owners.readers.iter().enumerate() {
            let mut coordinates = Vec::new();
            for (_, shard) in &relevant {
                if shard.decoded.is_none() && owners.owns(reader_index, shard) {
                    let Some(identity) = shard.row_store else {
                        return Err(FamilyOpen::jvm("member provider has no row identity"));
                    };
                    let source = match identity.database {
                        CatalogShardDatabase::Durable => "durable",
                        CatalogShardDatabase::Session => "session",
                    };
                    coordinates.push(serde_json::json!({"source_db":source,"shard_key":identity.shard_key,"digest":shard.manifest.semantic_sha256.as_str()}));
                }
            }
            if coordinates.is_empty() {
                continue;
            }
            let coordinates =
                serde_json::to_string(&coordinates).expect("shard coordinates serialize");
            let cap =
                i64::try_from(limit.saturating_sub(scanned).saturating_add(1)).unwrap_or(i64::MAX);
            let rows = crate::model_catalog::semantic_catalog_question(
                "SURVIVING_PROVIDER_MEMBERS_GUARDS",
                &requested,
                reader.owned_rows(
                    statements::SURVIVING_PROVIDER_MEMBERS_GUARDS,
                    named_params! { ":shards": coordinates, ":pairs": pairs, ":cap": cap },
                    cancellation,
                ),
            )?;
            for row in rows.iter() {
                if cancellation.is_cancelled() {
                    return Err(FamilyOpen::jvm_cancelled());
                }
                scanned += 1;
                if scanned > limit {
                    return Ok(None);
                }
                let source: String = row
                    .get("source_db")
                    .map_err(|_| FamilyOpen::jvm("invalid member source"))?;
                let key: i64 = row
                    .get("shard_key")
                    .map_err(|_| FamilyOpen::jvm("invalid member shard"))?;
                let pack: String = row
                    .get("digest")
                    .map_err(|_| FamilyOpen::jvm("invalid member provider"))?;
                let id: String = row
                    .get("record_id")
                    .map_err(|_| FamilyOpen::jvm("invalid member identity"))?;
                let actual_id: String = row
                    .get("actual_id")
                    .map_err(|_| FamilyOpen::jvm("invalid member identity"))?;
                if actual_id != id {
                    return Err(FamilyOpen::jvm("member row identity mismatch"));
                }
                let shard = relevant
                    .iter()
                    .find_map(|(_, shard)| {
                        let identity = shard.row_store?;
                        let database = match source.as_str() {
                            "durable" => CatalogShardDatabase::Durable,
                            "session" => CatalogShardDatabase::Session,
                            _ => return None,
                        };
                        (identity.database == database
                            && identity.shard_key == key
                            && shard.manifest.semantic_sha256 == pack
                            && owners.owns(reader_index, shard))
                        .then_some(*shard)
                    })
                    .ok_or_else(|| FamilyOpen::jvm("member row is outside selected provider"))?;
                let json: Option<String> = row
                    .get("guard_json")
                    .map_err(|_| FamilyOpen::jvm("invalid member guard"))?;
                let guard: Option<DeclarationGuard> = json
                    .map(|json| serde_json::from_str(&json))
                    .transpose()
                    .map_err(|_| FamilyOpen::jvm("invalid member guard"))?;
                if shard.guard_excludes(guard.as_ref()) {
                    continue;
                }
                let answer = answers
                    .get_mut(&(pack, id))
                    .ok_or_else(|| FamilyOpen::jvm("unrequested member contributor"))?;
                answer.0 += 1;
                answer.1 |= guard.is_some();
            }
        }
    }
    if cancellation.is_cancelled() {
        return Err(FamilyOpen::jvm_cancelled());
    }
    if answers.values().any(|(count, _)| *count != 1) {
        return Err(FamilyOpen::jvm(
            "member contributor is missing or ambiguous",
        ));
    }
    Ok(Some(answers.values().any(|(_, guarded)| *guarded)))
}

/// Provider members for one owner, in published inventory ordinal order.
/// An open family cannot prove the member list complete.
pub fn owner_provider_members(
    active: &ResolvedActiveSemanticModels,
    owner: &ActivatedSemanticModelRecord<TypeFact>,
) -> Result<Vec<MemberFact>, FamilyOpen> {
    Ok(owner_provider_members_bounded(active, owner, usize::MAX)?.expect("unbounded member read"))
}

/// Return None if this owner's member family exceeds the caller's bound.
/// The overflow sentinel is never published as a partial complete family.
pub fn owner_provider_members_bounded(
    active: &ResolvedActiveSemanticModels,
    owner: &ActivatedSemanticModelRecord<TypeFact>,
    limit: usize,
) -> Result<Option<Vec<MemberFact>>, FamilyOpen> {
    let cap = limit.saturating_add(1);
    let sql_cap = i64::try_from(cap).unwrap_or(i64::MAX);
    let result = owner_provider_members_up_to(active, owner, cap, sql_cap)?;
    Ok((result.len() <= limit).then_some(result))
}

fn owner_provider_members_up_to(
    active: &ResolvedActiveSemanticModels,
    owner: &ActivatedSemanticModelRecord<TypeFact>,
    cap: usize,
    sql_cap: i64,
) -> Result<Vec<MemberFact>, FamilyOpen> {
    if owner.shard.decoded.is_none() {
        let identity = owner
            .shard
            .row_store
            .expect("row-backed owner has catalog coordinates");
        let source = match identity.database {
            CatalogShardDatabase::Durable => "durable",
            CatalogShardDatabase::Session => "session",
        };
        let records = crate::model_catalog::semantic_catalog_question(
            "OWNER_PROVIDER_MEMBERS",
            &owner.record.id,
            (active.shard_row_reader(&owner.shard)?.as_ref() as &dyn CatalogRowReader).raw_rows(
                concat!(
                    "SELECT source_db,shard_key,record_json FROM (",
                    owner_provider_member_rows!(),
                    ") ORDER BY origin,position LIMIT :cap"
                ),
                named_params! { ":source": source, ":shard": identity.shard_key,
                ":owner": owner.record.id, ":hidden": owner.record.jvm_hierarchy_only.is_some(), ":cap": sql_cap },
                &active.shards,
                |row| {
                    let json: String = row.get("record_json")?;
                    ActivatedSemanticModelRecord::<MemberFact>::decode_json(
                        &json,
                        &owner.shard.metadata,
                    )
                    .map_err(|error| {
                        CatalogRowError::conversion(
                            row.column_index("record_json").expect("record JSON column"),
                            "record_json",
                            CatalogValueType::Text,
                            Box::new(error),
                        )
                    })
                },
            ),
        )?;
        return Ok(records
            .into_iter()
            .map(|record| Arc::unwrap_or_clone(Arc::unwrap_or_clone(record.record)))
            .collect());
    }
    if owner.record.jvm_hierarchy_only.is_some() {
        let Some(shard_index) = active
            .shards
            .iter()
            .position(|shard| Arc::ptr_eq(shard, &owner.shard))
        else {
            return Err(FamilyOpen::jvm(
                "JVM hierarchy owner is not in this activation",
            ));
        };
        return Ok(active
            .private_members
            .get(&(shard_index, owner.record.id.clone()))
            .into_iter()
            .flatten()
            .map(AsRef::as_ref)
            .chain(
                owner
                    .record
                    .jvm_inventory
                    .iter()
                    .flat_map(|inventory| &inventory.additional_members),
            )
            .filter(|member| member.owner == owner.record.id && member.guard.is_none())
            .take(cap)
            .map(|member| {
                Arc::unwrap_or_clone(
                    ActivatedSemanticModelRecord::new(
                        Arc::new(member.clone()),
                        Arc::clone(&owner.shard),
                    )
                    .into_record(),
                )
            })
            .collect());
    }
    Ok(decoded_owner_provider_members(owner)
        .take(cap)
        .map(|member| {
            Arc::unwrap_or_clone(
                ActivatedSemanticModelRecord::new(
                    Arc::new(member.clone()),
                    Arc::clone(&owner.shard),
                )
                .into_record(),
            )
        })
        .collect())
}

fn decoded_owner_provider_members(
    owner: &ActivatedSemanticModelRecord<TypeFact>,
) -> impl Iterator<Item = &MemberFact> {
    owner
        .shard
        .decoded()
        .payload()
        .declaration_facts()
        .into_iter()
        .flat_map(|(_, members, _)| members.iter().map(AsRef::as_ref))
        .chain(
            owner
                .record
                .jvm_inventory
                .iter()
                .flat_map(|inventory| &inventory.additional_members),
        )
        .filter(|member| member.owner == owner.record.id && member.guard.is_none())
}

/// Translate a resolver-selected provider row to its published record identity.
/// Keep the publisher's owner-member order; overlay composition order is unrelated.
/// `Err` means the owner's rows may be missing, so absence is not proven.
pub fn selected_external_descriptor(
    active: &ResolvedActiveSemanticModels,
    selected: &crate::resolution::ExternalMemberIdentity,
    language: &str,
) -> Result<Option<(String, String)>, FamilyOpen> {
    if let Some(record_id) = &selected.hidden_owner_record_id {
        // Hidden owner identity is provider-scoped, so unrelated providers cannot change it.
        let owners =
            hierarchy_only_owners(active, &selected.owner.provider_id, record_id, language)?;
        let [owner] = owners.as_slice() else {
            return Ok(None);
        };
        if owner.record.name != selected.owner.owner_fqn.as_ref() {
            return Ok(None);
        }
        let members = owner_provider_members(active, owner)?;
        return Ok(members.get(selected.ordinal as usize).map(|member| {
            (
                owner.shard.manifest.semantic_sha256.clone(),
                member.id.clone(),
            )
        }));
    }
    let owners = active
        .all_type_records_named_in_family(&selected.owner.owner_fqn, language)
        .complete_for_language(language)?;
    for owner in owners {
        if owner.shard.inventory_provider_id() != selected.owner.provider_id.as_ref() {
            continue;
        }
        if owner.shard.decoded.is_none() {
            let identity = owner
                .shard
                .row_store
                .expect("row-backed owner has catalog coordinates");
            let source = match identity.database {
                CatalogShardDatabase::Durable => "durable",
                CatalogShardDatabase::Session => "session",
            };
            let records = crate::model_catalog::semantic_catalog_question(
                "SELECTED_EXTERNAL_DESCRIPTOR",
                selected,
                (active.shard_row_reader(&owner.shard)?.as_ref() as &dyn CatalogRowReader)
                    .raw_rows(
                        concat!(
                            "SELECT source_db,shard_key,record_id FROM (",
                            owner_provider_member_rows!(),
                            ") ORDER BY origin,position LIMIT 1 OFFSET :ordinal"
                        ),
                        named_params! { ":source": source, ":shard": identity.shard_key,
                        ":owner": owner.record.id, ":hidden": false, ":ordinal": selected.ordinal },
                        &active.shards,
                        |row| row.get::<_, String>("record_id"),
                    ),
            )?;
            return Ok(records.first().map(|record| {
                (
                    record.shard.manifest.semantic_sha256.clone(),
                    record.record.as_ref().clone(),
                )
            }));
        }
        let member = decoded_owner_provider_members(&owner)
            .nth(usize::try_from(selected.ordinal).expect("provider ordinal fits usize"));
        return Ok(member.map(|member| {
            (
                owner.shard.manifest.semantic_sha256.clone(),
                member.id.clone(),
            )
        }));
    }
    Ok(None)
}

/// The provider-inventory identity of one published member record, which is
/// the inverse of [`selected_external_descriptor`]: the same owner row (the
/// first one of the record's provider) and the same owner-member order, so
/// `selected_external_descriptor` translates the result back to exactly this
/// record. `Ok(None)` means the record is not a provider member of an owner
/// named `owner_fqn` in its pack.
pub fn external_member_identity_of_record(
    active: &ResolvedActiveSemanticModels,
    owner_fqn: &str,
    pack_digest: &str,
    record_id: &str,
    language: &str,
) -> Result<Option<crate::resolution::ExternalMemberIdentity>, FamilyOpen> {
    let rows = active
        .all_type_records_named_in_family(owner_fqn, language)
        .complete_for_language(language)?
        .collect::<Vec<_>>();
    let Some(provider_id) = rows
        .iter()
        .find(|owner| owner.shard.manifest.semantic_sha256 == pack_digest)
        .map(|owner| owner.shard.inventory_provider_id())
    else {
        return Ok(None);
    };
    let Some(owner) = rows
        .into_iter()
        .find(|owner| owner.shard.inventory_provider_id() == provider_id)
    else {
        unreachable!("the record's own owner row has this provider id");
    };
    if owner.shard.manifest.semantic_sha256 != pack_digest {
        // Another pack of the same provider comes first; its ordinals do not
        // name this record.
        return Ok(None);
    }
    let members = owner_provider_members(active, &owner)?;
    let Some(ordinal) = members.iter().position(|member| member.id == record_id) else {
        return Ok(None);
    };
    // One record must name one provider row; a repeated id would make the
    // ordinal, and so the selected declaration, depend on row order.
    assert!(
        members[ordinal + 1..]
            .iter()
            .all(|member| member.id != record_id),
        "record {record_id} of owner {owner_fqn} appears twice in its provider inventory"
    );
    Ok(Some(crate::resolution::ExternalMemberIdentity {
        hidden_owner_record_id: None,
        hidden_visible_lookup: None,
        owner: crate::resolution::ExternalOwnerIdentity {
            provider_id: provider_id.into(),
            owner_fqn: owner_fqn.into(),
        },
        ordinal: u32::try_from(ordinal).expect("a provider member ordinal fits u32"),
    }))
}

/// Type arguments bound by one exact external call selection, ordered by name.
pub type ExternalCallTypeBindings = Box<
    [(
        Box<str>,
        brokk_bifrost_semantic_model::analyzer::semantic_model::TypeRef,
    )],
>;

/// Applicability authority carried by an unmaterialized Rust call target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RustExternalMemberApplicability {
    Unknown,
    Applies,
}

impl RustExternalMemberApplicability {
    fn admits_summary(self, language: SemanticLanguage) -> bool {
        language != SemanticLanguage::Standard(Language::Rust) || self == Self::Applies
    }
}

/// Canonical identity for a fully-qualified external callee that never
/// materializes to a workspace or classpath artifact, yet whose name lets an
/// activated authored procedure summary bind (#1978).
///
/// The match identity is `(language, owner FQN, member, arity, has_receiver)`.
/// Parameter types are unrecoverable for an unmaterialized callee, so same-arity
/// overloads that differ only by parameter type cannot be told apart here. The
/// synthetic `locator` -- and the provenance artifact key derived from it -- is
/// not a real source location; it only anchors the bound summary so the boundary
/// and the summary compare equal. The owner FQN and member are stored verbatim
/// so the summary lookup never has to re-parse the locator. Private call-shape
/// authority is validation evidence; authored summary lookup still uses only
/// the documented match identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnmaterializedExternalTarget {
    /// Resolver-proved Ruby singleton versus instance domain, when known.
    pub ruby_is_static: Option<bool>,
    rust_member_applicability: RustExternalMemberApplicability,
    /// This target identifies a Rust external callee but does not prove the
    /// declaration needed to admit authored procedure summaries.
    pub target_identity_only: bool,
    /// The declared identity is only a possible runtime target.
    possible_runtime_target: bool,
    /// Query-local proof of the selected implicit instance receiver route.
    pub implicit_receiver: bool,
    pub receiver_adjustment_call: Option<brokk_bifrost_semantic::analyzer::semantic::StableDigest>,
    pub unadmitted_receiver_deref: bool,
    pub receiver_adjustments:
        Box<[brokk_bifrost_semantic_model::analyzer::semantic_model::ReceiverAdjustment]>,
    owner_fqn: Box<str>,
    member: Box<str>,
    arity: u32,
    has_receiver: bool,
    #[doc(hidden)]
    pub resolver_owned_call_shape: bool,
    /// Query-local declaration selection only; says nothing about body effects.
    #[doc(hidden)]
    pub resolver_closed_bound_receiver: bool,
    /// Abstract status of the exact selected declaration, retained only for
    /// this query. None leaves declaration kind unproved.
    pub declaration_is_abstract: Option<bool>,
    /// The resolver proved a static extension method called in reduced form,
    /// `v.M(args...)`: the written receiver value is the first declared
    /// argument, which `arity` counts, and the call's own arguments follow it.
    /// Set only by [`Self::bind_receiver_as_first_formal`], which also gives
    /// the call its own alias locator.
    receiver_is_first_argument: bool,
    normalized_static_owner: Option<Box<str>>,
    /// Exact JDK artifact selected for the Java source module and verified
    /// against the selected external declaration. Model and dispatch
    /// applicability still require separate proofs.
    selected_jdk_artifact: Option<SemanticModelActivationEvidence>,
    /// Exact provider inventory row selected by call resolution.
    #[doc(hidden)]
    pub selected_external_descriptor: Option<crate::resolution::ExternalMemberIdentity>,
    /// Type arguments bound by the exact call selection, copied from the
    /// resolver's proof. Absent when selection used no bindings.
    #[doc(hidden)]
    pub type_argument_bindings: Option<ExternalCallTypeBindings>,
    /// Exact PyPI distribution artifact selected for a Python external
    /// declaration by resolver-owned installed-artifact and active-profile
    /// evidence. Model and dispatch applicability still require separate
    /// proofs.
    #[doc(hidden)]
    pub selected_python_artifact: Option<SemanticModelActivationEvidence>,
    #[doc(hidden)]
    pub selected_python_model_manifest_sha256: Option<Box<str>>,
    /// Declaration formals from the checked Python defining binding. `arity`
    /// stays the actual call arity used by the locator alias.
    #[doc(hidden)]
    pub python_formal_call_shape: Option<PythonFormalCallShape>,
    /// Structured actuals from the exact semantic call. Summary formals use
    /// the shared call-binding slot matcher to produce one retained mapping.
    #[doc(hidden)]
    pub call_arguments: Option<Box<[SemanticCallArgument]>>,
    /// Constructed Python class whose inherited `__init__` this target binds.
    #[doc(hidden)]
    pub python_constructor_class: Option<Box<str>>,
    #[doc(hidden)]
    pub locator: SemanticLocator,
    /// The shared declaration a call-shape alias `locator` binds, when the
    /// call's actuals do not bind the formals as plain positional arguments.
    /// Set only by `qualify_call_shape`.
    formal_locator: Option<SemanticLocator>,
}

impl UnmaterializedExternalTarget {
    /// Query-local identity of the selected Python call applicability evidence.
    /// The caller separately verifies the call's actual arguments and rejects
    /// unsupported adjustments, type substitutions and constructor targets.
    #[doc(hidden)]
    pub fn closed_call_applicability_identity(
        &self,
    ) -> brokk_bifrost_semantic::analyzer::semantic::StableDigest {
        use brokk_bifrost_semantic::analyzer::semantic::LengthDelimitedDigest;
        let mut digest = LengthDelimitedDigest::new(b"bifrost.closed-call-applicability.v3");
        self.locator.push_stable_identity(&mut digest);
        digest.push(self.owner_fqn.as_bytes());
        digest.push(self.member.as_bytes());
        digest.push(&self.arity.to_le_bytes());
        digest.push(&[
            u8::from(self.has_receiver),
            u8::from(self.resolver_owned_call_shape),
            u8::from(self.target_identity_only),
            u8::from(self.implicit_receiver),
            u8::from(self.receiver_is_first_argument),
        ]);
        if self.possible_runtime_target {
            digest.push(b"possible-runtime-target");
        }
        if let Some(is_static) = self.ruby_is_static {
            digest.push(&[u8::from(is_static)]);
        }
        digest.push(&[u8::from(self.formal_locator.is_some())]);
        if let Some(locator) = &self.formal_locator {
            locator.push_stable_identity(&mut digest);
        }
        digest.push(&[u8::from(self.python_formal_call_shape.is_some())]);
        if let Some(shape) = &self.python_formal_call_shape {
            shape.push_call_applicability_identity(&mut digest);
        }
        digest.push(&[u8::from(self.selected_python_artifact.is_some())]);
        if let Some(evidence) = &self.selected_python_artifact {
            evidence.push_call_applicability_identity(&mut digest);
        }
        digest.push(&[u8::from(
            self.selected_python_model_manifest_sha256.is_some(),
        )]);
        if let Some(manifest) = &self.selected_python_model_manifest_sha256 {
            digest.push(manifest.as_bytes());
        }
        digest.push(&[u8::from(self.selected_external_descriptor.is_some())]);
        if let Some(descriptor) = &self.selected_external_descriptor {
            digest.push(descriptor.owner.provider_id.as_bytes());
            digest.push(descriptor.owner.owner_fqn.as_bytes());
            digest.push(&descriptor.ordinal.to_le_bytes());
        }
        digest.finish()
    }

    /// Visit owned children without cloning bindings or constructing a local
    /// census. The enclosing boundary accounts for the inline target storage.
    #[doc(hidden)]
    pub fn retained_heap(
        &self,
        census: &mut impl brokk_bifrost_semantic::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        census.owned_slice(self.owner_fqn.as_bytes());
        census.owned_slice(self.member.as_bytes());
        if census.owned_slice(&self.receiver_adjustments) {
            for step in &self.receiver_adjustments {
                step.retained_allocations(census);
            }
        }
        for text in [
            &self.normalized_static_owner,
            &self.selected_python_model_manifest_sha256,
            &self.python_constructor_class,
        ]
        .into_iter()
        .flatten()
        {
            census.owned_slice(text.as_bytes());
        }
        for activation in [&self.selected_jdk_artifact, &self.selected_python_artifact]
            .into_iter()
            .flatten()
        {
            activation.retained_allocations(census);
        }
        if let Some(descriptor) = &self.selected_external_descriptor {
            for text in [&descriptor.owner.provider_id, &descriptor.owner.owner_fqn]
                .into_iter()
                .chain(descriptor.hidden_owner_record_id.iter())
                .chain(descriptor.hidden_visible_lookup.iter().flat_map(|key| {
                    [
                        &key.receiver_owner,
                        &key.receiver_record_id,
                        &key.receiver_pack_digest,
                        &key.member,
                    ]
                }))
            {
                census
                    .shared_allocation(std::sync::Arc::as_ptr(text).cast::<()>() as usize, || {
                        2 * std::mem::size_of::<usize>() + text.len()
                    });
            }
        }
        if let Some(bindings) = &self.type_argument_bindings
            && census.owned_slice(bindings)
        {
            for (name, ty) in bindings {
                census.owned_slice(name.as_bytes());
                ty.retained_allocations(census);
            }
        }
        if let Some(formals) = &self.python_formal_call_shape {
            census.owned_slice(&formals.defaulted_formals);
            census.owned_slice(&formals.variadic_formals);
            if let Some(mapping) = &formals.actual_to_formal {
                census.owned_slice(mapping);
            }
        }
        if let Some(arguments) = &self.call_arguments
            && census.owned_slice(arguments)
        {
            for argument in arguments {
                if let Some(keyword) = &argument.keyword {
                    census.owned_slice(keyword.as_bytes());
                }
            }
        }
        census.locator(&self.locator);
        if let Some(locator) = &self.formal_locator {
            census.locator(locator);
        }
        // Remaining fields are inline IDs, enum tags, arities and flags.
    }

    /// Heap bytes owned by the type-argument bindings, for caches that retain
    /// this target across requests and charge it against their memory budget.
    pub fn type_argument_binding_heap_bytes(&self) -> usize {
        let chain_bytes = std::mem::size_of_val(self.receiver_adjustments.as_ref())
            + self
                .receiver_adjustments
                .iter()
                .map(|step| step.retained_heap_bytes())
                .sum::<usize>();
        let Some(bindings) = &self.type_argument_bindings else {
            return chain_bytes;
        };
        let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::default();
        heap.slice(bindings);
        for (name, _) in bindings.iter() {
            heap.add(name.len());
        }
        super::semantic_composition::charge_type_refs(
            bindings.iter().map(|(_, ty)| ty).collect(),
            &mut heap,
        );
        heap.total().saturating_add(chain_bytes)
    }
}

impl UnmaterializedExternalTarget {
    /// Construct a modeled external target from a language adapter's exact
    /// owner/member/receiver proof. The synthetic locator is provenance only;
    /// summary lookup still uses the structured identity carried by the target.
    /// Adapters should add their call-specific arguments when they have them.
    pub fn new_modeled(
        owner_fqn: impl Into<Box<str>>,
        member: impl Into<Box<str>>,
        language: SemanticLanguage,
        arity: u32,
        has_receiver: bool,
    ) -> Option<Self> {
        let owner_fqn = owner_fqn.into();
        let member = member.into();
        let anchor = modeled_external_zero_source_anchor();
        let owner_segment =
            DeclarationSegment::named(DeclarationSegmentKind::Type, owner_fqn.clone(), anchor, 0)
                .ok()?;
        let member_kind = if has_receiver {
            DeclarationSegmentKind::Method
        } else {
            DeclarationSegmentKind::Function
        };
        let member_segment =
            DeclarationSegment::named(member_kind, member.clone(), anchor, arity).ok()?;
        let declaration = DeclarationLocator::new(vec![owner_segment, member_segment]).ok()?;
        let declaring_language = match language {
            SemanticLanguage::CppC => SemanticLanguage::Standard(Language::Cpp),
            other => other,
        };
        let locator = SemanticLocator::new(
            unmaterialized_external_mount(),
            unmaterialized_external_path(),
            declaring_language,
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        Some(Self::new_with_normalized_static_owner(
            owner_fqn,
            member,
            arity,
            has_receiver,
            None,
            locator,
        ))
    }

    #[doc(hidden)]
    pub fn new(
        owner_fqn: impl Into<Box<str>>,
        member: impl Into<Box<str>>,
        arity: u32,
        has_receiver: bool,
        locator: SemanticLocator,
    ) -> Self {
        Self::new_with_normalized_static_owner(
            owner_fqn,
            member,
            arity,
            has_receiver,
            None,
            locator,
        )
    }

    pub fn new_with_normalized_static_owner(
        owner_fqn: impl Into<Box<str>>,
        member: impl Into<Box<str>>,
        arity: u32,
        has_receiver: bool,
        normalized_static_owner: Option<Box<str>>,
        locator: SemanticLocator,
    ) -> Self {
        debug_assert_eq!(locator.role(), SemanticRole::Procedure);
        debug_assert!(is_unmaterialized_external_artifact_locator(&locator));
        let member = member.into();
        // Java model declarations use the JVM constructor marker. Preserve its
        // callable kind even when a resolver supplied a synthetic method path.
        let locator = if locator.language() == SemanticLanguage::Standard(Language::Java)
            && member.as_ref() == "<init>"
        {
            let mut segments = locator.declaration().segments().to_vec();
            let last = segments
                .pop()
                .expect("unmaterialized external locator has a member segment");
            segments.push(
                DeclarationSegment::named(
                    DeclarationSegmentKind::Constructor,
                    member.clone(),
                    last.anchor(),
                    arity,
                )
                .expect("constructor marker is nonempty"),
            );
            SemanticLocator::new(
                locator.mount(),
                locator.path().clone(),
                locator.language(),
                DeclarationLocator::new(segments).expect("constructor declaration is nonempty"),
                locator.role(),
                locator.anchor(),
            )
        } else {
            locator
        };
        let owner_fqn = owner_fqn.into();
        debug_assert!(
            normalized_static_owner
                .as_deref()
                .is_none_or(|owner| owner == owner_fqn.as_ref())
        );
        Self {
            ruby_is_static: None,
            rust_member_applicability: RustExternalMemberApplicability::Unknown,
            target_identity_only: false,
            possible_runtime_target: false,
            implicit_receiver: false,
            receiver_adjustment_call: None,
            unadmitted_receiver_deref: false,
            receiver_adjustments: Box::default(),
            owner_fqn,
            member,
            arity,
            has_receiver,
            resolver_owned_call_shape: false,
            resolver_closed_bound_receiver: false,
            declaration_is_abstract: None,
            receiver_is_first_argument: false,
            normalized_static_owner,
            selected_jdk_artifact: None,
            selected_external_descriptor: None,
            type_argument_bindings: None,
            selected_python_artifact: None,
            selected_python_model_manifest_sha256: None,
            python_formal_call_shape: None,
            call_arguments: None,
            python_constructor_class: None,
            formal_locator: None,
            locator,
        }
    }

    pub const fn with_target_identity_only(mut self) -> Self {
        self.target_identity_only = true;
        self
    }

    pub const fn with_possible_runtime_target(mut self) -> Self {
        self.possible_runtime_target = true;
        self
    }

    pub const fn is_possible_runtime_target(&self) -> bool {
        self.possible_runtime_target
    }

    pub fn is_possible_ruby_singleton(&self) -> bool {
        self.possible_runtime_target
            && self.target_identity_only
            && self.language().language() == Language::Ruby
            && self.ruby_is_static == Some(true)
    }

    pub const fn is_target_identity_only(&self) -> bool {
        self.target_identity_only
    }

    /// Whether this target carries enough authority to bind an authored
    /// summary. A Rust member without a proved applicable implementation is
    /// only a possible name, even when it is not marked identity-only.
    pub fn admits_authored_summary(&self) -> bool {
        !self.is_target_identity_only()
            && self
                .rust_member_applicability
                .admits_summary(self.language())
    }

    pub const fn rust_member_applicability(&self) -> RustExternalMemberApplicability {
        self.rust_member_applicability
    }

    pub fn set_rust_member_applicability(
        &mut self,
        applicability: RustExternalMemberApplicability,
    ) {
        self.rust_member_applicability = applicability;
    }

    /// Construct a target whose receiver and arity came from the exact source
    /// resolver rather than syntax-only semantic lowering.
    pub fn new_for_resolver_owned_call(
        owner_fqn: impl Into<Box<str>>,
        member: impl Into<Box<str>>,
        arity: u32,
        has_receiver: bool,
        selected_jdk_artifact: Option<SemanticModelActivationEvidence>,
        locator: SemanticLocator,
    ) -> Self {
        let mut target = Self::new(owner_fqn, member, arity, has_receiver, locator);
        target.resolver_owned_call_shape = true;
        target.rust_member_applicability = RustExternalMemberApplicability::Applies;
        debug_assert!(
            selected_jdk_artifact.is_none()
                || target.language() == SemanticLanguage::Standard(Language::Java)
        );
        debug_assert!(selected_jdk_artifact.as_ref().is_none_or(|evidence| {
            evidence.language == "java"
                && evidence.ecosystem == "jdk"
                && !evidence.verified_raw_artifacts.is_empty()
        }));
        target.selected_jdk_artifact = selected_jdk_artifact;
        target
    }

    pub fn selected_jdk_artifact(&self) -> Option<&SemanticModelActivationEvidence> {
        self.selected_jdk_artifact.as_ref()
    }

    pub fn selected_python_artifact(&self) -> Option<&SemanticModelActivationEvidence> {
        self.selected_python_artifact.as_ref()
    }

    pub fn with_python_constructor_class(
        mut self,
        class_qualified_name: impl Into<Box<str>>,
    ) -> Option<Self> {
        let class_qualified_name = class_qualified_name.into();
        if self.language().language() != Language::Python
            || self.member() != "__init__"
            || !self.has_receiver()
            || class_qualified_name.is_empty()
            || class_qualified_name == self.owner_fqn
        {
            return None;
        }
        self.python_constructor_class = Some(class_qualified_name);
        Some(self)
    }

    /// Carry exact Python distribution selection to a related modeled target
    /// while leaving its call shape to be established independently.
    pub fn with_python_artifact_selection_from(
        self,
        selected_from: Option<&Self>,
        arguments: &[SemanticCallArgument],
        formals: &[brokk_bifrost_semantic::analyzer::semantic::lexical_definitions::FormalParameterSlot],
    ) -> Option<Self> {
        let (evidence, manifest) = match selected_from.map(|selected_from| {
            (
                selected_from.selected_python_artifact.as_ref(),
                selected_from
                    .selected_python_model_manifest_sha256
                    .as_deref(),
            )
        }) {
            None => (None, None),
            Some((Some(evidence), Some(manifest))) => (Some(evidence), Some(manifest)),
            Some((None, None)) => (None, None),
            Some(_) => return None,
        };
        self.with_python_artifact_selection_and_call_shape(evidence, manifest, arguments, formals)
    }

    /// Attach artifact evidence selected from an exact active Python model
    /// declaration and bind this related call against that declaration's
    /// formals.
    pub fn with_python_artifact_selection(
        self,
        evidence: &SemanticModelActivationEvidence,
        manifest: &str,
        arguments: &[SemanticCallArgument],
        formals: &[brokk_bifrost_semantic::analyzer::semantic::lexical_definitions::FormalParameterSlot],
    ) -> Option<Self> {
        self.with_python_artifact_selection_and_call_shape(
            Some(evidence),
            Some(manifest),
            arguments,
            formals,
        )
    }

    fn with_python_artifact_selection_and_call_shape(
        mut self,
        evidence: Option<&SemanticModelActivationEvidence>,
        manifest: Option<&str>,
        arguments: &[SemanticCallArgument],
        formals: &[brokk_bifrost_semantic::analyzer::semantic::lexical_definitions::FormalParameterSlot],
    ) -> Option<Self> {
        assert_eq!(
            self.language(),
            SemanticLanguage::Standard(Language::Python)
        );
        // The artifact namespace belongs to the unqualified base; the call
        // shape is applied once, last, below.
        self.unqualify_call_shape();
        let (evidence, manifest) = match (evidence, manifest) {
            (None, None) => (None, None),
            (Some(evidence), Some(manifest)) => {
                if evidence.language != "python"
                    || evidence.ecosystem != "python"
                    || evidence.package.is_none()
                    || evidence.verified_raw_artifacts.is_empty()
                    || manifest.is_empty()
                {
                    return None;
                }
                let mut artifact_key = b"bifrost.python-runtime-target.v2\0".to_vec();
                for component in [
                    evidence.package.as_ref()?.name.as_bytes(),
                    evidence.single_raw_sha256()?.as_bytes(),
                    manifest.as_bytes(),
                ] {
                    artifact_key.extend_from_slice(&(component.len() as u64).to_le_bytes());
                    artifact_key.extend_from_slice(component);
                }
                let mut segments = self.locator.declaration().segments().to_vec();
                segments.insert(
                    0,
                    DeclarationSegment::named(
                        brokk_bifrost_semantic::analyzer::semantic::ids::DeclarationSegmentKind::Namespace,
                        format!(
                            "bifrost.python-artifact.{}",
                            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                                &brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes(&artifact_key)
                            )
                        ),
                        self.locator.anchor(),
                        0,
                    )
                    .ok()?,
                );
                self.locator = SemanticLocator::new(
                    self.locator.mount(),
                    self.locator.path().clone(),
                    self.locator.language(),
                    DeclarationLocator::new(segments).ok()?,
                    self.locator.role(),
                    self.locator.anchor(),
                );
                (Some(evidence.clone()), Some(Box::<str>::from(manifest)))
            }
            _ => return None,
        };
        let formal_parameter_count = u32::try_from(formals.len()).ok()?;
        let defaulted_formals = formals
            .iter()
            .map(|formal| formal.default_range.is_some())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let variadic_formals = formals
            .iter()
            .map(|formal| formal.variadic.is_some())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let actual_to_formal = python_actual_to_formal_slots(arguments, formals);
        self.resolver_owned_call_shape = true;
        self.selected_python_artifact = evidence;
        self.selected_python_model_manifest_sha256 = manifest;
        self.python_formal_call_shape = Some(PythonFormalCallShape {
            formal_parameter_count,
            defaulted_formals,
            variadic_formals,
            actual_to_formal,
        });
        self.call_arguments = Some(arguments.to_vec().into_boxed_slice());
        self.qualify_call_shape();
        Some(self)
    }

    pub fn with_call_arguments(mut self, arguments: &[SemanticCallArgument]) -> Self {
        self.call_arguments = Some(arguments.to_vec().into_boxed_slice());
        self.qualify_call_shape();
        self
    }

    /// Whether every written argument is a plain positional argument, or the
    /// target carries no argument shape. Such a call binds positionally to a
    /// summary that names no formals and keeps the unqualified locator. Any
    /// other call binds such a summary only through its positional prefix
    /// (`summary_without_formals_actual_to_formal`).
    pub fn written_shape_is_plain_positional(&self) -> bool {
        self.call_arguments
            .as_deref()
            .is_none_or(call_arguments_are_plain_positional)
    }

    /// Whether the locator is a call-shape alias of the declaration's
    /// `formal_summary_locator`.
    pub fn is_call_shape_qualified(&self) -> bool {
        self.formal_locator.is_some()
    }

    /// Restore the unqualified locator that `qualify_call_shape` aliased.
    #[doc(hidden)]
    pub fn unqualify_call_shape(&mut self) {
        if let Some(base) = self.formal_locator.take() {
            self.locator = base;
        }
    }

    /// Qualify the actual locator by the written call shape, the one place a
    /// call-specific alias is made. Calls with equal owner, member and arity
    /// but different argument shapes bind a summary through different
    /// mappings, so they must not share a locator, and summary binding and
    /// lookup key on it (#22098). A call written as plain positional
    /// arguments keeps the declaration locator. Every other call gets one
    /// leading namespace segment whose digest covers the written shape:
    /// per argument its expansion, domain and keyword name, never its value.
    /// A Python call also covers its formal count and mapping, and a
    /// reduced-form extension call covers its receiver binding.
    ///
    /// Idempotent, so it runs whenever an input of the digest changes.
    #[doc(hidden)]
    pub fn qualify_call_shape(&mut self) {
        self.unqualify_call_shape();
        let python = self.python_formal_call_shape.as_ref();
        let python_mapping = python.and_then(|shape| shape.actual_to_formal.as_deref());
        if !self.receiver_is_first_argument
            && python_mapping.is_none()
            && self.written_shape_is_plain_positional()
        {
            return;
        }
        let mut digest = brokk_bifrost_semantic::analyzer::semantic::LengthDelimitedDigest::new(
            b"bifrost.call-shape.v1",
        );
        digest.push(&[u8::from(self.receiver_is_first_argument)]);
        let arguments = self.call_arguments.as_deref().unwrap_or_default();
        digest.push(&(arguments.len() as u64).to_le_bytes());
        for argument in arguments {
            digest.push(argument.expansion.label().as_bytes());
            if let Some(domain) = argument.expansion.domain() {
                digest.push(domain.label().as_bytes());
                if let brokk_bifrost_semantic::analyzer::semantic::ArgumentDomain::LanguageDefined(
                    payload,
                ) = domain
                {
                    digest.push(payload.as_bytes());
                }
            }
            match &argument.keyword {
                Some(keyword) => {
                    digest.push(&[1]);
                    digest.push(keyword.as_bytes());
                }
                None => digest.push(&[0]),
            }
        }
        digest.push(&[u8::from(python.is_some())]);
        if let Some(shape) = python {
            digest.push(&shape.formal_parameter_count.to_le_bytes());
            digest.push(&[u8::from(shape.actual_to_formal.is_some())]);
            for formal in python_mapping.unwrap_or_default() {
                digest.push(&formal.to_le_bytes());
            }
        }
        let base = self.locator.clone();
        let mut segments = base.declaration().segments().to_vec();
        segments.insert(
            0,
            DeclarationSegment::named(
                brokk_bifrost_semantic::analyzer::semantic::ids::DeclarationSegmentKind::Namespace,
                format!(
                    "{CALL_SHAPE_NAMESPACE_PREFIX}{}",
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                        digest.finish().as_bytes()
                    )
                ),
                base.anchor(),
                0,
            )
            .expect("call-shape namespace is nonempty"),
        );
        self.locator = SemanticLocator::new(
            base.mount(),
            base.path().clone(),
            base.language(),
            DeclarationLocator::new(segments).expect("call-shape alias preserves declaration"),
            base.role(),
            base.anchor(),
        );
        self.formal_locator = Some(base);
    }

    /// Bind a reduced-form extension call `v.M(args...)` of the static
    /// declaration this target names: the call's receiver value is formal 0
    /// and its written arguments bind formals 1... The static form
    /// `Owner.M(v, args...)` names the same declaration but binds its
    /// arguments positionally, so this call gets its own alias locator while
    /// summaries stay anchored to the declaration.
    pub fn bind_receiver_as_first_formal(&mut self) {
        debug_assert!(!self.has_receiver);
        self.receiver_is_first_argument = true;
        self.qualify_call_shape();
    }

    pub const fn receiver_is_first_argument(&self) -> bool {
        self.receiver_is_first_argument
    }

    pub fn python_formal_parameter_count(&self) -> Option<u32> {
        self.python_formal_call_shape
            .as_ref()
            .map(|shape| shape.formal_parameter_count)
    }

    pub fn python_formal_call_shape_accepts_arity(&self, arity: u32) -> Option<bool> {
        self.python_formal_call_shape
            .as_ref()
            .map(|shape| shape.accepts_arity(arity))
    }

    pub fn call_arguments(&self) -> Option<&[SemanticCallArgument]> {
        self.call_arguments.as_deref()
    }

    pub fn python_actual_to_formal(&self) -> Option<&[u32]> {
        self.python_formal_call_shape
            .as_ref()
            .and_then(|shape| shape.actual_to_formal.as_deref())
    }

    pub fn python_defaulted_formals(&self) -> Option<&[bool]> {
        self.python_formal_call_shape
            .as_ref()
            .map(|shape| shape.defaulted_formals.as_ref())
    }

    pub fn formal_summary_locator(&self, arity: u32) -> SemanticLocator {
        let Some(formal) = &self.formal_locator else {
            return self.locator_for_arity(arity);
        };
        let mut target = self.clone();
        target.locator = formal.clone();
        target.locator_for_arity(arity)
    }

    pub fn selected_python_model_manifest_sha256(&self) -> Option<&str> {
        self.selected_python_model_manifest_sha256.as_deref()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_python_model_manifest_for_test(mut self, manifest: &str) -> Self {
        self.selected_python_model_manifest_sha256 = Some(manifest.into());
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_selected_python_for_test(
        mut self,
        evidence: SemanticModelActivationEvidence,
    ) -> Self {
        assert_eq!(
            self.language(),
            SemanticLanguage::Standard(Language::Python)
        );
        self.resolver_owned_call_shape = true;
        self.selected_python_artifact = Some(evidence);
        self.python_formal_call_shape = Some(PythonFormalCallShape {
            formal_parameter_count: self.arity,
            defaulted_formals: vec![false; self.arity as usize].into_boxed_slice(),
            variadic_formals: vec![false; self.arity as usize].into_boxed_slice(),
            actual_to_formal: Some((0..self.arity).collect()),
        });
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_python_formal_shape_for_test(
        mut self,
        evidence: SemanticModelActivationEvidence,
        formal_parameter_count: u32,
        required_parameter_count: u32,
    ) -> Self {
        assert_eq!(
            self.language(),
            SemanticLanguage::Standard(Language::Python)
        );
        assert!(required_parameter_count <= formal_parameter_count);
        self.resolver_owned_call_shape = true;
        self.selected_python_artifact = Some(evidence);
        self.python_formal_call_shape = Some(PythonFormalCallShape {
            formal_parameter_count,
            defaulted_formals: (0..formal_parameter_count)
                .map(|formal| formal >= required_parameter_count)
                .collect(),
            variadic_formals: vec![false; formal_parameter_count as usize].into_boxed_slice(),
            actual_to_formal: Some((0..self.arity).collect()),
        });
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_python_mapping_for_test(mut self, mapping: Option<Vec<u32>>) -> Self {
        self.python_formal_call_shape
            .as_mut()
            .expect("test has formal shape")
            .actual_to_formal = mapping.map(Vec::into_boxed_slice);
        self.qualify_call_shape();
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_selected_jdk_for_test(mut self, evidence: SemanticModelActivationEvidence) -> Self {
        assert_eq!(self.language(), SemanticLanguage::Standard(Language::Java));
        assert_eq!(evidence.ecosystem, "jdk");
        assert!(!evidence.verified_raw_artifacts.is_empty());
        self.resolver_owned_call_shape = true;
        self.selected_jdk_artifact = Some(evidence);
        self
    }

    pub fn owner_fqn(&self) -> &str {
        &self.owner_fqn
    }

    pub fn member(&self) -> &str {
        &self.member
    }

    pub const fn arity(&self) -> u32 {
        self.arity
    }

    pub const fn has_receiver(&self) -> bool {
        self.has_receiver
    }

    /// Whether structured language resolution proved that this receiverless
    /// external call is statically selected. A resolver-owned proof has an
    /// exact owner, member, application, and arity, so a receiverless external
    /// callable cannot select an override.
    pub fn resolver_proves_static_call(&self) -> bool {
        if self.has_receiver {
            return false;
        }
        // A receiverless callee the resolver identified through an external
        // declaration and its exact call shape is a free function: nothing
        // dispatches it dynamically. C header functions and Rust external
        // crate functions use this proof; Python and Java also use it for
        // their resolver-owned imported declarations. C# type-qualified calls
        // use the same proof after the declaration overlay establishes that
        // the selected member is static, as do PHP calls through a named
        // class scope (`Owner::member()`).
        if self.resolver_owned_call_shape
            && matches!(
                self.language(),
                SemanticLanguage::Standard(
                    Language::CSharp
                        | Language::Php
                        | Language::Cpp
                        | Language::Python
                        | Language::Java
                        | Language::Rust
                        | Language::Go,
                )
            )
        {
            return true;
        }
        match self.language() {
            SemanticLanguage::Standard(Language::Java) => self
                .normalized_static_owner
                .as_deref()
                .is_some_and(|owner| owner == self.owner_fqn.as_ref()),
            _ => false,
        }
    }

    pub const fn has_resolver_owned_call_shape(&self) -> bool {
        self.resolver_owned_call_shape
    }

    pub fn normalized_static_owner(&self) -> Option<&str> {
        self.normalized_static_owner.as_deref()
    }

    pub fn language(&self) -> SemanticLanguage {
        self.locator.language()
    }

    /// The synthetic procedure locator that both the boundary (at solve time) and
    /// the bound summary (at discovery time) name, so the two compare equal.
    pub fn locator(&self) -> &SemanticLocator {
        &self.locator
    }

    /// Rebuild this canonical external declaration locator with a different
    /// structured arity. Variadic semantic targets use their total formal
    /// count for the summary's stable declaration identity while retaining the
    /// resolver's actual-arity locators as exact lookup aliases.
    pub fn locator_for_arity(&self, arity: u32) -> SemanticLocator {
        let mut segments = self.locator.declaration().segments().to_vec();
        let last = segments
            .pop()
            .expect("unmaterialized external locator has a member segment");
        debug_assert_eq!(last.name(), Some(self.member()));
        segments.push(
            DeclarationSegment::named(last.kind(), self.member(), last.anchor(), arity)
                .expect("unmaterialized external member name remains non-empty"),
        );
        SemanticLocator::new(
            self.locator.mount(),
            self.locator.path().clone(),
            self.locator.language(),
            DeclarationLocator::new(segments)
                .expect("unmaterialized external declaration remains non-empty"),
            SemanticRole::Procedure,
            self.locator.anchor(),
        )
    }

    /// Build the provenance artifact key that anchors the bound summary. It
    /// reuses the synthetic mount, path, and language of `locator` -- so the
    /// external summary target lookup, which compares locators, finds it -- and copies the
    /// caller-analysis validity fields from `template` so the bound summary's
    /// dependency fingerprint matches the active compatibility key.
    pub fn provenance_artifact_key(&self, template: &SemanticArtifactKey) -> SemanticArtifactKey {
        SemanticArtifactKey::new(
            self.locator.mount(),
            self.locator.path().clone(),
            self.locator.language(),
            template.revision(),
            template.adapter().clone(),
            template.ir_version(),
            template.configuration(),
            template.dependencies(),
        )
    }
}

#[cfg(test)]
mod retained_bytes_tests {
    use super::*;
    use crate::model_catalog::OwnedCatalogRows;
    use brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::{
        DependencyPreparationFailureCause, PreparationFailureInputs, RecordedPreparationFailure,
        ResolvedDependency, preparation_failures_retained_bytes,
    };

    const BASE: u64 = 1000;

    #[test]
    fn closed_call_identity_distinguishes_variadic_shape_at_same_locator() {
        let mut first = UnmaterializedExternalTarget::new_modeled(
            "builtins.list",
            "pop",
            SemanticLanguage::Standard(Language::Python),
            0,
            true,
        )
        .expect("modeled target");
        first.python_formal_call_shape = Some(PythonFormalCallShape {
            formal_parameter_count: 1,
            defaulted_formals: Box::new([true]),
            variadic_formals: Box::new([false]),
            actual_to_formal: Some(Box::new([])),
        });
        let mut second = first.clone();
        second
            .python_formal_call_shape
            .as_mut()
            .unwrap()
            .variadic_formals[0] = true;
        assert_eq!(first.locator(), second.locator());
        assert_ne!(
            first.closed_call_applicability_identity(),
            second.closed_call_applicability_identity()
        );
    }

    struct NoRows;

    impl CatalogRowReader for NoRows {
        fn row_error(
            &self,
            _operation: &'static str,
            _error: CatalogRowError,
        ) -> brokk_bifrost_store_api::model_catalog::CatalogReadError {
            unimplemented!()
        }

        fn owned_rows(
            &self,
            _statement: &str,
            _bindings: &[(
                &str,
                brokk_bifrost_store_api::model_catalog::CatalogParam<'_>,
            )],
            _cancellation: &CancellationToken,
        ) -> std::result::Result<
            OwnedCatalogRows,
            brokk_bifrost_store_api::model_catalog::CatalogReadError,
        > {
            unimplemented!()
        }
    }

    fn activation() -> ResolvedActiveSemanticModels {
        ResolvedActiveSemanticModels::new(
            "hash".to_owned(),
            None,
            Vec::new(),
            MatcherIndexes::default(),
            Vec::new(),
            HashMap::default(),
            ActivationExclusions::default(),
            SemanticModelActivationReport {
                retained_bytes: BASE,
                ..Default::default()
            },
        )
    }

    #[test]
    fn release_approximate_many_shards_share_the_catalog_manifest() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::decode_shard;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::{
            ApproximateStandardLibrarySelection, ApproximationReason, ApproximationReasons,
            CompilerOptions, Completeness, DecodeLimits, SemanticModelCompleteness, SourceFormat,
            compile_source,
        };

        let compiled = compile_source(
            SourceFormat::Json,
            br#"{
  "schema_version": 2,
  "pack_id": "acme.widget",
  "version": "1.2.0",
  "producer": { "name": "artifact-scanner", "version": "2.0.0" },
  "language": "java",
  "ecosystem": "maven",
  "compatibility": {
    "bifrost": ">=0.8.0, <1.0.0",
    "toolchains": [{ "name": "jdk", "requirement": ">=17.0.0" }]
  },
  "provenance": {
    "source": "https://repo.example/acme/widget-1.2.0.jar",
    "revision": "sha256:example"
  },
  "license": "Apache-2.0",
  "completeness": "complete",
  "safety": { "generated_code_only": false, "review_required": false },
  "shards": [{
    "id": "declarations.widget",
    "activation": [{
      "package": { "name": "com.acme:widget", "version": ">=1.0.0, <2.0.0" },
      "targets": ["jvm"],
      "configurations": ["release"]
    }],
    "payload": {
      "kind": "declaration_facts",
      "types": [{
        "id": "type.widget",
        "name": "com.acme.Widget",
        "type_kind": "class",
        "visibility": "public",
        "type_parameters": ["t"],
        "hierarchy": [{
          "hierarchy_kind": "extends",
          "target": { "kind": "named", "name": "java.lang.Object" }
        }],
        "aliases": ["com.acme.LegacyWidget"],
        "extension_surfaces": ["com.acme.WidgetExtensions"],
        "locator": {
          "kind": "artifact",
          "path": "com/acme/Widget.class",
          "symbol": "com.acme.Widget"
        }
      }],
      "members": [{
        "id": "member.widget.create",
        "owner": "type.widget",
        "name": "create",
        "member_kind": "method",
        "visibility": "public",
        "signature": {
          "parameters": [{
            "name": "input",
            "type": { "kind": "named", "name": "java.lang.String" }
          }],
          "returns": { "kind": "named", "name": "com.acme.Widget" }
        },
        "aliases": [],
        "locator": {
          "kind": "artifact",
          "path": "com/acme/Widget.class",
          "symbol": "create(java.lang.String)"
        }
      }],
      "relations": [{
        "id": "relation.widget.navigation",
        "relation_kind": "navigates_to",
        "from": "member.widget.create",
        "to": "type.widget"
      }]
    }
  }]
}"#,
            &CompilerOptions::default(),
        )
        .expect("fixture compiles");
        let artifact = &compiled.shards[0];
        let decoded = decode_shard(
            &artifact.descriptor,
            &artifact.bytes,
            &DecodeLimits::default(),
        )
        .expect("fixture shard decodes");
        let evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "rust".into(),
            ecosystem: "cargo".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
        };
        for original in [
            Completeness::Complete,
            Completeness::Partial,
            Completeness::Fenced,
        ] {
            let mut manifest = compiled.manifest.clone();
            manifest.language = "rust".into();
            manifest.ecosystem = "cargo".into();
            manifest.completeness = original;
            let descriptor = manifest.shards[0].clone();
            manifest.shards = (0..64)
                .map(|i| {
                    let mut descriptor = descriptor.clone();
                    descriptor.shard_id = format!("declarations.{i}");
                    descriptor
                })
                .collect();
            let manifest = Arc::new(manifest);
            let shards = manifest
                .shards
                .iter()
                .enumerate()
                .map(|(i, descriptor)| {
                    Arc::new(ActiveSemanticModelShard {
                        metadata: Arc::new(ActiveSemanticModelShardMetadata {
                            hidden_ids: None,
                            standard_library_selection: Some(
                                ApproximateStandardLibrarySelection::Pack(manifest.pack_id.clone()),
                            ),
                            approximation: Some(ApproximationReasons::only(
                                ApproximationReason::ToolchainVersionUnknown,
                            )),
                            assumed_rust_toolchain: false,
                            manifest: Arc::clone(&manifest),
                            descriptor: descriptor.clone(),
                            selectors: Vec::new(),
                            row_store: None,
                            has_callable_values: false,
                            source_kind: CatalogPackSourceKind::Installed,
                            source_id: "fixture".into(),
                            matched_evidence: evidence.clone(),
                            matching_evidence: Vec::new(),
                            evidence_rank: EvidenceRank::Language,
                            source_rank: 0,
                            extraction_deferred: false,
                        }),
                        decoded: (i == 0 && original == Completeness::Complete)
                            .then(|| decoded.clone()),
                    })
                })
                .collect::<Vec<_>>();
            let active = ResolvedActiveSemanticModels::new(
                "hash".into(),
                None,
                shards.clone(),
                MatcherIndexes::default(),
                Vec::new(),
                HashMap::default(),
                ActivationExclusions::default(),
                SemanticModelActivationReport::default(),
            );
            for (before, after) in shards.iter().zip(active.shards()) {
                assert!(Arc::ptr_eq(&manifest, &after.manifest));
                assert!(Arc::ptr_eq(&before.metadata, &after.metadata));
                assert_eq!(after.manifest.completeness, original);
                assert_eq!(after.completeness(), Completeness::Partial);
                assert_eq!(
                    crate::model_provenance::activated_record_provenance(
                        &active, &after, "fixture",
                    )
                    .completeness,
                    SemanticModelCompleteness::Partial,
                );
                if let Some(decoded) = &after.decoded {
                    assert_eq!(decoded.completeness(), Completeness::Partial);
                    assert_eq!(before.decoded().completeness(), Completeness::Complete);
                } else {
                    assert!(Arc::ptr_eq(before, &after));
                }
            }
            let mut target_only = (*shards[0].metadata).clone();
            target_only.approximation = Some(ApproximationReasons::only(
                ApproximationReason::TargetUnknown,
            ));
            assert_eq!(target_only.completeness(), original);
            target_only.approximation = None;
            assert_eq!(target_only.completeness(), original);
            target_only.approximation = Some(ApproximationReasons::only(
                ApproximationReason::StdlibReleaseDiffers,
            ));
            assert_eq!(target_only.completeness(), Completeness::Partial);
            target_only.standard_library_selection = None;
            assert_eq!(target_only.completeness(), original);
        }
    }

    fn failure(id: &str) -> RecordedPreparationFailure {
        RecordedPreparationFailure {
            dependency: ResolvedDependency::undeclared_scope(
                id.to_owned(),
                SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "java".to_owned(),
                    ecosystem: "maven".to_owned(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    verified_raw_artifacts: Vec::new(),
                    production_input_digest: None,
                },
                Vec::new(),
                Vec::new(),
            ),
            cause: DependencyPreparationFailureCause::ProducerFailed,
            inputs: PreparationFailureInputs::Bound(Vec::new()),
        }
    }

    fn assert_one_total(active: &ResolvedActiveSemanticModels, expected: u64) {
        assert_eq!(active.retained_bytes(), expected);
        assert_eq!(active.activation_report().retained_bytes, expected);
    }

    // Each mutator re-derives the one total from the unchanged base, so a
    // repeated call or a set that returns to the start never double-counts.
    #[test]
    fn every_mutator_states_the_one_retained_total() {
        let mut active = activation();
        assert_one_total(&active, BASE);

        let exclusions = ActivationExclusions::new(
            [("manifest".to_owned(), "shard".to_owned())]
                .into_iter()
                .collect(),
        );
        let exclusion_bytes = exclusions.retained_bytes();
        assert!(exclusion_bytes > 0);
        active.set_excluded_shards(exclusions.clone());
        assert_one_total(&active, BASE + exclusion_bytes);
        active.set_excluded_shards(exclusions);
        assert_one_total(&active, BASE + exclusion_bytes);

        let failures = vec![failure("one")];
        let failure_bytes = 2 * preparation_failures_retained_bytes(&failures);
        assert!(failure_bytes > 0);
        active.set_preparation_failures(failures.clone());
        assert_one_total(&active, BASE + exclusion_bytes + failure_bytes);
        active.set_preparation_failures(failures);
        assert_one_total(&active, BASE + exclusion_bytes + failure_bytes);
        active.push_preparation_failure(failure("two"));
        assert_eq!(active.preparation_failures().len(), 2);
        let both = 2 * preparation_failures_retained_bytes(&active.preparation_failures);
        assert_one_total(&active, BASE + exclusion_bytes + both);
        active.set_preparation_failures(Vec::new());
        assert_one_total(&active, BASE + exclusion_bytes);

        let budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let region = budget.region("test.presence_memo", None);
        active.attach_presence_memo(&region);
        let memo_bytes = active.presence_memo.as_deref().unwrap().retained_bytes();
        assert!(memo_bytes > 0);
        assert_one_total(&active, BASE + exclusion_bytes + memo_bytes);
        active.attach_presence_memo(&region);
        assert_one_total(&active, BASE + exclusion_bytes + memo_bytes);

        let cloned = active.clone();
        assert_one_total(&cloned, BASE + exclusion_bytes + memo_bytes);
        let with_reader = active.test_with_question_reader(Arc::new(NoRows));
        assert_one_total(&with_reader, BASE + exclusion_bytes);
        assert_one_total(&active, BASE + exclusion_bytes + memo_bytes);
    }

    #[test]
    fn a_cloned_activation_measures_its_own_capacities() {
        let mut active = activation();
        let mut failures = Vec::with_capacity(16);
        failures.push(failure("slack"));
        active.set_preparation_failures(failures);
        let cloned = active.clone();
        assert!(cloned.preparation_failures().len() == 1);
        assert_one_total(&cloned, cloned.retained_bytes());
        assert!(cloned.retained_bytes() < active.retained_bytes());
    }
}

#[cfg(test)]
mod declaration_position_remap_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#22098: a C# out argument made a result-only summary refuse binding")]
    fn unclassified_width_does_not_place_formals() {
        use brokk_bifrost_semantic::analyzer::semantic::{ArgumentDomain, ValueId};
        use brokk_bifrost_semantic_model::analyzer::semantic_model::model::{
            NormalResultTransferPartition, TransferPartitionSource, TransferPartitionStatus,
        };
        let base: CompiledProcedureSummary = serde_json::from_value(serde_json::json!({
            "id": "test", "model_id": "test", "contract_version": 1, "content_sha256": "test",
            "target": {"path": "x", "symbol": "f", "has_receiver": false, "parameter_count": 2},
            "completeness": "complete", "locations": [], "transfers": [], "effects": []
        }))
        .unwrap();
        let positional = SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional);
        let out = SemanticCallArgument::unclassified(ValueId::new(1));
        for (name, language, args, fact, claim, expected) in [
            (
                "C# result",
                Language::CSharp,
                vec![positional.clone(), out.clone()],
                true,
                None,
                true,
            ),
            (
                "C# formal 1",
                Language::CSharp,
                vec![positional.clone(), out.clone()],
                true,
                Some(1),
                false,
            ),
            (
                "C# formal 0",
                Language::CSharp,
                vec![positional.clone(), out.clone()],
                true,
                Some(0),
                true,
            ),
            (
                "C# named out first",
                Language::CSharp,
                vec![out.clone(), positional.clone()],
                true,
                Some(0),
                false,
            ),
            (
                "no fact",
                Language::Python,
                vec![positional.clone(), out.clone()],
                false,
                None,
                false,
            ),
            (
                "Ruby forward",
                Language::Ruby,
                vec![positional.clone(), out.clone()],
                false,
                None,
                false,
            ),
        ] {
            let mut summary = base.clone();
            if let Some(ordinal) = claim {
                summary
                    .transfer_partitions
                    .push(NormalResultTransferPartition {
                        source: TransferPartitionSource::InputParameter { ordinal },
                        normal_result: 0,
                        status: TransferPartitionStatus::Complete,
                        limitations: vec![],
                        provenance: vec![],
                    });
            }
            let target = UnmaterializedExternalTarget::new_modeled(
                "x",
                "f",
                SemanticLanguage::Standard(language),
                2,
                false,
            )
            .unwrap()
            .with_call_arguments(&args);
            let actual =
                summary_without_formals_actual_to_formal_with_fact(&summary, &target, || fact);
            assert_eq!(
                actual,
                expected.then(|| Some(vec![0, 1].into_boxed_slice())),
                "{name}"
            );
        }
    }

    #[test]
    fn multiple_shards_remap_every_declaration_posting_deterministically() {
        let addr = |shard, record| RecordAddress { shard, record };
        let input = vec![addr(0, 0), addr(0, 1), addr(1, 2), addr(2, 1), addr(2, 2)];
        let expected = vec![addr(0, 0), addr(1, 2), addr(2, 0)];
        let mut indexes = MatcherIndexes::default();
        for map in [
            &mut indexes.types_by_id,
            &mut indexes.types_by_name,
            &mut indexes.members_by_id,
            &mut indexes.relations_by_id,
            &mut indexes.relations_by_from,
            &mut indexes.relations_by_to,
        ] {
            map.insert("shared".into(), input.clone());
            map.insert("removed".into(), vec![addr(0, 1)]);
        }
        indexes.members_by_owner_name.insert(
            "owner".into(),
            [
                ("shared".into(), input),
                ("removed".into(), vec![addr(0, 1)]),
            ]
            .into_iter()
            .collect(),
        );
        let map0 = || Some(vec![Some(0), None]);
        let map2 = || Some(vec![None, Some(0), None]);
        let changes = [
            (
                0,
                DeclarationPositionMaps {
                    types: map0(),
                    members: map0(),
                    relations: map0(),
                },
            ),
            (
                2,
                DeclarationPositionMaps {
                    types: map2(),
                    members: map2(),
                    relations: map2(),
                },
            ),
        ]
        .into_iter()
        .collect();
        let mut repeat = indexes.clone();
        indexes.remap_declaration_positions(&changes);
        repeat.remap_declaration_positions(&changes);
        for map in [
            &indexes.types_by_id,
            &indexes.types_by_name,
            &indexes.members_by_id,
            &indexes.relations_by_id,
            &indexes.relations_by_from,
            &indexes.relations_by_to,
            &indexes.members_by_owner_name["owner"],
        ] {
            assert_eq!(map.get("shared"), Some(&expected));
            assert!(!map.contains_key("removed"));
        }
        assert_eq!(indexes.types_by_id, repeat.types_by_id);
        assert_eq!(indexes.members_by_owner_name, repeat.members_by_owner_name);
        assert_eq!(indexes.relations_by_to, repeat.relations_by_to);
    }
}

#[cfg(test)]
mod hierarchy_owner_correspondence_tests {
    use super::*;

    #[test]
    fn rejects_disagreeing_public_and_private_owner_facts() {
        let original: TypeFact = serde_json::from_value(serde_json::json!({
            "id": "type.owner", "name": "p.Owner", "type_kind": "class",
            "visibility": "public",
            "hierarchy": [{"hierarchy_kind": "extends", "target": {"kind": "declared", "id": "type.hidden"}}],
            "locator": {"kind": "artifact", "path": "p/Owner.class", "symbol": "p.Owner"}
        })).unwrap();
        let mut public = original.clone();
        public.hierarchy.clear();
        assert!(compatible_private_owner(&public, &original));
        public.name = "p.Other".to_owned();
        assert!(!compatible_private_owner(&public, &original));
        public = original.clone();
        public.hierarchy.push(
            serde_json::from_value(serde_json::json!({
                "hierarchy_kind": "extends", "target": {"kind": "named", "name": "p.Invented"}
            }))
            .unwrap(),
        );
        assert!(!compatible_private_owner(&public, &original));
    }
}

#[cfg(test)]
mod declaration_contract_budget_tests {
    use super::*;
    use brokk_bifrost_semantic_model::analyzer::semantic_model::artifact::decode_shard;
    use brokk_bifrost_semantic_model::analyzer::semantic_model::{
        CompilerOptions, DecodeLimits, SourceFormat, compile_source,
    };
    use brokk_bifrost_test_macros::hardwon;

    fn shard_with_flows(count: usize, pack_id: &str) -> ActiveSemanticModelShard {
        let param_e = serde_json::json!({"kind": "parameter", "symbol": "type-parameter.E"});
        let projection = serde_json::json!({
            "scheme": "csmi.collection-flow", "schemeVersion": "0.1.0",
            "steps": [{"kind": "element", "args": {"index": {"kind": "last"}}}]
        });
        let sequence = serde_json::json!({
            "kind": "sequence", "element": {"kind": "value", "type": param_e}
        });
        let mut pack = serde_json::json!({
            "schema_version": 2, "pack_id": pack_id, "version": "1.0.0",
            "producer": {"name": "bifrost-test", "version": "1.0.0"},
            "language": "java", "ecosystem": "jdk",
            "compatibility": {
                "bifrost": ">=0.8.0, <1.0.0",
                "toolchains": [{"name": "jdk", "requirement": ">=17.0.0"}]
            },
            "provenance": {"source": "test:inline", "revision": "issue-17455"},
            "license": "Apache-2.0", "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{
                "id": "flows.list",
                "activation": [{
                    "toolchain": {"name": "jdk", "version": ">=17.0.0"},
                    "targets": ["jvm"], "configurations": []
                }],
                "payload": {
                    "kind": "declaration_facts",
                    "types": [{
                        "id": "flows.java-util-list", "name": "java.util.List",
                        "type_kind": "interface", "visibility": "public",
                        "is_abstract": true, "is_sealed": false,
                        "has_explicit_type_terms": false, "type_parameters": ["E"],
                        "type_parameter_constraints": [], "embedded_types": [],
                        "hierarchy": [], "aliases": [], "extension_surfaces": [],
                        "locator": {
                            "kind": "artifact", "path": "java.base/java/util/List.java",
                            "symbol": "java.util.List"
                        }
                    }],
                    "members": [{
                        "id": "member.list.add", "owner": "flows.java-util-list",
                        "name": "add", "member_kind": "method", "visibility": "public",
                        "is_static": false, "is_abstract": true, "is_virtual": true,
                        "signature": {
                            "type_parameters": [],
                            "parameters": [{
                                "name": "e", "type": {"kind": "type_parameter", "name": "E"},
                                "optional": false, "variadic": false
                            }],
                            "returns": {
                                "kind": "named", "name": "boolean",
                                "arguments": [], "nullable": false
                            }
                        },
                        "aliases": [],
                        "locator": {
                            "kind": "artifact", "path": "java.base/java/util/List.java",
                            "symbol": "add(java.lang.Object)"
                        },
                        "receiver": {"pointer": false}, "callable_family_complete": true
                    }],
                    "relations": []
                },
                "collection_flows": {"flows": [{
                    "callable": "member.list.add",
                    "payload": {
                        "kind": "collection-flow", "callable": "member.list.add",
                        "receiverSubstitution": {
                            "kind": "receiver-arguments",
                            "declaration": "flows.java-util-list"
                        },
                        "roots": [
                            {"root": {"phase": "input", "role": "receiver"}, "shape": sequence},
                            {"root": {"phase": "output", "role": "receiver"}, "shape": sequence},
                            {
                                "root": {"phase": "input", "role": "parameter", "position": 0},
                                "shape": {"kind": "value", "type": param_e}
                            }
                        ],
                        "transfers": [{
                            "source": {"root": {
                                "phase": "input", "role": "parameter", "position": 0
                            }},
                            "destination": {
                                "root": {"phase": "output", "role": "receiver"},
                                "projection": projection
                            }
                        }],
                        "invocations": [],
                        "sequenceEffect": {"kind": "insert", "index": {"kind": "last"}}
                    },
                    "coverage": "complete"
                }]}
            }]
        });
        let shard = &mut pack["shards"][0];
        let member = shard["payload"]["members"][0].clone();
        let flow = shard["collection_flows"]["flows"][0].clone();
        let (mut members, mut flows) = (Vec::new(), Vec::new());
        for i in 0..count {
            let id = format!("member.probe.{i:08}.{}", "x".repeat(200));
            let mut member = member.clone();
            member["id"] = id.clone().into();
            member["locator"]["symbol"] = format!("probe{i}(java.lang.Object)").into();
            members.push(member);
            let mut flow = flow.clone();
            flow["callable"] = id.clone().into();
            flow["payload"]["callable"] = id.into();
            flows.push(flow);
        }
        shard["payload"]["members"] = members.into();
        shard["collection_flows"]["flows"] = flows.into();
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&pack).unwrap(),
            &CompilerOptions::default(),
        )
        .expect("probe pack compiles");
        let artifact = &compiled.shards[0];
        let decoded = decode_shard(
            &artifact.descriptor,
            &artifact.bytes,
            &DecodeLimits::default(),
        )
        .expect("probe shard decodes");
        let manifest = Arc::new(compiled.manifest.clone());
        ActiveSemanticModelShard {
            metadata: Arc::new(ActiveSemanticModelShardMetadata {
                hidden_ids: None,
                standard_library_selection: None,
                approximation: None,
                assumed_rust_toolchain: false,
                descriptor: manifest.shards[0].clone(),
                manifest,
                selectors: Vec::new(),
                row_store: None,
                has_callable_values: false,
                source_kind: CatalogPackSourceKind::Installed,
                source_id: "probe".into(),
                matched_evidence: SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "java".into(),
                    ecosystem: "maven".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    verified_raw_artifacts: Vec::new(),
                    production_input_digest: None,
                },
                matching_evidence: Vec::new(),
                evidence_rank: EvidenceRank::Language,
                source_rank: 0,
                extraction_deferred: false,
            }),
            decoded: Some(decoded),
        }
    }

    #[test]
    #[hardwon(
        "#22120: equal summary claims with swapped actual-to-formal layouts must remain conflicting"
    )]
    fn conflicting_claims_keep_distinct_actual_mappings() {
        let shard = Arc::new(shard_with_flows(1, "probe"));
        let make = |id: &str| -> Arc<CompiledProcedureSummary> {
            Arc::new(serde_json::from_value(serde_json::json!({
                "id": id, "model_id": id, "contract_version": 1, "content_sha256": "0",
                "target": {"path":"p", "symbol":"p.M", "has_receiver":false, "parameter_count":2},
                "completeness":"complete", "locations":[], "transfers":[], "effects":[]
            })).unwrap())
        };
        for swapped in [false, true] {
            let first = ActivatedSemanticModelRecord::decoded(make("a"), Arc::clone(&shard));
            let second = ActivatedSemanticModelRecord::decoded(make("b"), Arc::clone(&shard));
            let matched = resolve_procedure_records(
                FamilyRows::complete(vec![first, second]),
                |_, _| true,
                |_, summary| {
                    let map = if summary.id == "a" || !swapped {
                        vec![0, 1]
                    } else {
                        vec![1, 0]
                    };
                    ProcedureSummaryAcceptance::Accept(Some(map.into_boxed_slice()))
                },
            );
            assert_eq!(
                matched.disposition,
                if swapped {
                    SemanticModelMatchDisposition::Conflict
                } else {
                    SemanticModelMatchDisposition::Unique
                }
            );
            assert_eq!(matched.records.len(), if swapped { 2 } else { 1 });
        }
    }

    fn limits(max_working_bytes: u64) -> SemanticModelRuntimeLimits {
        SemanticModelRuntimeLimits {
            max_working_bytes,
            max_index_entries: usize::MAX,
            ..SemanticModelRuntimeLimits::default()
        }
    }

    fn build(
        shards: &[Arc<ActiveSemanticModelShard>],
        max_working_bytes: u64,
        cancellation: &CancellationToken,
    ) -> (
        Result<MatcherIndexes, String>,
        SemanticModelActivationReport,
    ) {
        let mut report = SemanticModelActivationReport::default();
        let result =
            MatcherIndexes::build(shards, limits(max_working_bytes), cancellation, &mut report);
        (result, report)
    }

    /// Runs the shards through a fresh index, refusing the `fail_at`th visit.
    /// Returns the index, the bytes charged by the visits that succeeded, the
    /// number of visits made and whether one was refused.
    fn add_until(
        shards: &[Arc<ActiveSemanticModelShard>],
        fail_at: usize,
    ) -> (
        declaration_contracts::DeclarationContractIndex,
        u64,
        usize,
        bool,
    ) {
        let mut index = declaration_contracts::DeclarationContractIndex::default();
        let (mut charged, mut visits) = (0u64, 0usize);
        for (shard_index, shard) in shards.iter().enumerate() {
            let result = index.add_shard(shard_index, shard, |bytes| {
                if visits == fail_at {
                    return Err("refused");
                }
                visits += 1;
                charged += bytes as u64;
                Ok(())
            });
            if result.is_err() {
                return (index, charged, visits, true);
            }
        }
        (index, charged, visits, false)
    }

    #[hardwon(
        "#17455: the contract index grew to 32x max_working_bytes before the post-build check refused it"
    )]
    #[test]
    fn contract_index_refuses_before_growing_past_working_budget() {
        let limit = 64 * 1024u64;
        let shard = Arc::new(shard_with_flows(2000, "probe"));
        let mut index = declaration_contracts::DeclarationContractIndex::default();
        let (mut entries, mut working_bytes) = (0usize, 0u64);
        let error = index
            .add_shard(0, &shard, |bytes| {
                charge_index_entry(bytes, &mut entries, &mut working_bytes, limits(limit))
            })
            .expect_err("2000 rows of 200-byte ids exceed a 64 KiB budget");
        assert_eq!(error, "semantic-model working-byte budget exceeded");
        assert!(
            index.retained_bytes() <= limit,
            "{}",
            index.retained_bytes()
        );

        let (result, report) = build(&[shard], limit, &CancellationToken::default());
        assert_eq!(
            result.err().as_deref(),
            Some("semantic-model working-byte budget exceeded")
        );
        assert_eq!(report.index_entries, 0);
    }

    /// The contract charge is made once, before allocation: the working bytes
    /// are linear in the row count (every row has the same shape), which a second
    /// post-build charge of the capacity-based index size would break.
    #[test]
    fn contract_bytes_are_charged_exactly_once() {
        let working = |count| {
            let shard = Arc::new(shard_with_flows(count, "probe"));
            let (index, charged, _, _) = add_until(std::slice::from_ref(&shard), usize::MAX);
            let (result, report) = build(&[shard], u64::MAX, &CancellationToken::default());
            result.map(drop).expect("admitted");
            assert!(report.working_bytes >= charged);
            (
                report.working_bytes - charged,
                index.retained_bytes(),
                charged,
            )
        };
        let (n100, retained, charged) = working(100);
        let (n200, ..) = working(200);
        let (n300, ..) = working(300);
        assert!(retained <= charged);
        assert_eq!(n300 - n200, n200 - n100, "non-contract bytes are linear");
    }

    #[test]
    fn working_byte_limit_is_exact_for_contract_bearing_activation() {
        let shard = Arc::new(shard_with_flows(300, "probe"));
        let token = CancellationToken::default();
        let (result, report) = build(std::slice::from_ref(&shard), u64::MAX, &token);
        let index = result.expect("admitted");
        assert!(index.declaration_contracts.retained_bytes() <= report.working_bytes);
        let exact = report.working_bytes;
        let (at_limit, _) = build(std::slice::from_ref(&shard), exact, &token);
        assert!(at_limit.is_ok());
        let (below, _) = build(std::slice::from_ref(&shard), exact - 1, &token);
        assert_eq!(
            below.err().as_deref(),
            Some("semantic-model working-byte budget exceeded")
        );
    }

    #[test]
    fn cancellation_stops_contract_index_mid_shard() {
        let shard = Arc::new(shard_with_flows(1500, "probe"));
        let (index, _, visits, refused) = add_until(std::slice::from_ref(&shard), 700);
        assert!(refused);
        assert_eq!(visits, 700);
        assert!(index.retained_bytes() > 0);

        // The build polls on record 0 and every 1024th record afterwards.
        let token = CancellationToken::default();
        token.cancel();
        let (result, report) = build(&[shard], u64::MAX, &token);
        assert_eq!(
            result.err().as_deref(),
            Some("semantic-model matcher construction cancelled")
        );
        assert_eq!(report.working_bytes, 0);
    }

    /// The pre-charge is an upper bound of the retained bytes at EVERY step
    /// across every hash-table and vector resize.
    fn assert_charges_bound_retained(shards: &[Arc<ActiveSemanticModelShard>]) {
        let (full, full_charged, total, refused) = add_until(shards, usize::MAX);
        assert!(!refused && full.retained_bytes() <= full_charged);
        for fail_at in 0..=total {
            let (index, charged, visits, _) = add_until(shards, fail_at);
            assert_eq!(visits, fail_at.min(total));
            assert!(
                index.retained_bytes() <= charged,
                "after {visits} visits retained {} > charged {charged}",
                index.retained_bytes()
            );
        }
    }

    #[test]
    fn charges_bound_retained_bytes_across_row_growth_ladder() {
        // 0..=2048 rows of distinct ids: the providers, per-id rows and by_id tables
        // all resize through 3, 7, 14, 28, ... 1792 buckets.
        assert_charges_bound_retained(&[Arc::new(shard_with_flows(2048, "probe"))]);
    }

    #[test]
    fn charges_bound_retained_bytes_across_provider_set_growth() {
        // Forty providers claim the same ids: each by_id set resizes 3, 7, 14, 28,
        // and the providers table resizes alongside.
        let shards: Vec<_> = (0..40)
            .map(|provider| Arc::new(shard_with_flows(6, &format!("probe.{provider}"))))
            .collect();
        assert_charges_bound_retained(&shards);
    }
}
