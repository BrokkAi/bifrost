//! Bounded production of JVM declarations from a JDK's module archives.
//!
//! A JMOD is a ZIP-like archive whose Java class files live below `classes/`.
//! The source-set reader has already selected and read the exact regular files
//! under one approved JDK home; this producer is responsible only for bounded
//! ZIP walks and deterministic declaration-fact assembly.

mod directory;

use crate::analyzer::jvm::java_artifact::JavaClassSurfaceOutcome;

use crate::analyzer::jvm::java_artifact::{
    BinaryAncestorClaim, BinaryHierarchyEvidence, BinaryLocalHostQuery, BinaryRawEnclosing,
    binary_hierarchy_evidence, certify_binary_hierarchy, class_check_owner_claims,
    class_declared_identity, class_entry_matches_binary, class_exact_enclosing,
    class_exact_member_links, class_exact_raw_enclosing, class_is_local_or_anonymous,
    class_local_ancestor_claim, class_local_enclosing_method, class_surface_including_private,
    missing_binary_enclosing_scope_indices, selected_hidden_ancestor_indices,
    withhold_enclosing_scope,
};

use crate::analyzer::jvm::java_artifact::class_surface_facts_with_loss_report;
#[cfg(test)]
use crate::analyzer::jvm::java_artifact::{
    class_count_queried_methods, class_local_enclosing_owner, class_surface_facts,
};

use crate::analyzer::jvm::java_artifact::{
    zip_directory_matches_seekable, zip_directory_status_seekable,
};

use crate::analyzer::jvm::equivalent_java_type_identity;

use crate::analyzer::jvm::failed_with_diagnostics;

use crate::analyzer::jvm::restrict_visibility;

use crate::analyzer::jvm::valid_module_name;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::pool_memo::install_on_dedicated_build_pool;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProducerLimits;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProductionRequest;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredSemanticModelPack;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredShard;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::BoundedProducerDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactSourceEntry;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactKind;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactPackProducer;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberFact;

use brokk_bifrost_analysis::analyzer::semantic_model::Producer;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::{
    ProducerDiagnostic, ProductionLoss, ProductionLossReport, VerifiedDeclarationLossKey,
};

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use brokk_bifrost_analysis::analyzer::semantic_model::Visibility;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom, Write};
use zip::ZipArchive;

// Bound ZIP directory allocation, individual inflation, and aggregate class
// output separately; raw JMOD bytes are charged by acquisition instead.
const MAX_JMOD_ARCHIVE_ENTRIES: usize = 10_000;
const MAX_JMOD_CLASS_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_JMOD_TOTAL_CLASS_BYTES: u64 = 128 * 1024 * 1024;
// One unlinked temporary spool bounds cross-module reuse without retaining all
// previously inspected hidden class bodies in process memory.
const MAX_JMOD_HIDDEN_SPOOL_BYTES: u64 = 128 * 1024 * 1024;
// Aggregate retained local/anonymous ancestry, including worklist copies.
const MAX_JMOD_DEFERRED_ANCESTRY_BYTES: usize = 32 * 1024 * 1024;
const MAX_JMOD_CENTRAL_DIRECTORY_BYTES: u64 = 32 * 1024 * 1024;
const MODULE_INFO_ENTRY: &str = "classes/module-info.class";

#[derive(Debug)]
struct JmodReadCancelled;

impl std::fmt::Display for JmodReadCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JMOD read cancelled")
    }
}

impl std::error::Error for JmodReadCancelled {}

fn cancelled_jmod_read(
    cancellation: Option<&CancellationToken>,
    error: Option<&(dyn std::error::Error + 'static)>,
) -> bool {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return true;
    }
    let mut current = error;
    while let Some(cause) = current {
        if let Some(zip::result::ZipError::Io(inner)) =
            cause.downcast_ref::<zip::result::ZipError>()
        {
            current = Some(inner);
            continue;
        }
        if cause.downcast_ref::<JmodReadCancelled>().is_some()
            || cause
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .is_some_and(|inner| inner.downcast_ref::<JmodReadCancelled>().is_some())
        {
            return true;
        }
        current = cause.source();
    }
    false
}

struct CancellableArchive<R> {
    inner: R,
    cancellation: Option<CancellationToken>,
}

impl<R: Read> Read for CancellableArchive<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self
            .cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(io::Error::other(JmodReadCancelled));
        }
        self.inner.read(buffer)
    }
}

impl<R: Seek> Seek for CancellableArchive<R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        if self
            .cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(io::Error::other(JmodReadCancelled));
        }
        self.inner.seek(position)
    }
}

fn read_decoded_entry(
    reader: &mut impl Read,
    max_entry: u64,
    aggregate: &mut u64,
    max_aggregate: u64,
    cancellation: Option<&CancellationToken>,
) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(io::Error::other(JmodReadCancelled));
        }
        let remaining = max_entry
            .saturating_sub(result.len() as u64)
            .min(max_aggregate.saturating_sub(*aggregate));
        if remaining == 0 {
            // No byte remains for an EOF probe. Refuse to certify an entry
            // exactly at the bound rather than read past the shared budget.
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "JMOD decoded entry reached bound",
            ));
        }
        let read_limit = remaining.min(buffer.len() as u64) as usize;
        let read = reader.read(&mut buffer[..read_limit])?;
        if read == 0 {
            return Ok(result);
        }
        *aggregate = aggregate.saturating_add(read as u64);
        result.extend_from_slice(&buffer[..read]);
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct JdkJmodSetPackProducer;

impl ExternalArtifactPackProducer for JdkJmodSetPackProducer {
    fn produce_exact_artifact(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
    ) -> ArtifactProduction {
        unsupported_direct_production(request, limits)
    }

    fn produce_exact_artifact_with_cancellation(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> ArtifactProduction {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                "artifact.cancelled",
                "JDK JMOD production was cancelled",
                limits,
            );
        }
        unsupported_direct_production(request, limits)
    }
}

impl JdkJmodSetPackProducer {
    /// Produce one pack from all JMOD ZIPs in an exact source-set artifact.
    ///
    /// The source-set digest and symlink checks happen before this method is
    /// called. Every selected JMOD is nevertheless validated independently so
    /// one malformed module cannot make a valid sibling look absent without a
    /// diagnostic.
    pub(crate) fn produce_loaded_artifact(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
    ) -> ArtifactProduction {
        self.produce_loaded_artifact_with_merge_evidence(request, limits, cancellation, artifact)
            .0
    }

    pub(super) fn produce_loaded_artifact_with_merge_evidence(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
    ) -> (ArtifactProduction, super::external::JvmMergeEvidence) {
        let mut evidence = super::external::JvmMergeEvidence::default();
        let production = self.produce_loaded_artifact_inner(
            request,
            limits,
            cancellation,
            artifact,
            &mut evidence,
        );
        (production, evidence)
    }

    fn produce_loaded_artifact_inner(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        merge_evidence: &mut super::external::JvmMergeEvidence,
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::JdkJmodSet {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.kind".to_owned(),
                    location: None,
                    declaration: None,
                    message: "JDK JMOD producer requires a JDK JMOD source set".to_owned(),
                },
                limits,
            );
        }
        if request.activation.is_empty() {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "jdk.activation.missing".to_owned(),
                    location: None,
                    declaration: None,
                    message: "JDK JMOD production requires an exact toolchain activation selector"
                        .to_owned(),
                },
                limits,
            );
        }
        if artifact.source_entries().is_empty() {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.source_set_empty".to_owned(),
                    location: Some(artifact.path().to_string_lossy().into_owned()),
                    declaration: None,
                    message: "JDK JMOD production requires a non-empty exact source set".to_owned(),
                },
                limits,
            );
        }

        let Some((loaded, record_limit_hit)) =
            load_reachable_jmods(artifact, limits, cancellation, true)
        else {
            return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                "artifact.cancelled", "JDK JMOD production was cancelled", limits,
            );
        };
        self.assemble_loaded(
            request,
            artifact,
            limits,
            loaded,
            record_limit_hit,
            merge_evidence,
        )
    }

    #[cfg(test)]
    fn produce_single_pass(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        merge_evidence: &mut super::external::JvmMergeEvidence,
    ) -> ArtifactProduction {
        let Some((loaded, record_limit_hit)) =
            load_reachable_jmods(artifact, limits, cancellation, false)
        else {
            return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                "artifact.cancelled", "JDK JMOD production was cancelled", limits,
            );
        };
        self.assemble_loaded(
            request,
            artifact,
            limits,
            loaded,
            record_limit_hit,
            merge_evidence,
        )
    }

    /// Insert every loaded module and finish the pack.
    ///
    /// The modules are assembled in source-entry order. That is what decides
    /// which of two disagreeing declarations is retained, and in which order
    /// the diagnostics that report them arrive.
    fn assemble_loaded(
        &self,
        request: &ArtifactProductionRequest,
        artifact: &ExactArtifact,
        limits: &ArtifactProducerLimits,
        loaded: Vec<LoadedJmod>,
        record_limit_hit: bool,
        merge_evidence: &mut super::external::JvmMergeEvidence,
    ) -> ArtifactProduction {
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut modules = BTreeMap::<String, ModuleFacts>::new();
        let mut candidates = Vec::new();
        let mut candidate_modules = Vec::new();
        let mut evidence = Vec::new();
        let mut explicit_losses = Vec::new();
        for entry in loaded {
            diagnostics.absorb(entry.read_diagnostics);
            explicit_losses.extend(entry.losses);
            let Some(module) = entry.module else {
                continue;
            };
            for surface in entry.surfaces {
                diagnostics.absorb(surface.diagnostics);
                merge_evidence.types.extend(surface.identities);
                for mut fact in surface.types {
                    let members: Vec<_> = surface
                        .members
                        .iter()
                        .filter(|member| member.owner == fact.id)
                        .cloned()
                        .collect();
                    let hidden = fact.jvm_hierarchy_only.take();
                    candidate_modules.push(module.clone());
                    candidates.push((fact, members, hidden));
                    evidence.push(surface.evidence.clone());
                }
            }
        }
        // Identity collisions can hide a competing declaration even when
        // their archive paths differ. Never certify against that inventory.
        let mut candidate_ids = HashSet::default();
        if candidates
            .iter()
            .any(|(fact, _, _)| !candidate_ids.insert(fact.id.clone()))
        {
            diagnostics.warning(
                "jdk.jmod.duplicate_identity",
                None,
                "multiple JMOD declarations share an identity",
            );
            explicit_losses.push(ProductionLoss::Unscoped);
        }
        // Detect member identity collisions before hierarchy certification,
        // not after a duplicate member has been dropped during assembly.
        if candidates.iter().any(|(fact, members, _)| {
            let mut member_ids = HashSet::default();
            members
                .iter()
                .chain(
                    fact.jvm_inventory
                        .iter()
                        .flat_map(|inventory| &inventory.additional_members),
                )
                .any(|member| !member_ids.insert(&member.id))
        }) {
            diagnostics.warning(
                "jdk.jmod.duplicate_member",
                None,
                "multiple class members share an identity",
            );
            explicit_losses.push(ProductionLoss::Unscoped);
        }
        if record_limit_hit {
            explicit_losses.push(ProductionLoss::Unscoped);
        }
        // Any unscoped loss can hide a duplicate or the real target. Keep
        // all such edges open instead of certifying from a partial inventory.
        if explicit_losses.is_empty() {
            certify_binary_hierarchy(&mut candidates, &evidence);
        }
        let selected = selected_hidden_ancestor_indices(&candidates);
        let can_scope = !record_limit_hit && explicit_losses.is_empty();
        let mut scope_losses = ProductionLossReport::default();
        let mut scope_budget = super::java_artifact::SourceLossBudget::new(limits.max_records);
        // A matching binary name from another module cannot prove this
        // declaration's lexical enclosing chain.
        let mut selected_raw = HashMap::<&str, usize>::default();
        for &index in &selected {
            selected_raw.insert(evidence[index].binary_name(), index);
        }
        let mut missing_scope: std::collections::BTreeSet<_> =
            missing_binary_enclosing_scope_indices(&candidates, &selected, &evidence)
                .into_iter()
                .collect();
        for &index in &selected {
            if !candidates[index].0.enclosing_type_parameters.is_empty()
                && evidence[index].enclosing_targets().any(|owner| {
                    selected_raw
                        .get(owner)
                        .is_some_and(|&outer| candidate_modules[outer] != candidate_modules[index])
                })
            {
                missing_scope.insert(index);
            }
        }
        let mut withheld_scopes = Vec::new();
        for index in missing_scope {
            let (fact, members, _) = &mut candidates[index];
            withhold_enclosing_scope(fact, members);
            withheld_scopes.push(fact.name.clone());
            let loss = if can_scope {
                ProductionLoss::VerifiedDeclaration {
                    key: VerifiedDeclarationLossKey::new(fact.name.clone()),
                    reason: "enclosing type-parameter scope was withheld because its declaring chain was unavailable".to_owned(),
                }
            } else {
                ProductionLoss::Unscoped
            };
            scope_budget.record(&mut scope_losses, loss, 0);
        }
        explicit_losses.extend(scope_losses.losses);
        // The losses above are the receipt. One grouped display warning names
        // the withheld declarations, so the Partial pack keeps a stated reason.
        if !withheld_scopes.is_empty() {
            withheld_scopes.sort_unstable();
            diagnostics.warning(
                "jdk.jmod.enclosing_scope_withheld",
                None,
                format!(
                    "withheld the enclosing type-parameter scope of {} declarations whose declaring chain was unavailable: {withheld_scopes:?}",
                    withheld_scopes.len()
                ),
            );
        }
        assert_eq!(candidates.len(), candidate_modules.len());
        for (index, ((mut fact, members, hidden), module)) in
            candidates.into_iter().zip(candidate_modules).enumerate()
        {
            if selected.contains(&index) {
                fact.jvm_hierarchy_only = hidden;
                if modules
                    .entry(module)
                    .or_default()
                    .insert(fact, members, &mut diagnostics)
                {
                    explicit_losses.push(ProductionLoss::Unscoped);
                }
            }
        }

        if record_limit_hit {
            diagnostics.warning(
                "limit.records",
                None,
                format!(
                    "producer stopped after {} declaration records",
                    limits.max_records
                ),
            );
        }

        let mut shards = Vec::new();
        let mut emitted_type_ids = HashSet::default();
        let mut emitted_member_ids = HashSet::default();
        let mut emitted_types = HashMap::default();
        let mut emitted_members = HashMap::default();
        for (module, facts) in modules {
            let mut types = Vec::new();
            let mut selected_type_ids = HashSet::default();
            for (id, fact) in facts.types {
                if let Some(existing) = emitted_types.get(&id) {
                    if !equivalent_type_fact(existing, &fact) {
                        diagnostics.warning(
                            "jdk.jmod.conflicting_type",
                            Some(module.clone()),
                            "duplicate JDK declarations disagree; retained the lexically first module",
                        );
                    }
                    continue;
                }
                if emitted_type_ids.insert(id.clone()) {
                    emitted_types.insert(id.clone(), fact.clone());
                    selected_type_ids.insert(id);
                    types.push(fact);
                }
            }
            let mut members = Vec::new();
            for (id, fact) in facts.members {
                if !selected_type_ids.contains(&fact.owner) {
                    continue;
                }
                if let Some(existing) = emitted_members.get(&id) {
                    if !equivalent_member_fact(existing, &fact) {
                        diagnostics.warning(
                            "jdk.jmod.conflicting_member",
                            Some(module.clone()),
                            "duplicate JDK members disagree; retained the lexically first module",
                        );
                    }
                    continue;
                }
                if emitted_member_ids.insert(id.clone()) {
                    emitted_members.insert(id, fact.clone());
                    members.push(fact);
                }
            }
            if types.is_empty() {
                continue;
            }
            types.sort_unstable_by(|left: &TypeFact, right: &TypeFact| left.id.cmp(&right.id));
            members
                .sort_unstable_by(|left: &MemberFact, right: &MemberFact| left.id.cmp(&right.id));
            shards.push(AuthoredShard {
                id: format!("declarations.jdk.{module}"),
                activation: activation_for(request, artifact.sha256()),
                payload: AuthoredPayload::DeclarationFacts {
                    assembly_identity: None,
                    type_forwards: Vec::new(),
                    types,
                    members,
                    relations: Vec::new(),
                },
                runtime_values: None,
                runtime_contracts: None,
                collection_flows: None,
                deferred_yields: None,
                conditional_type_refinements: None,
                callable_values: None,
                macro_effects: None,
            });
        }

        if shards.is_empty() {
            diagnostics.error(
                "jdk.jmod.no_external_declarations",
                None,
                "JDK JMOD source set contains no externally visible Java declarations",
            );
            let mut failed = failed_with_diagnostics(artifact.sha256(), diagnostics);
            explicit_losses.push(ProductionLoss::Unscoped);
            failed.loss_report = brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProductionLossReport {
                exhaustive: false, losses: explicit_losses,
            };
            return failed;
        }
        if !explicit_losses.is_empty() {
            // A missing entry can also conceal a duplicate identity.
            merge_evidence.types.clear();
        }
        let loss_report = if explicit_losses.is_empty() {
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProductionLossReport {
                exhaustive: true,
                losses: explicit_losses,
            }
        } else {
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProductionLossReport {
                exhaustive: false,
                losses: {
                    if !explicit_losses
                        .iter()
                        .any(|loss| matches!(loss, ProductionLoss::Unscoped))
                    {
                        explicit_losses.push(ProductionLoss::Unscoped);
                    }
                    explicit_losses
                },
            }
        };
        let completeness = if loss_report.exhaustive {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
        let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
        ArtifactProduction {
            loss_report,
            artifact_sha256: Some(artifact.sha256().to_owned()),
            pack: Some(AuthoredSemanticModelPack {
                extraction: Some(<brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionExt>::from_artifact(request.artifact_kind, artifact)),
schema_version: brokk_bifrost_semantic_model::analyzer::semantic_model::producer::required_schema_version(
                    brokk_bifrost_semantic_model::analyzer::semantic_model::model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION,
                    &shards,
                ),
                pack_id: request.pack_id.clone(),
                version: request.pack_version.clone(),
                producer: Producer {
                    name: "bifrost-jdk-jmods".to_owned(),
                    version: super::jvm_pack_producer_version().to_owned(),
                },
                language: "java".to_owned(),
                ecosystem: request.ecosystem.clone(),
                compatibility: request.compatibility.clone(),
                provenance: request.provenance.clone(),
                license: request.license.clone(),
                completeness,
                safety: request.safety.clone(),
                carried_sources: Vec::new(),
                cpp_portability: None,
                python_correspondence: None,
                rust_external_reexports: Vec::new(),
        rust_external_reexports_truncated: false,
        rust_external_reexports_glob_incomplete: false,
                shards,
            }),
            completeness,
            diagnostics,
            suppressed_diagnostics,
        }
    }
}

/// One module archive after its classes have been read and parsed.
///
/// The parse is done but the facts are not inserted yet: insertion order is an
/// artifact-level decision, so the assembly inserts them once every module has
/// been read.
struct LoadedJmod {
    /// The module the source entry names, or `None` when the producer rejected
    /// the entry as a module archive and reported that itself.
    module: Option<String>,
    /// What reading the archive and parsing its class surfaces reported, in the
    /// order a single pass reports it.
    read_diagnostics: Vec<ProducerDiagnostic>,
    losses: Vec<ProductionLoss>,
    #[cfg(test)]
    read_counts: HashMap<usize, usize>,
    /// One entry per retained class surface, in class-entry order.
    surfaces: Vec<LoadedJmodSurface>,
}

/// The facts of one retained class surface, and what producing them reported.
struct LoadedJmodSurface {
    types: Vec<TypeFact>,
    members: Vec<MemberFact>,
    diagnostics: Vec<ProducerDiagnostic>,
    evidence: BinaryHierarchyEvidence,
    identities: Vec<super::external::JvmMergeTypeIdentity>,
}

/// The declaration-record budget the parse spends.
///
/// One budget is spent across an artifact's modules, so an artifact that
/// demands more records than the limit retains exactly the records a single
/// pass in source-entry order would have retained.
struct RecordBudget {
    remaining: usize,
    exhausted: bool,
}

impl RecordBudget {
    fn new(limits: &ArtifactProducerLimits) -> Self {
        Self {
            remaining: limits.max_records,
            exhausted: false,
        }
    }
}

/// A loaded module that contributes diagnostics and no retained class surface.
///
/// The source entry did not name a module archive, the archive could not be
/// read, or it carries no module descriptor. In every case the module
/// contributes nothing to the pack, and a declaration record it never produced
/// is never charged to the budget.
fn loaded_without_surfaces(
    module: Option<String>,
    mut diagnostics: BoundedProducerDiagnostics,
    _records_before: usize,
    _budget: &RecordBudget,
    loss: ProductionLoss,
) -> LoadedJmod {
    LoadedJmod {
        module,
        read_diagnostics: diagnostics.take_retained(),
        losses: vec![loss],
        #[cfg(test)]
        read_counts: HashMap::default(),
        surfaces: Vec::new(),
    }
}

/// One module whose ZIP directory has been indexed without reading classes.
struct IndexedJmod<'a> {
    module: String,
    relative_path: String,
    archive: ZipArchive<
        CancellableArchive<
            brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactSourceReader<'a>,
        >,
    >,
    entries: Vec<(usize, String, bool)>,
    diagnostics: BoundedProducerDiagnostics,
    scopes: super::java_artifact::EnclosingScopeResolver,
    loss: bool,
    #[cfg(test)]
    read_counts: HashMap<usize, usize>,
}

/// Root classifications are keyed only by the exact physical archive
/// coordinate. Each bitmap is bounded by the already-limited directory walk.
struct InspectedRootBits {
    local: Vec<Vec<u64>>,
    verified: Vec<Vec<u64>>,
}

#[derive(Default)]
struct OwnerQueries {
    methods: HashMap<String, HashMap<String, u8>>,
    locals: HashMap<String, BinaryLocalHostQuery>,
}

impl InspectedRootBits {
    fn new(modules: &[IndexedJmod<'_>]) -> Self {
        let local: Vec<Vec<u64>> = modules
            .iter()
            .map(|module| {
                vec![
                    0;
                    module
                        .archive
                        .len()
                        .min(MAX_JMOD_ARCHIVE_ENTRIES)
                        .div_ceil(64)
                ]
            })
            .collect();
        let verified = local.clone();
        Self { local, verified }
    }

    fn set(&mut self, entry: &directory::Entry) {
        self.local[entry.module_index][entry.archive_index / 64] |=
            1u64 << (entry.archive_index % 64);
    }

    fn contains(&self, entry: &directory::Entry) -> bool {
        self.local[entry.module_index][entry.archive_index / 64]
            & (1u64 << (entry.archive_index % 64))
            != 0
    }

    fn set_verified(&mut self, entry: &directory::Entry) {
        self.verified[entry.module_index][entry.archive_index / 64] |=
            1u64 << (entry.archive_index % 64);
    }

    fn is_verified(&self, entry: &directory::Entry) -> bool {
        self.verified[entry.module_index][entry.archive_index / 64]
            & (1u64 << (entry.archive_index % 64))
            != 0
    }
}

/// Scan the full bounded ZIP directory and its module descriptor. Class bytes
/// remain unread until the global worklist selects their advertised path.
fn index_jmod_entry<'a>(
    source: &'a ExactSourceEntry,
    limits: &ArtifactProducerLimits,
    cancellation: Option<&CancellationToken>,
    max_module_bytes: u64,
) -> Option<Result<IndexedJmod<'a>, LoadedJmod>> {
    let mut diagnostics = BoundedProducerDiagnostics::unbounded(limits);
    let path = source.relative_path();
    let budget = RecordBudget::new(limits);
    let Some(module) = jmod_module_name(path, &mut diagnostics) else {
        return Some(Err(loaded_without_surfaces(
            None,
            diagnostics,
            budget.remaining,
            &budget,
            ProductionLoss::Unscoped,
        )));
    };
    let reader = match source.reader() {
        Ok(reader) => reader,
        Err(_) => {
            if cancelled_jmod_read(cancellation, None) {
                return None;
            }
            diagnostics.error(
                "jdk.jmod.open",
                Some(path.to_owned()),
                "could not open captured JMOD",
            );
            return Some(Err(loaded_without_surfaces(
                Some(module),
                diagnostics,
                budget.remaining,
                &budget,
                ProductionLoss::MissingEntry {
                    source_entry: path.to_owned(),
                    reason: "captured JMOD could not be opened".to_owned(),
                },
            )));
        }
    };
    let mut reader = CancellableArchive {
        inner: reader,
        cancellation: cancellation.cloned(),
    };
    let status = zip_directory_status_seekable(
        &mut reader,
        MAX_JMOD_ARCHIVE_ENTRIES,
        MAX_JMOD_CENTRAL_DIRECTORY_BYTES,
        || cancellation.is_some_and(CancellationToken::is_cancelled),
    );
    if cancelled_jmod_read(cancellation, None) {
        return None;
    }
    if status != super::java_artifact::ZipDirectoryStatus::Valid {
        let (code, loss) = match status {
            super::java_artifact::ZipDirectoryStatus::Exceeded => {
                ("limit.archive_directory", ProductionLoss::Unscoped)
            }
            _ => (
                "jdk.jmod.invalid",
                ProductionLoss::MissingEntry {
                    source_entry: path.to_owned(),
                    reason: "JMOD archive could not be read".to_owned(),
                },
            ),
        };
        diagnostics.error(
            code,
            Some(path.to_owned()),
            "JDK JMOD has no valid bounded central directory",
        );
        return Some(Err(loaded_without_surfaces(
            Some(module),
            diagnostics,
            budget.remaining,
            &budget,
            loss,
        )));
    }
    let mut archive = match ZipArchive::new(reader) {
        Ok(archive) => archive,
        Err(error) => {
            if cancelled_jmod_read(cancellation, Some(&error)) {
                return None;
            }
            diagnostics.error(
                "jdk.jmod.invalid",
                Some(path.to_owned()),
                "JDK JMOD is not a readable ZIP archive",
            );
            return Some(Err(loaded_without_surfaces(
                Some(module),
                diagnostics,
                budget.remaining,
                &budget,
                ProductionLoss::MissingEntry {
                    source_entry: path.to_owned(),
                    reason: "JMOD archive could not be read".to_owned(),
                },
            )));
        }
    };
    // zip 9 retains central entries in an IndexMap, collapsing duplicate raw
    // names. Validate the entire bounded raw directory against the directory
    // ZipArchive actually selected before any by-name lookup or receipt.
    let directory_complete = source.reader().ok().is_some_and(|mut reader| {
        zip_directory_matches_seekable(
            &mut reader,
            archive.central_directory_start(),
            archive.len(),
            MAX_JMOD_ARCHIVE_ENTRIES,
            MAX_JMOD_CENTRAL_DIRECTORY_BYTES,
            || cancellation.is_some_and(CancellationToken::is_cancelled),
        )
    });
    if cancelled_jmod_read(cancellation, None) {
        return None;
    }
    if !directory_complete {
        diagnostics.error(
            "jdk.jmod.directory_incomplete",
            Some(path.to_owned()),
            "JMOD central directory could not be enumerated without ambiguity",
        );
        return Some(Err(loaded_without_surfaces(
            Some(module),
            diagnostics,
            budget.remaining,
            &budget,
            ProductionLoss::Unscoped,
        )));
    }
    let mut bytes_used = 0u64;
    let descriptor = match archive.by_name(MODULE_INFO_ENTRY) {
        Ok(mut entry) => {
            let result = read_decoded_entry(
                &mut entry,
                MAX_JMOD_CLASS_ENTRY_BYTES,
                &mut bytes_used,
                max_module_bytes,
                cancellation,
            );
            if cancelled_jmod_read(
                cancellation,
                result.as_ref().err().map(|e| e as &dyn std::error::Error),
            ) {
                return None;
            }
            result.ok()
        }
        Err(error) => {
            if cancelled_jmod_read(cancellation, Some(&error)) {
                return None;
            }
            None
        }
    };
    let Some((descriptor_module, exports)) = descriptor
        .as_deref()
        .and_then(|bytes| parse_module_exports(bytes).ok())
    else {
        diagnostics.error(
            "jdk.jmod.module_info",
            Some(path.to_owned()),
            "JDK JMOD is missing a structurally valid module-info.class descriptor",
        );
        return Some(Err(loaded_without_surfaces(
            Some(module),
            diagnostics,
            budget.remaining,
            &budget,
            ProductionLoss::MissingEntry {
                source_entry: path.to_owned(),
                reason: "JMOD module descriptor unavailable or invalid".to_owned(),
            },
        )));
    };
    if descriptor_module != module {
        diagnostics.error(
            super::producer_codes::JDK_JMOD_MODULE_NAME_MISMATCH.code,
            Some(path.to_owned()),
            format!("JMOD module descriptor names {descriptor_module}, expected {module}"),
        );
        return Some(Err(loaded_without_surfaces(
            Some(module),
            diagnostics,
            budget.remaining,
            &budget,
            ProductionLoss::Unscoped,
        )));
    }
    let mut entries = Vec::new();
    let mut descriptor_count = 0usize;
    let mut loss = archive.len() > MAX_JMOD_ARCHIVE_ENTRIES;
    if loss {
        diagnostics.warning(
            "limit.archive_entries",
            Some(path.to_owned()),
            "JMOD entry directory exceeds the bounded walk",
        );
    }
    for index in 0..archive.len().min(MAX_JMOD_ARCHIVE_ENTRIES) {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let name = match archive.name_for_index(index).expect("bounded index") {
            Ok(name) => name.into_owned(),
            Err(error) => {
                if cancelled_jmod_read(cancellation, Some(&error)) {
                    return None;
                }
                loss = true;
                diagnostics.error(
                    "jdk.jmod.entry_name",
                    Some(format!("{path}:entry-{index}")),
                    "could not decode JMOD entry name",
                );
                continue;
            }
        };
        if name == MODULE_INFO_ENTRY {
            descriptor_count += 1;
            if descriptor_count > 1 {
                loss = true;
                diagnostics.warning(
                    "jdk.jmod.duplicate_descriptor",
                    Some(path.to_owned()),
                    "JMOD contains duplicate module descriptors",
                );
            }
        }
        let Some(entry) = jmod_class_entry(&name, &mut diagnostics, path, &mut loss) else {
            continue;
        };
        let package = entry
            .name
            .strip_prefix("classes/")
            .and_then(|name| name.rsplit_once('/'))
            .map_or_else(String::new, |(package, _)| package.replace('/', "."));
        let exported = exports.contains(&package);
        entries.push((index, entry.name, exported));
    }
    let mut scopes = super::java_artifact::EnclosingScopeResolver::default();
    scopes.limit_rereads_to(max_module_bytes - bytes_used);
    Some(Ok(IndexedJmod {
        module,
        relative_path: path.to_owned(),
        archive,
        entries,
        diagnostics,
        scopes,
        loss,
        #[cfg(test)]
        read_counts: HashMap::default(),
    }))
}

#[derive(Clone, Copy)]
struct SpooledRange {
    offset: u64,
    len: usize,
    digest: [u8; 32],
}

/// Bounded, unlinked temporary storage for inspected hidden classes. A full
/// spool or an I/O failure only forfeits reuse: the caller can still use the
/// ordinary charged ZIP reread, with the same fail-closed byte budget.
struct HiddenClassSpool {
    file: Option<std::fs::File>,
    disabled: bool,
    used: u64,
    limit: u64,
}

impl HiddenClassSpool {
    fn new(limit: u64) -> Self {
        Self {
            file: None,
            disabled: false,
            used: 0,
            limit,
        }
    }

    fn disable(&mut self) {
        // tempfile() is unlinked/delete-on-close. Dropping also invalidates
        // previous offsets, which safely fall back to charged ZIP reads.
        self.file = None;
        self.disabled = true;
    }

    fn store(
        &mut self,
        bytes: &[u8],
        cancellation: Option<&CancellationToken>,
    ) -> Result<Option<SpooledRange>, JmodReadCancelled> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(JmodReadCancelled);
        }
        let Some(end) = self.used.checked_add(bytes.len() as u64) else {
            return Ok(None);
        };
        if self.disabled || end > self.limit {
            return Ok(None);
        }
        if self.file.is_none() {
            match tempfile::tempfile() {
                Ok(file) => self.file = Some(file),
                Err(_) => {
                    self.disable();
                    return Ok(None);
                }
            }
        }
        let file = self.file.as_mut().expect("spool just opened");
        if file.seek(SeekFrom::Start(self.used)).is_err() {
            self.disable();
            return Ok(None);
        }
        for chunk in bytes.chunks(64 * 1024) {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(JmodReadCancelled);
            }
            if file.write_all(chunk).is_err() {
                self.disable();
                return Ok(None);
            }
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(JmodReadCancelled);
        }
        let range = SpooledRange {
            offset: self.used,
            len: bytes.len(),
            digest: Sha256::digest(bytes).into(),
        };
        self.used = end;
        Ok(Some(range))
    }

    fn load(
        &mut self,
        range: SpooledRange,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Option<Vec<u8>>, JmodReadCancelled> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(JmodReadCancelled);
        }
        let Some(file) = self.file.as_mut() else {
            return Ok(None);
        };
        if file.seek(SeekFrom::Start(range.offset)).is_err() {
            self.disable();
            return Ok(None);
        }
        let mut bytes = vec![0; range.len];
        for chunk in bytes.chunks_mut(64 * 1024) {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(JmodReadCancelled);
            }
            if file.read_exact(chunk).is_err() {
                self.disable();
                return Ok(None);
            }
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(JmodReadCancelled);
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != range.digest {
            self.disable();
            return Ok(None);
        }
        Ok(Some(bytes))
    }
}

struct ParsedJmodClass {
    module_index: usize,
    surface: super::java_artifact::JavaClassSurface,
    enclosing: Vec<String>,
    evidence: BinaryHierarchyEvidence,
    ordinary: bool,
}

struct InspectedJmodClass {
    entry: directory::Entry,
    bytes: Vec<u8>,
    name: String,
    package: String,
    visibility: Visibility,
    enclosing: Vec<String>,
}

enum InspectJmodClass {
    Named(InspectedJmodClass),
    Local(Vec<u8>),
    UnresolvedEnclosing(BinaryRawEnclosing, Vec<u8>),
    Lost,
}

/// Named member and local edges must strictly shorten within one package for
/// JMOD's bounded local-subtree proof. Class JARs do not need this condition.
fn jmod_local_owner_is_ancestral(bytes: &[u8], path: &str) -> bool {
    let Some((owner, _)) = class_local_enclosing_method(bytes) else {
        return false;
    };
    let Some(raw) = path
        .strip_prefix("classes/")
        .and_then(|path| path.strip_suffix(".class"))
    else {
        return false;
    };
    owner.rsplit_once('/').map(|(package, _)| package)
        == raw.rsplit_once('/').map(|(package, _)| package)
        && raw
            .strip_prefix(owner.as_str())
            .and_then(|suffix| suffix.strip_prefix('$'))
            .is_some_and(|suffix| !suffix.is_empty())
}

/// Validate the advertised path and inspect just enough class metadata to
/// decide root visibility. Do not decode members of an unrelated hidden type.
fn inspect_jmod_class(
    module: &mut IndexedJmod<'_>,
    entry: &directory::Entry,
    cancellation: Option<&CancellationToken>,
) -> Option<InspectJmodClass> {
    #[cfg(test)]
    {
        *module.read_counts.entry(entry.archive_index).or_default() += 1;
    }
    let path = &module.relative_path;
    let Ok(mut zip_entry) = module.archive.by_index(entry.archive_index) else {
        if cancelled_jmod_read(cancellation, None) {
            return None;
        }
        module.loss = true;
        module.diagnostics.warning(
            "jdk.jmod.entry",
            Some(path.clone()),
            "could not read selected JMOD class entry",
        );
        return Some(InspectJmodClass::Lost);
    };
    let remaining = module
        .scopes
        .remaining_bytes()
        .expect("JMOD byte budget configured");
    if zip_entry.size() > MAX_JMOD_CLASS_ENTRY_BYTES || zip_entry.size() > remaining {
        module.loss = true;
        module.diagnostics.warning(
            "limit.archive_bytes",
            Some(format!("{path}:{}", entry.path)),
            "selected JMOD class exceeded the bounded extraction budget",
        );
        return Some(InspectJmodClass::Lost);
    }
    let mut charged = 0;
    let bytes = read_decoded_entry(
        &mut zip_entry,
        MAX_JMOD_CLASS_ENTRY_BYTES,
        &mut charged,
        remaining,
        cancellation,
    );
    if cancelled_jmod_read(
        cancellation,
        bytes.as_ref().err().map(|e| e as &dyn std::error::Error),
    ) {
        return None;
    }
    drop(zip_entry);
    let _ = module.scopes.charge_bytes(charged.min(remaining));
    let Ok(bytes) = bytes else {
        module.loss = true;
        module.diagnostics.warning(
            "jdk.jmod.entry_read",
            Some(format!("{path}:{}", entry.path)),
            "could not read bounded selected JMOD class bytes",
        );
        return Some(InspectJmodClass::Lost);
    };
    if !class_entry_matches_binary(&entry.path, &bytes, true) {
        module.loss = true;
        module.diagnostics.warning(
            "jdk.jmod.class_identity",
            Some(format!("{path}:{}", entry.path)),
            "JMOD class entry path does not match the class-file identity",
        );
        return Some(InspectJmodClass::Lost);
    }
    let Some(enclosing) = class_exact_enclosing(&bytes) else {
        if class_is_local_or_anonymous(&bytes) {
            if jmod_local_owner_is_ancestral(&bytes, &entry.path) {
                return Some(InspectJmodClass::Local(bytes));
            }
            module.loss = true;
            module.diagnostics.warning(
                "jdk.jmod.enclosing_unknown",
                Some(format!("{path}:{}", entry.path)),
                "local class has no provable same-package enclosing ancestry",
            );
            return Some(InspectJmodClass::Lost);
        }
        if let Some(outer) = class_exact_raw_enclosing(&bytes) {
            return Some(InspectJmodClass::UnresolvedEnclosing(outer, bytes));
        }
        module.loss = true;
        module.diagnostics.warning(
            "jdk.jmod.enclosing_unknown",
            Some(format!("{path}:{}", entry.path)),
            "class has no exact named lexical identity",
        );
        return Some(InspectJmodClass::Lost);
    };
    let Some((name, package, visibility)) = class_declared_identity(
        entry.path.strip_prefix("classes/").unwrap_or(&entry.path),
        &bytes,
    ) else {
        module.loss = true;
        module.diagnostics.warning(
            "java.class.invalid",
            Some(format!("{path}:{}", entry.path)),
            "class declaration identity could not be decoded",
        );
        return Some(InspectJmodClass::Lost);
    };
    Some(InspectJmodClass::Named(InspectedJmodClass {
        entry: entry.clone(),
        bytes,
        name,
        package,
        visibility,
        enclosing,
    }))
}

/// Parse the members and direct parents only once an inspected class is an
/// exposed root or was selected by a reachable parent edge.
fn parse_jmod_class(
    module_index: usize,
    module: &mut IndexedJmod<'_>,
    class: InspectedJmodClass,
    ordinary: bool,
    limits: &ArtifactProducerLimits,
    budget: &mut RecordBudget,
    cancellation: Option<&CancellationToken>,
) -> Option<Option<ParsedJmodClass>> {
    let path = &module.relative_path;
    let InspectedJmodClass {
        entry,
        bytes,
        enclosing,
        ..
    } = class;
    let Some(evidence) = binary_hierarchy_evidence(&bytes) else {
        module.loss = true;
        module.diagnostics.warning(
            "jdk.jmod.invalid_hierarchy",
            Some(format!("{path}:{}", entry.path)),
            "class hierarchy identities could not be decoded",
        );
        return Some(None);
    };
    let outcome = class_surface_including_private(
        path,
        &entry.path,
        &bytes,
        &mut |outer| {
            module.scopes.parameters(
                outer,
                &mut module.archive,
                "classes/",
                limits.max_signature_depth,
            )
        },
        limits.max_signature_depth,
        &mut budget.remaining,
        &mut budget.exhausted,
        &mut module.diagnostics,
        true,
    );
    if cancelled_jmod_read(cancellation, None) {
        return None;
    }
    match outcome {
        JavaClassSurfaceOutcome::Declared(surface) => {
            module.loss |= surface.semantic_loss;
            Some(Some(ParsedJmodClass {
                module_index,
                surface,
                enclosing,
                evidence,
                ordinary,
            }))
        }
        JavaClassSurfaceOutcome::Skipped => {
            module.loss = true;
            Some(None)
        }
        JavaClassSurfaceOutcome::Excluded | JavaClassSurfaceOutcome::Invalid => {
            module.loss = true;
            module.diagnostics.warning(
                "java.class.invalid",
                Some(format!("{path}:{}", entry.path)),
                "selected JMOD class entry did not contain supported bounded metadata",
            );
            Some(None)
        }
    }
}

/// Read exported candidates and then visit only the transitive direct-parent
/// closure, using the complete cross-module directory to disambiguate paths.
fn reserve_deferred_ancestry(used: &mut usize, limit: usize, cost: usize) -> bool {
    let next = used.saturating_add(cost);
    if next > limit {
        return false;
    }
    *used = next;
    true
}

/// Reserve before retention, including vector capacity, map/bucket slack,
/// the copied raw path, and simultaneous parent/index/worklist transfers.
/// Required reservations persist through every later phase. Optional cached
/// indices can be discarded before refusing a required reservation.
fn deferred_enclosing_cost(entry: &directory::Entry, enclosing: &BinaryRawEnclosing) -> usize {
    let claims = enclosing.ancestor_claims.iter().fold(
        enclosing
            .ancestor_claims
            .capacity()
            .saturating_mul(std::mem::size_of::<(String, BinaryAncestorClaim)>()),
        |size, (owner, parent)| {
            size.saturating_add(owner.capacity())
                .saturating_add(match parent {
                    BinaryAncestorClaim::Local { name, .. } => {
                        name.as_ref().map_or(0, String::capacity)
                    }
                    BinaryAncestorClaim::Member { outer, .. } => outer.capacity(),
                })
        },
    );
    2048usize.saturating_add(
        entry
            .path
            .capacity()
            .saturating_add(enclosing.outer.capacity())
            .saturating_add(claims)
            .saturating_mul(8),
    )
}

fn local_ancestry_cost(
    raw: &str,
    owner_capacity: usize,
    claim: &Option<BinaryAncestorClaim>,
    method: &Option<(String, String)>,
) -> usize {
    let claim_bytes = match claim {
        Some(BinaryAncestorClaim::Local { name, .. }) => name.as_ref().map_or(0, String::capacity),
        _ => 0,
    };
    1024usize.saturating_add(
        raw.len()
            .saturating_add(owner_capacity)
            .saturating_add(claim_bytes)
            .saturating_add(
                method
                    .as_ref()
                    .map_or(0, |(name, descriptor)| {
                        name.capacity().saturating_add(descriptor.capacity())
                    })
                    .saturating_mul(4),
            )
            .saturating_mul(4),
    )
}

fn reciprocal_links_cost(owner: &str, links: &HashMap<String, u16>) -> usize {
    let slots = links
        .capacity()
        .saturating_mul(std::mem::size_of::<(String, u16)>());
    let names = links.keys().fold(owner.len(), |size, name| {
        size.saturating_add(name.capacity())
    });
    2048usize.saturating_add(slots.saturating_add(names).saturating_mul(4))
}

#[derive(Default)]
struct ReciprocalCache {
    entries: HashMap<String, HashMap<String, u16>>,
    charged: usize,
    disabled: bool,
}

fn cache_reciprocal_links(
    raw: &str,
    bytes: &[u8],
    needed: &HashSet<String>,
    cache: &mut ReciprocalCache,
    used: &mut usize,
    limit: usize,
) {
    if cache.disabled || !needed.contains(raw) {
        return;
    }
    let Some(links) = class_exact_member_links(bytes, raw) else {
        return;
    };
    let cost = reciprocal_links_cost(raw, &links);
    if reserve_deferred_ancestry(used, limit, cost) {
        cache.entries.insert(raw.to_owned(), links);
        cache.charged = cache.charged.saturating_add(cost);
    }
    // A cache miss alone is not a semantic loss; a selected owner is reread.
}

fn reserve_required_ancestry(
    used: &mut usize,
    limit: usize,
    cost: usize,
    cache: &mut ReciprocalCache,
) -> bool {
    if reserve_deferred_ancestry(used, limit, cost) {
        return true;
    }
    if !cache.disabled {
        // Drop buckets as well as entries before reclaiming their charge.
        drop(std::mem::take(&mut cache.entries));
        *used = used.saturating_sub(cache.charged);
        cache.charged = 0;
        cache.disabled = true;
        return reserve_deferred_ancestry(used, limit, cost);
    }
    false
}

fn report_deferred_ancestry_limit(module: &mut IndexedJmod<'_>, reported: &mut bool) {
    module.loss = true;
    if !*reported {
        *reported = true;
        module.diagnostics.warning(
            super::producer_codes::LIMIT_JMOD_ENCLOSING_ANCESTRY.code,
            Some(module.relative_path.clone()),
            "JMOD local enclosing ancestry exceeded the aggregate memory budget",
        );
    }
}

fn load_reachable_jmods(
    artifact: &ExactArtifact,
    limits: &ArtifactProducerLimits,
    cancellation: Option<&CancellationToken>,
    parallel_index: bool,
) -> Option<(Vec<LoadedJmod>, bool)> {
    load_reachable_jmods_with_bounds(
        artifact,
        limits,
        cancellation,
        parallel_index,
        MAX_JMOD_TOTAL_CLASS_BYTES,
        MAX_JMOD_HIDDEN_SPOOL_BYTES,
        MAX_JMOD_DEFERRED_ANCESTRY_BYTES,
    )
}

fn load_reachable_jmods_with_bounds(
    artifact: &ExactArtifact,
    limits: &ArtifactProducerLimits,
    cancellation: Option<&CancellationToken>,
    parallel_index: bool,
    max_module_bytes: u64,
    max_spool_bytes: u64,
    max_deferred_ancestry_bytes: usize,
) -> Option<(Vec<LoadedJmod>, bool)> {
    let indexed = if parallel_index {
        let carried_context =
            brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        install_on_dedicated_build_pool(|| {
            artifact
                .source_entries()
                .par_iter()
                .map(|entry| {
                    carried_context
                        .run(|| index_jmod_entry(entry, limits, cancellation, max_module_bytes))
                })
                .collect::<Vec<_>>()
        })
    } else {
        artifact
            .source_entries()
            .iter()
            .map(|entry| index_jmod_entry(entry, limits, cancellation, max_module_bytes))
            .collect::<Vec<_>>()
    };
    let mut modules = Vec::new();
    let mut loaded = Vec::new();
    let mut directory = directory::JmodDirectory::default();
    for item in indexed {
        match item? {
            Ok(module) => {
                let module_index = modules.len();
                for (index, path, exported) in &module.entries {
                    directory.insert(module_index, *index, path.clone(), *exported);
                }
                modules.push(module);
            }
            Err(failed) => loaded.push(failed),
        }
    }
    if directory.has_duplicates() {
        let mut diagnostics = BoundedProducerDiagnostics::unbounded(limits);
        diagnostics.warning(
            "jdk.jmod.duplicate_class",
            None,
            "JMOD class directory contains duplicate binary paths",
        );
        let budget = RecordBudget::new(limits);
        loaded.push(loaded_without_surfaces(
            None,
            diagnostics,
            budget.remaining,
            &budget,
            ProductionLoss::Unscoped,
        ));
    }
    let mut budget = RecordBudget::new(limits);
    let mut inspected_roots = InspectedRootBits::new(&modules);
    let mut parsed = Vec::<ParsedJmodClass>::new();
    let mut locals = HashSet::<String>::default();
    let mut local_parent = HashMap::<String, Option<BinaryAncestorClaim>>::default();
    let mut local_seeds = Vec::<(
        usize,
        usize,
        String,
        String,
        Option<BinaryAncestorClaim>,
        Option<(String, String)>,
    )>::new();
    let mut owner_queries = HashMap::<(usize, usize), OwnerQueries>::default();
    let mut unresolved_enclosing = Vec::<(directory::Entry, BinaryRawEnclosing)>::new();
    let mut needed_reciprocal = HashSet::<String>::default();
    let mut reciprocal_cache = ReciprocalCache::default();
    let mut deferred_ancestry_bytes = 0usize;
    let mut deferred_limit_reported = vec![false; modules.len()];
    let mut inspected_names = HashSet::<String>::default();
    let mut spooled = HashMap::<String, (InspectedJmodClass, SpooledRange)>::default();
    let mut spool = HiddenClassSpool::new(max_spool_bytes);
    let mut globally_named = HashSet::default();
    let mut pending = std::collections::BTreeSet::<String>::new();
    let mut seen = HashSet::<String>::default();
    // Inspect one module at a time. Its retained root bytes are bounded by
    // that module's decode budget, rather than by the sum across modules.
    // Store hidden candidates in a bounded unlinked spool when possible; a
    // reached entry reuses its already-charged bytes. If the spool is full or
    // unavailable, its ordinary ZIP reread remains charged to the module.
    // The complete directory is already known globally.
    let roots_by_module = directory.roots_by_module(modules.len());
    'roots: for (module_index, roots) in roots_by_module.into_iter().enumerate() {
        let mut metadata = Vec::<InspectedJmodClass>::new();
        for entry in roots.into_iter().cloned() {
            let inspected = inspect_jmod_class(&mut modules[module_index], &entry, cancellation)?;
            match inspected {
                InspectJmodClass::Named(class) => {
                    if let Some(queries) =
                        owner_queries.get_mut(&(module_index, entry.archive_index))
                        && class_check_owner_claims(
                            &class.bytes,
                            &mut queries.methods,
                            &mut queries.locals,
                            cancellation,
                        )
                        .is_none()
                    {
                        if cancellation.is_some_and(CancellationToken::is_cancelled) {
                            return None;
                        }
                        // An unreadable method table cannot prove any query.
                        for descriptors in queries.methods.values_mut() {
                            for count in descriptors.values_mut() {
                                *count = 2;
                            }
                        }
                        for query in queries.locals.values_mut() {
                            query.state = 2;
                        }
                    }
                    metadata.push(class)
                }
                InspectJmodClass::Local(bytes) => {
                    inspected_roots.set(&entry);
                    if let Some(raw) = entry
                        .path
                        .strip_prefix("classes/")
                        .and_then(|p| p.strip_suffix(".class"))
                    {
                        // A direct local is useful only when an already
                        // indexed deferred member names it. An uncached
                        // reachable local is independently reread below.
                        if !needed_reciprocal.contains(raw) {
                            continue;
                        }
                        let claim = class_local_ancestor_claim(&bytes);
                        let Some((owner, method)) = class_local_enclosing_method(&bytes) else {
                            modules[module_index].loss = true;
                            continue;
                        };
                        let cost = local_ancestry_cost(raw, owner.capacity(), &claim, &method);
                        if reserve_required_ancestry(
                            &mut deferred_ancestry_bytes,
                            max_deferred_ancestry_bytes,
                            cost,
                            &mut reciprocal_cache,
                        ) {
                            if let directory::Lookup::Unique(owner_entry) = directory.lookup(&owner)
                                && owner_entry.module_index == module_index
                            {
                                let queries = owner_queries
                                    .entry((module_index, owner_entry.archive_index))
                                    .or_default();
                                queries.locals.insert(
                                    raw.to_owned(),
                                    BinaryLocalHostQuery {
                                        expected: claim.clone(),
                                        state: 0,
                                    },
                                );
                                if let Some((name, descriptor)) = &method {
                                    queries
                                        .methods
                                        .entry(name.clone())
                                        .or_default()
                                        .entry(descriptor.clone())
                                        .or_default();
                                }
                            }
                            local_seeds.push((
                                module_index,
                                entry.archive_index,
                                raw.to_owned(),
                                owner,
                                claim,
                                method,
                            ));
                            cache_reciprocal_links(
                                raw,
                                &bytes,
                                &needed_reciprocal,
                                &mut reciprocal_cache,
                                &mut deferred_ancestry_bytes,
                                max_deferred_ancestry_bytes,
                            );
                        }
                        // An unretained, independently proven local class is
                        // not an API loss. If a parent edge needs it, the
                        // worklist rereads its exact directory entry; a
                        // deferred enclosing chain without proof stays open.
                    }
                }
                InspectJmodClass::UnresolvedEnclosing(outer, bytes) => {
                    let cost = deferred_enclosing_cost(&entry, &outer);
                    if reserve_required_ancestry(
                        &mut deferred_ancestry_bytes,
                        max_deferred_ancestry_bytes,
                        cost,
                        &mut reciprocal_cache,
                    ) {
                        let raw = entry
                            .path
                            .strip_prefix("classes/")
                            .and_then(|path| path.strip_suffix(".class"))
                            .expect("validated class path");
                        cache_reciprocal_links(
                            raw,
                            &bytes,
                            &needed_reciprocal,
                            &mut reciprocal_cache,
                            &mut deferred_ancestry_bytes,
                            max_deferred_ancestry_bytes,
                        );
                        needed_reciprocal.insert(outer.outer.clone());
                        unresolved_enclosing.push((entry, outer));
                    } else {
                        report_deferred_ancestry_limit(
                            &mut modules[module_index],
                            &mut deferred_limit_reported[module_index],
                        );
                    }
                }
                InspectJmodClass::Lost => {}
            }
        }
        let mut visibility = HashMap::default();
        for class in &metadata {
            let raw = class
                .entry
                .path
                .strip_prefix("classes/")
                .and_then(|p| p.strip_suffix(".class"))
                .expect("validated class path");
            inspected_names.insert(raw.to_owned());
            if visibility
                .insert(class.name.clone(), class.visibility)
                .is_some()
                || !globally_named.insert(class.name.clone())
            {
                let module = &mut modules[module_index];
                module.loss = true;
                module.diagnostics.warning(
                    "jdk.jmod.duplicate_identity",
                    Some(class.name.clone()),
                    "multiple class paths produce the same declaration identity",
                );
            }
        }
        for class in metadata {
            let mut effective = class.visibility;
            let mut owner = class.package.clone();
            let mut known = true;
            for name in &class.enclosing {
                if !owner.is_empty() {
                    owner.push('.');
                }
                owner.push_str(name);
                if let Some(value) = visibility.get(&owner) {
                    effective = restrict_visibility(effective, *value);
                } else {
                    known = false;
                    break;
                }
            }
            if !known {
                let module = &mut modules[module_index];
                module.loss = true;
                module.diagnostics.warning(
                    "jdk.jmod.enclosing_unknown",
                    Some(class.name.clone()),
                    "could not establish enclosing class visibility",
                );
                continue;
            }
            // The root was read with exact path/this_class identity and its
            // named enclosing chain has established visibility. Local and
            // unresolved owners cannot anchor another local subtree here.
            inspected_roots.set_verified(&class.entry);
            let raw = class
                .entry
                .path
                .strip_prefix("classes/")
                .and_then(|p| p.strip_suffix(".class"))
                .expect("validated class path")
                .to_owned();
            if !matches!(effective, Visibility::Public | Visibility::Protected) {
                if let Some(range) = spool.store(&class.bytes, cancellation).ok()? {
                    let mut class = class;
                    // Keep only compact coordinates/scope in RAM; the raw
                    // bytes remain bounded by the spool's aggregate limit.
                    class.bytes = Vec::new();
                    spooled.insert(raw, (class, range));
                }
                continue;
            }
            if budget.exhausted {
                break 'roots;
            }
            if let Some(mut parsed_class) = parse_jmod_class(
                module_index,
                &mut modules[module_index],
                class,
                true,
                limits,
                &mut budget,
                cancellation,
            )? {
                parsed_class.surface.visibility = effective;
                debug_assert_eq!(parsed_class.evidence.binary_name(), raw);
                seen.insert(raw);
                pending.extend(parsed_class.evidence.targets().map(str::to_owned));
                if !parsed_class.surface.enclosing_type_parameters.is_empty() {
                    pending.extend(parsed_class.evidence.enclosing_targets().map(str::to_owned));
                }
                parsed.push(parsed_class);
            }
        }
    }
    // A local seed can exclude descendants only when its structured owner is
    // independently present and its named lexical chain was verified. Both
    // share a package, so the owner was in the same module's root scan. A
    // local/unresolved owner needs a transitive proof we do not establish.
    for (module_index, archive_index, raw, owner, claim, method) in local_seeds {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let self_ok = matches!(directory.lookup(&raw), directory::Lookup::Unique(entry)
            if entry.module_index == module_index && entry.archive_index == archive_index);
        let owner_ok = matches!(directory.lookup(&owner), directory::Lookup::Unique(entry)
            if entry.module_index == module_index && inspected_roots.is_verified(entry));
        let method_ok = match (&method, directory.lookup(&owner)) {
            (None, _) => true,
            (Some((name, descriptor)), directory::Lookup::Unique(entry))
                if entry.module_index == module_index =>
            {
                owner_queries
                    .get(&(module_index, entry.archive_index))
                    .and_then(|queries| queries.methods.get(name))
                    .and_then(|descriptors| descriptors.get(descriptor))
                    == Some(&1)
            }
            _ => false,
        };
        let local_row_ok = match directory.lookup(&owner) {
            directory::Lookup::Unique(entry) if entry.module_index == module_index => owner_queries
                .get(&(module_index, entry.archive_index))
                .and_then(|queries| queries.locals.get(&raw))
                .is_some_and(|query| query.state != 2),
            _ => false,
        };
        if self_ok && owner_ok && method_ok && local_row_ok {
            locals.insert(raw.clone());
            local_parent.insert(raw, claim);
        } else {
            let module = &mut modules[module_index];
            module.loss = true;
            module.diagnostics.warning(
                "jdk.jmod.enclosing_unknown",
                Some(format!("{}:classes/{raw}.class", module.relative_path)),
                "local class containing entry or enclosing method is missing or unverified",
            );
        }
    }
    // Resolve only chains whose exact raw owner is a uniquely indexed class
    // in the same module and whose bytes have independently proved local or
    // anonymous provenance. Cycles and missing/duplicate owners stay open.
    let mut children = std::collections::BTreeMap::<
        String,
        Vec<(
            directory::Entry,
            String,
            u16,
            Vec<(String, BinaryAncestorClaim)>,
        )>,
    >::new();
    for (entry, enclosing) in unresolved_enclosing {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let raw = entry
            .path
            .strip_prefix("classes/")
            .and_then(|path| path.strip_suffix(".class"))
            .expect("validated class path")
            .to_owned();
        children.entry(enclosing.outer).or_default().push((
            entry,
            raw,
            enclosing.member_flags,
            enclosing.ancestor_claims,
        ));
    }
    let mut local_work = locals
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    while let Some(parent) = local_work.pop_first() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let Some(candidates) = children.remove(&parent) else {
            continue;
        };
        let owner_entry = match directory.lookup(&parent) {
            directory::Lookup::Unique(entry)
                if candidates
                    .iter()
                    .any(|(child, _, _, _)| child.module_index == entry.module_index) =>
            {
                Some(entry.clone())
            }
            _ => None,
        };
        let links = if let Some(owner) = owner_entry.as_ref() {
            if let Some(links) = reciprocal_cache.entries.remove(&parent) {
                Some(links)
            } else {
                match inspect_jmod_class(&mut modules[owner.module_index], owner, cancellation)? {
                    InspectJmodClass::Local(bytes)
                    | InspectJmodClass::UnresolvedEnclosing(_, bytes) => {
                        class_exact_member_links(&bytes, &parent)
                    }
                    InspectJmodClass::Named(_) | InspectJmodClass::Lost => None,
                }
            }
        } else {
            None
        };
        for (entry, raw, flags, claim) in candidates {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            let parent_ok = matches!(directory.lookup(&parent), directory::Lookup::Unique(owner) if owner.module_index == entry.module_index);
            let child_ok = matches!(directory.lookup(&raw), directory::Lookup::Unique(child) if child.module_index == entry.module_index && child.archive_index == entry.archive_index);
            let claim_ok = claim.iter().all(|(owner, expected)| {
                local_parent.get(owner).and_then(Option::as_ref) == Some(expected)
            });
            let reciprocal = links.as_ref().and_then(|links| links.get(&raw)) == Some(&flags);
            if parent_ok && child_ok && claim_ok && reciprocal {
                locals.insert(raw.clone());
                local_parent.insert(
                    raw.clone(),
                    Some(BinaryAncestorClaim::Member {
                        outer: parent.clone(),
                        flags,
                    }),
                );
                local_work.insert(raw);
            } else {
                let module = &mut modules[entry.module_index];
                module.loss = true;
                module.diagnostics.warning(
                    "jdk.jmod.enclosing_unknown",
                    Some(format!("{}:{}", module.relative_path, entry.path)),
                    "could not prove a unique local enclosing class",
                );
            }
        }
    }
    for candidates in children.into_values() {
        for (entry, _, _, _) in candidates {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            let module = &mut modules[entry.module_index];
            module.loss = true;
            module.diagnostics.warning(
                "jdk.jmod.enclosing_unknown",
                Some(format!("{}:{}", module.relative_path, entry.path)),
                "could not prove the enclosing class is local or anonymous",
            );
        }
    }
    while let Some(raw) = pending.pop_first() {
        if budget.exhausted {
            break;
        }
        if !seen.insert(raw.clone()) {
            continue;
        }
        let entry = match directory.lookup(&raw) {
            directory::Lookup::Missing | directory::Lookup::Duplicate => continue,
            directory::Lookup::Unique(entry) => entry.clone(),
        };
        if inspected_roots.contains(&entry) || locals.contains(&raw) {
            let module = &mut modules[entry.module_index];
            module.loss = true;
            module.diagnostics.warning(
                "jdk.jmod.local_or_anonymous",
                Some(format!("{}:{}", module.relative_path, entry.path)),
                "reachable parent is a local or anonymous class",
            );
            continue;
        }
        let cached = if let Some((mut class, range)) = spooled.remove(&raw) {
            spool.load(range, cancellation).ok()?.map(|bytes| {
                class.bytes = bytes;
                class
            })
        } else {
            None
        };
        let inspected = if let Some(class) = cached {
            class
        } else {
            match inspect_jmod_class(&mut modules[entry.module_index], &entry, cancellation)? {
                InspectJmodClass::Named(class) => {
                    if !inspected_names.contains(&raw) && !globally_named.insert(class.name.clone())
                    {
                        let module = &mut modules[entry.module_index];
                        module.loss = true;
                        module.diagnostics.warning(
                            "jdk.jmod.duplicate_identity",
                            Some(class.name.clone()),
                            "multiple class paths produce the same declaration identity",
                        );
                    }
                    class
                }
                InspectJmodClass::Local(_) => {
                    let module = &mut modules[entry.module_index];
                    module.loss = true;
                    module.diagnostics.warning(
                        "jdk.jmod.local_or_anonymous",
                        Some(format!("{}:{}", module.relative_path, entry.path)),
                        "reachable parent is a local or anonymous class",
                    );
                    continue;
                }
                InspectJmodClass::UnresolvedEnclosing(_, _) => {
                    let module = &mut modules[entry.module_index];
                    module.loss = true;
                    module.diagnostics.warning(
                        "jdk.jmod.enclosing_unknown",
                        Some(format!("{}:{}", module.relative_path, entry.path)),
                        "reachable parent has no exact named lexical identity",
                    );
                    continue;
                }
                InspectJmodClass::Lost => continue,
            }
        };
        if let Some(class) = parse_jmod_class(
            entry.module_index,
            &mut modules[entry.module_index],
            inspected,
            false,
            limits,
            &mut budget,
            cancellation,
        )? {
            debug_assert_eq!(class.evidence.binary_name(), raw);
            pending.extend(class.evidence.targets().map(str::to_owned));
            if !class.surface.enclosing_type_parameters.is_empty() {
                pending.extend(class.evidence.enclosing_targets().map(str::to_owned));
            }
            parsed.push(class);
        }
    }
    let mut surfaces = (0..modules.len())
        .map(|_| Vec::new())
        .collect::<Vec<Vec<LoadedJmodSurface>>>();
    for class in parsed {
        let module = &mut modules[class.module_index];
        let ordinary = class.ordinary;
        let package = class.surface.package_name.clone();
        let mut conversion_loss = ProductionLossReport::default();
        let (mut types, members) = class_surface_facts_with_loss_report(
            class.surface,
            limits.max_records,
            &mut module.diagnostics,
            Some(&mut conversion_loss),
        );
        module.loss |= !conversion_loss.losses.is_empty();
        if !ordinary {
            for fact in &mut types {
                fact.jvm_hierarchy_only = Some(
                    brokk_bifrost_analysis::analyzer::semantic_model::JvmHierarchyOnly {
                        module: Some(module.module.clone()),
                        package: package.clone(),
                        enclosing: class.enclosing.clone(),
                        declaration: fact.id.clone(),
                    },
                );
            }
        }
        let identities = types
            .iter()
            .map(|fact| super::external::JvmMergeTypeIdentity {
                record_id: fact.id.clone(),
                module: Some(module.module.clone()),
                package: package.clone(),
                enclosing: class.enclosing.clone(),
                declaration: fact.name.clone(),
            })
            .collect();
        surfaces[class.module_index].push(LoadedJmodSurface {
            types,
            members,
            diagnostics: module.diagnostics.take_retained(),
            evidence: class.evidence,
            identities,
        });
    }
    for (mut module, surfaces) in modules.into_iter().zip(surfaces) {
        module.loss |= module.scopes.has_unread();
        module.scopes.report_unread(
            &mut module.diagnostics,
            Some(&module.relative_path),
            "jdk.jmod.entry_read",
        );
        loaded.push(LoadedJmod {
            module: Some(module.module),
            read_diagnostics: module.diagnostics.take_retained(),
            losses: if module.loss {
                vec![ProductionLoss::Unscoped]
            } else {
                Vec::new()
            },
            #[cfg(test)]
            read_counts: module.read_counts,
            surfaces,
        });
    }
    Some((loaded, budget.exhausted))
}

#[derive(Clone)]
enum Constant<'a> {
    Utf8(std::borrow::Cow<'a, str>),
    Class(u16),
    Module(u16),
    Package(u16),
    Other,
}

struct ClassReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> ClassReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8], ()> {
        let end = self.position.checked_add(length).ok_or(())?;
        let result = self.bytes.get(self.position..end).ok_or(())?;
        self.position = end;
        Ok(result)
    }
    fn u8(&mut self) -> Result<u8, ()> {
        Ok(*self.take(1)?.first().ok_or(())?)
    }
    fn u16(&mut self) -> Result<u16, ()> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
    fn u32(&mut self) -> Result<u32, ()> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
    fn skip(&mut self, length: usize) -> Result<(), ()> {
        self.take(length).map(|_| ())
    }
}

fn parse_module_exports(bytes: &[u8]) -> Result<(String, HashSet<String>), ()> {
    let mut reader = ClassReader::new(bytes);
    if reader.u32()? != 0xCAFEBABE {
        return Err(());
    }
    let minor = reader.u16()?;
    let major = reader.u16()?;
    if major < 53 || (major >= 56 && minor != 0 && minor != u16::MAX) {
        return Err(());
    }
    let constant_count = reader.u16()? as usize;
    let mut constants = vec![Constant::Other; constant_count];
    let mut index = 1;
    while index < constant_count {
        constants[index] = match reader.u8()? {
            1 => {
                let length = reader.u16()? as usize;
                let encoded = reader.take(length)?;
                let text = cesu8::from_java_cesu8(encoded).map_err(|_| ())?;
                // The decoder accepts ordinary UTF-8 as a fast path; class
                // files require modified UTF-8, including surrogate pairs.
                if cesu8::to_java_cesu8(&text).as_ref() != encoded {
                    return Err(());
                }
                Constant::Utf8(text)
            }
            7 => Constant::Class(reader.u16()?),
            19 => Constant::Module(reader.u16()?),
            20 => Constant::Package(reader.u16()?),
            3 | 4 => {
                reader.skip(4)?;
                Constant::Other
            }
            5 | 6 => {
                reader.skip(8)?;
                index += 1;
                Constant::Other
            }
            8 | 16 => {
                reader.skip(2)?;
                Constant::Other
            }
            9 | 10 | 11 | 12 | 17 | 18 => {
                reader.skip(4)?;
                Constant::Other
            }
            15 => {
                reader.skip(3)?;
                Constant::Other
            }
            _ => return Err(()),
        };
        index += 1;
    }
    // JVMS module descriptors are ACC_MODULE class files named module-info,
    // with no superclass, interfaces, fields or methods.
    if reader.u16()? != 0x8000 {
        return Err(());
    }
    let this_class = reader.u16()?;
    let Some(Constant::Class(name_index)) = constants.get(this_class as usize) else {
        return Err(());
    };
    if utf8_constant(&constants, *name_index)? != "module-info"
        || reader.u16()? != 0
        || reader.u16()? != 0
        || reader.u16()? != 0
        || reader.u16()? != 0
    {
        return Err(());
    }
    let attribute_count = reader.u16()? as usize;
    let mut exports = None;
    for _ in 0..attribute_count {
        let name = utf8_constant(&constants, reader.u16()?)?;
        let length = reader.u32()? as usize;
        let attribute = reader.take(length)?;
        if name != "Module" {
            continue;
        }
        if exports.is_some() {
            return Err(());
        }
        let mut module = ClassReader::new(attribute);
        let name_index = module.u16()?;
        let Some(Constant::Module(name_index)) = constants.get(name_index as usize) else {
            return Err(());
        };
        let module_name = utf8_constant(&constants, *name_index)?;
        if !valid_module_name(module_name) {
            return Err(());
        }
        let module_flags = module.u16()?;
        if module_flags & !0x9020 != 0 {
            return Err(());
        }
        optional_utf8_constant(&constants, module.u16()?)?;
        // `requires`: module, flags, version.
        let requires = module.u16()? as usize;
        let mut required = HashSet::default();
        for _ in 0..requires {
            let name = module_constant(&constants, module.u16()?)?;
            if !required.insert(name) || module.u16()? & !0x9060 != 0 {
                return Err(());
            }
            optional_utf8_constant(&constants, module.u16()?)?;
        }
        let export_count = module.u16()? as usize;
        let mut packages = HashSet::default();
        let mut exported = HashSet::default();
        for _ in 0..export_count {
            let (package, targets) = package_directive(&mut module, &constants)?;
            let package = package_constant(&constants, package)?;
            if !exported.insert(package) {
                return Err(());
            }
            if targets == 0 {
                packages.insert(package.replace('/', "."));
            }
        }
        // An `opens` entry carries a target module list exactly as an
        // `exports` entry does. `java.desktop` opens `javax.swing.plaf.basic`
        // to `jdk.jconsole`, so a fixed width misaligns every later field.
        let open_count = module.u16()? as usize;
        if module_flags & 0x0020 != 0 && open_count != 0 {
            return Err(());
        }
        let mut opened = HashSet::default();
        for _ in 0..open_count {
            let (package, _) = package_directive(&mut module, &constants)?;
            if !opened.insert(package_constant(&constants, package)?) {
                return Err(());
            }
        }
        let uses = module.u16()? as usize;
        let mut used = HashSet::default();
        for _ in 0..uses {
            if !used.insert(class_constant(&constants, module.u16()?)?) {
                return Err(());
            }
        }
        let provides = module.u16()? as usize;
        let mut provided = HashSet::default();
        for _ in 0..provides {
            if !provided.insert(class_constant(&constants, module.u16()?)?) {
                return Err(());
            }
            let implementations = module.u16()? as usize;
            if implementations == 0 {
                return Err(());
            }
            let mut seen = HashSet::default();
            for _ in 0..implementations {
                if !seen.insert(class_constant(&constants, module.u16()?)?) {
                    return Err(());
                }
            }
        }
        if module.position != attribute.len() {
            return Err(());
        }
        exports = Some((module_name.to_owned(), packages));
    }
    if reader.position != bytes.len() {
        return Err(());
    }
    exports.ok_or(())
}

/// Read one `exports` or `opens` entry of a `Module` attribute: the package's
/// constant index, its flags, and the modules it is qualified to. Returns the
/// package index and how many target modules the entry names.
fn package_directive(
    module: &mut ClassReader<'_>,
    constants: &[Constant<'_>],
) -> Result<(u16, usize), ()> {
    let package = module.u16()?;
    if module.u16()? & !0x9000 != 0 {
        return Err(());
    }
    let targets = module.u16()? as usize;
    let mut seen = HashSet::default();
    for _ in 0..targets {
        if !seen.insert(module_constant(constants, module.u16()?)?) {
            return Err(());
        }
    }
    Ok((package, targets))
}

fn utf8_constant<'a>(constants: &'a [Constant<'_>], index: u16) -> Result<&'a str, ()> {
    match constants.get(index as usize) {
        Some(Constant::Utf8(text)) => Ok(text.as_ref()),
        _ => Err(()),
    }
}

fn optional_utf8_constant(constants: &[Constant<'_>], index: u16) -> Result<(), ()> {
    if index != 0 {
        utf8_constant(constants, index)?;
    }
    Ok(())
}

fn module_constant<'a>(constants: &'a [Constant<'_>], index: u16) -> Result<&'a str, ()> {
    let Constant::Module(name) = constants.get(index as usize).ok_or(())? else {
        return Err(());
    };
    let name = utf8_constant(constants, *name)?;
    if !valid_module_reference(name) {
        return Err(());
    }
    Ok(name)
}

fn valid_module_reference(name: &str) -> bool {
    let mut characters = name.chars();
    if name.is_empty() {
        return false;
    }
    while let Some(character) = characters.next() {
        match character {
            '\0'..='\u{1f}' | ':' | '@' => return false,
            '\\' if !matches!(characters.next(), Some('\\' | ':' | '@')) => return false,
            _ => {}
        }
    }
    true
}

fn class_constant<'a>(constants: &'a [Constant<'_>], index: u16) -> Result<&'a str, ()> {
    let Constant::Class(name) = constants.get(index as usize).ok_or(())? else {
        return Err(());
    };
    internal_class_or_package_name(utf8_constant(constants, *name)?)
}

fn package_constant<'a>(constants: &'a [Constant<'_>], index: u16) -> Result<&'a str, ()> {
    let Constant::Package(name) = constants.get(index as usize).ok_or(())? else {
        return Err(());
    };
    internal_class_or_package_name(utf8_constant(constants, *name)?)
}

fn internal_class_or_package_name(name: &str) -> Result<&str, ()> {
    if name.split('/').any(|part| {
        part.is_empty()
            || part
                .chars()
                .any(|character| matches!(character, '.' | ';' | '['))
    }) {
        return Err(());
    }
    Ok(name)
}

#[derive(Default)]
struct ModuleFacts {
    types: BTreeMap<String, TypeFact>,
    members: BTreeMap<String, MemberFact>,
}

impl ModuleFacts {
    fn insert(
        &mut self,
        fact: TypeFact,
        members: Vec<MemberFact>,
        diagnostics: &mut BoundedProducerDiagnostics,
    ) -> bool {
        if let Some(existing) = self.types.get(&fact.id) {
            if !equivalent_type_fact(existing, &fact) {
                diagnostics.warning(
                    "jdk.jmod.conflicting_type",
                    Some(fact.name.clone()),
                    "duplicate JDK declarations disagree; retained the lexically first entry",
                );
            }
            // An owner and its members form one candidate. Never let a later
            // declaration contribute members to the retained first owner.
            return true;
        }
        self.types.insert(fact.id.clone(), fact);
        let mut loss = false;
        for member in members {
            if let Some(existing) = self.members.get(&member.id) {
                loss = true;
                if !equivalent_member_fact(existing, &member) {
                    diagnostics.warning(
                        "jdk.jmod.conflicting_member",
                        Some(member.name.clone()),
                        "duplicate JDK members disagree; retained the lexically first entry",
                    );
                }
            } else {
                self.members.insert(member.id.clone(), member);
            }
        }
        loss
    }
}

fn equivalent_type_fact(left: &TypeFact, right: &TypeFact) -> bool {
    equivalent_java_type_identity(left, right)
        && left.has_explicit_type_terms == right.has_explicit_type_terms
        && left.type_parameter_constraints == right.type_parameter_constraints
        && left.underlying_type == right.underlying_type
        && left.embedded_types == right.embedded_types
        && left.hierarchy == right.hierarchy
        && left.aliases == right.aliases
        && left.extension_surfaces == right.extension_surfaces
        && left.guard == right.guard
}

fn equivalent_member_fact(left: &MemberFact, right: &MemberFact) -> bool {
    left.id == right.id
        && left.owner == right.owner
        && left.name == right.name
        && left.member_kind == right.member_kind
        && left.visibility == right.visibility
        && left.is_static == right.is_static
        && left.is_abstract == right.is_abstract
        && left.is_virtual == right.is_virtual
        && left.non_overridable == right.non_overridable
        && left.signature == right.signature
        && left.receiver == right.receiver
        && left.extension_receiver == right.extension_receiver
        && left.extension_receiver_constraints == right.extension_receiver_constraints
        && left.aliases == right.aliases
        && left.guard == right.guard
}

fn activation_for(
    request: &ArtifactProductionRequest,
    sha256: &str,
) -> Vec<brokk_bifrost_analysis::analyzer::semantic_model::ActivationSelector> {
    request
        .activation
        .iter()
        .cloned()
        .map(|mut selector| {
            selector.artifact_sha256 = Some(sha256.to_owned());
            selector
        })
        .collect()
}

fn jmod_module_name(
    relative_path: &str,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<String> {
    let components = relative_path.split('/').collect::<Vec<_>>();
    let valid = components.len() == 2
        && components[0] == "jmods"
        && components[1]
            .strip_suffix(".jmod")
            .is_some_and(valid_module_name);
    if valid {
        return components[1].strip_suffix(".jmod").map(str::to_owned);
    }
    diagnostics.error(
        "jdk.jmod.path",
        Some(relative_path.to_owned()),
        "JDK JMOD source-set entries must be jmods/<module>.jmod",
    );
    None
}

/// A class file in a JMOD's `classes/` section.
struct JmodClassEntry {
    name: String,
}

/// Classify one JMOD archive entry.
///
/// Only class files under `classes/` declare anything. The same section also
/// carries the module's resources (`java/util/currency.data`,
/// `META-INF/services/...`, `.properties` bundles, icons): a JDK 25 has 800 of
/// them, and they are skipped without a diagnostic. A `classes/` path that is
/// not well formed is still reported, whatever it names.
fn jmod_class_entry(
    entry_name: &str,
    diagnostics: &mut BoundedProducerDiagnostics,
    relative_path: &str,
    loss: &mut bool,
) -> Option<JmodClassEntry> {
    if !entry_name.starts_with("classes/") {
        if entry_name.starts_with("classes\\") {
            *loss = true;
            diagnostics.error(
                "jdk.jmod.path",
                Some(format!("{relative_path}:{entry_name}")),
                "JDK JMOD class paths must use forward slashes",
            );
        }
        return None;
    }
    let components = entry_name.split('/').collect::<Vec<_>>();
    if components
        .iter()
        .any(|component| component.is_empty() || *component == "." || *component == "..")
    {
        *loss = true;
        diagnostics.error(
            "jdk.jmod.path",
            Some(format!("{relative_path}:{entry_name}")),
            "JDK JMOD class-section entries must be relative classes/** paths",
        );
        return None;
    }
    let (file_name, _) = components[1..]
        .split_last()
        .expect("a classes/ path names an entry below the section");
    if !file_name.ends_with(".class") || *file_name == "module-info.class" {
        return None;
    }
    Some(JmodClassEntry {
        name: entry_name.to_owned(),
    })
}

/// The bytes of a `module-info.class` that exports each of `exports`
/// unqualified and opens each `(package, module)` of `opens` to that one
/// module. Packages use the internal `/` spelling the class file holds.
#[cfg(any(test, feature = "test-support"))]
pub fn test_module_info_class_bytes(exports: &[&str], opens: &[(&str, &str)]) -> Vec<u8> {
    test_named_module_info_class_bytes("java.base", exports, opens)
}

/// A synthetic descriptor with an explicit module identity.
#[cfg(any(test, feature = "test-support"))]
pub fn test_named_module_info_class_bytes(
    module_name: &str,
    exports: &[&str],
    opens: &[(&str, &str)],
) -> Vec<u8> {
    test_module_info_with_references(module_name, exports, &[], opens, &[])
}

#[cfg(any(test, feature = "test-support"))]
fn test_module_info_with_references(
    module_name: &str,
    exports: &[&str],
    qualified_exports: &[(&str, &str)],
    opens: &[(&str, &str)],
    requires: &[&str],
) -> Vec<u8> {
    const CLASS: u8 = 7;
    const MODULE: u8 = 19;
    const PACKAGE: u8 = 20;
    /// Append a `CONSTANT_Utf8` and return its pool index.
    fn utf8(pool: &mut Vec<u8>, next_index: &mut u16, text: &str) -> u16 {
        let text = cesu8::to_java_cesu8(text);
        pool.push(1);
        pool.extend((text.len() as u16).to_be_bytes());
        pool.extend_from_slice(text.as_ref());
        *next_index += 1;
        *next_index - 1
    }
    /// Append a constant of `tag` that names `name`, and return its index.
    fn named(pool: &mut Vec<u8>, next_index: &mut u16, tag: u8, name: &str) -> u16 {
        let name = utf8(pool, next_index, name);
        pool.push(tag);
        pool.extend(name.to_be_bytes());
        *next_index += 1;
        *next_index - 1
    }
    let mut pool = Vec::new();
    let mut next_index = 1u16;
    let this_class = named(&mut pool, &mut next_index, CLASS, "module-info");
    let module = named(&mut pool, &mut next_index, MODULE, module_name);
    let module_attribute = utf8(&mut pool, &mut next_index, "Module");
    let exports = exports
        .iter()
        .map(|package| named(&mut pool, &mut next_index, PACKAGE, package))
        .collect::<Vec<_>>();
    let qualified_exports = qualified_exports
        .iter()
        .map(|(package, target)| {
            (
                named(&mut pool, &mut next_index, PACKAGE, package),
                named(&mut pool, &mut next_index, MODULE, target),
            )
        })
        .collect::<Vec<_>>();
    let requires = requires
        .iter()
        .map(|target| named(&mut pool, &mut next_index, MODULE, target))
        .collect::<Vec<_>>();
    let opens = opens
        .iter()
        .map(|(package, target)| {
            (
                named(&mut pool, &mut next_index, PACKAGE, package),
                named(&mut pool, &mut next_index, MODULE, target),
            )
        })
        .collect::<Vec<_>>();

    let put_u16 = |bytes: &mut Vec<u8>, value: u16| bytes.extend(value.to_be_bytes());
    let mut attribute = Vec::new();
    put_u16(&mut attribute, module);
    put_u16(&mut attribute, 0);
    put_u16(&mut attribute, 0);
    put_u16(&mut attribute, requires.len() as u16);
    for target in requires {
        put_u16(&mut attribute, target);
        put_u16(&mut attribute, 0);
        put_u16(&mut attribute, 0);
    }
    put_u16(
        &mut attribute,
        (exports.len() + qualified_exports.len()) as u16,
    );
    for package in exports {
        put_u16(&mut attribute, package);
        put_u16(&mut attribute, 0);
        put_u16(&mut attribute, 0);
    }
    for (package, target) in qualified_exports {
        put_u16(&mut attribute, package);
        put_u16(&mut attribute, 0);
        put_u16(&mut attribute, 1);
        put_u16(&mut attribute, target);
    }
    put_u16(&mut attribute, opens.len() as u16);
    for (package, target) in opens {
        put_u16(&mut attribute, package);
        put_u16(&mut attribute, 0);
        put_u16(&mut attribute, 1);
        put_u16(&mut attribute, target);
    }
    put_u16(&mut attribute, 0);
    put_u16(&mut attribute, 0);

    let mut bytes = Vec::new();
    bytes.extend(0xCAFEBABEu32.to_be_bytes());
    put_u16(&mut bytes, 0);
    put_u16(&mut bytes, 53);
    put_u16(&mut bytes, next_index);
    bytes.extend(pool);
    put_u16(&mut bytes, 0x8000);
    put_u16(&mut bytes, this_class);
    put_u16(&mut bytes, 0);
    put_u16(&mut bytes, 0);
    put_u16(&mut bytes, 0);
    put_u16(&mut bytes, 0);
    put_u16(&mut bytes, 1);
    put_u16(&mut bytes, module_attribute);
    bytes.extend((attribute.len() as u32).to_be_bytes());
    bytes.extend(attribute);
    bytes
}

fn unsupported_direct_production(
    request: &ArtifactProductionRequest,
    limits: &ArtifactProducerLimits,
) -> ArtifactProduction {
    ArtifactProduction::failed(
        ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Error,
            source_entry: None,
            code: "artifact.source_set_required".to_owned(),
            location: Some(request.path.to_string_lossy().into_owned()),
            declaration: None,
            message: "JDK JMOD production requires an exact source-set artifact".to_owned(),
        },
        limits,
    )
}

#[cfg(test)]
mod tests {

    use crate::analyzer::jvm::jmod_artifact::*;

    use crate::analyzer::jvm::external::{
        TestClassAccess, TestClassFile, test_class_file_bytes_with_access,
    };

    use crate::analyzer::jvm::external::TestClassMethod;

    use crate::analyzer::jvm::external::test_class_file_bytes;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::compile_pack;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::{
        read_exact_source_set, read_exact_source_set_seekable_while,
    };
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use zip::write::SimpleFileOptions;

    #[test]
    fn jmod_set_merges_modules_in_sorted_order_and_deduplicates() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        write_jmod(
            &jmods.join("java.sql.jmod"),
            &[(
                "classes/java/sql/Driver.class",
                test_class_file_bytes(&TestClassFile {
                    internal_name: "java/sql/Driver",
                    super_internal_name: "java/lang/Object",
                    methods: &[TestClassMethod {
                        name: "connect",
                        descriptor: "()V",
                        is_static: false,
                    }],
                    private_nested: false,
                }),
            )],
        );
        let object = test_class_file_bytes(&TestClassFile {
            internal_name: "java/lang/Object",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        });
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                (
                    "classes/module-info.class",
                    test_module_info_class_bytes(&["java/lang"], &[]),
                ),
                ("classes/java/lang/Object.class", object),
            ],
        );
        let relative_paths = vec![
            PathBuf::from("jmods/java.sql.jmod"),
            PathBuf::from("jmods/java.base.jmod"),
        ];
        let artifact = read_exact_source_set(
            root.path(),
            &relative_paths,
            16,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let production = JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(root.path()),
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
        );
        assert_eq!(production.completeness, Completeness::Complete);
        assert!(
            production.diagnostics.is_empty(),
            "{:?}",
            production.diagnostics
        );
        let pack = production.pack.expect("JMOD pack");
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
        assert!(pack.carried_sources.is_empty());
        assert_eq!(
            pack.shards
                .iter()
                .map(|shard| shard.id.as_str())
                .collect::<Vec<_>>(),
            vec!["declarations.jdk.java.base", "declarations.jdk.java.sql"]
        );
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("JMOD producer must emit declaration facts")
        };
        assert!(types.iter().any(|fact| fact.name == "java.lang.Object"));
        assert!(members.is_empty());
        assert!(matches!(
            types[0].locator,
            brokk_bifrost_analysis::analyzer::semantic_model::Locator::Artifact { .. }
        ));
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[1].payload
        else {
            panic!("JMOD producer must emit declaration facts")
        };
        assert!(types.iter().any(|fact| fact.name == "java.sql.Driver"));
        assert!(members.iter().any(|fact| fact.name == "connect"));
        assert!(
            members
                .iter()
                .find(|fact| fact.name == "connect")
                .is_some_and(|fact| fact.callable_family_complete)
        );
    }

    #[test]
    fn module_descriptor_name_must_match_jmod_basename_before_evidence() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let base = jmods.join("java.base.jmod");
        let sql = jmods.join("java.sql.jmod");
        write_jmod(
            &base,
            &[
                (
                    "classes/module-info.class",
                    test_named_module_info_class_bytes("java.base", &["base"], &[]),
                ),
                ("classes/base/Good.class", sample_class("base/Good")),
            ],
        );
        let write_sql = |descriptor_name: &str| {
            write_jmod(
                &sql,
                &[
                    (
                        "classes/module-info.class",
                        test_named_module_info_class_bytes(descriptor_name, &["sql"], &[]),
                    ),
                    ("classes/sql/Driver.class", sample_class("sql/Driver")),
                ],
            )
        };
        let limits = ArtifactProducerLimits::default();
        let paths = [
            PathBuf::from("jmods/java.base.jmod"),
            PathBuf::from("jmods/java.sql.jmod"),
        ];
        write_sql("java.sql");
        let exact = read_exact_source_set(root.path(), &paths, 16, 8, &limits).unwrap();
        let (positive, evidence) = JdkJmodSetPackProducer
            .produce_loaded_artifact_with_merge_evidence(
                &request(root.path()),
                &limits,
                None,
                &exact,
            );
        assert_eq!(
            positive.completeness,
            Completeness::Complete,
            "{:?}",
            positive.diagnostics
        );
        assert!(positive.loss_report.exhaustive);
        assert!(
            evidence
                .types
                .iter()
                .any(|identity| identity.module.as_deref() == Some("java.sql")
                    && identity.declaration == "sql.Driver")
        );
        assert!(type_names(positive.pack.as_ref().unwrap()).contains(&"sql.Driver"));

        write_sql("java.base");
        let mismatched = read_exact_source_set(root.path(), &paths, 16, 8, &limits).unwrap();
        let (partial, evidence) = JdkJmodSetPackProducer
            .produce_loaded_artifact_with_merge_evidence(
                &request(root.path()),
                &limits,
                None,
                &mismatched,
            );
        assert_eq!(partial.completeness, Completeness::Partial);
        assert!(!partial.loss_report.exhaustive);
        assert!(
            partial
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            partial
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.jmod.module_name_mismatch")
        );
        assert!(evidence.types.is_empty());
        assert_eq!(type_names(partial.pack.as_ref().unwrap()), ["base.Good"]);
    }

    #[test]
    fn module_references_accept_legal_names_and_preserve_export_visibility() {
        let descriptor = test_module_info_with_references(
            "java.sql",
            &["api"],
            &[("internal", "client$tools"), ("other", "client.𐐀")],
            &[("opened", "café.tools")],
            &["java.base", "client$tools", "client.𐐀", r"client\:tools"],
        );
        let supplementary = cesu8::to_java_cesu8("client.𐐀");
        assert!(
            descriptor
                .windows(supplementary.len())
                .any(|part| part == supplementary.as_ref())
        );
        let (module, exports) = parse_module_exports(&descriptor).unwrap();
        assert_eq!(module, "java.sql");
        assert!(exports.contains("api"));
        assert!(!exports.contains("internal"));
        assert!(!exports.contains("other"));
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        write_jmod(
            &jmods.join("java.sql.jmod"),
            &[
                ("classes/module-info.class", descriptor),
                ("classes/api/Public.class", sample_class("api/Public")),
                (
                    "classes/internal/Hidden.class",
                    sample_class("internal/Hidden"),
                ),
            ],
        );
        let production = produce(root.path(), &["jmods/java.sql.jmod"]);
        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:?}",
            production.diagnostics
        );
        assert!(production.loss_report.exhaustive);
        let names = type_names(production.pack.as_ref().unwrap());
        assert!(names.contains(&"api.Public"));
        assert!(!names.contains(&"internal.Hidden"));
    }

    #[test]
    fn module_references_reject_bad_names_and_bad_modified_utf8() {
        for bad in [
            "bad:name",
            "bad@name",
            "bad\\q",
            "bad\\",
            "bad\u{1f}name",
            "",
        ] {
            let descriptor = test_module_info_with_references(
                "java.base",
                &["api"],
                &[("hidden", bad)],
                &[],
                &[],
            );
            assert!(parse_module_exports(&descriptor).is_err(), "{bad:?}");
        }
        let mut descriptor = test_module_info_with_references(
            "java.base",
            &["api"],
            &[("hidden", "clientXtools")],
            &[],
            &[],
        );
        let position = descriptor
            .windows(b"clientXtools".len())
            .position(|window| window == b"clientXtools")
            .unwrap();
        descriptor[position + 6] = 0;
        assert!(parse_module_exports(&descriptor).is_err());
    }

    #[test]
    fn module_descriptor_requires_a_module_constant_for_its_identity() {
        let mut bytes = test_named_module_info_class_bytes("java.sql", &["java/sql"], &[]);
        let (name, exports) = parse_module_exports(&bytes).unwrap();
        assert_eq!(name, "java.sql");
        assert!(exports.contains("java.sql"));
        // The named fixture writes the CONSTANT_Module immediately after the
        // module's UTF-8 bytes. Replacing its tag with CONSTANT_Package makes
        // a structurally readable descriptor but not a valid module identity.
        let index = bytes
            .windows(b"java.sql".len())
            .position(|window| window == b"java.sql")
            .unwrap()
            + b"java.sql".len();
        assert_eq!(bytes[index], 19);
        bytes[index] = 20;
        assert!(parse_module_exports(&bytes).is_err());
    }

    #[test]
    fn module_descriptor_rejects_invalid_tables_and_versions() {
        let valid = test_named_module_info_class_bytes("java.sql", &["p"], &[]);
        assert!(parse_module_exports(&valid).is_ok());

        let mut old = valid.clone();
        old[6..8].copy_from_slice(&52u16.to_be_bytes());
        assert!(parse_module_exports(&old).is_err());

        let duplicate = test_named_module_info_class_bytes("java.sql", &["p", "p"], &[]);
        assert!(parse_module_exports(&duplicate).is_err());
        let invalid_package = test_named_module_info_class_bytes("java.sql", &["p//q"], &[]);
        assert!(parse_module_exports(&invalid_package).is_err());
        let mut open_module = test_named_module_info_class_bytes("java.sql", &[], &[("p", "m")]);
        let flags = open_module.len() - 24 + 2;
        open_module[flags..flags + 2].copy_from_slice(&0x0020u16.to_be_bytes());
        assert!(parse_module_exports(&open_module).is_err());

        // Turn the unqualified export into a qualified export whose target
        // index is zero, which cannot name a CONSTANT_Module.
        let mut bad_target = valid;
        let attribute_start = bad_target.len() - 22;
        bad_target[attribute_start - 4..attribute_start].copy_from_slice(&24u32.to_be_bytes());
        let target_count = bad_target.len() - 8;
        bad_target[target_count..target_count + 2].copy_from_slice(&1u16.to_be_bytes());
        bad_target.splice(target_count + 2..target_count + 2, [0, 0]);
        assert!(parse_module_exports(&bad_target).is_err());
    }

    #[test]
    fn duplicate_within_module_retains_the_first_candidate_and_its_members() {
        fn candidate(
            method: &str,
            limits: &ArtifactProducerLimits,
            diagnostics: &mut BoundedProducerDiagnostics,
        ) -> (TypeFact, Vec<MemberFact>) {
            let bytes = test_class_file_bytes(&TestClassFile {
                internal_name: "api/Shared",
                super_internal_name: "java/lang/Object",
                methods: &[TestClassMethod {
                    name: method,
                    descriptor: "()V",
                    is_static: false,
                }],
                private_nested: false,
            });
            let mut remaining = limits.max_records;
            let mut truncated = false;
            let JavaClassSurfaceOutcome::Declared(surface) = class_surface_including_private(
                "java.alpha.jmod",
                "classes/api/Shared.class",
                &bytes,
                &mut |_| Some(Vec::new()),
                limits.max_signature_depth,
                &mut remaining,
                &mut truncated,
                diagnostics,
                true,
            ) else {
                panic!("class surface")
            };
            let (mut types, members) =
                class_surface_facts(surface, limits.max_records, diagnostics);
            (types.pop().unwrap(), members)
        }
        let limits = ArtifactProducerLimits::default();
        for (first, second) in [("first", "second"), ("second", "first")] {
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let (first_type, first_members) = candidate(first, &limits, &mut diagnostics);
            let (second_type, second_members) = candidate(second, &limits, &mut diagnostics);
            let mut facts = ModuleFacts::default();
            facts.insert(first_type, first_members, &mut diagnostics);
            facts.insert(second_type, second_members, &mut diagnostics);
            assert_eq!(facts.types.len(), 1);
            assert!(facts.members.values().any(|member| member.name == first));
            assert!(!facts.members.values().any(|member| member.name == second));
        }
    }

    #[test]
    fn duplicate_type_members_stay_with_the_retained_module_in_both_input_orders() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let class = |name, method| {
            test_class_file_bytes(&TestClassFile {
                internal_name: name,
                super_internal_name: "java/lang/Object",
                methods: &[TestClassMethod {
                    name: method,
                    descriptor: "()V",
                    is_static: false,
                }],
                private_nested: false,
            })
        };
        let alpha_descriptor = test_named_module_info_class_bytes("java.alpha", &["api"], &[]);
        let beta_descriptor = test_named_module_info_class_bytes("java.beta", &["api"], &[]);
        write_jmod(
            &jmods.join("java.alpha.jmod"),
            &[
                ("classes/module-info.class", alpha_descriptor),
                ("classes/api/Shared.class", class("api/Shared", "fromAlpha")),
                (
                    "classes/api/OnlyAlpha.class",
                    class("api/OnlyAlpha", "alphaOnly"),
                ),
            ],
        );
        write_jmod(
            &jmods.join("java.beta.jmod"),
            &[
                ("classes/module-info.class", beta_descriptor),
                (
                    "classes/api/Shared.class",
                    test_class_file_bytes_with_access(
                        &TestClassFile {
                            internal_name: "api/Shared",
                            super_internal_name: "java/lang/Object",
                            methods: &[TestClassMethod {
                                name: "fromBeta",
                                descriptor: "()V",
                                is_static: false,
                            }],
                            private_nested: false,
                        },
                        TestClassAccess {
                            class: 0x0031,
                            methods: &[0x0001],
                            interfaces: &[],
                        },
                    ),
                ),
                (
                    "classes/api/OnlyBeta.class",
                    class("api/OnlyBeta", "betaOnly"),
                ),
            ],
        );
        for paths in [
            ["jmods/java.alpha.jmod", "jmods/java.beta.jmod"],
            ["jmods/java.beta.jmod", "jmods/java.alpha.jmod"],
        ] {
            let relative_paths = paths.iter().map(PathBuf::from).collect::<Vec<_>>();
            let limits = ArtifactProducerLimits::default();
            let artifact =
                read_exact_source_set(root.path(), &relative_paths, 16, 8, &limits).unwrap();
            let (mut loaded, record_limit_hit) =
                load_reachable_jmods(&artifact, &limits, None, false).unwrap();
            // Acquisition normalizes path order; reverse the assembled inputs
            // too, so the candidate-order control exercises both real orders.
            if paths[0].contains("beta") {
                loaded.reverse();
            }
            let production = JdkJmodSetPackProducer.assemble_loaded(
                &request(root.path()),
                &artifact,
                &limits,
                loaded,
                record_limit_hit,
                &mut super::super::external::JvmMergeEvidence::default(),
            );
            assert_eq!(production.completeness, Completeness::Partial);
            assert!(!production.loss_report.exhaustive);
            assert!(
                production
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "jdk.jmod.conflicting_type")
            );
            let pack = production.pack.unwrap();
            let alpha = pack
                .shards
                .iter()
                .find(|shard| shard.id == "declarations.jdk.java.alpha")
                .unwrap();
            let AuthoredPayload::DeclarationFacts { types, members, .. } = &alpha.payload else {
                panic!("declarations")
            };
            let shared = types.iter().find(|fact| fact.name == "api.Shared").unwrap();
            assert!(
                members
                    .iter()
                    .any(|member| member.owner == shared.id && member.name == "fromAlpha")
            );
            assert!(types.iter().any(|fact| fact.name == "api.OnlyAlpha"));
            let all_members = pack
                .shards
                .iter()
                .flat_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { members, .. } => members.as_slice(),
                    _ => &[],
                })
                .collect::<Vec<_>>();
            assert!(
                !all_members
                    .iter()
                    .any(|member| member.owner == shared.id && member.name == "fromBeta")
            );
            assert!(all_members.iter().any(|member| member.name == "betaOnly"));
            let all_types = pack
                .shards
                .iter()
                .flat_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                    _ => &[],
                })
                .collect::<Vec<_>>();
            assert_eq!(
                all_types.iter().filter(|fact| fact.id == shared.id).count(),
                1
            );
            assert!(all_types.iter().any(|fact| fact.name == "api.OnlyBeta"));
        }
    }

    #[test]
    fn jmod_retains_only_reachable_nonexported_ancestors() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let class = |name, parent| {
            test_class_file_bytes(&TestClassFile {
                internal_name: name,
                super_internal_name: parent,
                methods: &[],
                private_nested: false,
            })
        };
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                (
                    "classes/module-info.class",
                    test_module_info_class_bytes(&["api", "java/lang"], &[]),
                ),
                (
                    "classes/api/Public.class",
                    class("api/Public", "internal/Middle"),
                ),
                (
                    "classes/internal/Middle.class",
                    class("internal/Middle", "internal/Base"),
                ),
                (
                    "classes/internal/Base.class",
                    class("internal/Base", "java/lang/Object"),
                ),
                (
                    "classes/java/lang/Object.class",
                    class("java/lang/Object", "java/lang/Object"),
                ),
                (
                    "classes/internal/Unused.class",
                    class("internal/Unused", "java/lang/Object"),
                ),
            ],
        );
        let artifact = read_exact_source_set(
            root.path(),
            &[PathBuf::from("jmods/java.base.jmod")],
            16,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let production = JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(root.path()),
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
        );
        assert_eq!(production.completeness, Completeness::Complete);
        assert!(production.loss_report.exhaustive);
        assert!(production.loss_report.losses.is_empty());
        let pack = production.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
            panic!("declarations")
        };
        let public = types.iter().find(|fact| fact.name == "api.Public").unwrap();
        let middle = types
            .iter()
            .find(|fact| fact.name == "internal.Middle")
            .unwrap();
        let base = types
            .iter()
            .find(|fact| fact.name == "internal.Base")
            .unwrap();
        assert!(public.hierarchy.iter().any(|edge| matches!(&edge.target, brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. } if id == &middle.id)));
        assert!(middle.hierarchy.iter().any(|edge| matches!(&edge.target, brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. } if id == &base.id)));
        let marker = middle.jvm_hierarchy_only.as_ref().unwrap();
        assert_eq!(marker.module.as_deref(), Some("java.base"));
        assert_eq!(marker.package, "internal");
        assert_eq!(marker.declaration, middle.id);
        assert!(marker.enclosing.is_empty());
        assert!(!types.iter().any(|fact| fact.name == "internal.Unused"));
        let object = types
            .iter()
            .find(|fact| fact.name == "java.lang.Object")
            .unwrap();
        assert!(object.jvm_hierarchy_only.is_none());
        let inventory = base.jvm_inventory.as_ref().unwrap();
        assert!(inventory.supertypes_complete);
        assert!(inventory.supertypes.iter().any(|edge| matches!(
            &edge.target, brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. } if id == &object.id
        )));

        // A second, unreadable module could hide a duplicate target. Even
        // the intact module must not certify the apparently unique edge.
        fs::write(jmods.join("unknown.jmod"), b"invalid archive").unwrap();
        let partial_artifact = read_exact_source_set(
            root.path(),
            &[
                PathBuf::from("jmods/java.base.jmod"),
                PathBuf::from("jmods/unknown.jmod"),
            ],
            16,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let partial = JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(root.path()),
            &ArtifactProducerLimits::default(),
            None,
            &partial_artifact,
        );
        assert_eq!(partial.completeness, Completeness::Partial);
        assert!(!partial.loss_report.exhaustive);
        assert!(
            partial
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        let partial_pack = partial.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { types, .. } = &partial_pack.shards[0].payload
        else {
            panic!("declarations")
        };
        let public = types.iter().find(|fact| fact.name == "api.Public").unwrap();
        assert!(public.hierarchy.iter().any(|edge| matches!(&edge.target,
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. } if name == "internal.Middle")));
        assert!(!types.iter().any(|fact| fact.name == "internal.Middle"));
    }

    #[test]
    fn jmod_ignores_unreachable_bad_nonexported_class_but_opens_reachable_one() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let class = |name, parent| {
            test_class_file_bytes(&TestClassFile {
                internal_name: name,
                super_internal_name: parent,
                methods: &[],
                private_nested: false,
            })
        };
        let descriptor = test_module_info_class_bytes(&["api", "java/lang"], &[]);
        let public = class("api/Public", "java/lang/Object");
        let object = class("java/lang/Object", "java/lang/Object");
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                ("classes/module-info.class", descriptor.clone()),
                ("classes/api/Public.class", public),
                ("classes/java/lang/Object.class", object.clone()),
                ("classes/internal/Unsafe.class", b"invalid class".to_vec()),
            ],
        );
        let complete = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(
            complete.completeness,
            Completeness::Complete,
            "{:?}",
            complete.diagnostics
        );
        assert!(complete.loss_report.exhaustive);
        assert!(complete.loss_report.losses.is_empty());
        let reachable_public = class("api/Public", "internal/Unsafe");
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                ("classes/module-info.class", descriptor),
                ("classes/api/Public.class", reachable_public),
                ("classes/java/lang/Object.class", object),
                ("classes/internal/Unsafe.class", b"invalid class".to_vec()),
            ],
        );
        let partial = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(partial.completeness, Completeness::Partial);
        assert!(!partial.loss_report.exhaustive);
        assert!(
            partial
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
    }

    #[test]
    fn jmod_defers_members_of_unreachable_hidden_class_in_exported_package() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let descriptor = test_module_info_class_bytes(&["api", "java/lang"], &[]);
        let object = test_class_file_bytes(&TestClassFile {
            internal_name: "java/lang/Object",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        });
        let hidden = test_class_file_bytes_with_access(
            &TestClassFile {
                internal_name: "api/Hidden",
                super_internal_name: "java/lang/Object",
                methods: &[TestClassMethod {
                    name: "bad",
                    descriptor: "invalid",
                    is_static: false,
                }],
                private_nested: false,
            },
            TestClassAccess {
                class: 0x0020,
                methods: &[0x0001],
                interfaces: &[],
            },
        );
        let public = |parent| {
            test_class_file_bytes(&TestClassFile {
                internal_name: "api/Public",
                super_internal_name: parent,
                methods: &[],
                private_nested: false,
            })
        };
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                ("classes/module-info.class", descriptor.clone()),
                ("classes/java/lang/Object.class", object.clone()),
                ("classes/api/Public.class", public("java/lang/Object")),
                ("classes/api/Hidden.class", hidden.clone()),
            ],
        );
        let clean = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(
            clean.completeness,
            Completeness::Complete,
            "{:?}",
            clean.diagnostics
        );
        assert!(clean.loss_report.exhaustive);
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                ("classes/module-info.class", descriptor),
                ("classes/java/lang/Object.class", object),
                ("classes/api/Public.class", public("api/Hidden")),
                ("classes/api/Hidden.class", hidden),
            ],
        );
        let partial = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(partial.completeness, Completeness::Partial);
        assert!(!partial.loss_report.exhaustive);
    }

    #[test]
    fn hidden_spool_is_bounded_and_falls_back_on_corruption_or_cancellation() {
        let mut spool = HiddenClassSpool::new(4);
        let first = spool.store(b"abc", None).unwrap().unwrap();
        assert!(spool.store(b"de", None).unwrap().is_none());
        assert_eq!(
            spool.load(first, None).unwrap().as_deref(),
            Some(&b"abc"[..])
        );
        let file = spool.file.as_mut().unwrap();
        file.seek(SeekFrom::Start(first.offset)).unwrap();
        file.write_all(b"x").unwrap();
        assert!(spool.load(first, None).unwrap().is_none());
        assert!(spool.disabled);
        assert!(spool.store(b"a", None).unwrap().is_none());
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        assert!(spool.store(b"a", Some(&cancellation)).is_err());
        assert!(spool.load(first, Some(&cancellation)).is_err());
    }

    #[test]
    fn reached_local_root_is_not_read_twice_before_independent_hidden_parent() {
        if std::process::Command::new("javac")
            .arg("-version")
            .output()
            .is_err()
        {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("Public.java");
        let classes = root.path().join("classes");
        let jmods = root.path().join("jmods");
        fs::create_dir(&classes).unwrap();
        fs::create_dir(&jmods).unwrap();
        fs::write(
            &source,
            "package api; public class Public { void f() { class Local {} new Local(); } }",
        )
        .unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            std::process::Command::new("javac")
                .arg("-d")
                .arg(&classes)
                .arg(&source),
        );
        let mut entries = fs::read_dir(classes.join("api"))
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    format!("classes/api/{}", entry.file_name().to_string_lossy()),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let local = entries
            .iter()
            .find(|(_, bytes)| class_is_local_or_anonymous(bytes))
            .unwrap();
        let local_path = local.0.clone();
        let local_raw = local_path
            .strip_prefix("classes/")
            .unwrap()
            .strip_suffix(".class")
            .unwrap()
            .to_owned();
        let class = |name, parent| {
            test_class_file_bytes(&TestClassFile {
                internal_name: name,
                super_internal_name: parent,
                methods: &[],
                private_nested: false,
            })
        };
        entries.push((
            "classes/module-info.class".into(),
            test_module_info_class_bytes(&["api"], &[]),
        ));
        entries.push((
            "classes/api/Child.class".into(),
            class("api/Child", &local_raw),
        ));
        entries.push((
            "classes/api/Visible.class".into(),
            class("api/Visible", "internal/Hidden"),
        ));
        entries.push((
            "classes/internal/Hidden.class".into(),
            class("internal/Hidden", "java/lang/Object"),
        ));
        let byte_cap = entries
            .iter()
            .map(|(_, bytes)| bytes.len() as u64)
            .sum::<u64>()
            + 1;
        let refs = entries
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        let path = jmods.join("java.base.jmod");
        write_jmod(&path, &refs);
        let archive = ZipArchive::new(File::open(&path).unwrap()).unwrap();
        let index_of = |name: &str| {
            (0..archive.len())
                .find(|&index| archive.name_for_index(index).unwrap().unwrap().as_ref() == name)
                .unwrap()
        };
        let local_index = index_of(&local_path);
        let hidden_index = index_of("classes/internal/Hidden.class");
        let limits = ArtifactProducerLimits::default();
        let artifact = read_exact_source_set(
            root.path(),
            &[PathBuf::from("jmods/java.base.jmod")],
            16,
            8,
            &limits,
        )
        .unwrap();
        let (loaded, hit) =
            load_reachable_jmods_with_bounds(&artifact, &limits, None, false, byte_cap, 0, 0)
                .unwrap();
        let module = loaded
            .iter()
            .find(|module| module.module.as_deref() == Some("java.base"))
            .unwrap();
        assert_eq!(module.read_counts.get(&local_index), Some(&1));
        assert_eq!(module.read_counts.get(&hidden_index), Some(&1));
        assert!(
            module
                .surfaces
                .iter()
                .flat_map(|surface| &surface.types)
                .any(|fact| fact.name == "internal.Hidden")
        );
        assert!(
            module
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        let production = JdkJmodSetPackProducer.assemble_loaded(
            &request(root.path()),
            &artifact,
            &limits,
            loaded,
            hit,
            &mut super::super::external::JvmMergeEvidence::default(),
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.jmod.local_or_anonymous")
        );
        assert!(
            !production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.archive_bytes")
        );
    }

    #[test]
    fn inspected_hidden_parent_is_not_reinflated_across_modules_under_byte_cap() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let base_descriptor = test_named_module_info_class_bytes("java.alpha", &["p"], &[]);
        let other_descriptor = test_named_module_info_class_bytes("java.beta", &["q"], &[]);
        let hidden = test_class_file_bytes_with_access(
            &TestClassFile {
                internal_name: "p/Hidden",
                super_internal_name: "java/lang/Object",
                methods: &[],
                private_nested: false,
            },
            TestClassAccess {
                class: 0x0020,
                methods: &[],
                interfaces: &[],
            },
        );
        let visible = test_class_file_bytes(&TestClassFile {
            internal_name: "q/Visible",
            super_internal_name: "p/Hidden",
            methods: &[],
            private_nested: false,
        });
        for anchor_parent in ["p/Hidden", "java/lang/Object"] {
            let anchor = test_class_file_bytes(&TestClassFile {
                internal_name: "p/Anchor",
                super_internal_name: anchor_parent,
                methods: &[],
                private_nested: false,
            });
            let alpha_size = (base_descriptor.len() + hidden.len() + anchor.len()) as u64;
            let beta_size = (other_descriptor.len() + visible.len()) as u64;
            // Distinct bytes fit with a spare EOF byte, but a second inflate of
            // Hidden cannot fit in alpha's remaining budget.
            let byte_cap = alpha_size.max(beta_size) + 1;
            assert!(byte_cap < alpha_size + hidden.len() as u64);
            write_jmod(
                &jmods.join("java.alpha.jmod"),
                &[
                    ("classes/module-info.class", base_descriptor.clone()),
                    ("classes/p/Anchor.class", anchor),
                    ("classes/p/Hidden.class", hidden.clone()),
                ],
            );
            write_jmod(
                &jmods.join("java.beta.jmod"),
                &[
                    ("classes/module-info.class", other_descriptor.clone()),
                    ("classes/q/Visible.class", visible.clone()),
                ],
            );
            let limits = ArtifactProducerLimits::default();
            let artifact = read_exact_source_set(
                root.path(),
                &[
                    PathBuf::from("jmods/java.alpha.jmod"),
                    PathBuf::from("jmods/java.beta.jmod"),
                ],
                16,
                8,
                &limits,
            )
            .unwrap();
            for spool_cap in [MAX_JMOD_HIDDEN_SPOOL_BYTES, 0] {
                let (loaded, hit) = load_reachable_jmods_with_bounds(
                    &artifact,
                    &limits,
                    None,
                    false,
                    byte_cap,
                    spool_cap,
                    MAX_JMOD_DEFERRED_ANCESTRY_BYTES,
                )
                .unwrap();
                let production = JdkJmodSetPackProducer.assemble_loaded(
                    &request(root.path()),
                    &artifact,
                    &limits,
                    loaded,
                    hit,
                    &mut super::super::external::JvmMergeEvidence::default(),
                );
                if spool_cap == 0 {
                    assert_eq!(production.completeness, Completeness::Partial);
                    assert!(!production.loss_report.exhaustive);
                    assert!(
                        production
                            .loss_report
                            .losses
                            .iter()
                            .any(|loss| matches!(loss, ProductionLoss::Unscoped))
                    );
                    assert!(
                        production
                            .diagnostics
                            .iter()
                            .any(|d| d.code == "limit.archive_bytes")
                    );
                } else {
                    assert_eq!(
                        production.completeness,
                        Completeness::Complete,
                        "{anchor_parent}: {:?}",
                        production.diagnostics
                    );
                    assert!(production.loss_report.exhaustive);
                    let pack = production.pack.unwrap();
                    let types = pack
                        .shards
                        .iter()
                        .flat_map(|shard| match &shard.payload {
                            AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                            _ => &[],
                        })
                        .collect::<Vec<_>>();
                    let hidden = types.iter().find(|fact| fact.name == "p.Hidden").unwrap();
                    assert_eq!(
                        hidden
                            .jvm_hierarchy_only
                            .as_ref()
                            .unwrap()
                            .module
                            .as_deref(),
                        Some("java.alpha")
                    );
                    // q.Visible proves cross-module-only reachability in the
                    // second case; the first also covers a same-module root.
                    for name in ["p.Anchor", "q.Visible"] {
                        if name == "p.Anchor" && anchor_parent != "p/Hidden" {
                            continue;
                        }
                        let owner = types.iter().find(|fact| fact.name == name).unwrap();
                        assert!(owner.hierarchy.iter().any(|edge| matches!(&edge.target,
                            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. } if id == &hidden.id)));
                    }
                }
            }
        }
    }

    #[test]
    fn jmod_follows_hidden_ancestors_across_modules() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let class = |name, parent| {
            test_class_file_bytes(&TestClassFile {
                internal_name: name,
                super_internal_name: parent,
                methods: &[],
                private_nested: false,
            })
        };
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                (
                    "classes/module-info.class",
                    test_module_info_class_bytes(&["java/lang"], &[]),
                ),
                (
                    "classes/java/lang/Object.class",
                    class("java/lang/Object", "java/lang/Object"),
                ),
                (
                    "classes/internal/Hidden.class",
                    class("internal/Hidden", "java/lang/Object"),
                ),
            ],
        );
        write_jmod(
            &jmods.join("java.other.jmod"),
            &[
                (
                    "classes/module-info.class",
                    test_named_module_info_class_bytes("java.other", &["api"], &[]),
                ),
                (
                    "classes/api/Public.class",
                    class("api/Public", "internal/Hidden"),
                ),
            ],
        );
        let production = produce(
            root.path(),
            &["jmods/java.base.jmod", "jmods/java.other.jmod"],
        );
        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:?}",
            production.diagnostics
        );
        let pack = production.pack.unwrap();
        let all_types = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .collect::<Vec<_>>();
        let hidden = all_types
            .iter()
            .find(|fact| fact.name == "internal.Hidden")
            .unwrap();
        assert_eq!(
            hidden
                .jvm_hierarchy_only
                .as_ref()
                .unwrap()
                .module
                .as_deref(),
            Some("java.base")
        );
        let public = all_types
            .iter()
            .find(|fact| fact.name == "api.Public")
            .unwrap();
        assert!(public.hierarchy.iter().any(|edge| matches!(&edge.target,
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Declared { id, .. } if id == &hidden.id)));
    }

    #[test]
    fn required_ancestry_reservation_discards_optional_cache_once() {
        let mut cache = ReciprocalCache::default();
        cache.entries.insert("owner".to_owned(), HashMap::default());
        cache.charged = 30;
        let mut used = 80;
        assert!(reserve_required_ancestry(&mut used, 100, 40, &mut cache));
        assert_eq!(used, 90);
        assert_eq!(cache.charged, 0);
        assert!(cache.disabled && cache.entries.is_empty());
        assert!(!reserve_required_ancestry(&mut used, 100, 11, &mut cache));
        assert_eq!(used, 90);
    }

    #[test]
    fn jmod_omits_only_unreachable_proven_local_and_anonymous_classes() {
        if std::process::Command::new("javac")
            .arg("-version")
            .output()
            .is_err()
        {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("Public.java");
        let classes = root.path().join("classes");
        let jmods = root.path().join("jmods");
        fs::create_dir(&classes).unwrap();
        fs::create_dir(&jmods).unwrap();
        fs::write(&source, "package api; public class Public { class Host { public void f() { class Local { class Inner { class Deep {} } } new Local().new Inner().new Deep(); new Runnable() { public void run() {} }; } } }").unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            std::process::Command::new("javac")
                .arg("-d")
                .arg(&classes)
                .arg(&source),
        );
        let mut class_entries = fs::read_dir(classes.join("api"))
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    format!("classes/api/{}", entry.file_name().to_string_lossy()),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        class_entries.sort_by(|a, b| a.0.cmp(&b.0));
        let local_raw = class_entries
            .iter()
            .find(|(name, bytes)| {
                name.ends_with("Local.class") && class_is_local_or_anonymous(bytes)
            })
            .unwrap()
            .0
            .strip_prefix("classes/")
            .unwrap()
            .strip_suffix(".class")
            .unwrap()
            .to_owned();
        let nested = class_entries
            .iter()
            .find(|(name, _)| name.ends_with("$Inner.class"))
            .unwrap();
        assert_eq!(
            class_exact_raw_enclosing(&nested.1)
                .as_ref()
                .map(|enclosing| enclosing.outer.as_str()),
            Some(local_raw.as_str())
        );
        assert!(class_exact_enclosing(&nested.1).is_none());
        let nested_raw = nested
            .0
            .strip_prefix("classes/")
            .unwrap()
            .strip_suffix(".class")
            .unwrap()
            .to_owned();
        let nested_flags = class_exact_raw_enclosing(&nested.1).unwrap().member_flags;
        let local_bytes = class_entries
            .iter()
            .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
            .unwrap();
        assert_eq!(
            class_exact_member_links(&local_bytes.1, &local_raw)
                .unwrap()
                .get(&nested_raw),
            Some(&nested_flags)
        );
        let containing_raw = class_local_enclosing_owner(&local_bytes.1).unwrap();
        let deep_raw = class_entries
            .iter()
            .find(|(name, _)| name.ends_with("$Deep.class"))
            .unwrap()
            .0
            .strip_prefix("classes/")
            .unwrap()
            .strip_suffix(".class")
            .unwrap()
            .to_owned();
        assert!(class_entries.iter().any(|(name, bytes)| name.contains('$')
            && !name.ends_with("Local.class")
            && class_is_local_or_anonymous(bytes)));
        class_entries.push((
            "classes/module-info.class".into(),
            test_module_info_class_bytes(&["api", "java/lang"], &[]),
        ));
        class_entries.push((
            "classes/java/lang/Object.class".into(),
            test_class_file_bytes(&TestClassFile {
                internal_name: "java/lang/Object",
                super_internal_name: "java/lang/Object",
                methods: &[],
                private_nested: false,
            }),
        ));
        let refs = class_entries
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &refs);
        let clean = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(
            clean.completeness,
            Completeness::Complete,
            "{:?}",
            clean.diagnostics
        );
        assert!(clean.loss_report.exhaustive);
        // The descendant's reciprocal row is insufficient if its local
        // owner's actual containing class is absent, belongs to another
        // module, or has bytes for a different class.
        let containing_path = format!("classes/{containing_raw}.class");
        let containing = class_entries
            .iter()
            .find(|(name, _)| name == &containing_path)
            .unwrap()
            .1
            .clone();
        let missing_owner = class_entries
            .iter()
            .filter(|(name, _)| name != &containing_path)
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &missing_owner);
        let missing = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(missing.completeness, Completeness::Partial);
        assert!(!missing.loss_report.exhaustive);
        assert!(
            missing
                .diagnostics
                .iter()
                .any(|d| d.code == "jdk.jmod.enclosing_unknown"
                    && d.location.as_deref().is_some_and(
                        |location| location.ends_with(&format!("classes/{local_raw}.class"))
                    ))
        );

        let wrong_module = [
            (
                "classes/module-info.class",
                test_named_module_info_class_bytes("java.other", &["api"], &[]),
            ),
            (containing_path.as_str(), containing.clone()),
        ];
        write_jmod(&jmods.join("java.other.jmod"), &wrong_module);
        let wrong = produce(
            root.path(),
            &["jmods/java.base.jmod", "jmods/java.other.jmod"],
        );
        assert_eq!(wrong.completeness, Completeness::Partial);
        assert!(!wrong.loss_report.exhaustive);
        assert!(
            wrong
                .diagnostics
                .iter()
                .any(|d| d.code == "jdk.jmod.enclosing_unknown"
                    && d.location.as_deref().is_some_and(
                        |location| location.ends_with(&format!("classes/{local_raw}.class"))
                    ))
        );

        let mut wrong_bytes = class_entries.clone();
        wrong_bytes
            .iter_mut()
            .find(|(name, _)| name == &containing_path)
            .unwrap()
            .1 = sample_class("api/Wrong");
        let refs = wrong_bytes
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &refs);
        let wrong = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(wrong.completeness, Completeness::Partial);
        assert!(!wrong.loss_report.exhaustive);
        assert!(
            wrong
                .diagnostics
                .iter()
                .any(|d| d.code == "jdk.jmod.class_identity")
        );
        assert!(
            wrong
                .diagnostics
                .iter()
                .any(|d| d.code == "jdk.jmod.enclosing_unknown"
                    && d.location.as_deref().is_some_and(
                        |location| location.ends_with(&format!("classes/{local_raw}.class"))
                    ))
        );
        assert!(
            wrong
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        let refs = class_entries
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &refs);
        // A single aggregate ancestry budget spans modules, even though
        // ordinary declaration and diagnostic limits are unchanged.
        let other_source = root.path().join("Other.java");
        fs::write(&other_source, "package other; public class Other { private void unused() {} public void f() { class Local2 { class Inner2 {} } class Local3 { class Inner3 {} } new Local2().new Inner2(); new Local3().new Inner3(); } }").unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            std::process::Command::new("javac")
                .arg("-d")
                .arg(&classes)
                .arg(&other_source),
        );
        let mut other_entries = fs::read_dir(classes.join("other"))
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    format!("classes/other/{}", entry.file_name().to_string_lossy()),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        other_entries.sort_by(|a, b| a.0.cmp(&b.0));
        other_entries.push((
            "classes/module-info.class".into(),
            test_named_module_info_class_bytes("java.other", &["other"], &[]),
        ));
        let other_refs = other_entries
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.other.jmod"), &other_refs);
        fn ancestry_costs(entries: &[(String, Vec<u8>)]) -> (usize, usize) {
            let needed = entries
                .iter()
                .filter(|(_, bytes)| {
                    class_exact_enclosing(bytes).is_none() && !class_is_local_or_anonymous(bytes)
                })
                .filter_map(|(_, bytes)| class_exact_raw_enclosing(bytes).map(|link| link.outer))
                .collect::<HashSet<_>>();
            let mut required = 0usize;
            let mut optional = 0usize;
            for (path, bytes) in entries {
                let Some(raw) = path
                    .strip_prefix("classes/")
                    .and_then(|path| path.strip_suffix(".class"))
                else {
                    continue;
                };
                if class_exact_enclosing(bytes).is_some() {
                    continue;
                }
                if class_is_local_or_anonymous(bytes) {
                    if !needed.contains(raw) {
                        continue;
                    }
                    let (owner, method) = class_local_enclosing_method(bytes).unwrap();
                    required = required.saturating_add(local_ancestry_cost(
                        raw,
                        owner.capacity(),
                        &class_local_ancestor_claim(bytes),
                        &method,
                    ));
                } else if let Some(enclosing) = class_exact_raw_enclosing(bytes) {
                    let entry = directory::Entry {
                        module_index: 0,
                        archive_index: 0,
                        path: path.clone(),
                        exported: true,
                    };
                    required = required.saturating_add(deferred_enclosing_cost(&entry, &enclosing));
                } else {
                    continue;
                }
                if needed.contains(raw)
                    && let Some(links) = class_exact_member_links(bytes, raw)
                {
                    optional = optional.saturating_add(reciprocal_links_cost(raw, &links));
                }
            }
            (required, optional)
        }
        let (base_required, base_optional) = ancestry_costs(&class_entries);
        let (other_required, _) = ancestry_costs(&other_entries);
        let base_budget = base_required;
        let all_required_budget = base_required.saturating_add(other_required);
        assert!(base_budget > 0);
        assert!(base_optional > 0 && other_required >= base_optional);
        let paths = [
            PathBuf::from("jmods/java.base.jmod"),
            PathBuf::from("jmods/java.other.jmod"),
        ];
        let run = |max_diagnostics, ancestry_cap| {
            let limits = ArtifactProducerLimits {
                max_diagnostics,
                ..ArtifactProducerLimits::default()
            };
            let artifact = read_exact_source_set(root.path(), &paths, 16, 8, &limits).unwrap();
            let (loaded, hit) = load_reachable_jmods_with_bounds(
                &artifact,
                &limits,
                None,
                false,
                MAX_JMOD_TOTAL_CLASS_BYTES,
                MAX_JMOD_HIDDEN_SPOOL_BYTES,
                ancestry_cap,
            )
            .unwrap();
            JdkJmodSetPackProducer.assemble_loaded(
                &request(root.path()),
                &artifact,
                &limits,
                loaded,
                hit,
                &mut super::super::external::JvmMergeEvidence::default(),
            )
        };
        let ample = run(256, MAX_JMOD_DEFERRED_ANCESTRY_BYTES);
        assert_eq!(
            ample.completeness,
            Completeness::Complete,
            "{:?}",
            ample.diagnostics
        );
        assert!(ample.loss_report.exhaustive);
        // All required links fit, but any retained first-module optional
        // indices consume space needed by later module links. Eviction allows
        // charged owner rereads and preserves a complete receipt.
        let prioritized = run(256, all_required_budget);
        assert_eq!(
            prioritized.completeness,
            Completeness::Complete,
            "{:?}",
            prioritized.diagnostics
        );
        assert!(prioritized.loss_report.exhaustive);
        assert_eq!(
            format!("{:?}", prioritized.pack),
            format!("{:?}", ample.pack)
        );
        let prioritized_quiet = run(0, all_required_budget);
        assert_eq!(prioritized.loss_report, prioritized_quiet.loss_report);
        assert_eq!(
            format!("{:?}", prioritized.pack),
            format!("{:?}", prioritized_quiet.pack)
        );
        let capped = run(256, base_budget);
        let quiet = run(0, base_budget);
        assert_eq!(capped.completeness, Completeness::Partial);
        assert!(!capped.loss_report.exhaustive);
        assert!(
            capped
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            capped
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.jmod_enclosing_ancestry")
        );
        let names = type_names(
            capped
                .pack
                .as_ref()
                .expect("ordinary roots remain available"),
        );
        assert!(names.contains(&"api.Public"));
        assert!(names.contains(&"other.Other"));
        assert_eq!(capped.loss_report, quiet.loss_report);
        assert_eq!(format!("{:?}", capped.pack), format!("{:?}", quiet.pack));
        assert!(quiet.suppressed_diagnostics.total() > 0);

        // With no unresolved descendant, failure to cache already-proved
        // local and anonymous classes does not make the archive incomplete.
        let mut direct_only = class_entries
            .iter()
            .filter(|(name, _)| !name.ends_with("$Inner.class") && !name.ends_with("$Deep.class"))
            .cloned()
            .collect::<Vec<_>>();
        let write_direct = |entries: &[(String, Vec<u8>)]| {
            let refs = entries
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                .collect::<Vec<_>>();
            write_jmod(&jmods.join("java.base.jmod"), &refs);
        };
        let run_direct = |max_diagnostics| {
            let limits = ArtifactProducerLimits {
                max_diagnostics,
                ..ArtifactProducerLimits::default()
            };
            let artifact = read_exact_source_set(
                root.path(),
                &[PathBuf::from("jmods/java.base.jmod")],
                16,
                8,
                &limits,
            )
            .unwrap();
            let (loaded, hit) = load_reachable_jmods_with_bounds(
                &artifact,
                &limits,
                None,
                false,
                MAX_JMOD_TOTAL_CLASS_BYTES,
                MAX_JMOD_HIDDEN_SPOOL_BYTES,
                0,
            )
            .unwrap();
            JdkJmodSetPackProducer.assemble_loaded(
                &request(root.path()),
                &artifact,
                &limits,
                loaded,
                hit,
                &mut super::super::external::JvmMergeEvidence::default(),
            )
        };
        write_direct(&class_entries);
        let unretained_chain = run_direct(0);
        assert_eq!(unretained_chain.completeness, Completeness::Partial);
        assert!(!unretained_chain.loss_report.exhaustive);
        assert!(
            unretained_chain
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        write_direct(&direct_only);
        let direct = run_direct(256);
        let direct_quiet = run_direct(0);
        assert_eq!(
            direct.completeness,
            Completeness::Complete,
            "{:?}",
            direct.diagnostics
        );
        assert!(direct.loss_report.exhaustive);
        assert!(direct.loss_report.losses.is_empty());
        assert_eq!(direct.loss_report, direct_quiet.loss_report);
        assert_eq!(
            format!("{:?}", direct.pack),
            format!("{:?}", direct_quiet.pack)
        );

        direct_only.push((
            "classes/api/Child.class".into(),
            test_class_file_bytes(&TestClassFile {
                internal_name: "api/Child",
                super_internal_name: &local_raw,
                methods: &[],
                private_nested: false,
            }),
        ));
        write_direct(&direct_only);
        let required = run_direct(256);
        let required_quiet = run_direct(0);
        assert_eq!(required.completeness, Completeness::Partial);
        assert!(!required.loss_report.exhaustive);
        assert!(
            required
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            required
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.jmod.local_or_anonymous")
        );
        assert_eq!(required.loss_report, required_quiet.loss_report);
        assert_eq!(
            format!("{:?}", required.pack),
            format!("{:?}", required_quiet.pack)
        );
        assert!(required_quiet.suppressed_diagnostics.total() > 0);
        // The nested row is insufficient alone: its local owner must be
        // present and its own EnclosingMethod independently validated.
        let missing_owner = class_entries
            .iter()
            .filter(|(name, _)| name != &format!("classes/{local_raw}.class"))
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &missing_owner);
        let missing = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(missing.completeness, Completeness::Partial);
        assert!(!missing.loss_report.exhaustive);

        // A self row that names the right local outer but lies about the
        // member's own simple name cannot prove lexical ancestry.
        let mut forged_entries = class_entries.clone();
        let (_, forged) = forged_entries
            .iter_mut()
            .find(|(name, _)| name.ends_with("$Inner.class"))
            .unwrap();
        let tag = [1, 0, 5, b'I', b'n', b'n', b'e', b'r'];
        let offset = forged
            .windows(tag.len())
            .position(|window| window == tag)
            .unwrap();
        forged[offset + 3..offset + 8].copy_from_slice(b"Wrong");
        assert!(class_exact_raw_enclosing(forged).is_none());
        let forged_refs = forged_entries
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &forged_refs);
        let forged = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(forged.completeness, Completeness::Partial);
        assert!(!forged.loss_report.exhaustive);

        // A child with a perfectly matching self row and coincident binary
        // name is still unproved when the actual owner declares no member.
        let other_classes = root.path().join("owner-without-member");
        fs::create_dir(&other_classes).unwrap();
        fs::write(&source, "package api; public class Public { class Host { public void f() { class Local {} new Local(); } } }").unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            std::process::Command::new("javac")
                .arg("-d")
                .arg(&other_classes)
                .arg(&source),
        );
        let replacement = fs::read(other_classes.join(format!("{local_raw}.class"))).unwrap();
        assert!(class_is_local_or_anonymous(&replacement));
        assert!(
            !class_exact_member_links(&replacement, &local_raw)
                .unwrap()
                .contains_key(&nested_raw)
        );
        let mut forged_owner_entries = class_entries.clone();
        forged_owner_entries
            .iter_mut()
            .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
            .unwrap()
            .1 = replacement;
        let refs = forged_owner_entries
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &refs);
        let forged_owner = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(forged_owner.completeness, Completeness::Partial);
        assert!(!forged_owner.loss_report.exhaustive);

        // A local owner's duplicate or contradictory member rows must not
        // certify the child's otherwise consistent self declaration.
        fn fixture_utf8(pool: &mut Vec<u8>, text: &str) {
            pool.push(1);
            pool.extend_from_slice(&(text.len() as u16).to_be_bytes());
            pool.extend_from_slice(text.as_bytes());
        }
        fn fixture_class(pool: &mut Vec<u8>, name_index: u16) {
            pool.push(7);
            pool.extend_from_slice(&name_index.to_be_bytes());
        }
        fn local_owner_with_member_rows(
            owner: &str,
            child: &str,
            count: u16,
            flags: u16,
            self_enclosing: Option<bool>,
            cycle_owner: bool,
            method: Option<(&str, &str)>,
        ) -> Vec<u8> {
            let (host, _) = owner.rsplit_once('$').unwrap();
            let mut pool = Vec::new();
            fixture_utf8(&mut pool, owner);
            fixture_class(&mut pool, 1);
            fixture_utf8(&mut pool, "java/lang/Object");
            fixture_class(&mut pool, 3);
            fixture_utf8(
                &mut pool,
                if cycle_owner {
                    child
                } else if self_enclosing == Some(true) {
                    owner
                } else {
                    host
                },
            );
            fixture_class(&mut pool, 5);
            fixture_utf8(&mut pool, child);
            fixture_class(&mut pool, 7);
            fixture_utf8(&mut pool, "Inner");
            fixture_utf8(&mut pool, "Local");
            fixture_utf8(&mut pool, "EnclosingMethod");
            fixture_utf8(&mut pool, "InnerClasses");
            if let Some((name, descriptor)) = method {
                fixture_utf8(&mut pool, name);
                fixture_utf8(&mut pool, descriptor);
                pool.push(12);
                pool.extend_from_slice(&13u16.to_be_bytes());
                pool.extend_from_slice(&14u16.to_be_bytes());
            }
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&0xCAFEBABEu32.to_be_bytes());
            bytes.extend_from_slice(&0u16.to_be_bytes());
            bytes.extend_from_slice(&52u16.to_be_bytes());
            bytes.extend_from_slice(&(if method.is_some() { 16u16 } else { 13u16 }).to_be_bytes());
            bytes.extend_from_slice(&pool);
            for value in [0x0020u16, 2, 4, 0, 0, 0, 2, 11] {
                bytes.extend_from_slice(&value.to_be_bytes());
            }
            bytes.extend_from_slice(&4u32.to_be_bytes());
            for value in [
                if self_enclosing == Some(false) {
                    2u16
                } else {
                    6u16
                },
                if method.is_some() { 15 } else { 0 },
                12,
            ] {
                bytes.extend_from_slice(&value.to_be_bytes());
            }
            bytes.extend_from_slice(&(2u32 + 8 * (u32::from(count) + 1)).to_be_bytes());
            for value in [count + 1, 2, 0, 10, 0] {
                bytes.extend_from_slice(&value.to_be_bytes());
            }
            for _ in 0..count {
                for value in [8u16, 2, 9, flags] {
                    bytes.extend_from_slice(&value.to_be_bytes());
                }
            }
            bytes
        }
        for (rows, flags) in [(2, nested_flags), (1, nested_flags ^ 0x0001)] {
            let mut bad_entries = class_entries.clone();
            let owner = bad_entries
                .iter_mut()
                .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
                .unwrap();
            owner.1 = local_owner_with_member_rows(
                &local_raw,
                &nested_raw,
                rows,
                flags,
                None,
                false,
                None,
            );
            if rows == 1 {
                assert!(class_is_local_or_anonymous(&owner.1));
                assert_eq!(
                    class_exact_member_links(&owner.1, &local_raw)
                        .unwrap()
                        .get(&nested_raw),
                    Some(&flags)
                );
                assert_ne!(flags, nested_flags);
            } else {
                assert!(class_exact_member_links(&owner.1, &local_raw).is_none());
            }
            let refs = bad_entries
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                .collect::<Vec<_>>();
            write_jmod(&jmods.join("java.base.jmod"), &refs);
            let bad = produce(root.path(), &["jmods/java.base.jmod"]);
            assert_eq!(bad.completeness, Completeness::Partial);
            assert!(!bad.loss_report.exhaustive);
        }

        // The matching reciprocal member row cannot rescue a forged
        // EnclosingMethod that resolves to the class itself, whether it uses
        // this_class's slot or a distinct constant-pool slot with that name.
        let matching = local_owner_with_member_rows(
            &local_raw,
            &nested_raw,
            1,
            nested_flags,
            None,
            false,
            None,
        );
        assert!(class_is_local_or_anonymous(&matching));
        assert_eq!(
            class_exact_member_links(&matching, &local_raw)
                .unwrap()
                .get(&nested_raw),
            Some(&nested_flags)
        );
        // Preserve the reciprocal child while varying only the structured
        // enclosing method. An initializer, a method and a constructor are
        // valid; a field descriptor or malformed method must stay open.
        let max_rank = format!("({}Ljava/lang/Object;)V", "[".repeat(255));
        let excessive_rank = format!("({}Ljava/lang/Object;)V", "[".repeat(256));
        for (method, structurally_valid, proven) in [
            (None, true, true),
            (Some(("f", "()V")), true, true),
            (Some(("<init>", "()V")), true, false),
            (Some(("f", max_rank.as_str())), true, false),
            (Some(("f", "(I)V")), true, false),
            (Some(("missing", "()V")), true, false),
            (Some(("f", excessive_rank.as_str())), false, false),
            (Some(("f", "I")), false, false),
            (Some(("f", "()Vjunk")), false, false),
            (Some(("f", "(TT;)V")), false, false),
            (Some(("<clinit>", "()V")), false, false),
            (Some(("<init>", "()I")), false, false),
        ] {
            let mut entries = class_entries.clone();
            let owner = entries
                .iter_mut()
                .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
                .unwrap();
            owner.1 = local_owner_with_member_rows(
                &local_raw,
                &nested_raw,
                1,
                nested_flags,
                None,
                false,
                method,
            );
            assert_eq!(
                class_is_local_or_anonymous(&owner.1),
                structurally_valid,
                "{method:?}"
            );
            assert_eq!(
                class_exact_member_links(&owner.1, &local_raw).is_some(),
                structurally_valid,
                "{method:?}"
            );
            let refs = entries
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                .collect::<Vec<_>>();
            write_jmod(&jmods.join("java.base.jmod"), &refs);
            let result = produce(root.path(), &["jmods/java.base.jmod"]);
            if proven {
                assert_eq!(
                    result.completeness,
                    Completeness::Complete,
                    "{method:?}: {:?}",
                    result.diagnostics
                );
            } else {
                assert_eq!(result.completeness, Completeness::Partial, "{method:?}");
                assert!(!result.loss_report.exhaustive);
                assert!(
                    result
                        .loss_report
                        .losses
                        .iter()
                        .any(|loss| matches!(loss, ProductionLoss::Unscoped))
                );
            }
        }
        // Construct named Host variants without changing the local class or
        // its reciprocal child; each (flags, count) specifies an f()V method
        // and its number of parsable Code attributes.
        fn host_with_methods(
            containing_raw: &str,
            methods: &[(u16, u16)],
            local_raw: &str,
            local_simple: &str,
            local_rows: &[(u16, u16)],
        ) -> Vec<u8> {
            let mut pool = Vec::new();
            fixture_utf8(&mut pool, containing_raw); // 1
            fixture_class(&mut pool, 1); // 2
            fixture_utf8(&mut pool, "java/lang/Object"); // 3
            fixture_class(&mut pool, 3); // 4
            fixture_utf8(&mut pool, "api/Public"); // 5
            fixture_class(&mut pool, 5); // 6
            fixture_utf8(&mut pool, "Host"); // 7
            fixture_utf8(&mut pool, "InnerClasses"); // 8
            fixture_utf8(&mut pool, "f"); // 9
            fixture_utf8(&mut pool, "()V"); // 10
            fixture_utf8(&mut pool, "unused"); // 11
            fixture_utf8(&mut pool, "(I)V"); // 12
            fixture_utf8(&mut pool, "Code"); // 13
            fixture_utf8(&mut pool, local_raw); // 14
            fixture_class(&mut pool, 14); // 15
            fixture_utf8(&mut pool, local_simple); // 16
            let mut duplicate_host = Vec::new();
            duplicate_host.extend_from_slice(&0xCAFEBABEu32.to_be_bytes());
            duplicate_host.extend_from_slice(&0u16.to_be_bytes());
            duplicate_host.extend_from_slice(&52u16.to_be_bytes());
            duplicate_host.extend_from_slice(&17u16.to_be_bytes());
            duplicate_host.extend_from_slice(&pool);
            let class_flags = if methods.iter().any(|(flags, _)| flags & 0x0400 != 0) {
                0x0420u16
            } else {
                0x0020u16
            };
            for value in [class_flags, 2, 4, 0, 0, methods.len() as u16 + 1] {
                duplicate_host.extend_from_slice(&value.to_be_bytes());
            }
            for &(flags, code_count) in methods {
                for value in [flags, 9, 10, code_count] {
                    duplicate_host.extend_from_slice(&value.to_be_bytes());
                }
                for _ in 0..code_count {
                    duplicate_host.extend_from_slice(&13u16.to_be_bytes());
                    duplicate_host.extend_from_slice(&13u32.to_be_bytes());
                    duplicate_host.extend_from_slice(&0u16.to_be_bytes()); // max_stack
                    duplicate_host.extend_from_slice(&1u16.to_be_bytes()); // max_locals
                    duplicate_host.extend_from_slice(&1u32.to_be_bytes());
                    duplicate_host.push(0xb1); // return
                    duplicate_host.extend_from_slice(&0u16.to_be_bytes()); // exceptions
                    duplicate_host.extend_from_slice(&0u16.to_be_bytes()); // nested attributes
                }
            }
            for value in [0x0002u16, 11, 12, 0] {
                duplicate_host.extend_from_slice(&value.to_be_bytes());
            }
            for value in [1u16, 8] {
                duplicate_host.extend_from_slice(&value.to_be_bytes());
            }
            duplicate_host.extend_from_slice(&(10u32 + 8 * local_rows.len() as u32).to_be_bytes());
            for value in [1u16 + local_rows.len() as u16, 2, 6, 7, 0] {
                duplicate_host.extend_from_slice(&value.to_be_bytes());
            }
            for &(outer, flags) in local_rows {
                for value in [15u16, outer, 16, flags] {
                    duplicate_host.extend_from_slice(&value.to_be_bytes());
                }
            }
            duplicate_host
        }
        for (methods, proven) in [
            (&[(0x0002u16, 1u16)][..], true),
            (&[(0x0401u16, 0u16)][..], false),
            (&[(0x0102u16, 0u16)][..], false),
            (&[(0x0002u16, 0u16)][..], false),
            (&[(0x0002u16, 2u16)][..], false),
            (&[(0x0002u16, 1u16), (0x0401u16, 0u16)][..], false),
            (&[(0x0102u16, 0u16), (0x0002u16, 1u16)][..], false),
        ] {
            let mut duplicate_entries = class_entries.clone();
            duplicate_entries
                .iter_mut()
                .find(|(name, _)| name == &containing_path)
                .unwrap()
                .1 = host_with_methods(&containing_raw, methods, &local_raw, "Local", &[]);
            let refs = duplicate_entries
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                .collect::<Vec<_>>();
            write_jmod(&jmods.join("java.base.jmod"), &refs);
            let duplicate = produce(root.path(), &["jmods/java.base.jmod"]);
            if proven {
                assert_eq!(
                    duplicate.completeness,
                    Completeness::Complete,
                    "{:?}",
                    duplicate.diagnostics
                );
                assert!(duplicate.loss_report.exhaustive);
                continue;
            }
            assert_eq!(duplicate.completeness, Completeness::Partial);
            assert!(!duplicate.loss_report.exhaustive);
            assert!(
                duplicate
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "jdk.jmod.enclosing_unknown"
                        && d.location
                            .as_deref()
                            .is_some_and(|location| location
                                .ends_with(&format!("classes/{local_raw}.class"))))
            );
        }
        // A host row is optional, but any asserted row must agree with the
        // local's independently validated self row, including initializers.
        let local_bytes = &class_entries
            .iter()
            .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
            .unwrap()
            .1;
        let Some(BinaryAncestorClaim::Local {
            name: Some(local_simple),
            flags: local_flags,
        }) = class_local_ancestor_claim(local_bytes)
        else {
            panic!("javac local self row")
        };
        let absent = Vec::new();
        let matching = vec![(0, local_flags)];
        let wrong_flags = vec![(0, local_flags ^ 1)];
        let member = vec![(2, local_flags)];
        let duplicate = vec![(0, local_flags), (0, local_flags)];
        for initializer in [false, true] {
            for (rows, simple, proven) in [
                (&absent, local_simple.as_str(), true),
                (&matching, local_simple.as_str(), true),
                (&wrong_flags, local_simple.as_str(), false),
                (&member, local_simple.as_str(), false),
                (&duplicate, local_simple.as_str(), false),
                (&matching, "Wrong", false),
            ] {
                let mut entries = class_entries.clone();
                entries
                    .iter_mut()
                    .find(|(name, _)| name == &containing_path)
                    .unwrap()
                    .1 =
                    host_with_methods(&containing_raw, &[(0x0002, 1)], &local_raw, simple, rows);
                if initializer {
                    entries
                        .iter_mut()
                        .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
                        .unwrap()
                        .1 = local_owner_with_member_rows(
                        &local_raw,
                        &nested_raw,
                        1,
                        nested_flags,
                        None,
                        false,
                        None,
                    );
                }
                let refs = entries
                    .iter()
                    .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                    .collect::<Vec<_>>();
                write_jmod(&jmods.join("java.base.jmod"), &refs);
                let result = produce(root.path(), &["jmods/java.base.jmod"]);
                assert_eq!(
                    result.completeness,
                    if proven {
                        Completeness::Complete
                    } else {
                        Completeness::Partial
                    },
                    "initializer={initializer}, rows={rows:?}, name={simple}: {:?}",
                    result.diagnostics
                );
                assert_eq!(result.loss_report.exhaustive, proven);
                if !proven {
                    assert!(
                        result
                            .loss_report
                            .losses
                            .iter()
                            .any(|loss| matches!(loss, ProductionLoss::Unscoped))
                    );
                }
            }
        }
        // A malformed asserted host name and an asserted host row with no
        // independently available local self row are both uncertifiable.
        for missing_self in [false, true] {
            let mut entries = class_entries.clone();
            let mut host = host_with_methods(
                &containing_raw,
                &[(0x0002, 1)],
                &local_raw,
                &local_simple,
                &matching,
            );
            if !missing_self {
                let end = host.len();
                host[end - 4..end - 2].copy_from_slice(&2u16.to_be_bytes()); // Class, not Utf8
            }
            entries
                .iter_mut()
                .find(|(name, _)| name == &containing_path)
                .unwrap()
                .1 = host;
            if missing_self {
                let mut local = local_owner_with_member_rows(
                    &local_raw,
                    &nested_raw,
                    1,
                    nested_flags,
                    None,
                    false,
                    None,
                );
                let end = local.len();
                local[end - 22..end - 18].copy_from_slice(&10u32.to_be_bytes());
                local[end - 18..end - 16].copy_from_slice(&1u16.to_be_bytes());
                local.drain(end - 16..end - 8);
                assert!(class_is_local_or_anonymous(&local));
                assert!(class_local_ancestor_claim(&local).is_none());
                entries
                    .iter_mut()
                    .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
                    .unwrap()
                    .1 = local;
            }
            let refs = entries
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                .collect::<Vec<_>>();
            write_jmod(&jmods.join("java.base.jmod"), &refs);
            let result = produce(root.path(), &["jmods/java.base.jmod"]);
            assert_eq!(result.completeness, Completeness::Partial);
            assert!(!result.loss_report.exhaustive);
            assert!(
                result
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
        }
        for duplicate_slot in [false, true] {
            let mut bad_entries = class_entries.clone();
            let owner = bad_entries
                .iter_mut()
                .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
                .unwrap();
            owner.1 = local_owner_with_member_rows(
                &local_raw,
                &nested_raw,
                1,
                nested_flags,
                Some(duplicate_slot),
                false,
                None,
            );
            assert!(!class_is_local_or_anonymous(&owner.1));
            assert!(class_exact_member_links(&owner.1, &local_raw).is_none());
            let refs = bad_entries
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                .collect::<Vec<_>>();
            write_jmod(&jmods.join("java.base.jmod"), &refs);
            let bad = produce(root.path(), &["jmods/java.base.jmod"]);
            assert_eq!(bad.completeness, Completeness::Partial);
            assert!(!bad.loss_report.exhaustive);
            assert!(
                bad.loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
        }

        // The owner's reciprocal member row matches the real javac child,
        // but its EnclosingMethod falsely points back to that child. Neither
        // the local seed nor its member may be silently excluded as proven.
        let mut cycle_entries = class_entries.clone();
        let owner = cycle_entries
            .iter_mut()
            .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
            .unwrap();
        owner.1 = local_owner_with_member_rows(
            &local_raw,
            &nested_raw,
            1,
            nested_flags,
            None,
            true,
            None,
        );
        assert!(class_is_local_or_anonymous(&owner.1));
        assert!(class_exact_enclosing(&owner.1).is_none());
        assert!(class_exact_raw_enclosing(&owner.1).is_none());
        // Named identity deliberately excludes local classes.
        assert!(class_declared_identity(&owner.0, &owner.1).is_none());
        assert!(binary_hierarchy_evidence(&owner.1).is_some());
        assert!(!jmod_local_owner_is_ancestral(&owner.1, &owner.0));
        let mut wrong_package_entries = class_entries.clone();
        let wrong = wrong_package_entries
            .iter_mut()
            .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
            .unwrap();
        wrong.1 = local_owner_with_member_rows(
            &local_raw,
            "other/Owner",
            1,
            nested_flags,
            None,
            true,
            None,
        );
        assert!(class_is_local_or_anonymous(&wrong.1));
        assert!(!jmod_local_owner_is_ancestral(&wrong.1, &wrong.0));
        for entries in [&cycle_entries, &wrong_package_entries] {
            for include_child in [true, false] {
                let refs = entries
                    .iter()
                    .filter(|(name, _)| {
                        include_child
                            || (!name.ends_with("$Inner.class") && !name.ends_with("$Deep.class"))
                    })
                    .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                    .collect::<Vec<_>>();
                write_jmod(&jmods.join("java.base.jmod"), &refs);
                let result = produce(root.path(), &["jmods/java.base.jmod"]);
                assert_eq!(result.completeness, Completeness::Partial);
                assert!(!result.loss_report.exhaustive);
                assert!(
                    result
                        .loss_report
                        .losses
                        .iter()
                        .any(|loss| matches!(loss, ProductionLoss::Unscoped))
                );
                assert!(result.diagnostics.iter().any(|diagnostic| diagnostic.code
                    == "jdk.jmod.enclosing_unknown"
                    && diagnostic.location.as_deref().is_some_and(|location| {
                        location.ends_with(&format!("classes/{local_raw}.class"))
                    })));
            }
        }

        // The child claims that its actual method-local owner is a named
        // member of Host; its next enclosing row is deliberately absent.
        // Its own self row and binary spelling remain otherwise consistent.
        fn contradictory_child(
            child: &str,
            outer: &str,
            child_simple: &str,
            outer_simple: Option<&str>,
            child_flags: u16,
            outer_flags: u16,
        ) -> Vec<u8> {
            let (grandparent, local_simple) = outer.rsplit_once('$').unwrap();
            let mut pool = Vec::new();
            fixture_utf8(&mut pool, child);
            fixture_class(&mut pool, 1);
            fixture_utf8(&mut pool, "java/lang/Object");
            fixture_class(&mut pool, 3);
            fixture_utf8(&mut pool, outer);
            fixture_class(&mut pool, 5);
            fixture_utf8(&mut pool, grandparent);
            fixture_class(&mut pool, 7);
            fixture_utf8(&mut pool, child_simple);
            fixture_utf8(&mut pool, outer_simple.unwrap_or(local_simple));
            fixture_utf8(&mut pool, "InnerClasses");
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&0xCAFEBABEu32.to_be_bytes());
            bytes.extend_from_slice(&0u16.to_be_bytes());
            bytes.extend_from_slice(&52u16.to_be_bytes());
            bytes.extend_from_slice(&12u16.to_be_bytes());
            bytes.extend_from_slice(&pool);
            for value in [0x0021u16, 2, 4, 0, 0, 0, 1, 11] {
                bytes.extend_from_slice(&value.to_be_bytes());
            }
            bytes.extend_from_slice(&18u32.to_be_bytes());
            for value in [2u16, 2, 6, 9, child_flags, 6, 8, 10, outer_flags] {
                bytes.extend_from_slice(&value.to_be_bytes());
            }
            bytes
        }
        let mut contradictory = class_entries.clone();
        let (_, bytes) = contradictory
            .iter_mut()
            .find(|(name, _)| name.ends_with("$Inner.class"))
            .unwrap();
        *bytes = contradictory_child(&nested_raw, &local_raw, "Inner", None, 1, 1);
        let claim = class_exact_raw_enclosing(bytes).expect("valid immediate child link");
        assert!(
            claim
                .ancestor_claims
                .iter()
                .any(|(owner, expected)| owner == &local_raw
                    && matches!(expected, BinaryAncestorClaim::Member { .. }))
        );
        assert!(class_exact_enclosing(bytes).is_none());
        let refs = contradictory
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &refs);
        let partial = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(partial.completeness, Completeness::Partial);
        assert!(!partial.loss_report.exhaustive);

        // The deep member's own link is genuine, but its copy of Inner's
        // access flags contradicts both Inner's self row and Local's
        // reciprocal row. The complete javac fixture above is the control.
        let deep_flags = class_entries
            .iter()
            .find(|(name, _)| name.ends_with("$Deep.class"))
            .and_then(|(_, bytes)| class_exact_raw_enclosing(bytes))
            .unwrap()
            .member_flags;
        let mut bad_flags = class_entries.clone();
        let bytes = &mut bad_flags
            .iter_mut()
            .find(|(name, _)| name.ends_with("$Deep.class"))
            .unwrap()
            .1;
        *bytes = contradictory_child(
            &deep_raw,
            &nested_raw,
            "Deep",
            None,
            deep_flags,
            nested_flags ^ 1,
        );
        let claim = class_exact_raw_enclosing(bytes).unwrap();
        assert!(
            claim
                .ancestor_claims
                .iter()
                .any(|(owner, expected)| owner == &nested_raw
                    && *expected
                        == BinaryAncestorClaim::Member {
                            outer: local_raw.clone(),
                            flags: nested_flags ^ 1
                        })
        );
        let refs = bad_flags
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &refs);
        let partial = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(partial.completeness, Completeness::Partial);
        assert!(!partial.loss_report.exhaustive);

        // A local ancestor claim must also agree with that class's own row.
        let local = class_entries
            .iter()
            .find(|(name, _)| name == &format!("classes/{local_raw}.class"))
            .unwrap();
        let Some(BinaryAncestorClaim::Local {
            name: Some(local_name),
            flags: local_flags,
        }) = class_local_ancestor_claim(&local.1)
        else {
            panic!("javac local self row")
        };
        let mut bad_local = class_entries.clone();
        let bytes = &mut bad_local
            .iter_mut()
            .find(|(name, _)| name.ends_with("$Inner.class"))
            .unwrap()
            .1;
        *bytes = contradictory_child(
            &nested_raw,
            &local_raw,
            "Inner",
            Some(&local_name),
            nested_flags,
            local_flags ^ 1,
        );
        let end = bytes.len();
        bytes[end - 6..end - 4].copy_from_slice(&0u16.to_be_bytes());
        let claim = class_exact_raw_enclosing(bytes).unwrap();
        assert!(
            claim
                .ancestor_claims
                .iter()
                .any(|(owner, expected)| owner == &local_raw
                    && *expected
                        == BinaryAncestorClaim::Local {
                            name: Some(local_name.clone()),
                            flags: local_flags ^ 1
                        })
        );
        let refs = bad_local
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone()))
            .collect::<Vec<_>>();
        write_jmod(&jmods.join("java.base.jmod"), &refs);
        let partial = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(partial.completeness, Completeness::Partial);
        assert!(!partial.loss_report.exhaustive);

        for parent in [&local_raw, &nested_raw, &deep_raw] {
            class_entries.push((
                "classes/api/Child.class".into(),
                test_class_file_bytes(&TestClassFile {
                    internal_name: "api/Child",
                    super_internal_name: parent,
                    methods: &[],
                    private_nested: false,
                }),
            ));
            let refs = class_entries
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                .collect::<Vec<_>>();
            write_jmod(&jmods.join("java.base.jmod"), &refs);
            let partial = produce(root.path(), &["jmods/java.base.jmod"]);
            assert_eq!(partial.completeness, Completeness::Partial);
            assert!(!partial.loss_report.exhaustive);
            assert!(
                partial
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
            assert!(
                partial
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == "jdk.jmod.local_or_anonymous")
            );
            let capped_reachable = run(0, 0);
            assert_eq!(capped_reachable.completeness, Completeness::Partial);
            assert!(!capped_reachable.loss_report.exhaustive);
            assert!(
                capped_reachable
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
            class_entries.pop();
        }
    }

    #[test]
    fn enclosing_method_queries_count_only_exact_declarations() {
        let methods = [
            TestClassMethod {
                name: "f",
                descriptor: "()V",
                is_static: false,
            },
            TestClassMethod {
                name: "f",
                descriptor: "()V",
                is_static: false,
            },
            TestClassMethod {
                name: "f",
                descriptor: "(I)V",
                is_static: false,
            },
            TestClassMethod {
                name: "unrelated",
                descriptor: "()V",
                is_static: false,
            },
        ];
        let bytes = test_class_file_bytes_with_access(
            &TestClassFile {
                internal_name: "api/Host",
                super_internal_name: "java/lang/Object",
                methods: &methods,
                private_nested: false,
            },
            TestClassAccess {
                class: 0x0021,
                methods: &[0x0002, 0x0002, 0x0002, 0x0001],
                interfaces: &[],
            },
        );
        let mut queries = HashMap::default();
        queries.insert(
            "f".to_owned(),
            HashMap::from_iter([
                ("()V".to_owned(), 0),
                ("(I)V".to_owned(), 0),
                ("(J)V".to_owned(), 0),
            ]),
        );
        queries.insert(
            "missing".to_owned(),
            HashMap::from_iter([("()V".to_owned(), 0)]),
        );
        class_count_queried_methods(&bytes, &mut queries, None).unwrap();
        assert_eq!(queries["f"]["()V"], 2);
        // This fixture has no Code attributes, so even its unique overload
        // cannot prove an enclosing method.
        assert_eq!(queries["f"]["(I)V"], 2);
        assert_eq!(queries["f"]["(J)V"], 0);
        assert_eq!(queries["missing"]["()V"], 0);
        assert!(!queries.contains_key("unrelated"));
    }

    #[test]
    fn nested_local_owner_does_not_anchor_a_deferred_subtree() {
        if std::process::Command::new("javac")
            .arg("-version")
            .output()
            .is_err()
        {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("Root.java");
        let classes = root.path().join("classes");
        let jmods = root.path().join("jmods");
        fs::create_dir(&classes).unwrap();
        fs::create_dir(&jmods).unwrap();
        fs::write(&source, "package api; public class Root { void f() { class B { void g() { class A { class Inner {} } new A().new Inner(); } } new B().g(); } }").unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            std::process::Command::new("javac")
                .arg("-d")
                .arg(&classes)
                .arg(&source),
        );
        let mut entries = fs::read_dir(classes.join("api"))
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    format!("classes/api/{}", entry.file_name().to_string_lossy()),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let local = entries
            .iter()
            .find(|(name, bytes)| name.ends_with("A.class") && class_is_local_or_anonymous(bytes))
            .unwrap();
        let local_path = local.0.clone();
        let owner = class_local_enclosing_owner(&local.1).unwrap();
        let owner_bytes = &entries
            .iter()
            .find(|(name, _)| name == &format!("classes/{owner}.class"))
            .unwrap()
            .1;
        assert!(class_is_local_or_anonymous(owner_bytes));
        let missing = format!(
            "classes/{}.class",
            class_local_enclosing_owner(owner_bytes).unwrap()
        );
        entries.push((
            "classes/module-info.class".into(),
            test_module_info_class_bytes(&["api", "java/lang"], &[]),
        ));
        entries.push((
            "classes/java/lang/Object.class".into(),
            sample_class("java/lang/Object"),
        ));
        entries.push((
            "classes/api/Public.class".into(),
            sample_class("api/Public"),
        ));
        for remove_outer in [false, true] {
            let refs = entries
                .iter()
                .filter(|(name, _)| !remove_outer || name != &missing)
                .map(|(name, bytes)| (name.as_str(), bytes.clone()))
                .collect::<Vec<_>>();
            write_jmod(&jmods.join("java.base.jmod"), &refs);
            let result = produce(root.path(), &["jmods/java.base.jmod"]);
            assert_eq!(result.completeness, Completeness::Partial);
            assert!(!result.loss_report.exhaustive);
            assert!(
                result
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
            assert!(result.diagnostics.iter().any(|d| {
                d.code == "jdk.jmod.enclosing_unknown"
                    && d.location
                        .as_deref()
                        .is_some_and(|location| location.ends_with(&local_path))
            }));
        }
    }

    #[test]
    fn jmod_mismatched_class_path_withholds_all_certified_evidence() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let class = |name, parent| {
            test_class_file_bytes(&TestClassFile {
                internal_name: name,
                super_internal_name: parent,
                methods: &[],
                private_nested: false,
            })
        };
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                (
                    "classes/module-info.class",
                    test_module_info_class_bytes(&["api"], &[]),
                ),
                (
                    "classes/api/Public.class",
                    class("api/Public", "internal/Middle"),
                ),
                // A misleading locator is not an identity for these class bytes.
                (
                    "classes/internal/Middle.class",
                    class("internal/Other", "java/lang/Object"),
                ),
            ],
        );
        let artifact = read_exact_source_set(
            root.path(),
            &[PathBuf::from("jmods/java.base.jmod")],
            16,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let (production, evidence) = JdkJmodSetPackProducer
            .produce_loaded_artifact_with_merge_evidence(
                &request(root.path()),
                &ArtifactProducerLimits::default(),
                None,
                &artifact,
            );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.jmod.class_identity")
        );
        assert!(evidence.types.is_empty());
        let pack = production.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
            panic!("declarations")
        };
        let public = types.iter().find(|fact| fact.name == "api.Public").unwrap();
        assert!(public.hierarchy.iter().any(|edge| matches!(&edge.target,
            brokk_bifrost_analysis::analyzer::semantic_model::TypeRef::Named { name, .. } if name == "internal.Middle")));
        assert!(
            !types
                .iter()
                .any(|fact| fact.name == "internal.Other" || fact.name == "internal.Middle")
        );
    }

    #[test]
    fn informational_diagnostic_does_not_change_jmod_authority() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[("classes/api/Owner.class", sample_class("api/Owner"))],
        );
        let limits = ArtifactProducerLimits::default();
        let artifact = read_exact_source_set(
            root.path(),
            &[PathBuf::from("jmods/java.base.jmod")],
            16,
            8,
            &limits,
        )
        .unwrap();
        let assemble = |note: bool| {
            let (mut loaded, stopped) =
                load_reachable_jmods(&artifact, &limits, None, false).unwrap();
            if note {
                loaded[0].read_diagnostics.push(ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Warning,
                    code: "test.informational".into(),
                    location: None,
                    source_entry: None,
                    declaration: None,
                    message: "informational only".into(),
                });
            }
            let mut evidence = super::super::external::JvmMergeEvidence::default();
            let production = JdkJmodSetPackProducer.assemble_loaded(
                &request(root.path()),
                &artifact,
                &limits,
                loaded,
                stopped,
                &mut evidence,
            );
            (production, evidence)
        };
        let (baseline, baseline_evidence) = assemble(false);
        let (with_note, note_evidence) = assemble(true);
        assert_eq!(with_note.diagnostics.len(), 1);
        assert!(baseline.loss_report.exhaustive);
        assert_eq!(baseline.loss_report, with_note.loss_report);
        assert_eq!(baseline.completeness, with_note.completeness);
        assert_eq!(
            format!("{:?}", baseline.pack),
            format!("{:?}", with_note.pack)
        );
        assert_eq!(
            format!("{:?}", baseline_evidence),
            format!("{:?}", note_evidence)
        );
        assert!(!note_evidence.types.is_empty());
    }

    #[test]
    fn duplicate_nonpublic_member_identity_stays_open_at_all_diagnostic_caps() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let path = jmods.join("java.base.jmod");
        let methods = [
            TestClassMethod {
                name: "value",
                descriptor: "()V",
                is_static: false,
            },
            TestClassMethod {
                name: "value",
                descriptor: "()V",
                is_static: false,
            },
        ];
        for accesses in [[0x0002, 0x0002], [0x0001, 0x0002]] {
            let class = test_class_file_bytes_with_access(
                &TestClassFile {
                    internal_name: "api/Owner",
                    super_internal_name: "java/lang/Object",
                    methods: &methods,
                    private_nested: false,
                },
                TestClassAccess {
                    class: 0x0021,
                    methods: &accesses,
                    interfaces: &[],
                },
            );
            write_jmod(&path, &[("classes/api/Owner.class", class)]);
            let produce_with_cap = |max_diagnostics| {
                let limits = ArtifactProducerLimits {
                    max_diagnostics,
                    ..ArtifactProducerLimits::default()
                };
                let artifact = read_exact_source_set(
                    root.path(),
                    &[PathBuf::from("jmods/java.base.jmod")],
                    16,
                    8,
                    &limits,
                )
                .unwrap();
                JdkJmodSetPackProducer.produce_loaded_artifact_with_merge_evidence(
                    &request(root.path()),
                    &limits,
                    None,
                    &artifact,
                )
            };
            let (retained, evidence) = produce_with_cap(256);
            let (quiet, quiet_evidence) = produce_with_cap(0);
            assert!(!retained.loss_report.exhaustive);
            assert!(
                retained
                    .loss_report
                    .losses
                    .contains(&ProductionLoss::Unscoped)
            );
            assert!(evidence.types.is_empty());
            assert_eq!(retained.loss_report, quiet.loss_report);
            assert_eq!(retained.completeness, quiet.completeness);
            assert_eq!(format!("{:?}", retained.pack), format!("{:?}", quiet.pack));
            assert_eq!(format!("{:?}", evidence), format!("{:?}", quiet_evidence));
            assert!(quiet.suppressed_diagnostics.total() > 0);
        }
    }

    #[test]
    fn suppressed_generic_method_signature_loss_keeps_jmod_receipt_and_family_open() {
        use crate::analyzer::jvm::external::{TestClassGenerics, write_test_generic_class_jar};

        fn class_bytes(root: &Path, malformed: bool) -> Vec<u8> {
            let path = root.join(if malformed {
                "malformed.jar"
            } else {
                "plain.jar"
            });
            let methods = [TestClassMethod {
                name: "target",
                descriptor: "()Ljava/lang/String;",
                is_static: false,
            }];
            let owner = TestClassFile {
                internal_name: "api/Owner",
                super_internal_name: "java/lang/Object",
                methods: &methods,
                private_nested: false,
            };
            let method_signatures: &[&str] = if malformed { &["malformed"] } else { &[] };
            write_test_generic_class_jar(
                &path,
                &[(
                    &owner,
                    TestClassGenerics {
                        method_signatures,
                        ..TestClassGenerics::default()
                    },
                )],
            );
            let mut archive = ZipArchive::new(File::open(path).unwrap()).unwrap();
            let mut entry = archive.by_name("api/Owner.class").unwrap();
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut bytes).unwrap();
            bytes
        }
        fn target_family(production: &ArtifactProduction) -> (bool, bool) {
            let pack = production.pack.as_ref().expect("owner remains inspectable");
            let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
            else {
                panic!("declaration facts")
            };
            let owner = types.iter().find(|fact| fact.name == "api.Owner").unwrap();
            let target = members
                .iter()
                .find(|member| member.owner == owner.id && member.name == "target")
                .unwrap();
            (
                owner.jvm_inventory.as_ref().unwrap().callables_complete,
                target.callable_family_complete,
            )
        }
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let path = jmods.join("java.base.jmod");
        write_jmod(
            &path,
            &[("classes/api/Owner.class", class_bytes(root.path(), false))],
        );
        let normal_limits = ArtifactProducerLimits::default();
        let quiet_limits = ArtifactProducerLimits {
            max_diagnostics: 0,
            ..normal_limits
        };
        let produce_with_limits = |limits: &ArtifactProducerLimits| {
            let artifact = read_exact_source_set(
                root.path(),
                &[PathBuf::from("jmods/java.base.jmod")],
                16,
                8,
                limits,
            )
            .unwrap();
            JdkJmodSetPackProducer.produce_loaded_artifact_with_merge_evidence(
                &request(root.path()),
                limits,
                None,
                &artifact,
            )
        };
        let (clean, clean_evidence) = produce_with_limits(&normal_limits);
        assert_eq!(
            clean.completeness,
            Completeness::Complete,
            "{:?}",
            clean.diagnostics
        );
        assert!(clean.loss_report.exhaustive);
        assert!(clean.loss_report.losses.is_empty());
        assert_eq!(target_family(&clean), (true, true));
        let (clean_quiet, clean_quiet_evidence) = produce_with_limits(&quiet_limits);
        assert_eq!(clean.completeness, clean_quiet.completeness);
        assert_eq!(clean.loss_report, clean_quiet.loss_report);
        assert_eq!(
            format!("{:?}", clean.pack),
            format!("{:?}", clean_quiet.pack)
        );
        assert_eq!(
            format!("{:?}", clean_evidence),
            format!("{:?}", clean_quiet_evidence)
        );

        write_jmod(
            &path,
            &[("classes/api/Owner.class", class_bytes(root.path(), true))],
        );
        let (retained, retained_evidence) = produce_with_limits(&normal_limits);
        assert!(
            retained
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "java.class.unsupported_method_signature")
        );
        assert!(!retained.loss_report.exhaustive);
        assert!(
            retained
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert_eq!(target_family(&retained), (false, false));

        let (suppressed, evidence) = produce_with_limits(&quiet_limits);
        assert!(suppressed.diagnostics.is_empty());
        assert!(suppressed.suppressed_diagnostics.total() > 0);
        assert_eq!(suppressed.completeness, Completeness::Partial);
        assert!(!suppressed.loss_report.exhaustive);
        assert!(
            suppressed
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(evidence.types.is_empty());
        assert_eq!(target_family(&suppressed), (false, false));
        assert_eq!(retained.completeness, suppressed.completeness);
        assert_eq!(retained.loss_report, suppressed.loss_report);
        assert_eq!(
            format!("{:?}", retained.pack),
            format!("{:?}", suppressed.pack)
        );
        assert_eq!(
            format!("{:?}", retained_evidence),
            format!("{:?}", evidence)
        );
    }

    #[test]
    fn duplicate_raw_jmod_entries_cannot_certify_a_complete_directory() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let safe = jmods.join("java.safe.jmod");
        write_jmod(
            &safe,
            &[
                (
                    "classes/module-info.class",
                    test_named_module_info_class_bytes("java.safe", &["api"], &[]),
                ),
                ("classes/api/Safe.class", sample_class("api/Safe")),
            ],
        );
        // Real JMODs have a four-byte prefix, so directory offsets differ from
        // ZIP-relative offsets. A unique directory must remain accepted.
        let mut prefixed = b"JM\x01\x00".to_vec();
        prefixed.extend(fs::read(&safe).unwrap());
        fs::write(&safe, prefixed).unwrap();
        let clean = produce(root.path(), &["jmods/java.safe.jmod"]);
        assert_eq!(
            clean.completeness,
            Completeness::Complete,
            "{:?}",
            clean.diagnostics
        );
        assert!(clean.loss_report.exhaustive);

        let bad = jmods.join("java.bad.jmod");
        write_jmod(
            &bad,
            &[
                (
                    "classes/module-info.class",
                    test_named_module_info_class_bytes("java.bad", &["api"], &[]),
                ),
                ("classes/api/CopyAA.class", sample_class("api/CopyAA")),
                ("classes/api/CopyBB.class", sample_class("api/CopyBB")),
            ],
        );
        // ZipWriter refuses duplicate names. Change both local and central
        // names at equal length to build the adversarial raw ZIP explicitly.
        let mut bytes = fs::read(&bad).unwrap();
        let from = b"classes/api/CopyAA.class";
        let to = b"classes/api/CopyBB.class";
        let mut offset = 0;
        let mut replacements = 0;
        while let Some(found) = bytes[offset..]
            .windows(from.len())
            .position(|window| window == from)
        {
            let start = offset + found;
            bytes[start..start + from.len()].copy_from_slice(to);
            replacements += 1;
            offset = start + from.len();
        }
        assert_eq!(replacements, 2);
        let mut prefixed = b"JM\x01\x00".to_vec();
        prefixed.extend(bytes);
        fs::write(&bad, &prefixed).unwrap();
        // The ZIP decoder has already hidden one of the advertised entries.
        assert_eq!(
            ZipArchive::new(std::io::Cursor::new(&prefixed))
                .unwrap()
                .len(),
            2
        );
        let production = produce(
            root.path(),
            &["jmods/java.safe.jmod", "jmods/java.bad.jmod"],
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.jmod.directory_incomplete")
        );
        let pack = production.pack.unwrap();
        let names = type_names(&pack);
        assert!(names.contains(&"api.Safe"));
        assert!(!names.contains(&"api.CopyAA"));
        assert!(!names.contains(&"api.CopyBB"));

        // An EOCD undercount can make the decoder stop early without any
        // duplicate names: retained length then equals the forged count.
        let undercount = jmods.join("java.undercount.jmod");
        write_jmod(
            &undercount,
            &[
                (
                    "classes/module-info.class",
                    test_named_module_info_class_bytes("java.undercount", &["api"], &[]),
                ),
                ("classes/api/Visible.class", sample_class("api/Visible")),
                ("classes/api/Hidden.class", sample_class("api/Hidden")),
            ],
        );
        let mut bytes = fs::read(&undercount).unwrap();
        let eocd = bytes
            .windows(4)
            .rposition(|window| window == b"PK\x05\x06")
            .unwrap();
        bytes[eocd + 8..eocd + 10].copy_from_slice(&2u16.to_le_bytes());
        bytes[eocd + 10..eocd + 12].copy_from_slice(&2u16.to_le_bytes());
        let mut prefixed = b"JM\x01\x00".to_vec();
        prefixed.extend(bytes);
        assert_eq!(
            ZipArchive::new(std::io::Cursor::new(&prefixed))
                .unwrap()
                .len(),
            2
        );
        fs::write(&undercount, prefixed).unwrap();
        let production = produce(
            root.path(),
            &["jmods/java.safe.jmod", "jmods/java.undercount.jmod"],
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.jmod.directory_incomplete")
        );
        let pack = production.pack.unwrap();
        assert_eq!(type_names(&pack), ["api.Safe"]);

        // A duplicate descriptor is equally ambiguous: a by-name lookup
        // must not choose which package export table to trust.
        let duplicate_descriptor = jmods.join("java.descriptor.jmod");
        write_jmod(
            &duplicate_descriptor,
            &[
                (
                    "classes/module-info.class",
                    test_named_module_info_class_bytes("java.descriptor", &["api"], &[]),
                ),
                (
                    "classes/module-fake.class",
                    test_named_module_info_class_bytes("java.descriptor", &["other"], &[]),
                ),
                ("classes/api/Visible.class", sample_class("api/Visible")),
            ],
        );
        let mut bytes = fs::read(&duplicate_descriptor).unwrap();
        let from = b"classes/module-fake.class";
        let to = b"classes/module-info.class";
        let mut offset = 0;
        let mut replacements = 0;
        while let Some(found) = bytes[offset..]
            .windows(from.len())
            .position(|window| window == from)
        {
            let start = offset + found;
            bytes[start..start + from.len()].copy_from_slice(to);
            replacements += 1;
            offset = start + from.len();
        }
        assert_eq!(replacements, 2);
        let mut prefixed = b"JM\x01\x00".to_vec();
        prefixed.extend(bytes);
        assert_eq!(
            ZipArchive::new(std::io::Cursor::new(&prefixed))
                .unwrap()
                .len(),
            2
        );
        fs::write(&duplicate_descriptor, prefixed).unwrap();
        let production = produce(
            root.path(),
            &["jmods/java.safe.jmod", "jmods/java.descriptor.jmod"],
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "jdk.jmod.directory_incomplete")
        );
        assert_eq!(type_names(production.pack.as_ref().unwrap()), ["api.Safe"]);
    }

    #[test]
    fn malformed_jmod_keeps_valid_module_but_reports_partial_completeness() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        fs::write(jmods.join("bad.jmod"), b"not a ZIP").unwrap();
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[(
                "classes/java/lang/Object.class",
                test_class_file_bytes(&TestClassFile {
                    internal_name: "java/lang/Object",
                    super_internal_name: "java/lang/Object",
                    methods: &[TestClassMethod {
                        name: "hashCode",
                        descriptor: "()I",
                        is_static: false,
                    }],
                    private_nested: false,
                }),
            )],
        );
        let artifact = read_exact_source_set(
            root.path(),
            &[
                PathBuf::from("jmods/bad.jmod"),
                PathBuf::from("jmods/java.base.jmod"),
            ],
            16,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let production = JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(root.path()),
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(production.loss_report.losses.iter().any(|loss| matches!(
            loss, ProductionLoss::MissingEntry { source_entry, .. } if source_entry == "jmods/bad.jmod"
        )));
        let suppressed = JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(root.path()),
            &ArtifactProducerLimits {
                max_diagnostics: 0,
                ..ArtifactProducerLimits::default()
            },
            None,
            &artifact,
        );
        assert!(suppressed.suppressed_diagnostics.total() > 0);
        assert!(suppressed.loss_report.losses.iter().any(|loss| matches!(
            loss, ProductionLoss::MissingEntry { source_entry, .. } if source_entry == "jmods/bad.jmod"
        )));
        let pack = production
            .pack
            .expect("the valid module remains inspectable");
        let valid_member = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { members, .. } => members.as_slice(),
                _ => &[],
            })
            .find(|member| member.name == "hashCode")
            .expect("the valid module declaration remains inspectable");
        assert!(valid_member.callable_family_complete);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.code == "jdk.jmod.invalid" })
        );
    }

    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "#3444: Artifact locator strings must keep ZIP entry separators independent of the host Path separator"
    )]
    fn jmod_class_paths_use_forward_slashes_across_platforms() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let path = jmods.join("java.base.jmod");
        write_jmod(
            &path,
            &[(
                "classes/java/lang/Object.class",
                test_class_file_bytes(&TestClassFile {
                    internal_name: "java/lang/Object",
                    super_internal_name: "java/lang/Object",
                    methods: &[],
                    private_nested: false,
                }),
            )],
        );
        let artifact = read_exact_source_set(
            root.path(),
            &[PathBuf::from("jmods/java.base.jmod")],
            16,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let production = JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(root.path()),
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
        );
        let pack = production.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
            panic!("JMOD producer must emit declaration facts")
        };
        let brokk_bifrost_analysis::analyzer::semantic_model::Locator::Artifact { path, symbol } =
            &types[0].locator
        else {
            panic!("class facts must retain artifact provenance")
        };
        assert_eq!(path, "jmods/java.base.jmod");
        assert_eq!(symbol, "classes/java/lang/Object.class");
    }

    /// `java.desktop` opens `javax.swing.plaf.basic` to `jdk.jconsole`. An
    /// `opens` entry lists its target modules exactly as an `exports` entry
    /// does, and reading it as six fixed bytes misaligned the rest of the
    /// descriptor, so the whole module was rejected and AWT, Swing, and
    /// `java.beans` never reached a JDK pack (#3444).
    #[test]
    #[hardwon(
        "#3444: Exercises the module-info classfile `opens ... to` target list through JMOD production and pack compilation"
    )]
    fn module_opened_to_a_named_module_keeps_its_exported_declarations() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        write_jmod(
            &jmods.join("java.desktop.jmod"),
            &[
                (
                    "classes/module-info.class",
                    test_named_module_info_class_bytes(
                        "java.desktop",
                        &["javax/swing", "javax/swing/plaf/basic"],
                        &[("javax/swing/plaf/basic", "jdk.jconsole")],
                    ),
                ),
                (
                    "classes/javax/swing/JFrame.class",
                    sample_class("javax/swing/JFrame"),
                ),
                (
                    "classes/javax/swing/plaf/basic/BasicLookAndFeel.class",
                    sample_class("javax/swing/plaf/basic/BasicLookAndFeel"),
                ),
            ],
        );
        let production = produce(root.path(), &["jmods/java.desktop.jmod"]);
        assert!(
            production.diagnostics.is_empty(),
            "{:?}",
            production.diagnostics
        );
        assert_eq!(production.completeness, Completeness::Complete);
        let pack = production
            .pack
            .expect("the opened module still emits a pack");
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
        assert_eq!(
            type_names(&pack),
            [
                "javax.swing.JFrame",
                "javax.swing.plaf.basic.BasicLookAndFeel"
            ]
        );
    }

    /// A JMOD's `classes/` section carries the module's resources beside its
    /// class files, 800 of them in a JDK 25. Each was reported as a path
    /// reject, which made every JDK pack partial and spent the diagnostic
    /// budget (#3444). A malformed path is still a reject.
    #[test]
    #[hardwon(
        "#3444: Valid JMOD resources beside class entries must be ignored while malformed entry paths still produce the precise rejection"
    )]
    fn module_resources_beside_class_files_are_not_rejects() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                (
                    "classes/module-info.class",
                    test_module_info_class_bytes(&["java/lang"], &[]),
                ),
                (
                    "classes/java/lang/Object.class",
                    sample_class("java/lang/Object"),
                ),
                ("classes/java/util/currency.data", b"currency".to_vec()),
                (
                    "classes/META-INF/services/java.nio.file.spi.FileSystemProvider",
                    b"jdk.nio.zipfs.ZipFileSystemProvider\n".to_vec(),
                ),
                (
                    "classes/sun/util/resources/CalendarData.properties",
                    b"firstDayOfWeek=1\n".to_vec(),
                ),
                ("classes/java/lang/./Object.class", b"malformed".to_vec()),
            ],
        );
        let production = produce(root.path(), &["jmods/java.base.jmod"]);
        assert_eq!(
            production
                .diagnostics
                .iter()
                .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.location.as_deref()))
                .collect::<Vec<_>>(),
            [(
                "jdk.jmod.path",
                Some("jmods/java.base.jmod:classes/java/lang/./Object.class")
            )],
            "only the malformed path is a reject: {:?}",
            production.diagnostics
        );
        let pack = production.pack.expect("the module emits a pack");
        assert_eq!(type_names(&pack), ["java.lang.Object"]);
    }

    /// A class outside every unqualified export never reaches the pack, so the
    /// producer does not read it. A JDK 25 has about twice as many such classes
    /// as published ones, and nothing their bytes would report describes a
    /// published declaration.
    #[test]
    #[hardwon(
        "#3444: An invalid class in a non-exported package must remain unread and must not make the exported module partial"
    )]
    fn class_outside_an_exported_package_is_never_read() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                (
                    "classes/module-info.class",
                    test_module_info_class_bytes(&["java/lang"], &[]),
                ),
                (
                    "classes/java/lang/Object.class",
                    sample_class("java/lang/Object"),
                ),
                (
                    "classes/jdk/internal/misc/Unsafe.class",
                    b"not a class file".to_vec(),
                ),
            ],
        );
        let production = produce(root.path(), &["jmods/java.base.jmod"]);
        assert!(
            production.diagnostics.is_empty(),
            "{:?}",
            production.diagnostics
        );
        assert_eq!(production.completeness, Completeness::Complete);
        let pack = production.pack.expect("the module emits a pack");
        assert_eq!(type_names(&pack), ["java.lang.Object"]);
    }

    /// A real JDK's JMOD set produces one complete pack that compiles (#3444).
    ///
    /// Every module the JDK exports must reach the pack: `java.desktop` and
    /// `java.security.jgss` each open a package to a named module, resources
    /// sit beside the class files, and `java.desktop` declares an inner-class
    /// constructor whose signature names its enclosing class's type variable.
    #[test]
    #[hardwon(
        "#3444: Scheduled end-to-end check compiles all actual JMODs and verifies the JDK modules implicated by the regression"
    )]
    #[ignore = "requires BIFROST_JDK_HOME pointing to a JDK with a jmods directory"]
    fn real_jdk_jmod_set_produces_one_complete_compilable_pack() {
        use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

        let home =
            PathBuf::from(std::env::var_os("BIFROST_JDK_HOME").expect("set BIFROST_JDK_HOME"));
        let mut relative_paths = fs::read_dir(home.join("jmods"))
            .unwrap()
            .map(|entry| PathBuf::from("jmods").join(entry.unwrap().file_name()))
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "jmod")
            })
            .collect::<Vec<_>>();
        relative_paths.sort();
        let limits = DependencyPackLimits::default();
        let artifact = read_exact_source_set_seekable_while(
            &home,
            &relative_paths,
            limits.max_source_files_per_artifact.min(512),
            limits.max_source_path_depth,
            limits.max_total_artifact_bytes,
            &limits.producer,
            || false,
        )
        .unwrap();
        let production = JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(&home),
            &limits.producer,
            None,
            &artifact,
        );
        let pack = production.pack.as_ref().expect("a real JDK emits a pack");
        let records = pack
            .shards
            .iter()
            .map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts {
                    types,
                    members,
                    relations,
                    ..
                } => types.len() + members.len() + relations.len(),
                _ => 0,
            })
            .sum::<usize>();
        let mut codes = BTreeMap::<&str, usize>::new();
        for diagnostic in &production.diagnostics {
            *codes.entry(diagnostic.code.as_str()).or_default() += 1;
        }
        eprintln!(
            "archives={} completeness={:?} shards={} records={records} diagnostics={} suppressed={:?} codes={codes:?}",
            relative_paths.len(),
            production.completeness,
            pack.shards.len(),
            production.diagnostics.len(),
            production.suppressed_diagnostics,
        );
        assert!(
            production.diagnostics.is_empty(),
            "{:?}",
            production.diagnostics
        );
        assert_eq!(production.suppressed_diagnostics.total(), 0);
        assert_eq!(production.completeness, Completeness::Complete);
        let names = type_names(pack);
        for expected in [
            "java.awt.Component",
            "javax.swing.JFrame",
            "javax.swing.JList.AccessibleJList.AccessibleJListChild",
            "org.ietf.jgss.GSSManager",
        ] {
            assert!(names.contains(&expected), "missing {expected}");
        }
        compile_pack(pack, &limits.compiler).unwrap();
    }

    /// A withheld enclosing scope is reported by one grouped warning, and the
    /// warning never changes the pack, its receipt or its completeness.
    ///
    /// Every input found so far is refused, with its own diagnostic, before
    /// assembly. An outer class in another JMOD, for example, leaves the inner
    /// class's enclosing visibility unknown in its own module. So the test
    /// marks one real loaded chain as unproven.
    #[test]
    fn withheld_enclosing_scope_names_its_declarations_without_changing_the_pack() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                (
                    "classes/java/lang/Object.class",
                    test_class_file_bytes(&TestClassFile {
                        internal_name: "java/lang/Object",
                        super_internal_name: "java/lang/Object",
                        methods: &[],
                        private_nested: false,
                    }),
                ),
                (
                    "classes/enclosing/Outer.class",
                    include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class").to_vec(),
                ),
                (
                    "classes/enclosing/Outer$Inner.class",
                    include_bytes!("fixtures/enclosing-signature/enclosing/Outer$Inner.class")
                        .to_vec(),
                ),
            ],
        );
        let produce_with = |max_diagnostics, unproven: bool| {
            let limits = ArtifactProducerLimits {
                max_diagnostics,
                ..ArtifactProducerLimits::default()
            };
            let artifact = read_exact_source_set(
                root.path(),
                &[PathBuf::from("jmods/java.base.jmod")],
                16,
                8,
                &limits,
            )
            .unwrap();
            let (mut loaded, record_limit_hit) =
                load_reachable_jmods(&artifact, &limits, None, true).unwrap();
            let mut marked = 0;
            for surface in loaded.iter_mut().flat_map(|entry| &mut entry.surfaces) {
                if unproven && surface.evidence.binary_name() == "enclosing/Outer$Inner" {
                    surface.evidence.enclosing_chain_known = false;
                    marked += 1;
                }
            }
            assert_eq!(marked, usize::from(unproven));
            JdkJmodSetPackProducer.assemble_loaded(
                &request(root.path()),
                &artifact,
                &limits,
                loaded,
                record_limit_hit,
                &mut super::super::external::JvmMergeEvidence::default(),
            )
        };
        let code = "jdk.jmod.enclosing_scope_withheld";
        let control = produce_with(256, false);
        assert_eq!(control.completeness, Completeness::Complete);
        assert!(control.diagnostics.is_empty(), "{:?}", control.diagnostics);

        let reported = produce_with(256, true);
        assert_eq!(reported.completeness, Completeness::Partial);
        assert!(reported.loss_report.losses.iter().any(|loss| matches!(
            loss,
            ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "enclosing.Outer.Inner"
        )));
        let grouped = reported
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == code)
            .collect::<Vec<_>>();
        assert_eq!(grouped.len(), 1, "{:?}", reported.diagnostics);
        assert_eq!(grouped[0].severity, ProducerDiagnosticSeverity::Warning);
        assert_eq!(grouped[0].declaration, None);
        assert!(
            grouped[0].message.contains("1 declarations")
                && grouped[0].message.contains("enclosing.Outer.Inner"),
            "{}",
            grouped[0].message
        );

        let quiet = produce_with(0, true);
        assert!(quiet.diagnostics.is_empty());
        assert!(quiet.suppressed_diagnostics.total() > 0);
        assert_eq!(reported.loss_report, quiet.loss_report);
        assert_eq!(reported.completeness, quiet.completeness);
        assert_eq!(format!("{:?}", reported.pack), format!("{:?}", quiet.pack));
        let compiled = |production: &ArtifactProduction| {
            compile_pack(
                production.pack.as_ref().expect("partial pack"),
                &CompilerOptions::default(),
            )
            .unwrap()
        };
        assert_eq!(compiled(&reported), compiled(&quiet));
    }

    fn produce(root: &Path, relative_paths: &[&str]) -> ArtifactProduction {
        let artifact = read_exact_source_set(
            root,
            &relative_paths.iter().map(PathBuf::from).collect::<Vec<_>>(),
            16,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(root),
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
        )
    }

    /// Every type name the pack declares, sorted.
    fn type_names(pack: &AuthoredSemanticModelPack) -> Vec<&str> {
        let mut names = pack
            .shards
            .iter()
            .flat_map(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } => types.as_slice(),
                _ => &[],
            })
            .map(|fact| fact.name.as_str())
            .collect::<Vec<_>>();
        names.sort_unstable();
        names
    }

    /// The per-module parallel read must assemble exactly the bytes of the
    /// single shared-budget pass, at every record budget where the two can
    /// disagree.
    ///
    /// The single pass is the definition of what this producer produces; the
    /// record budget is the only artifact-wide state the parse touches, so the
    /// budgets around what this fixture demands are where a per-module budget
    /// could retain a declaration the shared budget would have dropped.
    #[test]
    fn parallel_module_reads_reproduce_the_single_pass_pack_at_every_budget() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        write_jmod(
            &jmods.join("java.base.jmod"),
            &[
                (
                    "classes/java/lang/Object.class",
                    sample_class("java/lang/Object"),
                ),
                (
                    "classes/java/lang/String.class",
                    sample_class("java/lang/String"),
                ),
            ],
        );
        write_jmod(
            &jmods.join("java.logging.jmod"),
            &[(
                "classes/java/util/logging/Logger.class",
                sample_class("java/util/logging/Logger"),
            )],
        );
        write_jmod(
            &jmods.join("java.sql.jmod"),
            &[(
                "classes/java/sql/Driver.class",
                sample_class("java/sql/Driver"),
            )],
        );
        let artifact = read_exact_source_set(
            root.path(),
            &[
                PathBuf::from("jmods/java.base.jmod"),
                PathBuf::from("jmods/java.logging.jmod"),
                PathBuf::from("jmods/java.sql.jmod"),
            ],
            16,
            8,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();

        for max_records in [ArtifactProducerLimits::default().max_records, 4, 3, 2, 1] {
            let limits = ArtifactProducerLimits {
                max_records,
                ..ArtifactProducerLimits::default()
            };
            let parallel = JdkJmodSetPackProducer.produce_loaded_artifact(
                &request(root.path()),
                &limits,
                None,
                &artifact,
            );
            let single = JdkJmodSetPackProducer.produce_single_pass(
                &request(root.path()),
                &limits,
                None,
                &artifact,
                &mut super::super::external::JvmMergeEvidence::default(),
            );
            assert_eq!(
                parallel.completeness, single.completeness,
                "max_records={max_records}"
            );
            assert_eq!(
                parallel.diagnostics, single.diagnostics,
                "max_records={max_records}"
            );
            let parallel = parallel.pack.expect("parallel pass must emit a pack");
            let single = single.pack.expect("single pass must emit a pack");
            assert_eq!(
                compile_pack(&parallel, &CompilerOptions::default()).unwrap(),
                compile_pack(&single, &CompilerOptions::default()).unwrap(),
                "max_records={max_records}"
            );
        }
    }

    fn sample_class(internal_name: &str) -> Vec<u8> {
        test_class_file_bytes(&TestClassFile {
            internal_name,
            super_internal_name: "java/lang/Object",
            methods: &[TestClassMethod {
                name: "value",
                descriptor: "()Ljava/lang/String;",
                is_static: false,
            }],
            private_nested: false,
        })
    }

    fn request(path: &Path) -> ArtifactProductionRequest {
        crate::analyzer::jvm::jdk_artifact_request(
            path.to_path_buf(),
            ExternalArtifactKind::JdkJmodSet,
            "21.0.8",
            vec!["jvm".to_owned()],
        )
    }

    fn write_jmod(path: &Path, entries: &[(&str, Vec<u8>)]) {
        let file = File::create(path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        if !entries
            .iter()
            .any(|(name, _)| *name == "classes/module-info.class")
        {
            let mut packages = entries
                .iter()
                .filter_map(|(name, _)| name.strip_prefix("classes/"))
                .filter_map(|name| name.rsplit_once('/').map(|(package, _)| package))
                .filter(|package| !package.is_empty())
                .collect::<Vec<_>>();
            packages.sort_unstable();
            packages.dedup();
            archive
                .start_file(
                    "classes/module-info.class",
                    SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
                )
                .unwrap();
            let module = path.file_stem().and_then(|name| name.to_str()).unwrap();
            archive
                .write_all(&test_named_module_info_class_bytes(module, &packages, &[]))
                .unwrap();
        }
        for (name, bytes) in entries {
            archive
                .start_file(
                    *name,
                    SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
                )
                .unwrap();
            archive.write_all(bytes).unwrap();
        }
        archive.finish().unwrap();
    }
    #[test]
    fn oversized_jmod_archive_is_rejected_by_the_exact_source_set_bound() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        fs::write(jmods.join("java.base.jmod"), vec![0_u8; 128]).unwrap();
        let limits = ArtifactProducerLimits {
            max_artifact_bytes: 64,
            ..ArtifactProducerLimits::default()
        };
        let error = read_exact_source_set(
            root.path(),
            &[PathBuf::from("jmods/java.base.jmod")],
            16,
            8,
            &limits,
        )
        .expect_err("the bounded source-set reader must reject oversized JMOD input");
        assert_eq!(error.code, "limit.artifact_bytes");
    }

    #[test]
    #[hardwon(
        "#9171: native-library bytes blocked exact JMOD acquisition before indexed classes could be produced"
    )]
    fn streamed_jmod_admits_skipped_native_payload_and_hashes_it() {
        let root = tempfile::tempdir().unwrap();
        let jmods = root.path().join("jmods");
        fs::create_dir(&jmods).unwrap();
        let path = jmods.join("java.base.jmod");
        let class = test_class_file_bytes(&TestClassFile {
            internal_name: "java/lang/Object",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        });
        let limits = ArtifactProducerLimits {
            max_artifact_bytes: 1024,
            ..ArtifactProducerLimits::default()
        };
        let relative = [PathBuf::from("jmods/java.base.jmod")];
        write_jmod(&path, &[("classes/java/lang/Object.class", class.clone())]);
        let mut scopes = super::super::java_artifact::EnclosingScopeResolver::default();
        scopes.limit_rereads_to(0);
        let mut archive = ZipArchive::new(File::open(&path).unwrap()).unwrap();
        assert!(
            scopes
                .parameters(
                    &super::super::java_artifact::EnclosingScope {
                        class: "java/lang/Object".to_owned(),
                        method: None,
                    },
                    &mut archive,
                    "classes/",
                    64
                )
                .is_none()
        );
        let small = read_exact_source_set(root.path(), &relative, 1, 8, &limits).unwrap();
        let small_production = JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(root.path()),
            &limits,
            None,
            &small,
        );
        assert_eq!(
            small_production.completeness,
            Completeness::Complete,
            "{:?}",
            small_production.diagnostics
        );
        let captured_small = read_exact_source_set_seekable_while(
            root.path(),
            &relative,
            1,
            8,
            4096,
            &limits,
            || false,
        )
        .unwrap();
        let captured_small_production = JdkJmodSetPackProducer.produce_loaded_artifact(
            &request(root.path()),
            &limits,
            None,
            &captured_small,
        );
        assert_eq!(captured_small.sha256(), small.sha256());
        assert_eq!(
            captured_small_production.completeness,
            small_production.completeness
        );
        assert_eq!(
            format!(
                "{:?}",
                captured_small_production.pack.as_ref().unwrap().shards[0].payload
            ),
            format!(
                "{:?}",
                small_production.pack.as_ref().unwrap().shards[0].payload
            )
        );
        let mut previous_digest = None;
        for native in [vec![1_u8; 2048], vec![2_u8; 2048]] {
            write_jmod(
                &path,
                &[
                    ("classes/java/lang/Object.class", class.clone()),
                    ("lib/libjvm.so", native),
                ],
            );
            let error = read_exact_source_set(root.path(), &relative, 1, 8, &limits).unwrap_err();
            assert_eq!(error.code, "limit.artifact_bytes");
            let captured = read_exact_source_set_seekable_while(
                root.path(),
                &relative,
                1,
                8,
                4096,
                &limits,
                || false,
            )
            .unwrap();
            let produced = JdkJmodSetPackProducer.produce_loaded_artifact(
                &request(root.path()),
                &limits,
                None,
                &captured,
            );
            assert_eq!(
                produced.completeness,
                Completeness::Complete,
                "{:?}",
                produced.diagnostics
            );
            assert_eq!(
                format!("{:?}", produced.pack.as_ref().unwrap().shards[0].payload),
                format!(
                    "{:?}",
                    small_production.pack.as_ref().unwrap().shards[0].payload
                )
            );
            assert_ne!(captured.sha256(), small.sha256());
            if let Some(previous) = previous_digest.replace(captured.sha256().to_owned()) {
                assert_ne!(previous, captured.sha256());
            }
        }
    }

    #[test]
    #[hardwon("#9171: cancelled JMOD reads returned Interrupted, which read_exact retries forever")]
    fn cancelled_archive_reads_return_promptly_from_zip_and_entries() {
        use std::io::{Cursor, Read, Seek, SeekFrom};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, mpsc};
        use std::time::Duration;

        struct CancelAfterRead {
            inner: Cursor<Vec<u8>>,
            token: CancellationToken,
            armed: Arc<AtomicBool>,
        }
        impl Read for CancelAfterRead {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let length = buffer.len().min(1);
                let read = self.inner.read(&mut buffer[..length])?;
                if read != 0 && self.armed.load(Ordering::SeqCst) {
                    self.token.cancel();
                }
                Ok(read)
            }
        }
        impl Seek for CancelAfterRead {
            fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
                self.inner.seek(position)
            }
        }

        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file("classes/module-info.class", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(&vec![42_u8; 1024]).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let token = CancellationToken::new();
            let reader = CancelAfterRead {
                inner: Cursor::new(bytes.clone()),
                token: token.clone(),
                armed: Arc::new(AtomicBool::new(true)),
            };
            let result = zip::ZipArchive::new(CancellableArchive {
                inner: reader,
                cancellation: Some(token.clone()),
            });
            sender
                .send(result.as_ref().err().is_some_and(|error| {
                    cancelled_jmod_read(None, Some(error))
                        && cancelled_jmod_read(Some(&token), Some(error))
                }))
                .unwrap();

            let token = CancellationToken::new();
            let armed = Arc::new(AtomicBool::new(false));
            let reader = CancelAfterRead {
                inner: Cursor::new(bytes),
                token: token.clone(),
                armed: armed.clone(),
            };
            let mut archive = zip::ZipArchive::new(CancellableArchive {
                inner: reader,
                cancellation: Some(token.clone()),
            })
            .unwrap();
            let mut entry = archive.by_name("classes/module-info.class").unwrap();
            armed.store(true, Ordering::SeqCst);
            let mut aggregate = 0;
            let result = read_decoded_entry(&mut entry, 2048, &mut aggregate, 2048, Some(&token));
            sender
                .send(result.as_ref().err().is_some_and(|error| {
                    cancelled_jmod_read(None, Some(error))
                        && cancelled_jmod_read(Some(&token), Some(error))
                }))
                .unwrap();
        });
        assert!(receiver.recv_timeout(Duration::from_secs(5)).unwrap());
        assert!(receiver.recv_timeout(Duration::from_secs(5)).unwrap());
    }
}
