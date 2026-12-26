//! Test-support JVM-target inverse references over selected JVM forward resolution.
//!
//! Candidate discovery uses shared indexed reference paths, and every candidate
//! is confirmed in its own language's selected JVM import context. Current
//! producer and consumer coverage can keep peer-language absence explicitly open.

use super::reverse_hooks::JavaReverseHooks;
use super::reverse_hooks::{
    JvmReverseLanguageHooks, KotlinReverseHooks, ScalaReverseHooks, jvm_reverse_hooks_for,
};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
    SelectedInverseIndexOutcome, SelectedInverseReferenceProvider,
};
use brokk_bifrost_analysis::analyzer::structural::selected_inverse::{
    LazySelectedInverse, SelectedInverseAdapter, SelectedInverseFailure,
};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore;
use brokk_bifrost_core::analyzer::common::language_for_target;
use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::nominal_reverse::NominalReverseCandidateOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::nominal_reverse::NominalReverseConfirmed;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::reverse::ReverseReferenceExecutionContext;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::reverse::selected_reverse_reference_file;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::reverse::selected_reverse_reference_owner;

use brokk_bifrost_analysis::analyzer::store::Result;

use brokk_bifrost_analysis::analyzer::store::StoreError;

use brokk_bifrost_core::analyzer::structural::edges::EdgeProvenance;

use brokk_bifrost_core::analyzer::structural::edges::SiteClass;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeDerivationResult;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeIncompleteReason;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeSite;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceEdgeRow;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::SelectedReferenceFileProjection;

use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionCallableReceiverOrigin, ResolutionSiteKind,
};
use brokk_bifrost_core::hash::HashMap;
use std::sync::Arc;

#[derive(Debug)]
pub enum JvmSelectedReverseOutcome<T> {
    Ready(T),
    /// The target is outside selected coverage; other consumers retain its detail.
    TargetUncovered(String),
    Unavailable(String),
    Stale(String),
    Cancelled,
    StoreError(String),
}

/// Pre-cutover name for [`JvmSelectedReverseOutcome`]; B3/B4 consumers
/// still use it until their moves.
pub type JavaSelectedReverseOutcome<T> = JvmSelectedReverseOutcome<T>;

pub(crate) struct JvmSelectedInverseResolution {
    pub(crate) edges: EdgeDerivationResult,
    pub(crate) peer_language_inventory_open: bool,
    // Edge proof also reflects incomplete caller-context evidence. Retain the
    // binding arm count separately so call projection can distinguish a
    // singleton provisional target from a genuinely ambiguous overload.
    binding_target_counts: HashMap<(ProjectFile, usize, usize), Option<usize>>,
    execution_contexts: HashMap<(ProjectFile, usize, usize), ReverseReferenceExecutionContext>,
}

impl JvmSelectedInverseResolution {
    pub(crate) fn binding_target_count(&self, site: &EdgeSite) -> Option<usize> {
        self.binding_target_counts
            .get(&(
                site.file.clone(),
                site.range.start_byte,
                site.range.end_byte,
            ))
            .copied()
            .flatten()
    }

    pub(crate) fn execution_context(
        &self,
        file: &ProjectFile,
        start: usize,
        end: usize,
    ) -> Option<ReverseReferenceExecutionContext> {
        self.execution_contexts
            .get(&(file.clone(), start, end))
            .copied()
    }
}

/// Resolve one target against selected JVM source identities and contexts.
pub fn jvm_selected_inverse_for(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    cancellation: &CancellationToken,
) -> JvmSelectedReverseOutcome<EdgeDerivationResult> {
    match jvm_selected_inverse_detailed_for(analyzer, analyzer, target, cancellation) {
        JvmSelectedReverseOutcome::Ready(answer) => JvmSelectedReverseOutcome::Ready(answer.edges),
        JvmSelectedReverseOutcome::Unavailable(reason)
        | JvmSelectedReverseOutcome::TargetUncovered(reason) => {
            JvmSelectedReverseOutcome::Unavailable(reason)
        }
        JvmSelectedReverseOutcome::Stale(reason) => JvmSelectedReverseOutcome::Stale(reason),
        JvmSelectedReverseOutcome::Cancelled => JvmSelectedReverseOutcome::Cancelled,
        JvmSelectedReverseOutcome::StoreError(reason) => {
            JvmSelectedReverseOutcome::StoreError(reason)
        }
    }
}

/// Pre-cutover name for [`jvm_selected_inverse_for`]; B3/B4 consumers still
/// use it until their moves.
pub fn java_selected_inverse_for(
    java: &dyn IAnalyzer,
    target: &CodeUnit,
    cancellation: &CancellationToken,
) -> JavaSelectedReverseOutcome<EdgeDerivationResult> {
    jvm_selected_inverse_for(java, target, cancellation)
}

pub(crate) fn jvm_selected_inverse_detailed_for(
    analyzer: &dyn IAnalyzer,
    target_analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    cancellation: &CancellationToken,
) -> JvmSelectedReverseOutcome<JvmSelectedInverseResolution> {
    jvm_selected_inverse_detailed_for_snapshots(
        analyzer,
        target_analyzer,
        target,
        cancellation,
        None,
    )
}

fn jvm_selected_inverse_detailed_for_snapshots(
    analyzer: &dyn IAnalyzer,
    target_analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    cancellation: &CancellationToken,
    snapshots: Option<&brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>,
) -> JvmSelectedReverseOutcome<JvmSelectedInverseResolution> {
    let Some(hooks) = jvm_reverse_hooks_for(language_for_target(target)) else {
        return JvmSelectedReverseOutcome::TargetUncovered(
            "selected inverse target is not a JVM language".into(),
        );
    };
    let result = hooks.target_analyzer(target_analyzer).and_then(|resolved| {
        hooks.target_inner(resolved).map(|inner| {
            jvm_selected_inverse_for_inner(
                analyzer,
                resolved,
                inner,
                hooks,
                target,
                cancellation,
                snapshots,
            )
        })
    });
    match result {
        Some(Ok(outcome)) => outcome,
        Some(Err(error)) => {
            use brokk_bifrost_analysis::analyzer::structural::selected_inverse::{
                SelectedReverseStoreFailure, record_selected_reverse_store_error,
            };
            match record_selected_reverse_store_error(&error, cancellation) {
                SelectedReverseStoreFailure::Cancelled => JvmSelectedReverseOutcome::Cancelled,
                SelectedReverseStoreFailure::StoreError(detail) => {
                    JvmSelectedReverseOutcome::StoreError(detail)
                }
            }
        }
        None => JvmSelectedReverseOutcome::Unavailable(
            "selected JVM target analyzer is unavailable".into(),
        ),
    }
}

fn jvm_selected_inverse_for_inner(
    analyzer: &dyn IAnalyzer,
    target_analyzer: &dyn IAnalyzer,
    inner: &TreeSitterAnalyzerCore,
    hooks: &'static dyn JvmReverseLanguageHooks,
    target: &CodeUnit,
    cancellation: &CancellationToken,
    snapshots: Option<&brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots>,
) -> Result<JvmSelectedReverseOutcome<JvmSelectedInverseResolution>> {
    if cancellation.is_cancelled() {
        return Ok(JavaSelectedReverseOutcome::Cancelled);
    }
    // A Java delegate inside a multi-language analyzer can expose a
    // Java-filtered Project. Ask the shared store for every JVM source
    // snapshot at its current generation, then let selected mounts establish
    // whether peer-language source files actually exist. When a lazy index
    // already captured one cross-JVM selection at admission, reuse it instead
    // of reselecting current heads per lookup.
    let recipe = match snapshots {
        Some(snapshots) => {
            crate::analyzer::jvm::selected_operation::SelectedJvmRecipe::from_snapshots(
                inner,
                snapshots.clone(),
            )
        }
        None => crate::analyzer::jvm::selected_operation::SelectedJvmRecipe::new(inner)?,
    };
    if !recipe.has_language(language_for_target(target).config_label()) {
        return Ok(JavaSelectedReverseOutcome::Unavailable(format!(
            "the workspace has no selected {} snapshot",
            hooks.language_label()
        )));
    }
    let operation = match recipe.open_for_test(cancellation)? {
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Ready(operation) => {
            *operation
        }
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Unavailable(
            reason,
        ) => {
            return Ok(JavaSelectedReverseOutcome::Unavailable(format!(
                "{reason:?}"
            )));
        }
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Stale(reason) => {
            return Ok(JavaSelectedReverseOutcome::Stale(format!("{reason:?}")));
        }
        brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome::Cancelled => {
            return Ok(JavaSelectedReverseOutcome::Cancelled);
        }
    };
    let generation = inner.project().analysis_generation();
    let candidates = {
        let _root_read_guard =
            brokk_bifrost_analysis::analyzer::root_presence::RootPresenceExportGuard {
                analyzer,
                handle: Some(operation.root_presence_read_handle()),
            };
        match operation.nominal_reverse_candidate_sites(target, cancellation)? {
            NominalReverseCandidateOutcome::Ready(candidates) => candidates,
            NominalReverseCandidateOutcome::TargetUncovered(reason) => {
                return Ok(JavaSelectedReverseOutcome::TargetUncovered(reason));
            }
            NominalReverseCandidateOutcome::Unavailable(reason) => {
                return Ok(JavaSelectedReverseOutcome::Unavailable(reason));
            }
            NominalReverseCandidateOutcome::Cancelled => {
                return Ok(JavaSelectedReverseOutcome::Cancelled);
            }
        }
    };
    let mut context_metrics = SelectedResolutionContextMetrics;
    let (confirmed, root_reads) = operation.confirm_nominal_reverse_candidates(
        candidates,
        cancellation,
        &mut context_metrics,
    )?;
    brokk_bifrost_analysis::analyzer::root_presence::record_root_presence_entries(
        analyzer,
        &root_reads,
    );
    let confirmed = match confirmed {
        SelectedResolutionOperationOutcome::Native(confirmed) => confirmed,
        SelectedResolutionOperationOutcome::Unavailable(reason) => {
            return Ok(JavaSelectedReverseOutcome::Unavailable(format!(
                "{reason:?}"
            )));
        }
        SelectedResolutionOperationOutcome::Stale(reason) => {
            return Ok(JavaSelectedReverseOutcome::Stale(format!("{reason:?}")));
        }
        SelectedResolutionOperationOutcome::Cancelled(_) => {
            return Ok(JavaSelectedReverseOutcome::Cancelled);
        }
    };
    if inner.project().analysis_generation() != generation {
        return Ok(JavaSelectedReverseOutcome::Stale(format!(
            "{} selected reverse query crossed an analyzer generation",
            hooks.language_label()
        )));
    }
    let answer = project_confirmed_references(
        analyzer,
        target_analyzer,
        hooks,
        target,
        generation,
        confirmed,
        cancellation,
    )?;
    if inner.project().analysis_generation() != generation {
        return Ok(JavaSelectedReverseOutcome::Stale(format!(
            "{} selected reverse projection crossed an analyzer generation",
            hooks.language_label()
        )));
    }
    Ok(JavaSelectedReverseOutcome::Ready(answer))
}

/// How the shared JVM usage projection treats one confirmed reference
/// before it can become an edge row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfirmedReferenceDisposition {
    /// Java reference with site metadata but no execution-context row:
    /// the publication seal guarantees the row, so its absence is corruption.
    CorruptMissingExecutionContext,
    /// Invocation reference with a non-executable context: corruption.
    CorruptNonExecutableInvocation,
    /// Reference publishing no source-site metadata (a synthetic reference)
    /// that binds the target or stays undecided: fail closed as incomplete
    /// metadata, uniformly for Java, Kotlin and Scala.
    IncompleteMetadata,
    /// Reference proven not to bind the reverse target, or a
    /// metadata-bearing reference that does not bind it: not a reference
    /// to the target, so it projects no edge and adds no reason.
    NotTarget,
    /// Metadata-bearing reference to the target: project the edge row.
    Project,
}

/// How a confirmed reference's binding relates to the reverse target,
/// mirroring the confirmation reducer's target relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfirmedTargetRelation {
    /// Binding targets include the target or an equivalent target.
    Target,
    /// Binding is complete and its targets exclude the target: the
    /// reference provably binds a different (same-named) declaration.
    ProvenNotTarget,
    /// Binding targets exclude the target but completion is incomplete:
    /// whether it binds the target is undecided.
    Undecided,
}

/// Request-local memo shared by incoming and outgoing projections.
#[derive(Default)]
pub(super) struct OperatorEligibility {
    entries: HashMap<CodeUnit, bool>,
    trees: OperatorTrees,
}

#[derive(Default)]
pub(super) struct OperatorTrees {
    entries: HashMap<ProjectFile, OperatorFile>,
}

struct OperatorFile {
    declarations: Option<HashMap<CodeUnit, Option<brokk_bifrost_core::analyzer::model::Range>>>,
    tree: Option<Option<tree_sitter::Tree>>,
}

impl OperatorTrees {
    fn file(
        &mut self,
        file: &ProjectFile,
        load: impl FnOnce() -> Option<Vec<(CodeUnit, Vec<brokk_bifrost_core::analyzer::model::Range>)>>,
    ) -> &mut OperatorFile {
        self.entries.entry(file.clone()).or_insert_with(|| {
            let declarations = load().map(|rows| {
                let mut index = HashMap::default();
                for (unit, ranges) in rows {
                    let range = match ranges.as_slice() {
                        [range] => Some(*range),
                        _ => None,
                    };
                    index.entry(unit).or_insert(range);
                }
                index
            });
            OperatorFile {
                declarations,
                tree: None,
            }
        })
    }
}

impl OperatorFile {
    fn range(&self, target: &CodeUnit) -> Option<brokk_bifrost_core::analyzer::model::Range> {
        self.declarations.as_ref()?.get(target).copied().flatten()
    }

    fn get_or_parse(
        &mut self,
        parse: impl FnOnce() -> Option<tree_sitter::Tree>,
    ) -> Option<&tree_sitter::Tree> {
        self.tree.get_or_insert_with(parse).as_ref()
    }
}

fn parse_operator_source(source: &str) -> Option<tree_sitter::Tree> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
        .ok()?;
    parser.parse(source, None)
}

impl OperatorEligibility {
    pub(super) fn get_or_compute(
        &mut self,
        target: &CodeUnit,
        compute: impl FnOnce(&mut OperatorTrees) -> bool,
    ) -> bool {
        *self
            .entries
            .entry(target.clone())
            .or_insert_with(|| compute(&mut self.trees))
    }
}

fn operator_eligible_at_range(
    range: brokk_bifrost_core::analyzer::model::Range,
    tree: &tree_sitter::Tree,
) -> Option<bool> {
    let mut node = tree
        .root_node()
        .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
    while node.kind() != "function_declaration" {
        node = node.parent()?;
    }
    Some(brokk_bifrost_jvm::kotlin::declarations::kotlin_has_modifier(node, "operator"))
}

/// Read the exact selected declaration, not a same-named declaration elsewhere.
fn provably_operator_eligible(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    trees: &mut OperatorTrees,
) -> bool {
    if language_for_target(target) != Language::Kotlin {
        return false;
    }
    let file = trees.file(target.source(), || {
        analyzer
            .selected_file_real_declarations(target.source())
            .ok()
    });
    let Some(range) = file.range(target) else {
        return false;
    };
    let Some(tree) = file.get_or_parse(|| {
        analyzer
            .indexed_source(target.source())
            .and_then(|source| parse_operator_source(&source))
    }) else {
        return false;
    };
    operator_eligible_at_range(range, tree).unwrap_or(false)
}

/// Use source already admitted by the outgoing request's scan budget.
pub(super) fn operator_eligible_in_source(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    source: &str,
    trees: &mut OperatorTrees,
    caller_tree: Option<&tree_sitter::Tree>,
) -> bool {
    if language_for_target(target) != Language::Kotlin {
        return false;
    }
    let file = trees.file(target.source(), || {
        analyzer
            .selected_file_real_declarations(target.source())
            .ok()
    });
    let Some(range) = file.range(target) else {
        return false;
    };
    let tree = match caller_tree {
        Some(tree) => tree,
        None => match file.get_or_parse(|| parse_operator_source(source)) {
            Some(tree) => tree,
            None => return false,
        },
    };
    operator_eligible_at_range(range, tree).unwrap_or(false)
}

fn confirmed_reference_disposition(
    storage_language: &str,
    execution_context: &ReverseReferenceExecutionContext,
    has_site_metadata: bool,
    site_metadata_is_invocation: bool,
    target_relation: ConfirmedTargetRelation,
) -> ConfirmedReferenceDisposition {
    // Metadata presence decides first. A metadata-less synthetic reference
    // has no execution-context row by construction (the store lookup keys
    // on its published null site), so neither corruption check below may
    // read it, whatever it binds. A proven non-target is simply not a
    // reference to this target; a target or undecided reference fails
    // closed as incomplete metadata, in every caller language alike.
    if !has_site_metadata {
        return match target_relation {
            ConfirmedTargetRelation::ProvenNotTarget => ConfirmedReferenceDisposition::NotTarget,
            ConfirmedTargetRelation::Target | ConfirmedTargetRelation::Undecided => {
                ConfirmedReferenceDisposition::IncompleteMetadata
            }
        };
    }
    if matches!(
        execution_context,
        ReverseReferenceExecutionContext::RowAbsent
    ) && storage_language == "java"
    {
        return ConfirmedReferenceDisposition::CorruptMissingExecutionContext;
    }
    if matches!(execution_context, ReverseReferenceExecutionContext::Present {
        disposition: brokk_bifrost_core::analyzer::resolution_facts::ResolutionReferenceExecutionDisposition::NonExecutable,
        ..
    }) && site_metadata_is_invocation
    {
        return ConfirmedReferenceDisposition::CorruptNonExecutableInvocation;
    }
    if target_relation != ConfirmedTargetRelation::Target {
        return ConfirmedReferenceDisposition::NotTarget;
    }
    ConfirmedReferenceDisposition::Project
}

fn project_confirmed_references(
    analyzer: &dyn IAnalyzer,
    target_analyzer: &dyn IAnalyzer,
    hooks: &'static dyn JvmReverseLanguageHooks,
    target: &CodeUnit,
    generation: u64,
    confirmed: NominalReverseConfirmed,
    cancellation: &CancellationToken,
) -> Result<JvmSelectedInverseResolution> {
    let peer_language_inventory_open = confirmed.peer_language_inventory_open;
    let mut reasons = Vec::new();
    if !confirmed.candidate_inventory_complete {
        reasons.push(EdgeIncompleteReason::InverseIndexReferenceEnumerationIncomplete);
    }
    if peer_language_inventory_open {
        push_reason(
            &mut reasons,
            EdgeIncompleteReason::InverseIndexReferenceEnumerationIncomplete,
        );
    }
    if confirmed.completion != ResolutionCompletion::Complete {
        reasons.push(EdgeIncompleteReason::InverseIndexResolutionIncomplete);
    }

    let mut files = HashMap::<ProjectFile, SelectedReferenceFileProjection<'_>>::default();
    let mut edges = Vec::new();
    let mut binding_target_counts = HashMap::default();
    let mut execution_contexts = HashMap::default();
    let mut bound_eligibility = OperatorEligibility::default();
    for reference in confirmed.references {
        if cancellation.is_cancelled() {
            return Err(StoreError::new(format!(
                "{} selected reverse query was cancelled",
                hooks.language_label()
            )));
        }
        // Corrupt-row errors name the CALLER row's language (the row's own
        // storage language), not the target hook's: a Java caller row aimed
        // at a Kotlin target is a Java row. Java-on-Java names "Java"
        // exactly as before.
        let metadata = reference.answer.site_metadata();
        let binding = reference.answer.binding();
        let target_relation = if binding.targets().iter().any(|semantic| {
            *semantic == confirmed.target || confirmed.equivalent_targets.contains(semantic)
        }) {
            ConfirmedTargetRelation::Target
        } else if binding.completion() == &ResolutionCompletion::Complete {
            ConfirmedTargetRelation::ProvenNotTarget
        } else {
            ConfirmedTargetRelation::Undecided
        };
        if reference.locator.storage_language == "kotlin"
            && metadata.is_some_and(|m| m.site_kind() == ResolutionSiteKind::ConventionReference)
        {
            // Ordinary overload lookup can choose a non-operator over a
            // different operator. Only an eligible bound target proves the
            // queried target absent. Eligibility-aware binding is #20812.
            // Overrides without an explicit operator remain unproven until
            // Kotlin's override chain has a supported exact proof.
            // A binding is decisive only when it has the same unconditional
            // singleton proof as a positive edge. Resolve its actual winner,
            // including when the query matched through an equivalent semantic.
            // Java and inherited Kotlin operator eligibility remain unknown
            // until eligibility-aware binding is implemented (#20812).
            let eligible_winner = if let [semantic] = binding.targets()
                && binding.completion() == &ResolutionCompletion::Complete
                && reference.answer.query_obligations.is_empty()
                && language_for_target(target) == Language::Kotlin
            {
                confirmed
                    .convention_bound_units
                    .get(semantic)
                    .is_some_and(|unit| {
                        bound_eligibility.get_or_compute(unit, |trees| {
                            provably_operator_eligible(analyzer, unit, trees)
                        })
                    })
            } else {
                false
            };
            if cancellation.is_cancelled() {
                return Err(StoreError::new(format!(
                    "{} selected reverse query was cancelled",
                    hooks.language_label()
                )));
            }
            let uncertain = !eligible_winner;
            if uncertain {
                push_reason(
                    &mut reasons,
                    EdgeIncompleteReason::InverseIndexResolutionIncomplete,
                );
                continue;
            }
        }
        let disposition = confirmed_reference_disposition(
            &reference.locator.storage_language,
            &reference.execution_context,
            metadata.is_some(),
            metadata.is_some_and(|metadata| {
                matches!(
                    metadata.site_kind(),
                    ResolutionSiteKind::Call | ResolutionSiteKind::ConstructorReference
                )
            }),
            target_relation,
        );
        match disposition {
            ConfirmedReferenceDisposition::CorruptMissingExecutionContext => {
                return Err(StoreError::corrupt(format!(
                    "selected {} reference has no execution context row: {:?}",
                    caller_language_label(&reference.locator.storage_language),
                    reference.locator
                )));
            }
            ConfirmedReferenceDisposition::CorruptNonExecutableInvocation => {
                return Err(StoreError::corrupt(format!(
                    "selected {} invocation has non-executable context: {:?}",
                    caller_language_label(&reference.locator.storage_language),
                    reference.locator
                )));
            }
            ConfirmedReferenceDisposition::IncompleteMetadata => {
                push_reason(
                    &mut reasons,
                    EdgeIncompleteReason::InverseIndexMetadataIncomplete,
                );
                continue;
            }
            ConfirmedReferenceDisposition::NotTarget => {
                continue;
            }
            ConfirmedReferenceDisposition::Project => {}
        }
        let answer = reference.answer;
        let binding_target_count = answer.binding().targets().len();
        let metadata = metadata.expect("Project disposition requires site metadata");
        let file = ProjectFile::new(
            target_analyzer.project().root(),
            reference.locator.relative_path(),
        );
        if !files.contains_key(&file) {
            files.insert(
                file.clone(),
                selected_reverse_reference_file(analyzer, target_analyzer, &file)?,
            );
        }
        let projected_file = files
            .get(&file)
            .expect("selected caller source was projected");
        let owner = selected_reverse_reference_owner(&file, reference.owner)?;
        let projected_file = &projected_file.state;
        let reference_kind = brokk_bifrost_core::analyzer::usages::model::reference_facets_for_site(
            metadata.site_kind(),
            || {
                projected_file.classifier.as_ref().map(|classifier| {
                    classifier.classify_reference_facets(
                        metadata.start_byte(),
                        metadata.end_byte(),
                        target,
                    )
                })
            },
        );
        let ast_id = projected_file
            .classifier
            .as_ref()
            .and_then(|classifier| classifier.ast_id(metadata.start_byte(), metadata.end_byte()));
        if projected_file.classifier.is_none() {
            push_reason(
                &mut reasons,
                EdgeIncompleteReason::InverseIndexMetadataIncomplete,
            );
        }
        let range = projected_file.range(metadata.start_byte(), metadata.end_byte());
        let site_key = (file.clone(), range.start_byte, range.end_byte);
        match execution_contexts.entry(site_key.clone()) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(reference.execution_context);
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                if *slot.get() != reference.execution_context {
                    slot.insert(ReverseReferenceExecutionContext::Present {
                        disposition: brokk_bifrost_core::analyzer::resolution_facts::ResolutionReferenceExecutionDisposition::Unknown,
                        procedure_kind: None,
                        initializer_is_static: None,
                        callable_site: None,
                    });
                }
            }
        }
        if let Some(existing) = binding_target_counts.get_mut(&site_key) {
            if *existing != Some(binding_target_count) {
                *existing = None;
            }
        } else {
            binding_target_counts.insert(site_key, Some(binding_target_count));
        }
        let (proof, obligations_block_proof) = brokk_bifrost_analysis::analyzer::store::resolution_operation::reverse::selected_reverse_proof(
            binding_target_count == 1
                && answer.binding().completion() == &ResolutionCompletion::Complete,
            !answer.query_obligations.is_empty(),
        );
        if obligations_block_proof {
            push_reason(
                &mut reasons,
                EdgeIncompleteReason::InverseIndexQueryObligationsOutstanding,
            );
        }
        edges.push(ReferenceEdgeRow {
            dispatch_extensibility: None,
            site: EdgeSite {
                site_kind: Some(metadata.site_kind()),
                file,
                range,
                ast_id,
                enclosing: owner,
            },
            target: target.clone(),
            reference_kind: reference_kind.unwrap_or_else(|| {
                brokk_bifrost_core::analyzer::usages::model::facets_from_classified(None)
            }),
            proof,
            ambiguous_candidate: false,
            usage_kind: selected_usage_kind(metadata),
            site_class: SiteClass::UseSite,
            owner_relation: hooks.owner_relation(),
            provenance: EdgeProvenance::Inverse,
            generation,
        });
    }
    Ok(JvmSelectedInverseResolution {
        edges: EdgeDerivationResult {
            edges,
            completeness: if reasons.is_empty() {
                EdgeCompleteness::Complete
            } else {
                EdgeCompleteness::Incomplete { reasons }
            },
            advisory_inactive_cfg_sites: Vec::new(),
            provenance: EdgeProvenance::Inverse,
            generation,
        },
        binding_target_counts,
        execution_contexts,
        peer_language_inventory_open,
    })
}

/// Display label for a caller row's storage language ("java" -> "Java",
/// "kotlin" -> "Kotlin", "scala" -> "Scala"); unknown labels pass through
/// verbatim so the corrupt row still names its own language.
fn caller_language_label(storage_language: &str) -> String {
    Language::from_config_label(storage_language)
        .and_then(jvm_reverse_hooks_for)
        .map(|hooks| hooks.language_label().to_string())
        .unwrap_or_else(|| storage_language.to_string())
}

fn selected_usage_kind(
    metadata: brokk_bifrost_resolution::resolution::batch::FactReferenceSiteMetadata,
) -> UsageHitKind {
    if metadata.site_kind() == ResolutionSiteKind::ImportDeclaration {
        UsageHitKind::Import
    } else if metadata.callable_receiver_origin()
        == Some(ResolutionCallableReceiverOrigin::CurrentInstance)
    {
        UsageHitKind::SelfReceiver
    } else {
        UsageHitKind::Reference
    }
}

fn push_reason(reasons: &mut Vec<EdgeIncompleteReason>, reason: EdgeIncompleteReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

struct JvmInverseAdapter<H: JvmReverseLanguageHooks + Default> {
    hooks: H,
    target_analyzer: Box<dyn IAnalyzer>,
    projection_analyzer: Box<dyn IAnalyzer>,
    snapshots: brokk_bifrost_analysis::analyzer::store::WorkspaceSnapshots,
}

impl<H: JvmReverseLanguageHooks + Default> SelectedInverseAdapter for JvmInverseAdapter<H> {
    fn admit(
        analyzer: &dyn IAnalyzer,
        cancellation: &CancellationToken,
    ) -> std::result::Result<(u64, Self), SelectedInverseFailure> {
        let hooks = H::default();
        let Some(target) = hooks.target_analyzer(analyzer) else {
            return Err(SelectedInverseFailure::Unavailable(format!(
                "the workspace has no {} analyzer",
                hooks.language_label()
            )));
        };
        if cancellation.is_cancelled() {
            return Err(SelectedInverseFailure::Cancelled);
        }
        let inner = hooks
            .target_inner(target)
            .expect("selected JVM target analyzer exposes its tree-sitter core");
        // #14426: capture the cross-JVM selection once at provider build using
        // the same SelectedJvmRecipe source that lazy lookups use, so admission
        // and every subsequent inverse_for query agree on one snapshot map.
        let recipe = match crate::analyzer::jvm::selected_operation::SelectedJvmRecipe::new(inner) {
            Ok(recipe) => recipe,
            Err(error) => {
                return Err(SelectedInverseFailure::from_store_error(
                    &error,
                    cancellation,
                ));
            }
        };
        if !recipe.has_language(hooks.storage_label()) {
            return Err(SelectedInverseFailure::Unavailable(format!(
                "the selected {} source publication is unavailable",
                hooks.language_label()
            )));
        }
        let generation = inner.project().analysis_generation();
        let target_analyzer = hooks
            .clone_target_analyzer(analyzer)
            .expect("resolved target analyzer clones for retention");
        let projection_analyzer = if let Some(multi) =
            (analyzer as &dyn std::any::Any)
                .downcast_ref::<brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer>()
        {
            Box::new(multi.clone())
        } else {
            hooks
                .clone_target_analyzer(analyzer)
                .expect("resolved target analyzer clones for retention")
        };
        Ok((
            generation,
            Self {
                hooks,
                target_analyzer,
                projection_analyzer,
                snapshots: recipe.into_snapshots(),
            },
        ))
    }

    fn current_generation(&self) -> u64 {
        self.hooks
            .target_inner(self.target_analyzer.as_ref())
            .expect("retained target analyzer exposes its tree-sitter core")
            .project()
            .analysis_generation()
    }

    fn query(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<EdgeDerivationResult>, SelectedInverseFailure> {
        match jvm_selected_inverse_detailed_for_snapshots(
            self.projection_analyzer.as_ref(),
            self.target_analyzer.as_ref(),
            target,
            cancellation,
            Some(&self.snapshots),
        ) {
            JvmSelectedReverseOutcome::Ready(answer) => Ok(Some(answer.edges)),
            JvmSelectedReverseOutcome::TargetUncovered(_) => Ok(None),
            JvmSelectedReverseOutcome::Unavailable(detail) => {
                Err(SelectedInverseFailure::Unavailable(detail))
            }
            JvmSelectedReverseOutcome::Stale(detail) => Err(SelectedInverseFailure::Stale(detail)),
            JvmSelectedReverseOutcome::Cancelled => Err(SelectedInverseFailure::Cancelled),
            JvmSelectedReverseOutcome::StoreError(detail) => {
                Err(SelectedInverseFailure::StoreError(detail))
            }
        }
    }
}

/// Selected-inverse provider parameterized by a language's reverse hooks;
/// instantiated per language below.
pub struct JvmNativeSelectedInverseProvider<H: JvmReverseLanguageHooks + Default>(
    pub std::marker::PhantomData<H>,
);

impl<H: JvmReverseLanguageHooks + Default> JvmNativeSelectedInverseProvider<H> {
    pub const fn new() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<H: JvmReverseLanguageHooks + Default> Default for JvmNativeSelectedInverseProvider<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: JvmReverseLanguageHooks + Default> SelectedInverseReferenceProvider
    for JvmNativeSelectedInverseProvider<H>
{
    fn build_selected_inverse_index(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
    ) -> SelectedInverseIndexOutcome {
        // Public entry point: always register this analyzer in a query scope
        // before any selected read. A nested scope joins an enclosing outer
        // request, and the request binds each analyzer's selection once
        // (bind_workspace_snapshots), so a pin the enclosing request already
        // holds for this analyzer is preserved, while an enclosing request
        // that has no pin for it yet (another analyzer's query, or a mixed
        // workspace whose Rust delegate is pinned) gains one here instead of
        // reaching the missing-binding assertion. With no enclosing request
        // the scope starts its own.
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(analyzer);
        let token = cancellation.cloned().unwrap_or_default();
        match LazySelectedInverse::<JvmInverseAdapter<H>>::build(analyzer, &token) {
            Ok(index) => SelectedInverseIndexOutcome::Ready(Arc::new(index)),
            Err(failure) => failure.into(),
        }
    }
}

/// Pre-cutover Java provider: the generic JVM provider over Java hooks,
/// kept as a concrete unit struct so existing call sites construct it
/// unchanged until B7 registers providers per language.
pub struct JavaNativeSelectedInverseProvider;

impl SelectedInverseReferenceProvider for JavaNativeSelectedInverseProvider {
    fn build_selected_inverse_index(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
    ) -> SelectedInverseIndexOutcome {
        JvmNativeSelectedInverseProvider::<JavaReverseHooks>::new()
            .build_selected_inverse_index(analyzer, cancellation)
    }
}

/// Pre-cutover Kotlin provider: the generic JVM provider over Kotlin hooks.
pub struct KotlinNativeSelectedInverseProvider;

impl SelectedInverseReferenceProvider for KotlinNativeSelectedInverseProvider {
    fn build_selected_inverse_index(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
    ) -> SelectedInverseIndexOutcome {
        JvmNativeSelectedInverseProvider::<KotlinReverseHooks>::new()
            .build_selected_inverse_index(analyzer, cancellation)
    }
}

/// Pre-cutover Scala provider: the generic JVM provider over Scala hooks.
pub struct ScalaNativeSelectedInverseProvider;

impl SelectedInverseReferenceProvider for ScalaNativeSelectedInverseProvider {
    fn build_selected_inverse_index(
        &self,
        analyzer: &dyn IAnalyzer,
        cancellation: Option<&CancellationToken>,
    ) -> SelectedInverseIndexOutcome {
        JvmNativeSelectedInverseProvider::<ScalaReverseHooks>::new()
            .build_selected_inverse_index(analyzer, cancellation)
    }
}

#[cfg(test)]
mod projection_disposition_tests {
    use super::confirmed_reference_disposition;
    use super::{
        ConfirmedReferenceDisposition, ConfirmedTargetRelation, ReverseReferenceExecutionContext,
    };
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionReferenceExecutionDisposition;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20770: repeated convention calls reparsed the same operator declaration"
    )]
    fn repeated_operator_sites_compute_eligibility_once() {
        use brokk_bifrost_core::analyzer::model::{CodeUnit, CodeUnitType, ProjectFile};
        let target = CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), "Box.kt"),
            CodeUnitType::Function,
            "p",
            "Box.plus",
        );
        let mut memo = super::OperatorEligibility::default();
        let mut computed = 0;
        for _ in 0..3 {
            assert!(memo.get_or_compute(&target, |_| {
                computed += 1;
                true
            }));
        }
        assert_eq!(computed, 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20770: multiple operators in one file reparsed the file per declaration"
    )]
    fn operator_declarations_share_one_file_parse() {
        use brokk_bifrost_core::analyzer::model::{CodeUnit, CodeUnitType, ProjectFile, Range};
        let source = "class Box { operator fun plus(x: Box): Box = this; operator fun minus(x: Box): Box = this }";
        let file = ProjectFile::new(std::env::temp_dir(), "Box.kt");
        let targets: Vec<_> = ["plus", "minus"]
            .into_iter()
            .map(|name| {
                let start = source.find(name).unwrap();
                (
                    CodeUnit::new(
                        file.clone(),
                        CodeUnitType::Function,
                        "p",
                        format!("Box.{name}"),
                    ),
                    vec![Range {
                        start_byte: start,
                        end_byte: start + name.len(),
                        start_line: 0,
                        end_line: 0,
                    }],
                )
            })
            .collect();
        let mut memo = super::OperatorEligibility::default();
        let mut parses = 0;
        let mut inventories = 0;
        let mut computations = 0;
        for (target, _) in targets.iter().chain(targets.iter()) {
            assert!(memo.get_or_compute(target, |trees| {
                computations += 1;
                let entry = trees.file(&file, || {
                    inventories += 1;
                    Some(targets.clone())
                });
                let range = entry.range(target).unwrap();
                let tree = entry
                    .get_or_parse(|| {
                        parses += 1;
                        super::parse_operator_source(source)
                    })
                    .unwrap();
                super::operator_eligible_at_range(range, tree).unwrap()
            }));
        }
        assert_eq!(computations, 2, "once per declaration");
        assert_eq!(
            inventories, 1,
            "one selected declaration inventory per file"
        );
        assert_eq!(parses, 1, "once for the shared source file");
    }

    fn present(
        disposition: ResolutionReferenceExecutionDisposition,
    ) -> ReverseReferenceExecutionContext {
        ReverseReferenceExecutionContext::Present {
            disposition,
            procedure_kind: None,
            initializer_is_static: None,
            callable_site: None,
        }
    }

    /// A lookup-only synthetic reference confirms against the target but
    /// publishes no source-site metadata and no execution-context row. The
    /// projection must fail it closed as incomplete metadata for every
    /// caller language, never as Java corruption. No producer on master
    /// publishes such rows today; the lookup-identity arm admits them once
    /// convention producers do.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20451: metadata-less confirming JVM references hit the Java RowAbsent corruption check before the metadata-incomplete path"
    )]
    fn metadata_less_confirming_reference_is_incomplete_for_every_caller_language() {
        for language in ["java", "kotlin", "scala"] {
            assert_eq!(
                confirmed_reference_disposition(
                    language,
                    &ReverseReferenceExecutionContext::RowAbsent,
                    false,
                    false,
                    ConfirmedTargetRelation::Target,
                ),
                ConfirmedReferenceDisposition::IncompleteMetadata,
                "{language}: synthetic confirming reference must be incomplete, not corruption"
            );
        }
    }

    /// The same metadata-less synthetic reference, proven to bind a
    /// different same-named declaration, is not a reference to this target
    /// at all: skip it without error in every caller language, Java
    /// included. It must never reach the RowAbsent corruption check.
    #[test]
    fn metadata_less_proven_not_target_is_skipped_for_every_caller_language() {
        for language in ["java", "kotlin", "scala"] {
            assert_eq!(
                confirmed_reference_disposition(
                    language,
                    &ReverseReferenceExecutionContext::RowAbsent,
                    false,
                    false,
                    ConfirmedTargetRelation::ProvenNotTarget,
                ),
                ConfirmedReferenceDisposition::NotTarget,
                "{language}: proven non-target synthetic reference must skip, not corrupt"
            );
        }
    }

    /// A metadata-less synthetic reference whose binding stays undecided
    /// may still be the target, so it fails closed as incomplete metadata
    /// in every caller language, Java included.
    #[test]
    fn metadata_less_undecided_reference_is_incomplete_for_every_caller_language() {
        for language in ["java", "kotlin", "scala"] {
            assert_eq!(
                confirmed_reference_disposition(
                    language,
                    &ReverseReferenceExecutionContext::RowAbsent,
                    false,
                    false,
                    ConfirmedTargetRelation::Undecided,
                ),
                ConfirmedReferenceDisposition::IncompleteMetadata,
                "{language}: undecided synthetic reference must be incomplete, not corruption"
            );
        }
    }

    #[test]
    fn metadata_bearing_java_row_absent_stays_corruption() {
        for relation in [
            ConfirmedTargetRelation::Target,
            ConfirmedTargetRelation::ProvenNotTarget,
            ConfirmedTargetRelation::Undecided,
        ] {
            assert_eq!(
                confirmed_reference_disposition(
                    "java",
                    &ReverseReferenceExecutionContext::RowAbsent,
                    true,
                    false,
                    relation,
                ),
                ConfirmedReferenceDisposition::CorruptMissingExecutionContext,
                "metadata-bearing Java RowAbsent must stay corruption: {relation:?}"
            );
        }
    }

    #[test]
    fn other_projection_dispositions_are_unchanged() {
        // Only Java corrupts on a missing execution-context row.
        for language in ["kotlin", "scala"] {
            assert_eq!(
                confirmed_reference_disposition(
                    language,
                    &ReverseReferenceExecutionContext::RowAbsent,
                    true,
                    false,
                    ConfirmedTargetRelation::Target,
                ),
                ConfirmedReferenceDisposition::Project,
                "{language}"
            );
        }
        assert_eq!(
            confirmed_reference_disposition(
                "java",
                &present(ResolutionReferenceExecutionDisposition::NonExecutable),
                true,
                true,
                ConfirmedTargetRelation::Target,
            ),
            ConfirmedReferenceDisposition::CorruptNonExecutableInvocation
        );
        // Metadata-bearing references that do not bind the target skip,
        // whether the exclusion is proven or still undecided.
        for relation in [
            ConfirmedTargetRelation::ProvenNotTarget,
            ConfirmedTargetRelation::Undecided,
        ] {
            assert_eq!(
                confirmed_reference_disposition(
                    "scala",
                    &present(ResolutionReferenceExecutionDisposition::Callable),
                    true,
                    false,
                    relation,
                ),
                ConfirmedReferenceDisposition::NotTarget,
                "metadata-bearing non-target must skip: {relation:?}"
            );
        }
    }
}
