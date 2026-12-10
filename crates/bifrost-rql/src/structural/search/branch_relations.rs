//! Query projection of branch relations over one exact source snapshot.

use super::super::branch_relations::{
    self, BranchOpenReason, BranchRelationVerdict, ReferenceKind, ReferenceProofs, ReferenceSite,
    StorageField,
};
use super::super::provider::StructuralSyntaxLimitedOutcome;
use super::bounded_file_lru::BoundedFileLru;
use super::results::{
    CodeQueryBranchRelation, CodeQueryDiagnostic, CodeQueryDiagnosticCode,
    CodeQueryDiagnosticImpact, CodeQueryResultRef, DetailedCodeQueryKey,
};
use super::scalar_conditions::{
    ScalarConditionDerivation, ScalarConditionGap, ScalarConditionOutcome, ScalarConditionVerdict,
    scalar_condition_outcomes,
};
use super::*;
use crate::analyzer::semantic::ProcedureHandle;
use crate::analyzer::semantic::{ContentIdentity, StableDigest};
use crate::analyzer::usages::get_definition::{
    DefinitionLookupOutcome, DefinitionLookupRequest, DefinitionLookupStatus,
    resolve_definition_batch_with_source_and_cancellation,
    resolve_definition_batch_with_source_tree_and_cancellation,
};
use brokk_bifrost_analysis::analyzer::read_ledger::reason as derivation_reason;
use brokk_bifrost_analysis::analyzer::structural::identity::{IdentityOpenReason, IdentityProofs};
use brokk_bifrost_analysis::analyzer::workspace_authority::{CaptureScopedMemo, memo_attribution};
use brokk_bifrost_core::analyzer::prepared_syntax::{PreparedSyntaxSource, PreparedSyntaxTree};
use brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict;
use brokk_bifrost_core::analyzer::structural::conditional_regions::ConditionalRegions;
use brokk_bifrost_core::analyzer::structural::spec::{EmbeddedSyntaxForest, EmbeddedSyntaxStop};
use brokk_bifrost_rql::{BranchRelationFilter, BranchRelationKind};
use std::cell::RefCell;
use std::sync::{Mutex, OnceLock};
use tree_sitter::Node;

const MAX_BRANCH_SOURCE_BYTES: usize = 1024 * 1024;

/// Content failures of an identical-body comparison are confined to the
/// conditional passed to `relations_for_if`. Keep this list explicit: a new
/// reason is not an owner proof until its producer has been audited.
fn identical_body_owner_local(reason: BranchOpenReason) -> bool {
    matches!(
        reason,
        BranchOpenReason::SyntaxRecovery
            | BranchOpenReason::MissingBranchField
            | BranchOpenReason::LexicalBindingUnavailable
            | BranchOpenReason::NonLocalReference
            | BranchOpenReason::EffectfulBody
            | BranchOpenReason::MemberResolutionUnavailable
            | BranchOpenReason::AmbiguousMember
            | BranchOpenReason::DeferredBody
            | BranchOpenReason::OptionalSyntax
            | BranchOpenReason::UnprovenActivation
    )
}

#[derive(Default)]
pub(super) struct BranchRelationTraversalCache {
    pub(super) reporting: BranchRelationReportingState,
    syntax: CaptureScopedMemo<BoundedFileLru<ProjectFile, Arc<StructuralSyntaxLimitedOutcome>>>,
    reference_proofs: CaptureScopedMemo<HashMap<ProjectFile, Arc<LazyFileProofs>>>,
    embedded: CaptureScopedMemo<
        BoundedFileLru<ProjectFile, Arc<Result<EmbeddedSyntaxForest, EmbeddedSyntaxStop>>>,
    >,
    scalar: CaptureScopedMemo<
        HashMap<ProcedureHandle, Result<Arc<ScalarConditionDerivation>, ScalarConditionGap>>,
    >,
    regions: CaptureScopedMemo<HashMap<ProjectFile, ConditionalRegions>>,
    /// The execution dependences marked through this cache; the query joins it
    /// into its reuse verdict.
    pub(super) reuse: ReuseVerdict,
}

#[derive(Default)]
pub(super) struct BranchRelationReportingState {
    reported: HashSet<(ProjectFile, &'static str, &'static str)>,
}

impl BranchRelationTraversalCache {
    /// Drop the procedure-keyed scalar memo: its `ProcedureHandle` keys retain
    /// semantic artifacts, so it cannot outlive a released file window.
    pub(super) fn release_file_window(&mut self) {
        self.syntax = CaptureScopedMemo::default();
        self.embedded = CaptureScopedMemo::default();
        self.scalar = CaptureScopedMemo::default();
    }
}

#[derive(Debug, Clone)]
pub(super) struct BranchRelationValue {
    pub(super) row: CodeQueryBranchRelation,
    pub(super) file: ProjectFile,
    pub(super) anchor: Range,
}

impl BranchRelationValue {
    pub(super) fn key(&self) -> String {
        self.row.id.clone()
    }
}

/// Whether one branch-relation kind has a producer for this language.
///
/// The preflight uses the same table as row expansion. A relation omitted by
/// this table is an explicit unsupported capability, not an empty supported
/// relation.
pub(super) fn supports_relation(language: Language, relation: BranchRelationKind) -> bool {
    let pilot = matches!(
        language,
        Language::Java
            | Language::JavaScript
            | Language::TypeScript
            | Language::Python
            | Language::Go
            | Language::CSharp
            | Language::Rust
            | Language::Scala
    );
    let structural_only = matches!(
        language,
        Language::Kotlin | Language::Php | Language::Ruby | Language::Cpp
    );
    let scalar_producer = matches!(
        language,
        Language::Kotlin | Language::Php | Language::Ruby | Language::Cpp
    );
    let empty_arm_supported = matches!(language, Language::CSharp | Language::Cpp);
    match relation {
        BranchRelationKind::IdenticalBodies
        | BranchRelationKind::RepeatedCondition
        | BranchRelationKind::RedundantBooleanReturn => pilot || structural_only,
        BranchRelationKind::ContradictoryCondition => pilot || (structural_only && scalar_producer),
        BranchRelationKind::SubsumedCondition => false,
        BranchRelationKind::EmptyArm => empty_arm_supported,
    }
}

/// The relation kinds selected by the branch step's filter semantics.
pub(super) fn requested_relations(
    language: Language,
    filter: &BranchRelationFilter,
) -> Vec<BranchRelationKind> {
    if filter.relations.is_empty() {
        BranchRelationKind::ALL
            .iter()
            .copied()
            .filter(|relation| {
                *relation != BranchRelationKind::EmptyArm
                    || supports_relation(language, BranchRelationKind::EmptyArm)
            })
            .collect()
    } else {
        filter.relations.clone()
    }
}

#[allow(clippy::too_many_arguments)]
fn make_value(
    seed: &SeedMatch,
    relation: &'static str,
    verdict: &'static str,
    reason: Option<&'static str>,
    earlier: Range,
    later: Range,
    earlier_ordinal: usize,
    later_ordinal: usize,
    orientation: Option<&'static str>,
    run_start_ordinal: Option<usize>,
) -> BranchRelationValue {
    let owner = seed.facts.node(seed.fact_match.node).range;
    let owner_id = crate::analyzer::structural::occurrence_rows::ast_id(
        seed.facts.source_identity(),
        seed.fact_match.node,
    );
    // A pair row names two different arms, earlier first, and the arms between
    // them are the ordinals strictly between: zero means adjacent. A row for a
    // whole conditional or a single arm has equal ordinals and names no pair,
    // so it has no value.
    debug_assert!(earlier_ordinal <= later_ordinal);
    let intervening_arms =
        (later_ordinal > earlier_ordinal).then(|| later_ordinal - earlier_ordinal - 1);
    let id = format!(
        "branch_relation:{}:{owner_id}:{relation}:{earlier_ordinal}:{later_ordinal}",
        rel_path_string(&seed.file)
    );
    BranchRelationValue {
        row: CodeQueryBranchRelation {
            id,
            path: rel_path_string(&seed.file),
            language: seed.language.config_label(),
            range: super::render::public_range(&seed.facts, later),
            owner_id,
            owner_range: super::render::public_range(&seed.facts, owner),
            earlier_range: super::render::public_range(&seed.facts, earlier),
            later_range: super::render::public_range(&seed.facts, later),
            earlier_ordinal,
            later_ordinal,
            intervening_arms,
            run_start_ordinal,
            relation,
            verdict,
            reason,
            orientation,
        },
        file: seed.file.clone(),
        anchor: later,
    }
}

#[allow(clippy::too_many_arguments)]
fn report(
    analyzer: &dyn IAnalyzer,
    cache: &mut BranchRelationTraversalCache,
    seed: &SeedMatch,
    relation: &'static str,
    cause: &'static str,
    owner_local: bool,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    let execution_cause = DerivationExecutionCause::from_reason(cause);
    // Capture before the presentation deduplicates diagnostics by file and
    // cause. Each distinct conditional can withhold a different set of pairs.
    if GapCapture::identical_body_owners_enabled() {
        if owner_local
            && execution_cause.is_none()
            && relation == BranchRelationKind::IdenticalBodies.label()
        {
            let owner_id = crate::analyzer::structural::occurrence_rows::ast_id(
                seed.facts.source_identity(),
                seed.fact_match.node,
            );
            #[cfg(test)]
            let _pressure = owner_proof_pressure(OwnerProofPressureSite::Capture);
            GapCapture::record_identical_body_owner(&owner_id);
        } else {
            GapCapture::forget_identical_body_owners();
        }
    }
    if execution_cause.is_some() {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "policy.units unbounded origin={}:{} cause=derivation detail={cause}",
                file!(),
                line!()
            )
        });
        analyzer.mark_execution_dependent();
        cache.reuse.join_in(EXECUTION_DEPENDENT);
    }
    if cache
        .reporting
        .reported
        .insert((seed.file.clone(), relation, cause))
    {
        GapCapture::record_gap_site(
            CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
            WorkspaceRelativePath::try_from_path(seed.file.rel_path())
                .ok()
                .and_then(|path| GapSite::site(path, None, &message)),
        );
        // The content-only case omits branch rows of this seed's own file;
        // execution stops remain global.
        let _proof = execution_cause.is_none().then(|| {
            GapCapture::local_diagnostic_proof(
                CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
                WorkspaceRelativePath::try_from_path(seed.file.rel_path()).ok(),
            )
        });
        diagnostics.push(super::QueryExecutionState::diagnostic(
            analyzer,
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: if execution_cause.is_none() {
                    DiagnosticOriginPaths::single_file(&seed.file)
                } else {
                    DiagnosticOriginPaths::Global
                },
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: seed.language.config_label(),
                message,
                exhausted_roots: Vec::new(),
                // A branch relation row is a row of its seed's file.
                withheld_rows_path: if execution_cause.is_none() {
                    super::attributed_rows_path(&seed.file)
                } else {
                    None
                },
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }),
            execution_cause,
        ));
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn branch_relation_expansions(
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    cache: &mut BranchRelationTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    seed: &Arc<SeedMatch>,
    filter: &BranchRelationFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    if seed.facts.node(seed.fact_match.node).kind != NormalizedKind::If {
        return Vec::new();
    }
    let selected = requested_relations(seed.language, filter);
    let (unsupported, selected): (Vec<_>, Vec<_>) = selected
        .into_iter()
        .partition(|relation| !supports_relation(seed.language, *relation));
    for relation in &unsupported {
        report(
            analyzer,
            cache,
            seed,
            relation.label(),
            derivation_reason::UNSUPPORTED_LANGUAGE,
            false,
            brokk_bifrost_core::bounded_prose!(
                "{} {} branch relations are not implemented for {}",
                seed.language.config_label(),
                relation.label(),
                rel_path_string(&seed.file)
            ),
            diagnostics,
        );
    }
    if selected.is_empty() {
        return Vec::new();
    }
    for relation in selected.iter().copied().filter(|relation| {
        !matches!(
            relation,
            BranchRelationKind::IdenticalBodies
                | BranchRelationKind::RepeatedCondition
                | BranchRelationKind::ContradictoryCondition
                | BranchRelationKind::RedundantBooleanReturn
                | BranchRelationKind::EmptyArm
        )
    }) {
        report(
            analyzer,
            cache,
            seed,
            relation.label(),
            derivation_reason::UNSUPPORTED_RELATION,
            false,
            brokk_bifrost_core::bounded_prose!(
                "{} has no complete {} branch-relation producer for {}",
                seed.language.config_label(),
                relation.label(),
                rel_path_string(&seed.file)
            ),
            diagnostics,
        );
    }
    let supported: Vec<_> = selected
        .into_iter()
        .filter(|relation| {
            matches!(
                relation,
                BranchRelationKind::IdenticalBodies
                    | BranchRelationKind::RepeatedCondition
                    | BranchRelationKind::ContradictoryCondition
                    | BranchRelationKind::RedundantBooleanReturn
                    | BranchRelationKind::EmptyArm
            )
        })
        .collect();
    if supported.is_empty() {
        return Vec::new();
    }
    let owner = seed.facts.node(seed.fact_match.node).range;
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return open_selected(
            analyzer,
            cache,
            seed,
            &supported,
            derivation_reason::CANCELLED,
            owner,
            diagnostics,
        );
    }

    if !cache.syntax.read(&memo_attribution(analyzer), |syntax| {
        syntax.contains_key(&seed.file)
    }) {
        let outcome = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == seed.language)
            .map_or(StructuralSyntaxLimitedOutcome::Unavailable, |provider| {
                provider.structural_syntax_limited(
                    &seed.file,
                    MAX_BRANCH_SOURCE_BYTES,
                    cancellation,
                )
            });
        cache
            .syntax
            .read_mut(&memo_attribution(analyzer), |syntax| {
                syntax.insert(seed.file.clone(), Arc::new(outcome))
            });
    }
    let (syntax, failure) = match cache
        .syntax
        .read_mut(&memo_attribution(analyzer), |syntax| {
            syntax.get(&seed.file).cloned()
        })
        .expect("syntax was cached")
        .as_ref()
    {
        StructuralSyntaxLimitedOutcome::Available(syntax) => {
            let actual = ContentIdentity::from_source_digest(
                StableDigest::from_array(syntax.prepared().source_sha256()),
                syntax.prepared().dialect().language(),
                syntax.prepared().parse_variant(),
            );
            if actual == seed.facts.source_identity() {
                (Some(syntax.clone_prepared()), None)
            } else {
                (None, Some(derivation_reason::SNAPSHOT_MISMATCH))
            }
        }
        StructuralSyntaxLimitedOutcome::Exceeded { .. } => {
            (None, Some(derivation_reason::SOURCE_LIMIT))
        }
        outcome @ StructuralSyntaxLimitedOutcome::Stopped(_) => (
            None,
            Some(outcome.stop_reason().expect("stopped syntax has a reason")),
        ),
        StructuralSyntaxLimitedOutcome::Cancelled => (None, Some(derivation_reason::CANCELLED)),
        StructuralSyntaxLimitedOutcome::Unavailable => {
            (None, Some(derivation_reason::SYNTAX_UNAVAILABLE))
        }
    };
    let Some(syntax) = syntax else {
        let reason = failure.expect("syntax failure has a reason");
        return open_selected(
            analyzer,
            cache,
            seed,
            &supported,
            reason,
            owner,
            diagnostics,
        );
    };
    // Facts inside Rust macro operands belong to admitted embedded trees,
    // whose ranges use the original file coordinates. Parse once per file
    // window and select the physical owner before interpreting the `if`.
    let main_node = syntax
        .tree()
        .root_node()
        .named_descendant_for_byte_range(owner.start_byte, owner.end_byte);
    let needs_embedded = seed.language == Language::Rust
        && main_node.is_some_and(|node| {
            (node.start_byte() != owner.start_byte || node.end_byte() != owner.end_byte)
                && std::iter::successors(Some(node), |node| node.parent())
                    .any(|node| node.kind() == "token_tree")
        });
    let embedded = if needs_embedded {
        if !cache.embedded.read(&memo_attribution(analyzer), |trees| {
            trees.contains_key(&seed.file)
        }) {
            let spec = brokk_bifrost_analysis::analyzer::structural_spec_for(seed.language)
                .expect("Rust has a structural spec");
            let forest = EmbeddedSyntaxForest::parse(
                spec,
                syntax.tree().root_node(),
                syntax.source(),
                syntax.source().len().saturating_mul(4),
                cancellation,
            );
            cache
                .embedded
                .read_mut(&memo_attribution(analyzer), |trees| {
                    trees.insert(seed.file.clone(), Arc::new(forest));
                });
        }
        cache
            .embedded
            .read_mut(&memo_attribution(analyzer), |trees| {
                trees.get(&seed.file).cloned()
            })
    } else {
        None
    };
    let owner_tree = if let Some(embedded) = &embedded {
        match embedded.as_ref() {
            Ok(forest) => {
                let tree = forest.tree_for_range(syntax.tree(), owner.start_byte, owner.end_byte);
                let exact = tree
                    .root_node()
                    .named_descendant_for_byte_range(owner.start_byte, owner.end_byte)
                    .is_some_and(|node| {
                        node.start_byte() == owner.start_byte && node.end_byte() == owner.end_byte
                    });
                if std::ptr::eq(tree, syntax.tree()) || !exact {
                    return open_selected(
                        analyzer,
                        cache,
                        seed,
                        &supported,
                        derivation_reason::SYNTAX_UNAVAILABLE,
                        owner,
                        diagnostics,
                    );
                }
                tree
            }
            Err(stop) => {
                let reason = match stop {
                    EmbeddedSyntaxStop::Cancelled => derivation_reason::CANCELLED,
                    EmbeddedSyntaxStop::Exceeded => derivation_reason::WORK_LIMIT,
                    EmbeddedSyntaxStop::Memory(_) => derivation_reason::SOURCE_BUDGET_EXHAUSTED,
                };
                return open_selected(
                    analyzer,
                    cache,
                    seed,
                    &supported,
                    reason,
                    owner,
                    diagnostics,
                );
            }
        }
    } else {
        syntax.tree()
    };
    let syntax_rows = if supported.iter().any(|relation| {
        matches!(
            relation,
            BranchRelationKind::IdenticalBodies
                | BranchRelationKind::RepeatedCondition
                | BranchRelationKind::RedundantBooleanReturn
                | BranchRelationKind::EmptyArm
        )
    }) {
        branch_relations::syntax_only_relation_rows(&syntax, owner_tree, seed.language, owner)
    } else {
        None
    };
    let mut rows = if let Some(rows) = syntax_rows {
        rows
    } else if supported.iter().any(|relation| {
        matches!(
            relation,
            BranchRelationKind::IdenticalBodies
                | BranchRelationKind::RepeatedCondition
                | BranchRelationKind::RedundantBooleanReturn
                | BranchRelationKind::EmptyArm
        )
    }) {
        let env = environment_cache.environment_for(analyzer, &seed.file);
        if supported.iter().any(|relation| {
            matches!(
                relation,
                BranchRelationKind::IdenticalBodies | BranchRelationKind::RepeatedCondition
            )
        }) && !cache
            .reference_proofs
            .read(&memo_attribution(analyzer), |proofs| {
                proofs.contains_key(&seed.file)
            })
        {
            let collected =
                branch_relations::reference_sites(&syntax, seed.language, &seed.facts, &env);
            analyzer.join_reuse_verdict(collected.reuse_verdict());
            let proofs = LazyFileProofs::new(collected.sites);
            cache
                .reference_proofs
                .read_mut(&memo_attribution(analyzer), |cache| {
                    cache.insert(seed.file.clone(), Arc::new(proofs))
                });
        }
        let members = cache
            .reference_proofs
            .read(&memo_attribution(analyzer), |proofs| {
                proofs.get(&seed.file).cloned()
            })
            .unwrap_or_default();
        let relations = cache
            .syntax
            .read_mut(&memo_attribution(analyzer), |syntax_cache| {
                let members = LazyProofAccess {
                    state: &members,
                    analyzer,
                    seed,
                    syntax: &syntax,
                    syntax_cache: RefCell::new(syntax_cache),
                    cancellation,
                };
                cache
                    .regions
                    .read_mut(&memo_attribution(analyzer), |regions| {
                        let regions = regions
                            .entry(seed.file.clone())
                            .or_insert_with(|| syntax.conditional_regions());
                        branch_relations::relations_for_if(
                            &syntax,
                            owner_tree,
                            seed.language,
                            owner,
                            &env,
                            &members,
                            regions,
                        )
                    })
            });
        // A refused chain budget shapes the rows even when the relation filter
        // drops every open row it produced.
        if !relations.reuse_verdict().is_content() {
            GapCapture::forget_identical_body_owners();
        }
        cache.reuse.join_in(relations.reuse_verdict());
        relations.rows
    } else {
        Vec::new()
    };
    if seed.language == Language::Php && supported.contains(&BranchRelationKind::RepeatedCondition)
    {
        qualify_php_repeated_conditions(
            workspace,
            semantic,
            cache,
            seed,
            &syntax,
            cancellation,
            &mut rows,
        );
    }
    // Only proven adjacent identical bodies connect arms into a run. Missing
    // rows (including budget truncation) leave the boundary disconnected.
    let mut run_starts = vec![
        false;
        rows.iter()
            .map(|row| row.later_ordinal.max(row.earlier_ordinal))
            .max()
            .map_or(0, |n| n + 1)
    ];
    for row in &rows {
        if row.kind == branch_relations::BranchRelationKind::IdenticalBodies
            && row.verdict == BranchRelationVerdict::Proven
            && row.later_ordinal == row.earlier_ordinal + 1
        {
            run_starts[row.later_ordinal] = true;
        }
    }
    let mut start = 0;
    let run_starts: Vec<usize> = run_starts
        .into_iter()
        .enumerate()
        .map(|(ordinal, connected)| {
            if !connected {
                start = ordinal;
            }
            start
        })
        .collect();
    let mut expansions: Vec<_> = rows
        .into_iter()
        .filter(|row| filter.accepts(row.kind.label()))
        .map(|row| {
            let (reason, owner_local) = match row.verdict {
                BranchRelationVerdict::Open(reason) => {
                    if reason.execution_cause().is_some() {
                        analyzer.mark_execution_dependent();
                        cache.reuse.join_in(EXECUTION_DEPENDENT);
                    }
                    (Some(reason.label()), identical_body_owner_local(reason))
                }
                _ => (None, false),
            };
            if let Some(reason) = reason {
                report(
                    analyzer,
                    cache,
                    seed,
                    row.kind.label(),
                    reason,
                    owner_local,
                    brokk_bifrost_core::bounded_prose!(
                        "{} branch relations for {} are incomplete: {reason}",
                        row.kind.label(),
                        rel_path_string(&seed.file)
                    ),
                    diagnostics,
                );
            }
            pipeline_expansion(PipelineValue::BranchRelation(Box::new(make_value(
                seed,
                row.kind.label(),
                row.verdict.label(),
                reason,
                row.earlier,
                row.later,
                row.earlier_ordinal,
                row.later_ordinal,
                row.orientation,
                (row.kind == branch_relations::BranchRelationKind::IdenticalBodies
                    && row.verdict == BranchRelationVerdict::Proven
                    && row.later_ordinal > row.earlier_ordinal
                    && run_starts[row.later_ordinal] == run_starts[row.earlier_ordinal])
                    .then_some(run_starts[row.earlier_ordinal]),
            ))))
        })
        .collect();
    if supported.contains(&BranchRelationKind::ContradictoryCondition) {
        expansions.extend(scalar_condition_expansions(
            workspace.expect("scalar condition selection requires a semantic workspace"),
            semantic
                .as_mut()
                .expect("scalar condition selection requires semantic context"),
            cache,
            seed,
            &syntax,
            owner_tree,
            cancellation,
            diagnostics,
        ));
    }
    expansions
}

/// Structural comparison can establish that two PHP conditions have the same
/// spelling, but PHP's dynamic values still need the scalar proof used by A5.
/// Qualify only repeated-condition rows: a distinct condition is already a
/// complete near miss, while an equal condition with an unknown value must
/// keep the policy result open.
#[allow(clippy::too_many_arguments)]
fn qualify_php_repeated_conditions(
    workspace: Option<&WorkspaceAnalyzer>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    cache: &mut BranchRelationTraversalCache,
    seed: &SeedMatch,
    syntax: &Arc<PreparedSyntaxTree>,
    cancellation: Option<&CancellationToken>,
    rows: &mut [branch_relations::BranchRelationRow],
) {
    let Some(workspace) = workspace else {
        open_php_repeated_rows(rows);
        return;
    };
    let Some(semantic) = semantic.as_mut() else {
        open_php_repeated_rows(rows);
        return;
    };
    let procedures = semantic.cfg().procedure_of_match(seed);
    let [procedure] = procedures.as_slice() else {
        open_php_repeated_rows(rows);
        return;
    };
    let uncancelled = CancellationToken::new();
    let outcomes = scalar_outcomes_for_procedure(
        workspace,
        semantic,
        cache,
        &seed.file,
        procedure,
        syntax,
        cancellation.unwrap_or(&uncancelled),
    );
    for row in rows.iter_mut().filter(|row| {
        row.kind == branch_relations::BranchRelationKind::RepeatedCondition
            && row.verdict == BranchRelationVerdict::Proven
    }) {
        let stable = match &outcomes {
            Ok(outcomes) => php_chain_condition_ranges(syntax, row.owner).is_some_and(|chain| {
                chain
                    .get(row.earlier_ordinal..=row.later_ordinal)
                    .is_some_and(|conditions| {
                        conditions.iter().all(|range| {
                            php_condition_has_stable_outcome(syntax, *range, &outcomes.outcomes)
                        })
                    })
            }),
            Err(_) => false,
        };
        if !stable {
            row.verdict = BranchRelationVerdict::Open(BranchOpenReason::UnsupportedCondition);
        }
    }
}

fn open_php_repeated_rows(rows: &mut [branch_relations::BranchRelationRow]) {
    for row in rows.iter_mut().filter(|row| {
        row.kind == branch_relations::BranchRelationKind::RepeatedCondition
            && row.verdict == BranchRelationVerdict::Proven
    }) {
        row.verdict = BranchRelationVerdict::Open(BranchOpenReason::LexicalBindingUnavailable);
    }
}

fn scalar_outcomes_for_procedure(
    workspace: &WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut BranchRelationTraversalCache,
    file: &ProjectFile,
    procedure: &SemanticProcedureValue,
    syntax: &Arc<PreparedSyntaxTree>,
    cancellation: &CancellationToken,
) -> Result<Arc<ScalarConditionDerivation>, ScalarConditionGap> {
    if let Some(outcomes) = cache
        .scalar
        .read(&memo_attribution(workspace.analyzer()), |scalar| {
            scalar.get(&procedure.handle).cloned()
        })
    {
        return outcomes;
    }
    let reference_calls = semantic.reference_receiver_calls(file, &procedure.handle);
    let outcomes = scalar_condition_outcomes(
        workspace,
        file,
        &procedure.handle,
        Arc::clone(syntax),
        cancellation,
        &reference_calls,
        &mut cache.reuse,
    )
    .map(Arc::new);
    cache
        .scalar
        .read_mut(&memo_attribution(workspace.analyzer()), |scalar| {
            scalar.insert(procedure.handle.clone(), outcomes.clone())
        });
    outcomes
}

fn php_condition_has_stable_outcome(
    syntax: &PreparedSyntaxTree,
    range: (usize, usize),
    outcomes: &[ScalarConditionOutcome],
) -> bool {
    let Some(mut condition) = syntax
        .tree()
        .root_node()
        .named_descendant_for_byte_range(range.0, range.1)
        .filter(|node| node.start_byte() == range.0 && node.end_byte() == range.1)
    else {
        return false;
    };
    let mut ranges = vec![(condition.start_byte(), condition.end_byte())];
    while condition.kind() == "parenthesized_expression" && condition.named_child_count() == 1 {
        condition = condition.named_child(0).expect("one named condition child");
        ranges.push((condition.start_byte(), condition.end_byte()));
    }
    let matching = outcomes.iter().filter(|outcome| {
        ranges.iter().any(|(start, end)| {
            (*start <= outcome.condition_start_byte && outcome.condition_end_byte <= *end)
                || (outcome.condition_start_byte <= *start && *end <= outcome.condition_end_byte)
        })
    });
    let matching = matching.map(|outcome| outcome.verdict).collect::<Vec<_>>();
    !matching.is_empty()
        && matching.iter().all(|verdict| {
            matches!(
                verdict,
                ScalarConditionVerdict::AlwaysFalse
                    | ScalarConditionVerdict::AlwaysTrue
                    | ScalarConditionVerdict::BothFeasible
                    | ScalarConditionVerdict::Open(ScalarConditionGap::UnreachableDecision)
            ) || (php_strict_null_identity_condition(condition)
                && matches!(
                    verdict,
                    ScalarConditionVerdict::Open(ScalarConditionGap::UnknownScalar)
                ))
        })
}

/// Strict identity against `null` has no coercion or user dispatch. An exact
/// local or parameter can therefore be compared repeatedly even when its
/// incoming value is unknown; the structural relation has already proved
/// that no intervening write or call changes that binding.
fn php_strict_null_identity_condition(mut condition: Node<'_>) -> bool {
    loop {
        match condition.kind() {
            "parenthesized_expression" if condition.named_child_count() == 1 => {
                condition = condition.named_child(0).expect("one named condition child");
            }
            "unary_op_expression"
                if condition
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "!") =>
            {
                let Some(operand) = condition.child_by_field_name("argument") else {
                    return false;
                };
                condition = operand;
            }
            _ => break,
        }
    }
    if condition.kind() != "binary_expression"
        || !condition
            .child_by_field_name("operator")
            .is_some_and(|operator| matches!(operator.kind(), "===" | "!=="))
    {
        return false;
    }
    let (Some(left), Some(right)) = (
        condition.child_by_field_name("left"),
        condition.child_by_field_name("right"),
    ) else {
        return false;
    };
    let left = peel_php_condition_parentheses(left);
    let right = peel_php_condition_parentheses(right);
    (left.kind() == "null" && right.kind() == "variable_name")
        || (right.kind() == "null" && left.kind() == "variable_name")
}

fn peel_php_condition_parentheses(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" && node.named_child_count() == 1 {
        node = node.named_child(0).expect("one named expression child");
    }
    node
}

fn php_chain_condition_ranges(
    syntax: &PreparedSyntaxTree,
    owner: Range,
) -> Option<Vec<(usize, usize)>> {
    let mut current = syntax
        .tree()
        .root_node()
        .named_descendant_for_byte_range(owner.start_byte, owner.end_byte)
        .filter(|node| {
            node.kind() == "if_statement"
                && node.start_byte() == owner.start_byte
                && node.end_byte() == owner.end_byte
        })?;
    let mut ranges = Vec::new();
    loop {
        let condition = current.child_by_field_name("condition")?;
        ranges.push((condition.start_byte(), condition.end_byte()));
        let mut next = None;
        let mut cursor = current.walk();
        for alternative in current.children_by_field_name("alternative", &mut cursor) {
            match alternative.kind() {
                "else_if_clause" => {
                    let condition = alternative.child_by_field_name("condition")?;
                    ranges.push((condition.start_byte(), condition.end_byte()));
                }
                "else_clause"
                    if alternative
                        .child_by_field_name("body")
                        .is_some_and(|body| body.kind() == "if_statement") =>
                {
                    next = alternative.child_by_field_name("body");
                }
                "else_clause" => {}
                _ => return None,
            }
        }
        if ranges.len() > 16 {
            return None;
        }
        match next {
            Some(next) => current = next,
            None => return Some(ranges),
        }
    }
}

#[derive(Default)]
struct LazyFileProofs {
    sites: HashMap<(usize, usize), (ReferenceSite, OnceLock<ReferenceProofs>)>,
    collection_gap: Option<BranchOpenReason>,
    declarations: Mutex<HashMap<CodeUnit, Option<StorageField>>>,
}

impl LazyFileProofs {
    fn new(sites: Result<Vec<ReferenceSite>, BranchOpenReason>) -> Self {
        match sites {
            Ok(sites) => Self {
                sites: sites
                    .into_iter()
                    .map(|site| (site.range, (site, OnceLock::new())))
                    .collect(),
                ..Default::default()
            },
            Err(reason) => Self {
                collection_gap: Some(reason),
                ..Default::default()
            },
        }
    }
}

struct LazyProofAccess<'a> {
    state: &'a LazyFileProofs,
    analyzer: &'a dyn IAnalyzer,
    seed: &'a SeedMatch,
    syntax: &'a PreparedSyntaxTree,
    syntax_cache: RefCell<&'a mut BoundedFileLru<ProjectFile, Arc<StructuralSyntaxLimitedOutcome>>>,
    cancellation: Option<&'a CancellationToken>,
}

impl LazyProofAccess<'_> {
    fn proof(&self, node: Node<'_>) -> Option<&ReferenceProofs> {
        let (site, proof) = self
            .state
            .sites
            .get(&(node.start_byte(), node.end_byte()))?;
        Some(proof.get_or_init(|| {
            let source = match self.syntax.backing() {
                PreparedSyntaxSource::Exact(source) => Arc::clone(source),
                PreparedSyntaxSource::Indexed(_) => Arc::from(self.syntax.source()),
            };
            let mut declarations = self
                .state
                .declarations
                .lock()
                .expect("branch declarations mutex poisoned");
            let idle_cancellation = CancellationToken::new();
            // Line starts are scanned per demand; the site count is bounded by the collector.
            let outcomes = resolve_definition_batch_with_source_tree_and_cancellation(
                self.analyzer,
                vec![reference_request(self.seed, site)],
                self.seed.file.clone(),
                source,
                Some(self.syntax.tree().clone()),
                self.cancellation.unwrap_or(&idle_cancellation),
            );
            admit_reference_sites(
                self.analyzer,
                self.seed,
                self.syntax,
                vec![*site],
                outcomes,
                &mut self.syntax_cache.borrow_mut(),
                self.cancellation,
                &mut declarations,
            )
        }))
    }
}

impl IdentityProofs for LazyProofAccess<'_> {
    fn target_at(&self, node: Node<'_>) -> Result<&CodeUnit, IdentityOpenReason> {
        match self.proof(node) {
            Some(proof) => proof.target_at(node),
            None => ReferenceProofs {
                collection_gap: self.state.collection_gap,
                ..Default::default()
            }
            .target_at(node)
            .map(|_| unreachable!()),
        }
    }
    fn same_storage_field(&self, left: Node<'_>, right: Node<'_>) -> bool {
        let a = self
            .proof(left)
            .and_then(|p| p.storage_fields.get(&(left.start_byte(), left.end_byte())));
        let b = self.proof(right).and_then(|p| {
            p.storage_fields
                .get(&(right.start_byte(), right.end_byte()))
        });
        a.zip(b).is_some_and(|(a, b)| a == b)
    }
    fn has_storage_field(&self, node: Node<'_>) -> bool {
        self.proof(node).is_some_and(|p| p.has_storage_field(node))
    }
    fn has_collection_gap(&self) -> bool {
        self.state.collection_gap.is_some()
    }
    fn has_site(&self, node: Node<'_>) -> bool {
        self.state
            .sites
            .contains_key(&(node.start_byte(), node.end_byte()))
    }
}

pub(super) fn resolve_references_in_ranges(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    syntax: &PreparedSyntaxTree,
    env: &super::super::lexical_environment::EnvironmentFileResult,
    ranges: &[Range],
    syntax_cache: &mut BoundedFileLru<ProjectFile, Arc<StructuralSyntaxLimitedOutcome>>,
    cancellation: Option<&CancellationToken>,
) -> ReferenceProofs {
    let collected = branch_relations::reference_sites_in_ranges(
        syntax,
        seed.language,
        &seed.facts,
        env,
        ranges,
    );
    analyzer.join_reuse_verdict(collected.reuse_verdict());
    let sites = match collected.sites {
        Ok(sites) => sites,
        Err(reason) => {
            return ReferenceProofs {
                collection_gap: Some(reason),
                ..Default::default()
            };
        }
    };
    resolve_reference_sites(analyzer, seed, syntax, sites, syntax_cache, cancellation)
}

fn resolve_reference_sites(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    syntax: &PreparedSyntaxTree,
    sites: Vec<ReferenceSite>,
    syntax_cache: &mut BoundedFileLru<ProjectFile, Arc<StructuralSyntaxLimitedOutcome>>,
    cancellation: Option<&CancellationToken>,
) -> ReferenceProofs {
    let proofs = ReferenceProofs::default();
    if sites.is_empty() {
        return proofs;
    }
    let requests = sites
        .iter()
        .map(|site| reference_request(seed, site))
        .collect();
    let idle_cancellation = CancellationToken::new();
    let outcomes = resolve_definition_batch_with_source_and_cancellation(
        analyzer,
        requests,
        seed.file.clone(),
        Arc::from(syntax.source()),
        cancellation.unwrap_or(&idle_cancellation),
    );
    admit_reference_sites(
        analyzer,
        seed,
        syntax,
        sites,
        outcomes,
        syntax_cache,
        cancellation,
        &mut HashMap::default(),
    )
}

fn reference_request(seed: &SeedMatch, site: &ReferenceSite) -> DefinitionLookupRequest {
    DefinitionLookupRequest {
        file: seed.file.clone(),
        line: None,
        column: None,
        start_byte: Some(site.range.0),
        end_byte: Some(site.range.1),
    }
}

#[allow(clippy::too_many_arguments)]
fn admit_reference_sites(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    syntax: &PreparedSyntaxTree,
    sites: Vec<ReferenceSite>,
    outcomes: Vec<DefinitionLookupOutcome>,
    syntax_cache: &mut BoundedFileLru<ProjectFile, Arc<StructuralSyntaxLimitedOutcome>>,
    cancellation: Option<&CancellationToken>,
    declarations: &mut HashMap<CodeUnit, Option<StorageField>>,
) -> ReferenceProofs {
    let mut proofs = ReferenceProofs::default();
    assert_eq!(
        sites.len(),
        outcomes.len(),
        "definition batch must answer every requested branch reference site"
    );
    let support = crate::analyzer::languages::language_support_for_hook(
        seed.language,
        "branch_current_object_fields",
    );
    let field_spec = support.and_then(|support| support.branch_current_object_fields());
    // At most the bounded reference-site set, retained only during this file's
    // lookup. Repeated reads of one field do not repeat declaration queries.
    for (site, outcome) in sites.into_iter().zip(outcomes) {
        let proof = admit_reference_proof(site, &outcome);
        if let (Ok(target), Some(spec), Some(support)) = (&proof, field_spec.as_ref(), support)
            && let Some(name) = syntax
                .tree()
                .root_node()
                .named_descendant_for_byte_range(site.range.0, site.range.1)
            && (name.parent().is_some_and(|access| {
                spec.member(access)
                    .is_some_and(|member| (member.start_byte(), member.end_byte()) == site.range)
            }) || name.kind() == "identifier"
                || name.kind() == "simple_identifier")
            && let Some(declaration) = declarations.entry(target.clone()).or_insert_with(|| {
                branch_storage_field(analyzer, support, spec, target, syntax_cache, cancellation)
            })
        {
            proofs
                .storage_fields
                .insert(site.range, declaration.clone());
        }
        proofs.sites.insert(site.range, proof);
    }
    proofs
}

/// Equality needs a singleton physical storage declaration, not just the
/// presentation CodeUnit used by the distinct-only reference proofs.
fn branch_storage_field(
    analyzer: &dyn IAnalyzer,
    support: &dyn crate::analyzer::languages::LanguageSupport,
    spec: &branch_relations::BranchCurrentObjectFields,
    target: &CodeUnit,
    syntax_cache: &mut BoundedFileLru<ProjectFile, Arc<StructuralSyntaxLimitedOutcome>>,
    cancellation: Option<&CancellationToken>,
) -> Option<StorageField> {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return None;
    }
    let ranges = support.declaration_ranges_limited(analyzer, target, 2)?;
    if !ranges.complete || ranges.rows.len() != 1 {
        return None;
    }
    let file = target.source();
    let syntax = if let Some(cached) = syntax_cache.get(file) {
        Arc::clone(cached)
    } else {
        let outcome = Arc::new(
            analyzer
                .structural_fact_providers()
                .into_iter()
                .find(|provider| provider.structural_language() == support.knowledge().language())
                .map_or(StructuralSyntaxLimitedOutcome::Unavailable, |provider| {
                    provider.structural_syntax_limited(file, MAX_BRANCH_SOURCE_BYTES, cancellation)
                }),
        );
        syntax_cache.insert(file.clone(), Arc::clone(&outcome));
        outcome
    };
    let syntax = match syntax.as_ref() {
        StructuralSyntaxLimitedOutcome::Available(syntax) => syntax,
        outcome @ (StructuralSyntaxLimitedOutcome::Exceeded { .. }
        | StructuralSyntaxLimitedOutcome::Stopped(_)
        | StructuralSyntaxLimitedOutcome::Cancelled) => {
            analyzer.join_reuse_verdict(outcome.reuse_verdict());
            return None;
        }
        StructuralSyntaxLimitedOutcome::Unavailable => return None,
    };
    let syntax = syntax.prepared();
    let range = crate::analyzer::declaration_range::code_unit_declaration_name_range_for_range(
        syntax.source(),
        syntax.tree().root_node(),
        target,
        ranges.rows[0],
    )?;
    let name = syntax
        .tree()
        .root_node()
        .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
    if !spec.is_storage_declaration(name) {
        return None;
    }
    Some(StorageField {
        file: file.clone(),
        range,
    })
}

fn admit_reference_proof(
    site: ReferenceSite,
    outcome: &DefinitionLookupOutcome,
) -> Result<CodeUnit, BranchOpenReason> {
    let exact_focus = outcome.reference.as_ref().is_some_and(|reference| {
        (reference.focus_start_byte, reference.focus_end_byte) == site.range
    });
    if outcome.status == DefinitionLookupStatus::Resolved
        && exact_focus
        && outcome.definitions.len() == 1
        && match site.kind {
            ReferenceKind::Field => outcome.definitions[0].is_field(),
            ReferenceKind::Method => outcome.definitions[0].is_callable(),
        }
        && outcome.lexical_definition.is_none()
        && outcome.diagnostics.is_empty()
    {
        Ok(outcome.definitions[0].clone())
    } else if outcome.status == DefinitionLookupStatus::Ambiguous || outcome.definitions.len() > 1 {
        Err(BranchOpenReason::AmbiguousMember)
    } else {
        Err(BranchOpenReason::MemberResolutionUnavailable)
    }
}

#[allow(clippy::too_many_arguments)]
fn scalar_condition_expansions(
    workspace: &WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut BranchRelationTraversalCache,
    seed: &SeedMatch,
    syntax: &Arc<PreparedSyntaxTree>,
    owner_tree: &tree_sitter::Tree,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let analyzer = workspace.analyzer();
    const RELATION: &str = "contradictory_condition";
    let owner = seed.facts.node(seed.fact_match.node).range;
    let Some(node) = owner_tree
        .root_node()
        .named_descendant_for_byte_range(owner.start_byte, owner.end_byte)
        .filter(|node| node.start_byte() == owner.start_byte && node.end_byte() == owner.end_byte)
    else {
        return open_selected(
            analyzer,
            cache,
            seed,
            &[BranchRelationKind::ContradictoryCondition],
            derivation_reason::SYNTAX_RECOVERY,
            owner,
            diagnostics,
        );
    };
    if node.has_error() {
        return open_selected(
            analyzer,
            cache,
            seed,
            &[BranchRelationKind::ContradictoryCondition],
            derivation_reason::SYNTAX_RECOVERY,
            owner,
            diagnostics,
        );
    }
    let Some(condition) =
        super::scalar_conditions::condition_for_owner(seed.language, syntax.source(), node)
    else {
        return open_selected(
            analyzer,
            cache,
            seed,
            &[BranchRelationKind::ContradictoryCondition],
            derivation_reason::SYNTAX_RECOVERY,
            owner,
            diagnostics,
        );
    };
    let Some(condition) = condition else {
        return open_selected(
            analyzer,
            cache,
            seed,
            &[BranchRelationKind::ContradictoryCondition],
            derivation_reason::MISSING_BRANCH_FIELD,
            owner,
            diagnostics,
        );
    };
    if condition.has_error() {
        return open_selected(
            analyzer,
            cache,
            seed,
            &[BranchRelationKind::ContradictoryCondition],
            derivation_reason::SYNTAX_RECOVERY,
            owner,
            diagnostics,
        );
    }
    let mut conditions = vec![condition];
    if seed.language == Language::Python {
        let mut cursor = node.walk();
        for alternative in node.children_by_field_name("alternative", &mut cursor) {
            match alternative.kind() {
                "elif_clause" => {
                    let Some(Some(condition)) = super::scalar_conditions::condition_for_owner(
                        seed.language,
                        syntax.source(),
                        alternative,
                    ) else {
                        return open_selected(
                            analyzer,
                            cache,
                            seed,
                            &[BranchRelationKind::ContradictoryCondition],
                            derivation_reason::MISSING_BRANCH_FIELD,
                            owner,
                            diagnostics,
                        );
                    };
                    conditions.push(condition);
                }
                "else_clause" => {}
                _ => {
                    return open_selected(
                        analyzer,
                        cache,
                        seed,
                        &[BranchRelationKind::ContradictoryCondition],
                        derivation_reason::MISSING_BRANCH_FIELD,
                        owner,
                        diagnostics,
                    );
                }
            }
            if conditions.len() > 16 {
                return open_selected(
                    analyzer,
                    cache,
                    seed,
                    &[BranchRelationKind::ContradictoryCondition],
                    derivation_reason::COMPARISON_BUDGET,
                    owner,
                    diagnostics,
                );
            }
        }
    }
    let condition_range = brokk_bifrost_core::analyzer::tree_walk::node_range(condition);
    let procedures = semantic.cfg().procedure_of_match(seed);
    let [procedure] = procedures.as_slice() else {
        let reason = if procedures.is_empty() {
            derivation_reason::NO_ENCLOSING_PROCEDURE
        } else {
            derivation_reason::AMBIGUOUS_PROCEDURE
        };
        return open_selected(
            analyzer,
            cache,
            seed,
            &[BranchRelationKind::ContradictoryCondition],
            reason,
            condition_range,
            diagnostics,
        );
    };
    let uncancelled = CancellationToken::new();
    let outcome = scalar_outcomes_for_procedure(
        workspace,
        semantic,
        cache,
        &seed.file,
        procedure,
        syntax,
        cancellation.unwrap_or(&uncancelled),
    );
    let verdicts = conditions
        .into_iter()
        .enumerate()
        .map(|(ordinal, mut condition)| {
            let range = brokk_bifrost_core::analyzer::tree_walk::node_range(condition);
            while condition.kind() == "parenthesized_expression"
                && condition.named_child_count() == 1
            {
                condition = condition
                    .named_child(0)
                    .expect("one named expression child");
            }
            let verdict = match &outcome {
                Err(gap) => Ok(ScalarConditionVerdict::Open(*gap)),
                Ok(derivation) => {
                    let outcomes = &derivation.outcomes;
                    let exact = |outcome: &&ScalarConditionOutcome| {
                        outcome.condition_start_byte == condition.start_byte()
                            && outcome.condition_end_byte == condition.end_byte()
                    };
                    // A Python comparison's guard carries its operator's span;
                    // a composed outcome over a chained comparison carries the
                    // whole condition's span and decides it.
                    let python_operator = |outcome: &&ScalarConditionOutcome| {
                        seed.language == Language::Python
                            && condition.kind() == "comparison_operator"
                            && outcome.condition_start_byte >= condition.start_byte()
                            && outcome.condition_end_byte <= condition.end_byte()
                    };
                    let matching: Box<dyn Iterator<Item = &ScalarConditionOutcome>> =
                        if outcomes.iter().any(|outcome| exact(&outcome)) {
                            Box::new(outcomes.iter().filter(exact))
                        } else {
                            Box::new(outcomes.iter().filter(python_operator))
                        };
                    // A condition in a `finally` block is lowered once per
                    // continuation, so each clone decides the same source
                    // condition. The condition is fixed only when every
                    // reachable clone agrees.
                    let matched = matching.map(|outcome| outcome.verdict).collect::<Vec<_>>();
                    match matched.as_slice() {
                        [] => Ok(ScalarConditionVerdict::Open(
                            ScalarConditionGap::UnsupportedPredicate,
                        )),
                        [verdict] => Ok(*verdict),
                        verdicts => {
                            let reachable = verdicts
                                .iter()
                                .copied()
                                .filter(|verdict| {
                                    *verdict
                                        != ScalarConditionVerdict::Open(
                                            ScalarConditionGap::UnreachableDecision,
                                        )
                                })
                                .collect::<Vec<_>>();
                            if let Some(open) = reachable
                                .iter()
                                .find(|verdict| matches!(verdict, ScalarConditionVerdict::Open(_)))
                            {
                                Ok(*open)
                            } else if reachable.is_empty() {
                                Ok(ScalarConditionVerdict::Open(
                                    ScalarConditionGap::UnreachableDecision,
                                ))
                            } else if reachable.iter().all(|verdict| *verdict == reachable[0]) {
                                Ok(reachable[0])
                            } else {
                                Ok(ScalarConditionVerdict::BothFeasible)
                            }
                        }
                    }
                }
            };
            (ordinal, range, verdict)
        })
        .collect::<Vec<_>>();
    let related = match &outcome {
        Ok(derivation) => Some((&derivation.procedure_gaps, &derivation.producer_gaps)),
        Err(_) => None,
    };
    verdicts
        .into_iter()
        .map(|(ordinal, range, verdict)| {
            let incompleteness = match &verdict {
                Ok(ScalarConditionVerdict::Open(ScalarConditionGap::Cancelled)) => {
                    Incompleteness::Operational(DerivationExecutionCause::Cancelled)
                }
                Ok(ScalarConditionVerdict::Open(ScalarConditionGap::StaleSource)) => {
                    Incompleteness::Operational(DerivationExecutionCause::Snapshot)
                }
                Ok(ScalarConditionVerdict::Open(ScalarConditionGap::WorkLimit)) => {
                    Incompleteness::Operational(DerivationExecutionCause::Budget)
                }
                _ => Incompleteness::Content,
            };
            let (verdict, reason, orientation) = match verdict {
                Ok(ScalarConditionVerdict::AlwaysFalse) => ("proven", None, Some("always_false")),
                Ok(ScalarConditionVerdict::AlwaysTrue) => ("proven", None, Some("always_true")),
                Ok(ScalarConditionVerdict::BothFeasible) => ("distinct", None, None),
                Ok(ScalarConditionVerdict::Open(gap)) => ("open", Some(gap.label()), None),
                Err(reason) => ("open", Some(reason), None),
            };
            if let Some(reason) = reason {
                let source = procedure.diagnostic_source();
                let message = brokk_bifrost_core::bounded_prose!(
                    "{RELATION} branch relation for {} is incomplete: {reason}",
                    rel_path_string(&seed.file)
                );
                let origin_paths = if incompleteness == Incompleteness::Content {
                    DiagnosticOriginPaths::single_file(&seed.file)
                } else {
                    DiagnosticOriginPaths::Global
                };
                if let Some(existing) = diagnostics.iter_mut().find(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete
                        && diagnostic.source == source
                        && diagnostic.message == message
                }) {
                    existing.origin_paths.merge(&origin_paths);
                } else {
                    // A scalar verdict describes a branch within this seed's
                    // file; operational failures do not have this proof.
                    let _proof = (incompleteness == Incompleteness::Content).then(|| {
                        GapCapture::local_diagnostic_proof(
                            CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
                            WorkspaceRelativePath::try_from_path(seed.file.rel_path()).ok(),
                        )
                    });
                    let mut diagnostic = super::incomplete_diagnostic(
                        CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
                        incompleteness,
                        seed.language.config_label(),
                        message,
                        Vec::new(),
                    );
                    diagnostic.source = source;
                    diagnostic.origin_paths = origin_paths;
                    diagnostic.related = match (reason, related) {
                        (derivation_reason::PARTIAL_PROCEDURE, Some((gaps, _)))
                        | (derivation_reason::PARTIAL_PRODUCER, Some((_, gaps))) => gaps.clone(),
                        _ => Vec::new(),
                    };
                    if incompleteness == Incompleteness::Content {
                        diagnostic.withheld_rows_path = super::attributed_rows_path(&seed.file);
                    }
                    if diagnostic.source.is_some() {
                        diagnostic.record_source_gap_site();
                    } else {
                        GapCapture::record_gap_site(
                            CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete,
                            WorkspaceRelativePath::try_from_path(seed.file.rel_path())
                                .ok()
                                .and_then(|path| GapSite::site(path, None, &diagnostic.message)),
                        );
                    }
                    diagnostics.push(diagnostic);
                }
            }
            pipeline_expansion(PipelineValue::BranchRelation(Box::new(make_value(
                seed,
                RELATION,
                verdict,
                reason,
                range,
                range,
                ordinal,
                ordinal,
                orientation,
                None,
            ))))
        })
        .collect()
}

fn open_selected(
    analyzer: &dyn IAnalyzer,
    cache: &mut BranchRelationTraversalCache,
    seed: &SeedMatch,
    relations: &[BranchRelationKind],
    reason: &'static str,
    owner: Range,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    relations
        .iter()
        .copied()
        .map(|relation| {
            report(
                analyzer,
                cache,
                seed,
                relation.label(),
                reason,
                false,
                brokk_bifrost_core::bounded_prose!(
                    "{} branch relations for {} are incomplete: {reason}",
                    relation.label(),
                    rel_path_string(&seed.file)
                ),
                diagnostics,
            );
            pipeline_expansion(PipelineValue::BranchRelation(Box::new(make_value(
                seed,
                relation.label(),
                "open",
                Some(reason),
                owner,
                owner,
                0,
                0,
                None,
                None,
            ))))
        })
        .collect()
}

pub(super) fn detailed_key(value: &BranchRelationValue) -> DetailedCodeQueryKey {
    DetailedCodeQueryKey::BranchRelation {
        id: value.row.id.clone(),
        owner_id: value.row.owner_id.clone(),
        relation: value.row.relation.to_owned(),
        verdict: value.row.verdict.to_owned(),
    }
}

pub(super) fn result_ref(value: &BranchRelationValue) -> CodeQueryResultRef {
    CodeQueryResultRef::BranchRelation {
        id: value.row.id.clone(),
        path: value.row.path.clone(),
        range: value.row.range,
        owner_id: value.row.owner_id.clone(),
        relation: value.row.relation,
        verdict: value.row.verdict,
    }
}

#[cfg(test)]
mod window_tests {
    use super::*;
    use crate::analyzer::ProjectFile;

    #[test]
    fn syntax_window_keeps_eight_files_and_release_preserves_reporting() {
        let analyzer = crate::analyzer::MultiAnalyzer::default();
        let mut cache = BranchRelationTraversalCache::default();
        let file = |index: usize| {
            ProjectFile::new(
                std::env::temp_dir().join("branch-window"),
                format!("f{index}.py"),
            )
        };
        let first = file(0);
        let last = file(8);
        cache
            .reporting
            .reported
            .insert((first.clone(), "relation", "cause"));
        let reuse = cache.reuse;
        for index in 0..9 {
            let file = file(index);
            cache
                .syntax
                .read_mut(&memo_attribution(&analyzer), |syntax| {
                    syntax.insert(file, Arc::new(StructuralSyntaxLimitedOutcome::Unavailable));
                });
        }
        assert_eq!(cache.syntax.account(|syntax| syntax.len()), 8);
        assert!(cache.syntax.read(&memo_attribution(&analyzer), |syntax| {
            !syntax.contains_key(&first) && syntax.contains_key(&last)
        }));
        cache.release_file_window();
        assert_eq!(cache.syntax.account(|syntax| syntax.len()), 0);
        assert!(
            cache
                .reporting
                .reported
                .contains(&(first, "relation", "cause"))
        );
        assert_eq!(cache.reuse, reuse);
    }
}
