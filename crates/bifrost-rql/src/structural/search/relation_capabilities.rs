//! Query-level coverage for language-owned structural relations.
//!
//! Relation expansion normally discovers unsupported coverage while it visits
//! a matching seed. That is too late for an empty relation: an adapter that
//! emits no rows can otherwise look exactly like an adapter that exhaustively
//! proved there are no rows. This module checks the authored relation contract
//! against the languages in the selected source scope before execution starts.
//! The producer modules remain the owners of the support predicates; this is a
//! shared preflight, not a second set of language implementations.

use super::*;
use crate::analyzer::semantic::{CapabilitySupport, SemanticCapability};
use crate::analyzer::{LanguageDialect, WorkspaceAnalyzer};
use crate::query::{
    AssignmentRelationKind, CodeQueryPlan, CodeQueryPlanSource, QueryPathScope, QueryStep,
};

/// Immutable capability obligations for each authored step. The diagnostics
/// are prototypes with local paths; execution supplies the consuming path.
#[derive(Default)]
pub(super) struct CapabilityObligations {
    by_branch: BTreeMap<Vec<usize>, BTreeMap<usize, Vec<CodeQueryDiagnostic>>>,
}

impl CapabilityObligations {
    pub(super) fn install(
        &self,
        plan_prefix: &[usize],
        branch: &[usize],
        step: usize,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        let obligations = if plan_prefix.is_empty() {
            self.by_branch.get(branch)
        } else {
            self.by_branch.get(&[plan_prefix, branch].concat())
        };
        if let Some(gaps) = obligations.and_then(|steps| steps.get(&step)) {
            diagnostics.extend(gaps.iter().cloned());
        }
    }

    /// Reachability predates authored source and sink paths for its ordinary
    /// diagnostics. Rebase only these canonical preflight diagnostics, using
    /// normal diagnostic identity with the path temporarily removed.
    pub(super) fn prefix_child(&self, child: usize, diagnostics: &mut [CodeQueryDiagnostic]) {
        if self.by_branch.is_empty() {
            return;
        }
        for diagnostic in diagnostics {
            if diagnostic.code != CodeQueryDiagnosticCode::UnsupportedStructuralFeature {
                continue;
            }
            let mut branch = std::mem::take(&mut diagnostic.branch);
            if self
                .by_branch
                .values()
                .flat_map(|steps| steps.values().flatten())
                .any(|gap| gap == diagnostic)
            {
                branch.insert(0, child);
            }
            diagnostic.branch = branch;
        }
    }

    /// Publish coverage for authored steps that no accepted attempt ran.
    /// These gaps are display-only so a skipped branch cannot affect another
    /// operand's completeness or undo a proven empty result.
    pub(super) fn publish_residual(&self, diagnostics: &mut Vec<CodeQueryDiagnostic>) {
        for (branch, steps) in &self.by_branch {
            for gap in steps.values().flatten() {
                let mut gap = gap.clone();
                gap.branch.clone_from(branch);
                if !diagnostics.contains(&gap) {
                    diagnostics.push(gap);
                }
            }
        }
    }
}

/// Check unsupported relation coverage once for the selected source scope.
pub(super) fn preflight(
    plan: &CodeQueryPlan,
    files: &[ProjectFile],
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
) -> CapabilityObligations {
    // Even a narrowed seed unit consumes the whole selected dialect inventory.
    // Reuse the request's existing single-flight index/authority so an overlay
    // receipt is built once per evaluation, then replayed into every consuming
    // unit. The inventory names membership/ignore metadata, not source bytes.
    if analyzer.current_thread_read_ledger().is_some()
        && !crate::analyzer::workspace_authority::record_request_workspace_file_inventory(analyzer)
    {
        // Custom projects without a request cell or an attested listing keep
        // the broader source dependency. An unnamed index read also retains
        // the authority recorder's existing fail-closed reuse refusal.
        let mut languages = crate::query::plan_code_languages(plan);
        languages.sort_unstable();
        languages.dedup();
        analyzer.record_read(analyzer.workspace_scope_read_key(&languages));
    }
    let mut obligations = CapabilityObligations::default();
    preflight_plan(plan, files, workspace, &mut Vec::new(), &mut obligations);
    obligations
}

/// Only these steps need dialect coverage before any seed produces rows.
pub(super) fn needs_file_inventory(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if plan.steps.iter().any(|step| {
            matches!(
                step,
                QueryStep::StatementFacts(_)
                    | QueryStep::AssignmentRelations(_)
                    | QueryStep::BranchRelations(_)
                    | QueryStep::DirectivesOf
                    | QueryStep::FailureHandlerState
                    | QueryStep::NilnessOperations
                    | QueryStep::SwitchCoverage
            )
        }) {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

fn preflight_plan(
    plan: &CodeQueryPlan,
    files: &[ProjectFile],
    workspace: Option<&WorkspaceAnalyzer>,
    branch: &mut Vec<usize>,
    obligations: &mut CapabilityObligations,
) {
    let dialects = source_dialects(&plan.source, files);
    for (index, step) in plan.steps.iter().enumerate() {
        let mut reported = BTreeSet::new();
        let mut diagnostics = Vec::new();
        match step {
            QueryStep::StatementFacts(kind) => {
                for dialect in &dialects {
                    if !statement_facts::supports_kind(dialect.language(), *kind) {
                        report_unsupported(
                            &mut reported,
                            &mut diagnostics,
                            dialect.language(),
                            format!("statement fact `{}`", kind.label()),
                        );
                    }
                }
            }
            QueryStep::AssignmentRelations(filter) => {
                let requested = if filter.relations.is_empty() {
                    vec![AssignmentRelationKind::SelfAssignment]
                } else {
                    filter.relations.clone()
                };
                for dialect in &dialects {
                    for relation in &requested {
                        if !assignment_relations::supports_relation(*dialect, *relation) {
                            report_unsupported(
                                &mut reported,
                                &mut diagnostics,
                                dialect.language(),
                                format!("assignment relation `{}`", relation.label()),
                            );
                        }
                    }
                }
            }
            QueryStep::BranchRelations(filter) => {
                for dialect in &dialects {
                    let requested =
                        branch_relations::requested_relations(dialect.language(), filter);
                    for relation in requested {
                        if !branch_relations::supports_relation(dialect.language(), relation) {
                            report_unsupported(
                                &mut reported,
                                &mut diagnostics,
                                dialect.language(),
                                format!("branch relation `{}`", relation.label()),
                            );
                        }
                    }
                }
            }
            QueryStep::DirectivesOf => {
                for dialect in &dialects {
                    if !matches!(
                        dialect.language(),
                        Language::JavaScript | Language::TypeScript
                    ) {
                        report_unsupported(
                            &mut reported,
                            &mut diagnostics,
                            dialect.language(),
                            "directive prologue".to_owned(),
                        );
                    }
                }
            }
            QueryStep::FailureHandlerState => {
                for dialect in &dialects {
                    if !failure_handler_state::supports_language(dialect.language()) {
                        report_unsupported(
                            &mut reported,
                            &mut diagnostics,
                            dialect.language(),
                            "failure-handler state relation".to_owned(),
                        );
                    }
                }
            }
            QueryStep::NilnessOperations => {
                for dialect in &dialects {
                    if !effects::nilness_supports_dialect(*dialect) {
                        report_unsupported(
                            &mut reported,
                            &mut diagnostics,
                            dialect.language(),
                            "nilness operations".to_owned(),
                        );
                    }
                }
            }
            QueryStep::SwitchCoverage => {
                for dialect in &dialects {
                    let file = files.iter().find(|file| {
                        let language = crate::analyzer::common::language_for_file(file);
                        LanguageDialect::for_path(language, file.rel_path()) == *dialect
                    });
                    let support = file
                        .and_then(|file| {
                            workspace.and_then(|workspace| {
                                workspace.program_semantics_provider_for_file(file)
                            })
                        })
                        .map(|provider| {
                            provider
                                .capabilities()
                                .support(SemanticCapability::SwitchFacts)
                        })
                        .unwrap_or(CapabilitySupport::Unsupported);
                    if !support.is_complete() {
                        report_unsupported(
                            &mut reported,
                            &mut diagnostics,
                            dialect.language(),
                            "switch coverage".to_owned(),
                        );
                    }
                }
            }
            // `loop_candidates` is a shared producer with a C++ cache rather
            // than a language omission: all analyzable languages reach the
            // same complete candidate builder today. Do not turn a genuine
            // supported-empty loop set into an incomplete result.
            QueryStep::LoopRelations => {}
            _ => {}
        }
        if !diagnostics.is_empty() {
            obligations
                .by_branch
                .entry(branch.clone())
                .or_default()
                .insert(index, diagnostics);
        }
    }

    for (index, child) in plan.source.child_plans().into_iter().enumerate() {
        branch.push(index);
        preflight_plan(child, files, workspace, branch, obligations);
        branch.pop();
    }
}

fn report_unsupported(
    reported: &mut BTreeSet<(Language, String)>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    language: Language,
    relation: String,
) {
    if !reported.insert((language, relation.clone())) {
        return;
    }
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::UnsupportedStructuralFeature,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: language.config_label(),
        message: brokk_bifrost_core::bounded_prose!(
            "{} adapter does not produce {relation} for the selected source scope (unsupported_relation)",
            language.config_label()
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
    }));
}

/// The source files whose language adapters can contribute rows to a plan.
///
/// A narrowed policy unit still receives the whole workspace file list here.
/// The unit's seed file controls row enumeration, but support coverage is a
/// property of the query's selected language/path scope and must not disappear
/// merely because this one unit has no matching procedure.
fn source_dialects(
    source: &CodeQueryPlanSource,
    files: &[ProjectFile],
) -> BTreeSet<LanguageDialect> {
    match source {
        CodeQueryPlanSource::Seed(seed) => {
            selected_dialects(files, &seed.languages, &seed.where_globs)
        }
        CodeQueryPlanSource::Occurrences(seed) => {
            selected_dialects(files, &seed.languages, &seed.where_globs)
        }
        CodeQueryPlanSource::Scopes(seed) => {
            selected_dialects(files, &seed.languages, &seed.where_globs)
        }
        CodeQueryPlanSource::Bindings(seed) => {
            selected_dialects(files, &seed.languages, &seed.where_globs)
        }
        CodeQueryPlanSource::Paths(seed) => {
            selected_dialects(files, &seed.languages, &seed.where_globs)
        }
        CodeQueryPlanSource::GenerationSites(seed) => {
            selected_dialects(files, &seed.languages, &seed.where_globs)
        }
        CodeQueryPlanSource::Exports(seed) => {
            selected_dialects(files, &seed.languages, &seed.where_globs)
        }
        CodeQueryPlanSource::Set { branches, .. } => branches
            .iter()
            .flat_map(|branch| source_dialects(&branch.source, files))
            .collect(),
        CodeQueryPlanSource::CallReachability(relation) => {
            source_dialects(&relation.sources.source, files)
        }
        CodeQueryPlanSource::Correlate(correlation) => {
            source_dialects(&correlation.code.source, files)
        }
        CodeQueryPlanSource::RequireBoth(requirement) => {
            source_dialects(&requirement.code.source, files)
        }
        CodeQueryPlanSource::Join(join) => {
            let mut dialects = source_dialects(&join.left.source, files);
            dialects.extend(source_dialects(&join.right.source, files));
            dialects
        }
        CodeQueryPlanSource::DependencyEvidence(_) | CodeQueryPlanSource::ConfigurationFacts(_) => {
            BTreeSet::new()
        }
    }
}

fn selected_dialects(
    files: &[ProjectFile],
    languages: &[Language],
    where_globs: &QueryPathScope,
) -> BTreeSet<LanguageDialect> {
    files
        .iter()
        .filter_map(|file| {
            let language = crate::analyzer::common::language_for_file(file);
            if !Language::ANALYZABLE.contains(&language)
                || (!languages.is_empty() && !languages.contains(&language))
                || !where_globs.matches(&rel_path_string(file))
            {
                return None;
            }
            Some(LanguageDialect::for_path(language, file.rel_path()))
        })
        .collect()
}
