//! The execution adapter between the query engine and Milestone 2's
//! per-file occurrence derivation (#1473).
//!
//! Occurrences are not semantic-artifact backed, so they follow the
//! `ReferenceSite`/`CallSite` pipeline-value pattern: a plain value carried
//! through the pipeline, derived on demand and cached per request.
//!
//! The honesty rule the whole domain exists for lives here: whenever a query
//! names roles the file's adapter cannot classify, this module turns that into
//! an `Incomplete` diagnostic, so an empty answer is never mistaken for "there
//! are none".

use super::super::capabilities::{QueryFeature, QueryFeatures};
use super::super::occurrence_rows::{
    OccurrenceCompleteness, OccurrenceDerivationOptions, OccurrenceFileResult,
    OccurrenceIncompleteReason, OccurrenceRow, OccurrenceTarget,
    occurrences_for_file_with_options_and_roles,
    occurrences_for_file_with_options_roles_and_ast_ids,
    resolve_occurrence_targets_for_rows as derive_targets_for_rows,
};
use super::super::occurrences::{OccurrenceClass, OccurrenceRole};
use super::bounded_file_lru::BoundedFileLru;
use super::results::{
    CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact, CodeQueryRange,
};
use super::traversal_memo::{self, TraversalMemo};
use crate::analyzer::{IAnalyzer, Language, ProjectFile};
use crate::cancellation::CancellationToken;
use crate::hash::{HashMap, HashSet};
use brokk_bifrost_analysis::analyzer::capture_query_reads;
use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
use brokk_bifrost_analysis::analyzer::structural::provider::StructuralSyntaxLimitedOutcome;
use brokk_bifrost_analysis::analyzer::workspace_authority::{CaptureScopedMemo, memo_attribution};
use brokk_bifrost_rql::OccurrenceFilter;
use std::sync::{Arc, Mutex};

type OccurrenceFileKey = (ProjectFile, Vec<OccurrenceRole>);

/// Complete occurrence products retained by an explicitly scoped row-family
/// session. Diagnostic suppression stays query-local in
/// [`OccurrenceTraversalCache`]; only immutable producer output crosses query
/// boundaries.
pub(super) struct OccurrenceTraversalStore {
    files: TraversalMemo<OccurrenceFileKey, Arc<OccurrenceFileResult>>,
    /// Demand-resolved target outcomes reused only inside the surrounding
    /// row-family session. The session pins the workspace and model snapshot;
    /// keys retain the exact occurrence role.
    targets: TraversalMemo<OccurrenceKey, OccurrenceTarget>,
    derivations: usize,
    reuses: usize,
}

impl Default for OccurrenceTraversalStore {
    fn default() -> Self {
        Self {
            files: traversal_memo::new(),
            targets: traversal_memo::new(),
            derivations: 0,
            reuses: 0,
        }
    }
}

impl OccurrenceTraversalStore {
    #[cfg(test)]
    pub(super) fn stats(&self) -> (usize, usize) {
        (self.derivations, self.reuses)
    }
}

/// Sorted macro ranges and their prefix maximum ends make visibility overlap
/// queries logarithmic even when many disjoint macros precede a binding.
#[derive(Clone)]
pub(super) struct RustMacroRanges {
    ranges: Vec<(usize, usize)>,
    prefix_max_ends: Vec<usize>,
}

impl RustMacroRanges {
    fn new(mut ranges: Vec<(usize, usize)>) -> Self {
        ranges.sort_unstable();
        ranges.dedup();
        let mut max_end = 0;
        let prefix_max_ends = ranges
            .iter()
            .map(|(_, end)| {
                max_end = max_end.max(*end);
                max_end
            })
            .collect();
        Self {
            ranges,
            prefix_max_ends,
        }
    }

    pub(super) fn overlaps(&self, start: usize, end: usize) -> bool {
        let prefix = self
            .ranges
            .partition_point(|(macro_start, _)| *macro_start < end);
        start < end && prefix > 0 && self.prefix_max_ends[prefix - 1] > start
    }
}

/// Per-request memo of derived occurrence rows plus the diagnostics already
/// reported, so one file is derived once and one capability gap is reported
/// once no matter how many pipeline rows touch it.
#[derive(Default)]
pub(super) struct OccurrenceTraversalCache {
    pub(super) reporting: OccurrenceReportingState,
    files: CaptureScopedMemo<HashMap<OccurrenceFileKey, Arc<OccurrenceFileResult>>>,
    targets: CaptureScopedMemo<HashMap<OccurrenceKey, OccurrenceTarget>>,
    complete_families: CaptureScopedMemo<HashMap<ProjectFile, HashSet<OccurrenceRole>>>,
    shared: Option<Arc<Mutex<OccurrenceTraversalStore>>>,
    selected_ast_ids: Option<Arc<std::collections::HashSet<String>>>,
    /// One syntax inventory per Rust file in this request. Binding visibility
    /// is decided by the existing lexical environment, not another scope tree.
    /// A cancelled inventory never enters the cache.
    rust_macro_ranges: HashMap<ProjectFile, RustMacroRanges>,
    rust_macro_syntax: CaptureScopedMemo<BoundedFileLru<ProjectFile, CachedRustMacroSyntax>>,
    rust_macro_access:
        CaptureScopedMemo<HashMap<(ProjectFile, usize, usize), CachedRustMacroAccess>>,
    rust_macro_index: CaptureScopedMemo<HashMap<ProjectFile, Arc<RustMacroAccessIndex>>>,
    #[cfg(test)]
    pub(super) rust_macro_proof_evaluations: usize,
    #[cfg(test)]
    pub(super) rust_macro_index_builds: usize,
    #[cfg(test)]
    pub(super) rust_macro_scope_scans: usize,
    #[cfg(test)]
    pub(super) rust_macro_definition_builds: usize,
    /// What this execution asked occurrence derivation for. One choice per
    /// execution, so a memoized file is never replayed to a consumer that
    /// needed more of it than the first consumer asked for.
    options: OccurrenceDerivationOptions,
}

#[derive(Default)]
pub(super) struct OccurrenceReportingState {}

struct CachedRustMacroSyntax {
    outcome: Arc<StructuralSyntaxLimitedOutcome>,
    exported: Option<Arc<brokk_bifrost_rust_analysis::analyzer::MacroDefinitionInventory>>,
    reads: QueryReadReceipt,
}

struct CachedRustMacroAccess {
    proof: Option<brokk_bifrost_rust_analysis::analyzer::RustMacroBindingAccess>,
    reads: QueryReadReceipt,
}

/// A file-wide union of invocation proofs, queried without visiting macros for
/// each binding. Receipts include every invocation, even unrelated ones, so a
/// hit replays the same conservative dependency set as the fill.
pub(super) struct RustMacroAccessIndex {
    all: RustMacroRanges,
    opaque: RustMacroRanges,
    named: HashMap<String, RustMacroRanges>,
    reads: QueryReadReceipt,
}

impl RustMacroAccessIndex {
    pub(super) fn may_access(&self, start: usize, end: usize, name: &str) -> bool {
        let name = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(name);
        // ASCII is already NFC. A non-ASCII binding keeps every overlapping
        // macro open, including proved invocations with no captured names.
        if !name.is_ascii() {
            return self.all.overlaps(start, end);
        }
        self.opaque.overlaps(start, end)
            || self
                .named
                .get(name)
                .is_some_and(|ranges| ranges.overlaps(start, end))
    }
}

impl OccurrenceTraversalCache {
    pub(super) fn rust_macro_access_index(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        facts: &crate::analyzer::structural::FileFacts,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Arc<RustMacroAccessIndex>> {
        self.rust_macro_ranges(file, facts, cancellation)?;
        let ranges = self.rust_macro_ranges.get(file).expect("inventoried file");
        let attribution = memo_attribution(analyzer);
        let index = self.rust_macro_index.read_mut(&attribution, |indexes| {
            Arc::clone(indexes.entry(file.clone()).or_insert_with(|| {
                #[cfg(test)]
                { self.rust_macro_index_builds += 1; }
                // Bind all scoped memos in the enclosing capture. Receipt
                // captures below replay reads without accessing another memo.
                let (syntax, inventory, syntax_reads) = self.rust_macro_syntax.read_mut(&attribution, |syntax| {
                    if let Some(cached) = syntax.get(file) {
                        return (Arc::clone(&cached.outcome), cached.exported.clone(), cached.reads.clone());
                    }
                    let ((outcome, inventory), reads) = QueryReadReceipt::capture(analyzer, || {
                        let outcome = analyzer.structural_fact_providers().into_iter()
                            .find(|provider| provider.structural_language() == Language::Rust)
                            .map_or(StructuralSyntaxLimitedOutcome::Unavailable, |provider| {
                                provider.structural_syntax_limited(file, usize::MAX, cancellation)
                            });
                        let inventory = match &outcome {
                            StructuralSyntaxLimitedOutcome::Available(syntax) => {
                                #[cfg(test)]
                                { self.rust_macro_definition_builds += 1; }
                                brokk_bifrost_rust_analysis::analyzer::MacroDefinitionInventory::build(
                                    syntax.prepared().tree(), syntax.prepared().source(),
                                    &|| !cancellation.is_some_and(CancellationToken::is_cancelled),
                                ).ok().map(Arc::new)
                            }
                            _ => None,
                        };
                        (outcome, inventory)
                    });
                    let cached = CachedRustMacroSyntax { outcome: Arc::new(outcome), exported: inventory, reads };
                    let loaded = (Arc::clone(&cached.outcome), cached.exported.clone(), cached.reads.clone());
                    syntax.insert(file.clone(), cached);
                    loaded
                });
                let mut opaque = Vec::new();
                let mut named: HashMap<String, Vec<(usize, usize)>> = HashMap::default();
                let mut receipts = Vec::new();
                self.rust_macro_access.read_mut(&attribution, |access| {
                    for &range in &ranges.ranges {
                        let cached = access.entry((file.clone(), range.0, range.1)).or_insert_with(|| {
                            #[cfg(test)]
                            { self.rust_macro_proof_evaluations += 1; }
                            let (proof, reads) = QueryReadReceipt::capture(analyzer, || {
                                syntax_reads.replay(analyzer);
                                let StructuralSyntaxLimitedOutcome::Available(syntax) = syntax.as_ref() else { return None; };
                                brokk_bifrost_rust_analysis::analyzer::rust_macro_binding_access(
                                    analyzer, file, syntax.prepared(), inventory.as_deref()?, range.0..range.1,
                                    &|| !cancellation.is_some_and(CancellationToken::is_cancelled),
                                )
                            });
                            CachedRustMacroAccess { proof, reads }
                        });
                        match &cached.proof {
                            None => opaque.push(range),
                            Some(proof) => {
                                for name in proof.accessed_names() {
                                    named.entry(name.to_owned()).or_default().push(range);
                                }
                            }
                        }
                        receipts.push(cached.reads.clone());
                    }
                });
                let (_, reads) = QueryReadReceipt::capture(analyzer, || {
                    syntax_reads.replay(analyzer);
                    for receipt in receipts { receipt.replay(analyzer); }
                });
                Arc::new(RustMacroAccessIndex {
                    all: ranges.clone(),
                    opaque: RustMacroRanges::new(opaque),
                    named: named.into_iter().map(|(name, ranges)| (name, RustMacroRanges::new(ranges))).collect(),
                    reads,
                })
            }))
        });
        index.reads.replay(analyzer);
        Some(index)
    }

    pub(super) fn rust_macro_ranges(
        &mut self,
        file: &ProjectFile,
        facts: &crate::analyzer::structural::FileFacts,
        cancellation: Option<&CancellationToken>,
    ) -> Option<&RustMacroRanges> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        match self.rust_macro_ranges.entry(file.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => Some(entry.into_mut()),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let mut positions = Vec::new();
                for node in facts.nodes() {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return None;
                    }
                    if node.construct.as_deref() == Some("rust_macro_invocation") {
                        positions.push((node.range.start_byte, node.range.end_byte));
                    }
                }
                #[cfg(test)]
                {
                    self.rust_macro_scope_scans += 1;
                }
                Some(entry.insert(RustMacroRanges::new(positions)))
            }
        }
    }

    pub(super) fn with_options(options: OccurrenceDerivationOptions) -> Self {
        Self {
            options,
            ..Self::default()
        }
    }

    pub(super) fn with_shared_store(
        options: OccurrenceDerivationOptions,
        shared: Arc<Mutex<OccurrenceTraversalStore>>,
        selected_ast_ids: Option<Arc<std::collections::HashSet<String>>>,
    ) -> Self {
        Self {
            options,
            shared: Some(shared),
            selected_ast_ids,
            ..Self::default()
        }
    }

    pub(super) fn with_selected_ast_ids(
        options: OccurrenceDerivationOptions,
        selected_ast_ids: Arc<std::collections::HashSet<String>>,
    ) -> Self {
        Self {
            options,
            selected_ast_ids: Some(selected_ast_ids),
            ..Self::default()
        }
    }

    /// A parallel seed branch gets fresh diagnostic suppression and local
    /// lookups while retaining the parent query's immutable shared products.
    pub(super) fn fork_empty(&self) -> Self {
        Self {
            options: self.options,
            shared: self.shared.clone(),
            selected_ast_ids: self.selected_ast_ids.clone(),
            ..Self::default()
        }
    }

    /// Derive (or replay) one file's occurrence rows.
    ///
    /// `None` means the request was cancelled; an adapter that classifies
    /// nothing still returns a result, whose completeness says so.
    pub(super) fn rows_for_file(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        filter: &OccurrenceFilter,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Arc<OccurrenceFileResult>> {
        let mut roles = filter.required_roles();
        roles.sort_unstable();
        roles.dedup();
        let key = (file.clone(), roles);
        if let Some(cached) = self.files.read(&memo_attribution(analyzer), |files| {
            files.get(&key).cloned()
        }) {
            self.record_complete_family(analyzer, file, &key.1, &cached);
            return Some(cached);
        }
        let token = cancellation.cloned().unwrap_or_default();
        let build = || {
            match &self.selected_ast_ids {
                Some(ast_ids) => occurrences_for_file_with_options_roles_and_ast_ids(
                    analyzer,
                    file,
                    self.options,
                    &key.1,
                    ast_ids,
                    &token,
                ),
                None => occurrences_for_file_with_options_and_roles(
                    analyzer,
                    file,
                    self.options,
                    Some(&key.1),
                    &token,
                ),
            }
            .map(Arc::new)
        };
        let derived = if let Some(shared) = &self.shared {
            let mut shared = shared
                .lock()
                .expect("a row-family occurrence cache lock is not poisoned");
            let (value, built) =
                traversal_memo::derive(&shared.files, analyzer, key.clone(), build, |value| {
                    key.1.iter().all(|role| value.completeness.covers(*role))
                })
                .ok()?;
            if built {
                shared.derivations = shared.derivations.saturating_add(1);
            } else {
                shared.reuses = shared.reuses.saturating_add(1);
            }
            value
        } else {
            build().ok()?
        };
        self.record_complete_family(analyzer, file, &key.1, &derived);
        self.files.read_mut(&memo_attribution(analyzer), |files| {
            files.insert(key, Arc::clone(&derived))
        });
        Some(derived)
    }

    /// Resolve only the reference rows a downstream query step still needs.
    ///
    /// Callers group rows by file before calling this method, so one
    /// definition batch handles all surviving locators in that file. Exact
    /// outcomes are query-local by default and may cross selector scans only
    /// when this query's complete occurrence family is retained in the
    /// explicitly scoped row-family session.
    pub(super) fn resolve_targets_for_rows(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        rows: &mut [OccurrenceRow],
        cancellation: Option<&CancellationToken>,
    ) -> bool {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return false;
        }
        if rows.is_empty() {
            return true;
        }
        for row in rows.iter() {
            assert_eq!(row.file, *file, "one target batch contains one file");
        }

        let shared_store = self.shared.clone();
        let shared = shared_store.as_ref().map(|shared_store| {
            shared_store
                .lock()
                .expect("a row-family occurrence cache lock is not poisoned")
        });
        let mut pending_keys = Vec::new();
        let mut pending_rows = Vec::new();
        let mut pending_indices = HashMap::default();
        let mut pending_shareable = Vec::new();
        for row in rows.iter_mut() {
            if row.class != OccurrenceClass::Reference
                || !matches!(&row.target, OccurrenceTarget::NotDerived)
            {
                continue;
            }
            let key = OccurrenceKey::from_row(row);
            let shareable = self.has_complete_occurrence_family(analyzer, file, row.role);
            if let Some(target) = self.targets.read(&memo_attribution(analyzer), |targets| {
                targets.get(&key).cloned()
            }) {
                row.target = target.clone();
            } else if shareable
                && let Some(target) = shared
                    .as_ref()
                    .and_then(|shared| traversal_memo::cached(&shared.targets, analyzer, &key))
            {
                row.target = target.clone();
                self.targets
                    .read_mut(&memo_attribution(analyzer), |targets| {
                        targets.insert(key, target.clone())
                    });
            } else if let Some(index) = pending_indices.get(&key).copied() {
                pending_shareable[index] |= shareable;
            } else {
                pending_indices.insert(key.clone(), pending_keys.len());
                pending_keys.push(key);
                pending_rows.push(row.clone());
                pending_shareable.push(shareable);
            }
        }
        drop(shared);

        if !pending_rows.is_empty() {
            let token = cancellation.cloned().unwrap_or_default();
            let (outcome, reads) = capture_query_reads(analyzer, || {
                derive_targets_for_rows(analyzer, file, &mut pending_rows, &token)
            });
            if outcome.is_err() {
                return false;
            }
            let mut shared = shared_store.as_ref().map(|shared_store| {
                shared_store
                    .lock()
                    .expect("a row-family occurrence cache lock is not poisoned")
            });
            for ((key, row), shareable) in pending_keys
                .into_iter()
                .zip(pending_rows)
                .zip(pending_shareable)
            {
                assert!(
                    !matches!(&row.target, OccurrenceTarget::NotDerived),
                    "the target batch derives every selected reference row"
                );
                self.targets
                    .read_mut(&memo_attribution(analyzer), |targets| {
                        targets.insert(key.clone(), row.target.clone())
                    });
                if shareable && let Some(shared) = shared.as_deref_mut() {
                    let _chosen = traversal_memo::derive(
                        &shared.targets,
                        analyzer,
                        key,
                        || {
                            brokk_bifrost_analysis::analyzer::replay_query_read_receipt(
                                analyzer,
                                reads.keys(),
                                reads.channels(),
                            );
                            Ok::<_, std::convert::Infallible>(row.target)
                        },
                        |_| true,
                    )
                    .expect("retaining a derived target is infallible");
                }
            }
        }

        for row in rows.iter_mut() {
            if row.class == OccurrenceClass::Reference
                && matches!(&row.target, OccurrenceTarget::NotDerived)
            {
                row.target = self
                    .targets
                    .read(&memo_attribution(analyzer), |targets| {
                        targets.get(&OccurrenceKey::from_row(row)).cloned()
                    })
                    .expect("a requested occurrence target was derived in this query")
                    .clone();
            }
        }
        true
    }

    fn has_complete_occurrence_family(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        role: OccurrenceRole,
    ) -> bool {
        self.complete_families
            .read(&memo_attribution(analyzer), |families| {
                families
                    .get(file)
                    .is_some_and(|roles| roles.contains(&role))
            })
    }

    fn record_complete_family(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        roles: &[OccurrenceRole],
        result: &OccurrenceFileResult,
    ) {
        if roles.iter().all(|role| result.completeness.covers(*role)) {
            self.complete_families
                .read_mut(&memo_attribution(analyzer), |families| {
                    families
                        .entry(file.clone())
                        .or_default()
                        .extend(roles.iter().copied())
                });
        }
    }

    /// Turn a file result's completeness into typed diagnostics, scoped to the
    /// roles the query actually depends on.
    /// Callers must opt in to attributing withheld rows to the file.
    ///
    /// A file whose adapter classifies no generated-source token is still
    /// authoritative about its binders, so a `(role binder)` query over it must
    /// not be reported incomplete.
    pub(super) fn report_completeness(
        &mut self,
        file: &ProjectFile,
        result: &OccurrenceFileResult,
        filter: &OccurrenceFilter,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        self.report_completeness_inner(file, result, filter, false, diagnostics);
    }

    /// Report a derivation gap scoped to the file when the caller's rows are file-local.
    pub(super) fn report_local_completeness(
        &mut self,
        file: &ProjectFile,
        result: &OccurrenceFileResult,
        filter: &OccurrenceFilter,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        self.report_completeness_inner(file, result, filter, true, diagnostics);
    }

    fn report_completeness_inner(
        &mut self,
        file: &ProjectFile,
        result: &OccurrenceFileResult,
        filter: &OccurrenceFilter,
        attribute_file: bool,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        let OccurrenceCompleteness::Incomplete { reasons, .. } = &result.completeness else {
            return;
        };
        let language = crate::analyzer::common::language_for_file(file);
        let required = filter.required_roles();
        for reason in reasons {
            match reason {
                OccurrenceIncompleteReason::RoleUnsupported(role)
                | OccurrenceIncompleteReason::NamespaceUnknown(role) => {
                    if !required.contains(role) {
                        continue;
                    }
                    let code = CodeQueryDiagnosticCode::OccurrenceRoleUnsupported;
                    let file_origin = super::DiagnosticOriginPaths::single_file(file);
                    let (message, withheld_rows_path) = match reason {
                        OccurrenceIncompleteReason::NamespaceUnknown(_) => {
                            let withheld_rows_path = attribute_file
                                .then(|| super::attributed_rows_path(file))
                                .flatten();
                            let message = format!(
                                "structural adapter for {} cannot assign a namespace to occurrence role(s): {}",
                                language.config_label(),
                                role.label()
                            );
                            if let Some(existing) = diagnostics.iter_mut().rev().find(|d| {
                                d.code == code
                                    && d.language == language.config_label()
                                    && d.branch.is_empty()
                                    && d.withheld_rows_path == withheld_rows_path
                                    && d.message == message
                            }) {
                                existing.origin_paths.merge(&file_origin);
                                continue;
                            }
                            (message, withheld_rows_path)
                        }
                        _ => {
                            let message = QueryFeatures::for_occurrence_filter(filter)
                                .unsupported_by(|feature| {
                                    !matches!(
                                        feature,
                                        QueryFeature::OccurrenceRole(candidate) if candidate == *role
                                    )
                                })
                                .into_diagnostics(language)
                                .first()
                                .expect("one unsupported occurrence role yields one diagnostic")
                                .message();
                            if let Some(existing) = diagnostics.iter_mut().rev().find(|d| {
                                d.code == code
                                    && d.language == language.config_label()
                                    && d.branch.is_empty()
                                    && d.withheld_rows_path.is_none()
                                    && d.message == message
                            }) {
                                existing.origin_paths.merge(&file_origin);
                                continue;
                            }
                            (message, None)
                        }
                    };
                    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: file_origin,
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        call_relation_facts: None,
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: language.config_label(),
                        message,
                        exhausted_roots: Vec::new(),
                        withheld_rows_path,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    }));
                }
                OccurrenceIncompleteReason::NoStructuralAdapter
                | OccurrenceIncompleteReason::FactsUnavailable => {
                    let code = CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete;
                    let withheld_rows_path = (attribute_file
                        && matches!(reason, OccurrenceIncompleteReason::NoStructuralAdapter))
                    .then(|| super::attributed_rows_path(file))
                    .flatten();
                    let detail = match reason {
                        OccurrenceIncompleteReason::NoStructuralAdapter => {
                            "has no structural adapter"
                        }
                        _ => "has no structural facts in this workspace",
                    };
                    let message = format!(
                        "{} {detail}; its occurrences were omitted",
                        super::rel_path_string(file)
                    );
                    if diagnostics.iter().any(|d| {
                        d.code == code
                            && d.language == language.config_label()
                            && d.branch.is_empty()
                            && d.withheld_rows_path == withheld_rows_path
                            && d.message == message
                    }) {
                        continue;
                    }
                    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: super::DiagnosticOriginPaths::single_file(file),
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        call_relation_facts: None,
                        uses_omissions: Vec::new(),
                        incompleteness: match reason {
                            OccurrenceIncompleteReason::NoStructuralAdapter => {
                                brokk_bifrost_rql::Incompleteness::Content
                            }
                            OccurrenceIncompleteReason::FactsUnavailable => {
                                brokk_bifrost_rql::Incompleteness::Operational(
                                    brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                                )
                            }
                            _ => unreachable!("this arm handles acquisition outcomes"),
                        },
                        related: Vec::new(),
                        source: None,
                        code,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: language.config_label(),
                        message,
                        exhausted_roots: Vec::new(),
                        withheld_rows_path,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    }));
                }
            }
        }
    }
}

/// One occurrence row travelling through the pipeline.
///
/// The row is shared rather than cloned: a single file's derivation feeds every
/// pipeline row that touches it, and the row owns a `CodeUnit` and two strings.
#[derive(Debug, Clone)]
pub(super) struct OccurrenceValue {
    pub(super) row: Arc<OccurrenceRow>,
}

/// Dedup identity: the AST node plus its role, which is exactly what the
/// occurrence id digests.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct OccurrenceKey {
    pub(super) file: ProjectFile,
    pub(super) node: u32,
    pub(super) role: OccurrenceRole,
}

impl OccurrenceValue {
    pub(super) fn key(&self) -> OccurrenceKey {
        OccurrenceKey::from_row(&self.row)
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.row.file
    }
}

impl OccurrenceKey {
    fn from_row(row: &OccurrenceRow) -> Self {
        Self {
            file: row.file.clone(),
            node: row.node,
            role: row.role,
        }
    }
}

/// Select the rows of one file result that satisfy a filter, newest-first in
/// arena order so results are deterministic.
pub(super) fn select_rows<'rows>(
    result: &'rows OccurrenceFileResult,
    filter: &OccurrenceFilter,
) -> impl Iterator<Item = &'rows OccurrenceRow> {
    result
        .rows
        .iter()
        .filter(|row| filter.matches(row.class, row.role, row.namespace))
}

/// The public projection of one occurrence row.
pub(super) fn public_occurrence(
    row: &OccurrenceRow,
    range: CodeQueryRange,
    target: super::results::CodeQueryOccurrenceTarget,
) -> super::results::CodeQueryOccurrence {
    super::results::CodeQueryOccurrence {
        id: row.id(),
        ast_id: row.ast_id(),
        path: super::rel_path_string(&row.file),
        language: crate::analyzer::common::language_for_file(&row.file).config_label(),
        class: row.class.label(),
        role: row.role.label(),
        namespace: row.namespace.label(),
        range,
        start_byte: row.range.start_byte,
        end_byte: row.range.end_byte,
        enclosing_symbol: row
            .enclosing
            .as_ref()
            .map(crate::analyzer::CodeUnit::fq_name),
        raw_spelling: row.raw_spelling.clone(),
        decoded_spelling: row.decoded_spelling.clone(),
        target,
    }
}

/// The stable label of a resolution outcome, so `unresolved` never degenerates
/// into an unexplained empty target.
pub(super) fn target_status_label(target: &OccurrenceTarget) -> &'static str {
    match target {
        OccurrenceTarget::None => "none",
        OccurrenceTarget::Resolved(_) => "resolved",
        OccurrenceTarget::Lexical(_) => "lexical",
        OccurrenceTarget::Unresolved(status) => status.as_str(),
        OccurrenceTarget::NotDerived => "not_derived",
    }
}
