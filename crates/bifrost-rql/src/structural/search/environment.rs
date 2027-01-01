//! The execution adapter between the query engine and the lexical-environment
//! and resolution-trace producers (#1474, Milestone 4).
//!
//! Three row families arrive here: lexical scopes and bindings, from the
//! per-file environment derivation, and resolution candidates, from the
//! opt-in trace join on occurrence rows. All three follow the occurrence
//! precedent -- plain pipeline values derived on demand and memoised per
//! request, never semantic-artifact backed.
//!
//! The honesty rule the domain exists for lives here as well: an axis the
//! file's adapter does not answer becomes an `Incomplete` diagnostic, and a
//! trace that reports only its selections becomes one too whenever a query
//! actually depends on rejections. An empty answer is never silently a
//! complete one.

use super::super::lexical_environment::{
    BindingRow, EnvironmentCompleteness, EnvironmentFileResult, EnvironmentIncompleteReason,
    ScopeRow, environment_for_file,
};
use super::super::occurrence_rows::{
    OccurrenceDerivationOptions, OccurrenceFileResult, OccurrenceRow,
    occurrences_for_file_with_options,
};
use super::super::occurrences::OccurrenceRole;
use super::super::resolution::EnvironmentAxis;
use super::bounded_file_lru::{BoundedFileLru, FILE_WINDOW_LRU_CAPACITY};
use super::results::{
    CodeQueryBinding, CodeQueryCandidateHop, CodeQueryCandidateRef, CodeQueryDeclaration,
    CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact, CodeQueryImportBinder,
    CodeQueryLexicalScope, CodeQueryRange, CodeQueryResolutionCandidate,
};
use super::traversal_memo::{self, TraversalMemo};
use super::{GapCapture, WorkspaceRelativePath};
use crate::analyzer::semantic::{ContentIdentity, LengthDelimitedDigest};
use crate::analyzer::usages::get_definition::trace::HierarchyHopRecord;
use crate::analyzer::usages::get_definition::{
    ResolutionTraceResult, TraceCandidate, TraceCandidateRef,
};
use crate::analyzer::{IAnalyzer, Language, ProjectFile, Range};
use crate::cancellation::CancellationToken;
use crate::hash::{HashMap, HashSet};
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    CaptureScopedMemo, PendingMemo, memo_attribution,
};
use brokk_bifrost_rql::{BindingFilter, CandidateFilter, ScopeFilter};
use std::sync::{Arc, Mutex};
use tree_sitter::Tree;

/// Complete environment products retained by an explicitly scoped row-family
/// session. Query-local diagnostic suppression never enters this store.
pub(super) struct EnvironmentTraversalStore {
    files: TraversalMemo<ProjectFile, Arc<EnvironmentFileResult>>,
    traced: TraversalMemo<ProjectFile, Arc<OccurrenceFileResult>>,
    // The producing query selects scopes from earlier pipeline rows. Its
    // full receipt is not available at this projection boundary yet.
    joined_scopes: PendingMemo<Mutex<HashMap<ProjectFile, HashSet<u32>>>>,
    environment_derivations: usize,
    environment_reuses: usize,
    traced_occurrence_derivations: usize,
    traced_occurrence_reuses: usize,
}

impl Default for EnvironmentTraversalStore {
    fn default() -> Self {
        Self {
            files: traversal_memo::new_bounded(FILE_WINDOW_LRU_CAPACITY),
            traced: traversal_memo::new(),
            joined_scopes: PendingMemo::new(Mutex::new(HashMap::default())),
            environment_derivations: 0,
            environment_reuses: 0,
            traced_occurrence_derivations: 0,
            traced_occurrence_reuses: 0,
        }
    }
}

impl EnvironmentTraversalStore {
    #[cfg(test)]
    pub(super) fn stats(&self) -> (usize, usize, usize, usize) {
        (
            self.environment_derivations,
            self.environment_reuses,
            self.traced_occurrence_derivations,
            self.traced_occurrence_reuses,
        )
    }
}

/// Domain separator for a lexical scope row's stable id.
const SCOPE_ID_DOMAIN: &[u8] = b"bifrost.code_query.lexical_scope.v1";
/// Domain separator for a binding row's stable id.
const BINDING_ID_DOMAIN: &[u8] = b"bifrost.code_query.binding.v1";
/// Domain separator for a resolution-candidate row's stable id.
const CANDIDATE_ID_DOMAIN: &[u8] = b"bifrost.code_query.resolution_candidate.v1";
/// Domain separator for a candidate-hierarchy hop row's stable id.
const CANDIDATE_HOP_ID_DOMAIN: &[u8] = b"bifrost.code_query.candidate_hop.v1";

/// The most recently read Python file: its path, the content identities it
/// answers to, and the shared text and tree.
type PythonSourceSlot = (
    ProjectFile,
    PythonSourceIdentities,
    Arc<super::python_rule_facts::PythonSourceFile>,
);

type JsTsResolvedValueSlot = (
    ProjectFile,
    ContentIdentity,
    Tree,
    Arc<brokk_bifrost_js_ts::syntax::JsTsImportBinder>,
);

/// Callers name content with different identity functions (a facts digest, a
/// parse-bound identity), so the slot keeps each identity it has seen instead
/// of one canonical key, split by how far it is trusted.
///
/// `verified` identities came with the exact text, from a caller that holds
/// it. `asserted` identities came from occurrence rows, which name a revision
/// and read the analyzer's text for it without proving that the text is that
/// revision. Rows may reuse either kind, as their own source-text memo did.
/// A caller that holds exact facts reuses only verified identities and
/// otherwise compares bytes, so a row digest attached to text fetched after
/// an overlay change can never hand those facts a tree of other bytes.
///
/// `analyzer_text` records that the text is the analyzer's own source for the
/// file, the revision its declaration ranges describe. A step that looks up
/// by path alone reuses only such text; text a seed step supplied from its
/// facts is first compared with the analyzer's source.
#[derive(Clone, Default)]
struct PythonSourceIdentities {
    verified: Vec<ContentIdentity>,
    asserted: Vec<ContentIdentity>,
    analyzer_text: bool,
}

type PythonVariableIndexCache = (
    ProjectFile,
    ContentIdentity,
    Arc<super::python_variables::PythonVariableIndex>,
);

type AssignmentBindingIndex = HashMap<(usize, usize), Option<usize>>;
type AssignmentBindingIndexSlot = (ProjectFile, ContentIdentity, Arc<AssignmentBindingIndex>);

/// Ancestry proofs by class and the builtin they were asked about.
type PythonClassProofs =
    HashMap<(crate::analyzer::CodeUnit, String), super::python_rule_facts::WorkspaceClassProof>;
type PhpLocalValueSlot = (
    ProjectFile,
    std::sync::Weak<super::super::facts::FileFacts>,
    Arc<super::local_value::FileLocalValueOracle>,
);

/// Per-request memo of derived environments plus the diagnostics already
/// reported, so one file is derived once and one axis gap is reported once.
#[derive(Default)]
pub(super) struct EnvironmentTraversalCache {
    pub(super) reporting: EnvironmentReportingState,
    pub(super) binding_uses_indexes: CaptureScopedMemo<
        BoundedFileLru<ProjectFile, [Option<Arc<super::row_relations::BindingUsesIndex>>; 2]>,
    >,
    files: CaptureScopedMemo<BoundedFileLru<ProjectFile, Arc<EnvironmentFileResult>>>,
    python_dynamic_scope_calls: CaptureScopedMemo<HashMap<ProjectFile, Arc<Vec<Range>>>>,
    binding_use_completeness: CaptureScopedMemo<HashMap<BindingKey, bool>>,
    binding_seed_gaps: Option<HashMap<ProjectFile, Arc<EnvironmentFileResult>>>,
    traced: CaptureScopedMemo<HashMap<ProjectFile, Arc<OccurrenceFileResult>>>,
    // One file at a time, so a workspace query never retains ASTs for more
    // than one file.
    python_source: CaptureScopedMemo<Option<PythonSourceSlot>>,
    python_variable_index: CaptureScopedMemo<Option<PythonVariableIndexCache>>,
    /// Method receiver evidence shared by each owner class's methods.
    python_owner_classes: CaptureScopedMemo<
        BoundedFileLru<
            ProjectFile,
            HashMap<
                crate::analyzer::CodeUnit,
                Arc<super::python_method_receiver::OwnerClassEvidence>,
            >,
        >,
    >,
    /// Proofs that a class of the file descends from a named builtin.
    python_class_proofs: CaptureScopedMemo<BoundedFileLru<ProjectFile, PythonClassProofs>>,
    php_local_value: CaptureScopedMemo<Option<PhpLocalValueSlot>>,
    js_ts_resolved_value: CaptureScopedMemo<Option<JsTsResolvedValueSlot>>,
    assignment_binding_index: CaptureScopedMemo<Option<AssignmentBindingIndexSlot>>,
    php_assignment_tree:
        CaptureScopedMemo<Option<(ProjectFile, ContentIdentity, Arc<tree_sitter::Tree>)>>,
    // One exact target revision, never a workspace-lived proof map.
    python_return_binding_proof: CaptureScopedMemo<
        Option<(
            ProjectFile,
            ContentIdentity,
            super::python_variables::PythonInitializerProof,
        )>,
    >,
    shared: Option<Arc<Mutex<EnvironmentTraversalStore>>>,
    select_joined_scopes: bool,
    /// The request's token, observed by derivations this cache runs itself
    /// (the Python variable index) so they stop at the request's deadline.
    cancellation: Option<CancellationToken>,
    /// The host's durable build-phase cancellation token for on-demand
    /// Python resolution preparation inside `callable_signature` receiver
    /// evidence.
    build_cancellation: Option<CancellationToken>,
    language_resolution_outcomes: HashMap<Language, ResolutionEnsureStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ResolutionEnsureStatus {
    Ready,
    StillPreparing,
    NotPrepared(brokk_bifrost_analysis::analyzer::ResolutionNotPreparedCause),
    Cancelled,
    Failed,
}

#[derive(Default)]
pub(super) struct EnvironmentReportingState {
    // A file-attributed omission cannot stand in for a workspace-wide one.
    reported: HashSet<(ProjectFile, CodeQueryDiagnosticCode, bool)>,
    reported_axes: HashSet<(Language, EnvironmentAxis)>,
    reported_resolution_unavailable: HashSet<Language>,
}

/// All source-bearing rows must belong to the exact parsed target. A valid
/// synthetic root is a premise, not a consequence of a cache hit.
fn python_environment_matches_source(
    environment: &EnvironmentFileResult,
    file: &ProjectFile,
    content: ContentIdentity,
    source: &str,
) -> bool {
    use super::super::lexical_environment::ScopeAnchor;
    if ContentIdentity::hash_bytes(source.as_bytes()) != content {
        return false;
    }
    let Some(root) = environment.scopes.first() else {
        return false;
    };
    environment.package.file == *file
        && root.index == 0
        && root.anchor == ScopeAnchor::File
        && root.parent_scope.is_none()
        && root.range.start_byte == 0
        && root.range.end_byte == source.len()
        && environment
            .scopes
            .iter()
            .all(|row| row.file == *file && row.content_identity == content)
        && environment
            .bindings
            .iter()
            .all(|row| row.file == *file && row.content_identity == content)
}

fn python_dynamic_scope_calls_from_facts(facts: &super::super::facts::FileFacts) -> Vec<Range> {
    facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, node)| {
            node.kind == brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Call
        })
        .filter_map(|(index, node)| {
            let node_id = u32::try_from(index).expect("normalized node ids fit in u32");
            if facts
                .role_targets(
                    node_id,
                    brokk_bifrost_core::analyzer::structural::kinds::Role::Receiver,
                )
                .next()
                .is_some()
            {
                return None;
            }
            let name = node.name?;
            let spelling = facts.source().get(name.start_byte..name.end_byte)?;
            matches!(spelling, "locals" | "globals" | "vars" | "eval" | "exec")
                .then_some(node.range)
        })
        .collect()
}

impl EnvironmentTraversalCache {
    /// Request-local single-file syntax memo, keyed by the exact facts revision.
    pub(super) fn js_ts_resolved_value_syntax(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        content: ContentIdentity,
        source: &str,
    ) -> Option<(Tree, Arc<brokk_bifrost_js_ts::syntax::JsTsImportBinder>)> {
        if let Some(hit) = self
            .js_ts_resolved_value
            .read(&memo_attribution(analyzer), |slot| {
                slot.as_ref()
                    .filter(|(cached_file, cached_content, _, _)| {
                        cached_file == file && *cached_content == content
                    })
                    .map(|(_, _, tree, imports)| (tree.clone(), Arc::clone(imports)))
            })
        {
            return Some(hit);
        }
        let tree = super::parse_tree_for_language(file, Language::TypeScript, source)
            .filter(|tree| !tree.root_node().has_error())?;
        let imports = Arc::new(brokk_bifrost_js_ts::syntax::compute_import_binder(
            source, &tree,
        ));
        self.js_ts_resolved_value
            .read_mut(&memo_attribution(analyzer), |slot| {
                *slot = Some((file.clone(), content, tree.clone(), Arc::clone(&imports)))
            });
        Some((tree, imports))
    }

    /// Qualify the target procedure's snapshot independently of file-only
    /// environment/dynamic-call caches. Missing facts are not an empty proof.
    pub(super) fn python_return_binding_proof_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        procedure: &super::semantic::SemanticProcedureValue,
    ) -> Option<super::python_variables::PythonInitializerProof> {
        let file = procedure.file();
        let content = procedure.handle.artifact().key().revision().content();
        let facts = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Python)?
            .structural_facts(file)?;
        if facts.source_identity() != content
            || ContentIdentity::hash_bytes(procedure.source_text().as_bytes()) != content
            || facts.source() != procedure.source_text()
        {
            return None;
        }
        if let Some((cached_file, cached_content, proof)) = self
            .python_return_binding_proof
            .read(&memo_attribution(analyzer), Clone::clone)
            && &cached_file == file
            && cached_content == content
        {
            return Some(proof);
        }
        let environment = self.environment_for(analyzer, file);
        if !python_environment_matches_source(&environment, file, content, facts.source())
            || !environment.completeness.covers(EnvironmentAxis::Scopes)
            || !environment
                .completeness
                .covers(EnvironmentAxis::BindingIntervals)
        {
            return None;
        }
        let index = self.python_variable_index_for(
            analyzer,
            file,
            content,
            super::python_rule_facts::SourceLines::of_facts(&facts),
            &environment,
        )?;
        let proof = super::python_variables::PythonInitializerProof {
            index,
            dynamic_scope_calls: Arc::new(python_dynamic_scope_calls_from_facts(&facts)),
        };
        self.python_return_binding_proof
            .read_mut(&memo_attribution(analyzer), |cached| {
                *cached = Some((file.clone(), content, proof.clone()))
            });
        Some(proof)
    }

    pub(super) fn python_initializer_proof_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        facts: &super::super::facts::FileFacts,
    ) -> Option<super::python_variables::PythonInitializerProof> {
        let environment = self.environment_for(analyzer, file);
        let index = self.python_variable_index_for(
            analyzer,
            file,
            facts.source_identity(),
            super::python_rule_facts::SourceLines::of_facts(facts),
            &environment,
        )?;
        Some(super::python_variables::PythonInitializerProof {
            index,
            dynamic_scope_calls: self.python_dynamic_scope_calls(analyzer, file),
        })
    }

    /// Retain only the most recently used file's Python variable grouping.
    /// Each emitted variable row keeps its own facts; this cache never grows
    /// with the number of files visited by a workspace query.
    pub(super) fn python_variable_index_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        content_identity: ContentIdentity,
        lines: super::python_rule_facts::SourceLines<'_>,
        environment: &EnvironmentFileResult,
    ) -> Option<Arc<super::python_variables::PythonVariableIndex>> {
        if environment.imports_unavailable() {
            return None;
        }
        if let Some((cached_file, cached_content, index)) = self
            .python_variable_index
            .read(&memo_attribution(analyzer), Clone::clone)
            && &cached_file == file
            && cached_content == content_identity
        {
            return Some(index);
        }
        // Qualify the environment once when building an inventory, not on
        // every variable-row cache hit. Return proofs additionally validate
        // their current environment before reusing this exact-content index.
        if !python_environment_matches_source(environment, file, content_identity, lines.source())
            || crate::cancellation::optional_is_cancelled(self.cancellation.as_ref())
        {
            return None;
        }
        let python_source =
            self.python_source_with_text(analyzer, file, content_identity, lines.source());
        let tree = python_source.tree().ok()?;
        // A cancelled derivation returns None here and is never cached; the
        // pipeline then reports the step as cancelled.
        let index = Arc::new(super::python_variables::derive(
            file,
            lines,
            tree,
            environment,
            self.cancellation.as_ref(),
        )?);
        self.python_variable_index
            .read_mut(&memo_attribution(analyzer), |cached| {
                *cached = Some((file.clone(), content_identity, Arc::clone(&index)))
            });
        Some(index)
    }

    pub(super) fn php_local_value_oracle_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        facts: &Arc<super::super::facts::FileFacts>,
        admit_work: &mut dyn FnMut(usize, usize) -> bool,
    ) -> Option<Arc<super::local_value::FileLocalValueOracle>> {
        if crate::cancellation::optional_is_cancelled(self.cancellation.as_ref()) {
            return None;
        }
        // IDs address this precise fact allocation, not just identical source.
        if let Some((cached_file, cached_facts, oracle)) = self
            .php_local_value
            .read(&memo_attribution(analyzer), Clone::clone)
            && &cached_file == file
            && cached_facts
                .upgrade()
                .is_some_and(|cached| Arc::ptr_eq(&cached, facts))
        {
            return Some(oracle);
        }
        // Parsing, indexing and syntax walks are whole-file work. Admit the
        // existing structural work-item measure before doing any of them.
        if !admit_work(facts.work_item_count(), facts.source().len()) {
            return None;
        }
        let tree = crate::analyzer::usages::get_definition::parse_tree_for_language(
            file,
            Language::Php,
            facts.source(),
        )?;
        let oracle = Arc::new(super::local_value::php_local_value_oracle(
            tree.root_node(),
            facts.source(),
            facts,
            self.cancellation.as_ref(),
        )?);
        self.php_local_value
            .read_mut(&memo_attribution(analyzer), |cached| {
                *cached = Some((file.clone(), Arc::downgrade(facts), Arc::clone(&oracle)));
            });
        Some(oracle)
    }

    /// The request's shared text, line table and tree for `file`, read from
    /// the analyzer at most once while the file stays the most recent one.
    ///
    /// For a step that holds no source or content identity of its own, such
    /// as a declaration step. It reuses the slot only while it holds the
    /// analyzer's own text for `file`, the revision the analyzer's ranges
    /// describe; text that a seed step supplied from its facts is compared
    /// with the analyzer's source once before reuse. Declaration steps that
    /// copied and parsed the whole file per declaration made one large file
    /// cost O(declarations x file size) (#14584).
    pub(super) fn python_source_file(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Option<Arc<super::python_rule_facts::PythonSourceFile>> {
        let cached = self.cached_python_source(analyzer, file);
        if let Some((identities, python_source)) = &cached
            && identities.analyzer_text
        {
            return Some(Arc::clone(python_source));
        }
        let text =
            analyzer.get_source(&crate::analyzer::CodeUnit::file_scope(file.clone()), false)?;
        if let Some((_, python_source)) = cached
            && python_source.text() == text
        {
            self.add_python_source_identity(analyzer, |identities| identities.analyzer_text = true);
            return Some(python_source);
        }
        let identities = PythonSourceIdentities {
            analyzer_text: true,
            ..PythonSourceIdentities::default()
        };
        Some(self.store_python_source(analyzer, file, identities, text))
    }

    /// The request's shared text and line table for an occurrence row's file,
    /// keyed by the row's content identity. Fetching and rescanning the whole
    /// file for each row made one large file cost O(rows x file size)
    /// (#14583).
    pub(super) fn python_source_text_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        content_identity: ContentIdentity,
    ) -> Option<Arc<super::python_rule_facts::PythonSourceFile>> {
        let cached = self.cached_python_source(analyzer, file);
        if let Some((identities, python_source)) = &cached
            && (identities.verified.contains(&content_identity)
                || identities.asserted.contains(&content_identity))
        {
            return Some(Arc::clone(python_source));
        }
        let text =
            analyzer.get_source(&crate::analyzer::CodeUnit::file_scope(file.clone()), false)?;
        if let Some((_, python_source)) = cached
            && python_source.text() == text
        {
            self.add_python_source_identity(analyzer, |identities| {
                identities.asserted.push(content_identity);
                identities.analyzer_text = true;
            });
            return Some(python_source);
        }
        let identities = PythonSourceIdentities {
            asserted: vec![content_identity],
            analyzer_text: true,
            ..PythonSourceIdentities::default()
        };
        Some(self.store_python_source(analyzer, file, identities, text))
    }

    /// The request's shared text and tree for a source the caller already
    /// holds. The slot is reused when `content_identity` was verified against
    /// its text or its text equals `source`; a byte comparison costs far less
    /// than the parse it saves.
    pub(super) fn python_source_with_text(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        content_identity: ContentIdentity,
        source: &str,
    ) -> Arc<super::python_rule_facts::PythonSourceFile> {
        if let Some((identities, python_source)) = self.cached_python_source(analyzer, file) {
            if identities.verified.contains(&content_identity) {
                return python_source;
            }
            if python_source.text() == source {
                self.add_python_source_identity(analyzer, |identities| {
                    identities.verified.push(content_identity)
                });
                return python_source;
            }
        }
        let identities = PythonSourceIdentities {
            verified: vec![content_identity],
            ..PythonSourceIdentities::default()
        };
        self.store_python_source(analyzer, file, identities, source.to_owned())
    }

    /// The request's shared text and tree for a source the caller holds
    /// without a content identity, such as a helper called once per row or
    /// per call site. The slot is reused when its text equals `source`.
    ///
    /// Callers that hold the slot's own text pass it back unchanged, so the
    /// address test settles the common case without comparing the whole file
    /// once per call. The slot keeps its allocation alive, so an equal address
    /// and length name the same bytes.
    pub(super) fn python_source_matching_text(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
    ) -> Arc<super::python_rule_facts::PythonSourceFile> {
        if let Some((_, python_source)) = self.cached_python_source(analyzer, file)
            && (std::ptr::eq(python_source.text(), source) || python_source.text() == source)
        {
            return python_source;
        }
        self.store_python_source(
            analyzer,
            file,
            PythonSourceIdentities::default(),
            source.to_owned(),
        )
    }

    /// The request's Python syntax tree for `source`, refusing recovered
    /// syntax. Row-local Python relations visit many rows from one file, so
    /// this avoids reparsing that source per row without retaining ASTs for
    /// multiple files.
    pub(super) fn python_syntax_tree_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        content_identity: ContentIdentity,
        source: &str,
    ) -> Result<Arc<Tree>, &'static str> {
        self.python_source_with_text(analyzer, file, content_identity, source)
            .complete_tree()
            .cloned()
    }

    fn cached_python_source(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Option<(
        PythonSourceIdentities,
        Arc<super::python_rule_facts::PythonSourceFile>,
    )> {
        self.python_source
            .read(&memo_attribution(analyzer), |cached| {
                cached
                    .as_ref()
                    .filter(|(cached_file, _, _)| cached_file == file)
                    .map(|(_, identities, python_source)| {
                        (identities.clone(), Arc::clone(python_source))
                    })
            })
    }

    fn add_python_source_identity(
        &mut self,
        analyzer: &dyn IAnalyzer,
        add: impl FnOnce(&mut PythonSourceIdentities),
    ) {
        self.python_source
            .read_mut(&memo_attribution(analyzer), |cached| {
                let (_, identities, _) = cached
                    .as_mut()
                    .expect("an identity is added only to the slot just read");
                add(identities);
            });
    }

    fn store_python_source(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        identities: PythonSourceIdentities,
        text: String,
    ) -> Arc<super::python_rule_facts::PythonSourceFile> {
        let python_source = Arc::new(super::python_rule_facts::PythonSourceFile::new(text));
        self.python_source
            .read_mut(&memo_attribution(analyzer), |cached| {
                *cached = Some((file.clone(), identities, Arc::clone(&python_source)))
            });
        python_source
    }

    pub(super) fn with_shared_store(
        shared: Arc<Mutex<EnvironmentTraversalStore>>,
        select_joined_scopes: bool,
    ) -> Self {
        Self {
            shared: Some(shared),
            select_joined_scopes,
            ..Self::default()
        }
    }

    /// Observe the request's cancellation in derivations this cache runs.
    pub(super) fn with_cancellation(self, cancellation: Option<&CancellationToken>) -> Self {
        Self {
            cancellation: cancellation.cloned(),
            ..self
        }
    }

    /// Observe the host's build-phase cancellation token for on-demand
    /// preparation triggered by query-time receiver evidence.
    pub(super) fn with_build_cancellation(
        self,
        build_cancellation: Option<&CancellationToken>,
    ) -> Self {
        Self {
            build_cancellation: build_cancellation.cloned(),
            ..self
        }
    }

    /// Prepare Python resolution at most once per query when Python class
    /// method receiver evidence actually needs native hierarchy or definition
    /// lookups.
    pub(super) fn ensure_language_resolution(
        &mut self,
        analyzer: &dyn IAnalyzer,
        language: Language,
        wait_cancellation: Option<&CancellationToken>,
    ) -> ResolutionEnsureStatus {
        if let Some(status) = self.language_resolution_outcomes.get(&language) {
            return status.clone();
        }
        let build = self.build_cancellation.clone().unwrap_or_default();
        let wait = wait_cancellation
            .or(self.cancellation.as_ref())
            .cloned()
            .unwrap_or_default();
        let status =
            match analyzer.ensure_resolution_for_languages_for_tool(&[language], &build, &wait) {
                Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)) => {
                    ResolutionEnsureStatus::Ready
                }
                Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::StillPreparing {
                    ..
                }) => ResolutionEnsureStatus::StillPreparing,
                Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared {
                    cause,
                    ..
                }) => ResolutionEnsureStatus::NotPrepared(cause),
                Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Cancelled) => {
                    ResolutionEnsureStatus::Cancelled
                }
                Err(_) => ResolutionEnsureStatus::Failed,
            };
        self.language_resolution_outcomes
            .insert(language, status.clone());
        status
    }

    pub(super) fn report_resolution_unavailable(
        &mut self,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        language: Language,
        status: ResolutionEnsureStatus,
        cancellation: Option<&CancellationToken>,
    ) {
        if cancellation.is_some_and(CancellationToken::is_cancelled)
            || !self
                .reporting
                .reported_resolution_unavailable
                .insert(language)
        {
            return;
        }
        let reason = match status {
            ResolutionEnsureStatus::StillPreparing => "is still being prepared",
            ResolutionEnsureStatus::NotPrepared(cause) => &format!(
                "is not prepared for this snapshot{}",
                cause.message_suffix()
            ),
            ResolutionEnsureStatus::Cancelled => "preparation was cancelled",
            ResolutionEnsureStatus::Failed => "preparation failed",
            ResolutionEnsureStatus::Ready => unreachable!(),
        };
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: super::DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            call_relation_facts: None,
            undecided_call_sites: Default::default(),
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
            ),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticProviderFailed,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: language.config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "{} resolution {}",
                language.config_label(),
                reason
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
    }

    /// A parallel seed branch gets fresh diagnostic suppression and local
    /// lookups while retaining the parent query's immutable shared products.
    pub(super) fn fork_empty(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            select_joined_scopes: self.select_joined_scopes,
            cancellation: self.cancellation.clone(),
            build_cancellation: self.build_cancellation.clone(),
            language_resolution_outcomes: self.language_resolution_outcomes.clone(),
            ..Self::default()
        }
    }

    /// Remember one declaring scope reached by a binding row. A later scope
    /// seed in the same correlated batch can project exactly these rows while
    /// retaining its ordinary scan and budget accounting.
    pub(super) fn record_joined_scope(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        scope: u32,
    ) {
        if !self.select_joined_scopes {
            return;
        }
        let Some(shared) = &self.shared else {
            return;
        };
        shared
            .lock()
            .expect("a row-family environment cache lock is not poisoned")
            .joined_scopes
            .read(&memo_attribution(analyzer), |scopes| {
                scopes
                    .lock()
                    .expect("joined-scope memo lock poisoned")
                    .entry(file.clone())
                    .or_default()
                    .insert(scope);
            });
    }

    /// `None` means the caller requested the ordinary exhaustive scope
    /// projection. `Some` is the exact set reached by preceding binding rows,
    /// including an empty set when no binding reached a scope.
    pub(super) fn joined_scopes(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Option<HashSet<u32>> {
        if !self.select_joined_scopes {
            return None;
        }
        Some(
            self.shared
                .as_ref()
                .and_then(|shared| {
                    shared
                        .lock()
                        .expect("a row-family environment cache lock is not poisoned")
                        .joined_scopes
                        .read(&memo_attribution(analyzer), |scopes| {
                            scopes
                                .lock()
                                .expect("joined-scope memo lock poisoned")
                                .get(file)
                                .cloned()
                        })
                })
                .unwrap_or_default(),
        )
    }

    pub(super) fn record_binding_use_completeness(
        &mut self,
        analyzer: &dyn IAnalyzer,
        value: &BindingValue,
        complete: bool,
    ) {
        let key = value.set_difference_key();
        if let Some(previous) = self
            .binding_use_completeness
            .read(&memo_attribution(analyzer), |completeness| {
                completeness.get(&key).copied()
            })
        {
            assert_eq!(
                previous, complete,
                "one query derives stable binding-use completeness for each binder"
            );
        } else {
            self.binding_use_completeness
                .read_mut(&memo_attribution(analyzer), |completeness| {
                    completeness.insert(key, complete)
                });
        }
    }

    pub(super) fn take_binding_receipts(&mut self, analyzer: &dyn IAnalyzer) -> BindingReceipts {
        self.replace_binding_receipts(
            analyzer,
            BindingReceipts {
                uses: HashMap::default(),
                seed_gaps: Some(HashMap::default()),
            },
        )
    }

    pub(super) fn replace_binding_receipts(
        &mut self,
        analyzer: &dyn IAnalyzer,
        receipts: BindingReceipts,
    ) -> BindingReceipts {
        BindingReceipts {
            uses: self
                .binding_use_completeness
                .read_mut(&memo_attribution(analyzer), |current| {
                    std::mem::replace(current, receipts.uses)
                }),
            seed_gaps: std::mem::replace(&mut self.binding_seed_gaps, receipts.seed_gaps),
        }
    }

    pub(super) fn record_binding_seed_gap(
        &mut self,
        file: &ProjectFile,
        result: &Arc<EnvironmentFileResult>,
        diagnostics: &[CodeQueryDiagnostic],
    ) {
        if let Some(gaps) = &mut self.binding_seed_gaps
            && binding_seed_identity_gap(&result.completeness)
            && let Some(path) = super::attributed_rows_path(file)
            && diagnostics.iter().any(|gap| {
                gap.code == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
                    && gap.impact == CodeQueryDiagnosticImpact::Incomplete
                    && gap.withheld_rows_path.as_deref() == Some(path.as_str())
            })
        {
            gaps.insert(file.clone(), Arc::clone(result));
        }
    }

    /// Index the exact binder spans for one file revision; duplicates stay ambiguous.
    pub(super) fn assignment_binding_index_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        content: ContentIdentity,
        environment: &EnvironmentFileResult,
    ) -> Arc<AssignmentBindingIndex> {
        if let Some((cached_file, cached_content, index)) = self
            .assignment_binding_index
            .read(&memo_attribution(analyzer), Clone::clone)
            && &cached_file == file
            && cached_content == content
        {
            return index;
        }
        let mut index = HashMap::default();
        for (i, binding) in environment.bindings.iter().enumerate() {
            if binding.content_identity == content {
                index
                    .entry((binding.range.start_byte, binding.range.end_byte))
                    .and_modify(|value| *value = None)
                    .or_insert(Some(i));
            }
        }
        let index = Arc::new(index);
        self.assignment_binding_index
            .read_mut(&memo_attribution(analyzer), |cached| {
                *cached = Some((file.clone(), content, Arc::clone(&index)));
            });
        index
    }

    /// One exact PHP source tree, shared by assignment rows in this file window.
    pub(super) fn php_assignment_tree_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        procedure: &super::semantic::SemanticProcedureValue,
    ) -> Option<Arc<tree_sitter::Tree>> {
        let file = procedure.file();
        let content = procedure.handle.artifact().key().revision().content();
        if let Some((cached_file, cached_content, tree)) = self
            .php_assignment_tree
            .read(&memo_attribution(analyzer), Clone::clone)
            && &cached_file == file
            && cached_content == content
        {
            return Some(tree);
        }
        let tree = Arc::new(
            crate::analyzer::usages::get_definition::parse_tree_for_language(
                file,
                Language::Php,
                procedure.source_text(),
            )?,
        );
        self.php_assignment_tree
            .read_mut(&memo_attribution(analyzer), |cached| {
                *cached = Some((file.clone(), content, Arc::clone(&tree)));
            });
        Some(tree)
    }

    /// Derive (or replay) one file's lexical environment.
    ///
    /// `environment_for_file` takes no cancellation token because it resolves
    /// no definitions, so this never returns `None`; the cost is one facts
    /// lookup, one re-parse and two linear walks, paid once per file.
    pub(super) fn environment_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Arc<EnvironmentFileResult> {
        if let Some(cached) = self
            .files
            .read_mut(&memo_attribution(analyzer), |memo| memo.get(file).cloned())
        {
            return cached;
        }
        let derived = if let Some(shared) = &self.shared {
            let mut shared = shared
                .lock()
                .expect("a row-family environment cache lock is not poisoned");
            let (value, built) = traversal_memo::derive(
                &shared.files,
                analyzer,
                file.clone(),
                || {
                    Ok::<_, std::convert::Infallible>(Arc::new(environment_for_file(
                        analyzer, file,
                    )))
                },
                |value| value.completeness.is_complete(),
            )
            .expect("environment derivation is infallible");
            if built {
                shared.environment_derivations = shared.environment_derivations.saturating_add(1);
            } else {
                shared.environment_reuses = shared.environment_reuses.saturating_add(1);
            }
            value
        } else {
            Arc::new(environment_for_file(analyzer, file))
        };
        self.files.read_mut(&memo_attribution(analyzer), |memo| {
            memo.insert(file.clone(), Arc::clone(&derived))
        });
        derived
    }

    pub(super) fn python_class_proof(
        &mut self,
        analyzer: &dyn IAnalyzer,
        class: &crate::analyzer::CodeUnit,
        expected: &str,
    ) -> Option<super::python_rule_facts::WorkspaceClassProof> {
        self.python_class_proofs
            .read_mut(&memo_attribution(analyzer), |proofs| {
                proofs
                    .get(class.source())?
                    .get(&(class.clone(), expected.to_owned()))
                    .cloned()
            })
    }

    pub(super) fn keep_python_class_proof(
        &mut self,
        analyzer: &dyn IAnalyzer,
        class: crate::analyzer::CodeUnit,
        expected: String,
        proof: super::python_rule_facts::WorkspaceClassProof,
    ) {
        self.python_class_proofs
            .read_mut(&memo_attribution(analyzer), |proofs| {
                proofs
                    .get_or_insert_default(class.source())
                    .insert((class, expected), proof);
            });
    }

    pub(super) fn python_owner_class(
        &mut self,
        analyzer: &dyn IAnalyzer,
        owner: &crate::analyzer::CodeUnit,
    ) -> Option<Arc<super::python_method_receiver::OwnerClassEvidence>> {
        self.python_owner_classes
            .read_mut(&memo_attribution(analyzer), |classes| {
                classes.get(owner.source())?.get(owner).cloned()
            })
    }

    pub(super) fn keep_python_owner_class(
        &mut self,
        analyzer: &dyn IAnalyzer,
        owner: crate::analyzer::CodeUnit,
        evidence: Arc<super::python_method_receiver::OwnerClassEvidence>,
    ) {
        self.python_owner_classes
            .read_mut(&memo_attribution(analyzer), |classes| {
                classes
                    .get_or_insert_default(owner.source())
                    .insert(owner, evidence);
            });
    }

    /// Python calls that make lexical reads dynamic within their containing
    /// scope. The ranges come from normalized call facts, not source scanning.
    pub(super) fn python_dynamic_scope_calls(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Arc<Vec<Range>> {
        if let Some(cached) = self
            .python_dynamic_scope_calls
            .read(&memo_attribution(analyzer), |memo| memo.get(file).cloned())
        {
            return cached;
        }
        let calls = if crate::analyzer::common::language_for_file(file) == Language::Python {
            analyzer
                .structural_fact_providers()
                .into_iter()
                .find(|provider| provider.structural_language() == Language::Python)
                .and_then(|provider| provider.structural_facts(file))
                .map(|facts| python_dynamic_scope_calls_from_facts(&facts))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let calls = Arc::new(calls);
        self.python_dynamic_scope_calls
            .read_mut(&memo_attribution(analyzer), |calls_by_file| {
                calls_by_file.insert(file.clone(), Arc::clone(&calls))
            });
        calls
    }

    /// Derive (or replay) one file's occurrence rows *with* resolution traces.
    ///
    /// This is a second derivation, not a reuse of the occurrence cache: a
    /// trace costs a full resolution batch per file, so a query that never
    /// asks for candidates must never pay for one.
    pub(super) fn traced_occurrences_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Arc<OccurrenceFileResult>> {
        if let Some(cached) = self
            .traced
            .read(&memo_attribution(analyzer), |memo| memo.get(file).cloned())
        {
            return Some(cached);
        }
        let token = cancellation.cloned().unwrap_or_default();
        let build = || {
            occurrences_for_file_with_options(
                analyzer,
                file,
                OccurrenceDerivationOptions::WITH_CANDIDATES,
                &token,
            )
            .map(Arc::new)
        };
        let derived = if let Some(shared) = &self.shared {
            let mut shared = shared
                .lock()
                .expect("a row-family trace cache lock is not poisoned");
            let (value, built) =
                traversal_memo::derive(&shared.traced, analyzer, file.clone(), build, |value| {
                    value.completeness.is_complete()
                        && value.rows.iter().all(|row| {
                            super::pipeline::occurrence_target_execution_cause(row).is_none()
                                && row
                                    .selection_incompleteness
                                    .as_ref()
                                    .is_none_or(|selection| selection.execution_cause.is_none())
                        })
                })
                .ok()?;
            if built {
                shared.traced_occurrence_derivations =
                    shared.traced_occurrence_derivations.saturating_add(1);
            } else {
                shared.traced_occurrence_reuses = shared.traced_occurrence_reuses.saturating_add(1);
            }
            value
        } else {
            build().ok()?
        };
        self.traced.read_mut(&memo_attribution(analyzer), |memo| {
            memo.insert(file.clone(), Arc::clone(&derived))
        });
        Some(derived)
    }

    /// Turn one file's environment completeness into typed diagnostics, scoped
    /// to the axes the query actually depends on.
    /// Callers must opt in to attributing withheld rows to the file.
    ///
    /// A file whose adapter records no structured import target is still
    /// authoritative about its scopes, so a `scopes` query over it must not be
    /// reported incomplete.
    pub(super) fn report_completeness(
        &mut self,
        file: &ProjectFile,
        result: &EnvironmentFileResult,
        required: &[EnvironmentAxis],
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        self.report_completeness_inner(file, result, required, false, diagnostics);
    }

    /// Report a derivation gap scoped to the file when the caller's rows are file-local.
    pub(super) fn report_local_completeness(
        &mut self,
        file: &ProjectFile,
        result: &EnvironmentFileResult,
        required: &[EnvironmentAxis],
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        self.report_completeness_inner(file, result, required, true, diagnostics);
    }

    fn report_completeness_inner(
        &mut self,
        file: &ProjectFile,
        result: &EnvironmentFileResult,
        required: &[EnvironmentAxis],
        attribute_file: bool,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        let EnvironmentCompleteness::Incomplete { reasons, .. } = &result.completeness else {
            return;
        };
        let language = crate::analyzer::common::language_for_file(file);
        for axis in required {
            if result.completeness.covers(*axis) {
                continue;
            }
            let unsupported = reasons.iter().any(|reason| {
                matches!(reason, EnvironmentIncompleteReason::AxisUnsupported(other) if other == axis)
            });
            let code = if unsupported {
                CodeQueryDiagnosticCode::EnvironmentAxisUnsupported
            } else if reasons
                .iter()
                .any(|reason| matches!(reason, EnvironmentIncompleteReason::BoundedWorkLimit(_)))
            {
                CodeQueryDiagnosticCode::EnvironmentBoundedWorkLimit
            } else {
                CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
            };
            if unsupported {
                // An unsupported axis is a property of the adapter, so it is
                // reported once per language rather than once per file.
                if !self.reporting.reported_axes.insert((language, *axis)) {
                    continue;
                }
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: super::DiagnosticOriginPaths::for_language(language),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    code,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: language.config_label(),
                    message: brokk_bifrost_core::bounded_prose!(
                        "structural adapter for {} does not support lexical environment axis(es): {}",
                        language.config_label(),
                        axis.label()
                    ),
                exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                }));
                continue;
            }
            let withheld_rows_path = (attribute_file
                && matches!(
                    axis,
                    EnvironmentAxis::Scopes | EnvironmentAxis::BindingIntervals
                )
                && !reasons.contains(&EnvironmentIncompleteReason::FactsUnavailable))
            .then(|| super::attributed_rows_path(file))
            .flatten();
            if !self
                .reporting
                .reported
                .insert((file.clone(), code, withheld_rows_path.is_some()))
            {
                continue;
            }
            GapCapture::record_gap_site(
                code,
                WorkspaceRelativePath::try_from_path(file.rel_path())
                    .ok()
                    .and_then(|path| {
                        super::GapSite::site(
                            path,
                            None,
                            &format!("Lexical environment is incomplete for {}", axis.label()),
                        )
                    }),
            );
            let incompleteness = environment_incompleteness(reasons);
            // Scopes and binding intervals are file-owned only on the
            // caller's explicitly local path. Budget and provider stops do
            // not certify that all missing rows belong to this file.
            let _proof = (code == CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
                && incompleteness == brokk_bifrost_rql::Incompleteness::Content)
                .then_some(withheld_rows_path.as_deref())
                .flatten()
                .map(|path| {
                    GapCapture::local_diagnostic_proof(code, WorkspaceRelativePath::new(path).ok())
                });
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: super::DiagnosticOriginPaths::single_file(file),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness,
                related: Vec::new(),
                source: None,
                code,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "{} has an incomplete lexical environment ({}); its {} rows are not the whole set",
                    super::rel_path_string(file),
                    reasons
                        .iter()
                        .map(incomplete_reason_label)
                        .collect::<Vec<_>>()
                        .join(", "),
                    axis.label()
                ),
            exhausted_roots: Vec::new(),
                withheld_rows_path,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
            }));
        }
    }

    /// Report that a language's resolver reports only its selections, whenever
    /// the query depends on rejections being present.
    pub(super) fn report_trace_completeness(
        &mut self,
        file: &ProjectFile,
        trace: &ResolutionTraceResult,
        filter: &CandidateFilter,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        if trace.completeness.covers_rejections() || !filter.depends_on_rejections() {
            return;
        }
        let language = crate::analyzer::common::language_for_file(file);
        let code = CodeQueryDiagnosticCode::ResolutionTraceIncomplete;
        if !self.reporting.reported.insert((file.clone(), code, false)) {
            return;
        }
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: super::DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
            related: Vec::new(),
            source: None,
            code,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: language.config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "resolver for {} records only selected candidates ({}); an absent rejection row says nothing",
                language.config_label(),
                trace.completeness.label()
            ),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
    }
}

/// Keep operational evidence when a deterministic gap accompanies an interrupted
/// derivation. A missing identity alone says nothing about execution quality.
fn environment_incompleteness(
    reasons: &[EnvironmentIncompleteReason],
) -> brokk_bifrost_rql::Incompleteness {
    use brokk_bifrost_rql::{DiagnosticExecutionCause, Incompleteness};
    reasons
        .iter()
        .fold(Incompleteness::Content, |combined, reason| {
            let cause = match reason {
                EnvironmentIncompleteReason::AxisUnsupported(_) => Incompleteness::Content,
                // Absent source anchors and current Rust semantic Open roles
                // describe source uncertainty, never preparation exhaustion.
                // Its budget/cancellation exits emit BindingActivationUnknown instead;
                // those reasons must dominate this one when both are present.
                EnvironmentIncompleteReason::BindingIdentityUnknown => Incompleteness::Content,
                // ConfiguredCap is a terminal result grant, not a fixed source
                // bound. Preserve this engine limit in its own diagnostic code
                // while Content here records only determinism for cache admission.
                EnvironmentIncompleteReason::BoundedWorkLimit(_) => Incompleteness::Content,
                // Unpublished placement is transient and cannot admit a cached result.
                EnvironmentIncompleteReason::PlacementUnpublished(_)
                | EnvironmentIncompleteReason::BindingRoleUnknown
                | EnvironmentIncompleteReason::NoStructuralAdapter
                | EnvironmentIncompleteReason::FactsUnavailable
                | EnvironmentIncompleteReason::SyntaxUnavailable
                | EnvironmentIncompleteReason::BindingActivationUnknown
                | EnvironmentIncompleteReason::ImportTargetUnstructured
                | EnvironmentIncompleteReason::ImportsUnavailable => {
                    Incompleteness::Operational(DiagnosticExecutionCause::Provider)
                }
            };
            combined.combine(cause)
        })
}

fn incomplete_reason_label(reason: &EnvironmentIncompleteReason) -> String {
    if let EnvironmentIncompleteReason::BoundedWorkLimit(limit) = reason {
        return format!(
            "bounded_work_limit(bound={:?}, limit={}, value={})",
            limit.bound, limit.limit, limit.value
        );
    }
    let label = match reason {
        EnvironmentIncompleteReason::BoundedWorkLimit(_) => unreachable!("handled above"),
        EnvironmentIncompleteReason::AxisUnsupported(_) => "axis unsupported",
        EnvironmentIncompleteReason::PlacementUnpublished(_) => "rust placement unpublished",
        EnvironmentIncompleteReason::NoStructuralAdapter => "no structural adapter",
        EnvironmentIncompleteReason::FactsUnavailable => "no structural facts",
        EnvironmentIncompleteReason::SyntaxUnavailable => "source did not parse",
        EnvironmentIncompleteReason::BindingActivationUnknown => {
            "an activation interval could not be stated"
        }
        EnvironmentIncompleteReason::BindingRoleUnknown => "a binder identity could not be proven",
        EnvironmentIncompleteReason::BindingIdentityUnknown => {
            "a binder identity could not be proven"
        }
        EnvironmentIncompleteReason::ImportsUnavailable => "import facts unavailable",
        EnvironmentIncompleteReason::ImportTargetUnstructured => {
            "an import records no structured target"
        }
    };
    label.to_owned()
}

/// One lexical scope row travelling through the pipeline.
///
/// The whole file result travels with the row because ancestry (`scope-of`,
/// `scope-ancestors`) and the bindings of a scope are answered from it, and a
/// derived environment is shared rather than cloned per row.
#[derive(Debug, Clone)]
pub(super) struct ScopeValue {
    pub(super) file: ProjectFile,
    pub(super) result: Arc<EnvironmentFileResult>,
    pub(super) index: u32,
}

impl ScopeValue {
    pub(super) fn row(&self) -> &ScopeRow {
        self.result.scope(self.index)
    }

    pub(super) fn key(&self) -> ScopeKey {
        ScopeKey {
            file: self.file.clone(),
            index: self.index,
        }
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    pub(super) fn id(&self) -> String {
        let row = self.row();
        let mut digest = LengthDelimitedDigest::new(SCOPE_ID_DOMAIN);
        digest.push(row.content_identity.as_bytes());
        digest.push(&row.index.to_le_bytes());
        digest.finish().to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ScopeKey {
    pub(super) file: ProjectFile,
    pub(super) index: u32,
}

/// Coverage from the adopted execution of one Except operand.
pub(super) struct BindingReceipts {
    pub(super) uses: HashMap<BindingKey, bool>,
    seed_gaps: Option<HashMap<ProjectFile, Arc<EnvironmentFileResult>>>,
}

impl BindingReceipts {
    pub(super) fn has_seed_gap_for(&self, binding: &BindingValue) -> bool {
        self.seed_gaps
            .as_ref()
            .and_then(|gaps| gaps.get(binding.file()))
            .is_some_and(|result| Arc::ptr_eq(result, &binding.result))
    }
}

fn binding_seed_identity_gap(completeness: &EnvironmentCompleteness) -> bool {
    completeness.covers(EnvironmentAxis::Scopes)
        && !completeness.covers(EnvironmentAxis::BindingIntervals)
        && matches!(completeness, EnvironmentCompleteness::Incomplete { reasons, unsupported_axes }
            if unsupported_axes.is_empty() && !reasons.is_empty()
                && reasons.iter().all(|reason| *reason == EnvironmentIncompleteReason::BindingIdentityUnknown))
}

/// One binding row travelling through the pipeline.
#[derive(Debug, Clone)]
pub(super) struct BindingValue {
    pub(super) file: ProjectFile,
    pub(super) result: Arc<EnvironmentFileResult>,
    pub(super) index: usize,
    /// `true` when the row was emitted as a binding the binding-of answer
    /// shadows. A shadowed row is a distinct answer from the same binding
    /// reached in its own right, so it keys separately.
    pub(super) shadowed: bool,
    /// The AST identity of the occurrence whose binding-of answer this row is,
    /// present exactly on rows the `binding-of` step produced. It is part
    /// of the dedup key because one binding reached from two occurrences is two
    /// answers, and a consumer that captured one of those tokens must be able
    /// to tell them apart.
    pub(super) reached_from: Option<String>,
}

impl BindingValue {
    pub(super) fn row(&self) -> &BindingRow {
        &self.result.bindings[self.index]
    }

    /// Preserve the row selected by a physical source occurrence. Logical
    /// identity can be canonical while `binding-occurrence` still names the
    /// token that a containing syntax query selected.
    pub(super) fn selected_row(&self) -> &BindingRow {
        self.row()
    }

    pub(super) fn canonical_row(&self) -> &BindingRow {
        &self.result.bindings[self.row().logical_index]
    }

    pub(super) fn key(&self) -> BindingKey {
        BindingKey {
            file: self.file.clone(),
            index: self.index,
            shadowed: self.shadowed,
            reached_from: self.reached_from.clone(),
        }
    }

    pub(super) fn set_difference_key(&self) -> BindingKey {
        BindingKey {
            file: self.file.clone(),
            index: self.canonical_index(),
            shadowed: false,
            reached_from: None,
        }
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    pub(super) fn canonical_index(&self) -> usize {
        self.canonical_row().logical_index
    }

    pub(super) fn id(&self) -> String {
        let row = self.canonical_row();
        let mut digest = LengthDelimitedDigest::new(BINDING_ID_DOMAIN);
        digest.push(row.content_identity.as_bytes());
        let (start, end) = row
            .logical_anchor
            .unwrap_or((row.range.start_byte, row.range.end_byte));
        digest.push(&start.to_le_bytes());
        digest.push(&end.to_le_bytes());
        digest.push(row.name.as_bytes());
        digest.push(row.kind.label().as_bytes());
        digest.finish().to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct BindingKey {
    pub(super) file: ProjectFile,
    pub(super) index: usize,
    pub(super) shadowed: bool,
    pub(super) reached_from: Option<String>,
}

/// One resolution-candidate row travelling through the pipeline.
#[derive(Debug, Clone)]
pub(super) struct CandidateValue {
    /// The reference occurrence whose resolution this candidate explains.
    pub(super) occurrence: Arc<OccurrenceRow>,
    pub(super) candidate: Arc<TraceCandidate>,
    pub(super) ordinal: usize,
    pub(super) completeness: crate::analyzer::usages::get_definition::TraceCompleteness,
}

impl CandidateValue {
    pub(super) fn key(&self) -> CandidateKey {
        CandidateKey {
            file: self.occurrence.file.clone(),
            node: self.occurrence.node,
            role: self.occurrence.role,
            ordinal: self.ordinal,
        }
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.occurrence.file
    }

    pub(super) fn id(&self) -> String {
        candidate_row_id(&self.occurrence, self.ordinal)
    }
}

/// The stable id of one resolution-candidate row.
///
/// Hop rows derive their `candidate_id` through this same function rather than
/// through a parallel scheme, so `candidate_hop.candidate_id` is string-equal
/// to the `resolution_candidate.id` of the candidate the hop belongs to and an
/// RQLP join between the two domains lands.
fn candidate_row_id(occurrence: &OccurrenceRow, ordinal: usize) -> String {
    let mut digest = LengthDelimitedDigest::new(CANDIDATE_ID_DOMAIN);
    brokk_bifrost_analysis::analyzer::structural::occurrence_rows::push_occurrence_id_fields(
        &mut digest,
        occurrence.content_identity,
        occurrence.node,
        occurrence.role,
    );
    digest.push(&ordinal.to_le_bytes());
    digest.finish().to_string()
}

/// One hierarchy hop of one traced member candidate, travelling through the
/// pipeline.
#[derive(Debug, Clone)]
pub(super) struct CandidateHopValue {
    /// The reference occurrence whose resolution the owning candidate explains.
    pub(super) occurrence: Arc<OccurrenceRow>,
    /// The owning candidate's ordinal in its reference's trace, which is what
    /// makes `candidate_id` equal to that candidate row's own id.
    pub(super) ordinal: usize,
    pub(super) hop: Arc<HierarchyHopRecord>,
}

impl CandidateHopValue {
    pub(super) fn key(&self) -> CandidateHopKey {
        CandidateHopKey {
            file: self.occurrence.file.clone(),
            node: self.occurrence.node,
            role: self.occurrence.role,
            ordinal: self.ordinal,
            hop: self.hop.hop,
        }
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.occurrence.file
    }

    pub(super) fn id(&self) -> String {
        let mut digest = LengthDelimitedDigest::new(CANDIDATE_HOP_ID_DOMAIN);
        digest.push(self.occurrence.content_identity.as_bytes());
        digest.push(&self.occurrence.node.to_le_bytes());
        digest.push(self.occurrence.role.label().as_bytes());
        digest.push(&self.ordinal.to_le_bytes());
        digest.push(&self.hop.hop.to_le_bytes());
        digest.finish().to_string()
    }

    pub(super) fn candidate_id(&self) -> String {
        candidate_row_id(&self.occurrence, self.ordinal)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CandidateHopKey {
    pub(super) file: ProjectFile,
    pub(super) node: u32,
    pub(super) role: OccurrenceRole,
    pub(super) ordinal: usize,
    pub(super) hop: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CandidateKey {
    pub(super) file: ProjectFile,
    pub(super) node: u32,
    pub(super) role: OccurrenceRole,
    pub(super) ordinal: usize,
}

/// Scope indices of one file result that satisfy a filter, in pre-order.
pub(super) fn select_scopes<'rows>(
    result: &'rows EnvironmentFileResult,
    filter: &'rows ScopeFilter,
) -> impl Iterator<Item = u32> + 'rows {
    result
        .scopes
        .iter()
        .filter(|scope| filter.matches(scope.anchor.kind()))
        .map(|scope| scope.index)
}

/// Binding indices of one file result that satisfy a filter, in source order.
pub(super) fn select_bindings<'rows>(
    result: &'rows EnvironmentFileResult,
    filter: &'rows BindingFilter,
) -> impl Iterator<Item = usize> + 'rows {
    result
        .bindings
        .iter()
        .enumerate()
        .filter(|(_, binding)| filter.matches(binding.kind, &binding.name, binding.hoisting))
        .map(|(index, _)| index)
}

/// The axes a scope query depends on.
pub(super) const SCOPE_QUERY_AXES: &[EnvironmentAxis] = &[EnvironmentAxis::Scopes];
/// The axes a binding query depends on. Scopes are included because a binding
/// row names its declaring scope, so a file without scopes has no binding rows
/// to speak of either.
pub(super) const BINDING_QUERY_AXES: &[EnvironmentAxis] =
    &[EnvironmentAxis::Scopes, EnvironmentAxis::BindingIntervals];

/// The public projection of one scope row.
pub(super) fn public_scope(value: &ScopeValue, range: CodeQueryRange) -> CodeQueryLexicalScope {
    let row = value.row();
    let metadata = super::public_source_metadata(&row.file, row.range, range);
    CodeQueryLexicalScope {
        id: value.id(),
        ast_id: row.ast_id(),
        path: metadata.path,
        language: metadata.language,
        index: row.index,
        kind: row.anchor.kind().map(|kind| kind.label()),
        range: metadata.range,
        start_byte: metadata.start_byte,
        end_byte: metadata.end_byte,
        parent_index: row.parent_scope,
    }
}

/// The public projection of one binding row.
pub(super) fn public_binding(value: &BindingValue, range: CodeQueryRange) -> CodeQueryBinding {
    let row = value.row();
    CodeQueryBinding {
        id: value.id(),
        ast_id: row.ast_id(),
        path: super::rel_path_string(&row.file),
        language: crate::analyzer::common::language_for_file(&row.file).config_label(),
        name: row.name.clone(),
        immediate_parent_kind: row
            .syntax
            .as_ref()
            .map(|syntax| syntax.immediate_parent_kind.clone()),
        whole_let_initializer: row
            .syntax
            .as_ref()
            .is_some_and(|syntax| syntax.whole_let_initializer),
        whole_match_arm_identifier: row
            .syntax
            .as_ref()
            .is_some_and(|syntax| syntax.whole_match_arm_identifier),
        kind: row.kind.label(),
        hoisting: row.hoisting.label(),
        namespace: row.namespace().label(),
        range,
        start_byte: row.range.start_byte,
        end_byte: row.range.end_byte,
        activation_start_byte: row.activation.start_byte,
        activation_end_byte: row.activation.end_byte,
        declaring_scope_index: row.declaring_scope,
        source_order: row.source_order,
        visibility: row.visibility.label(),
        import: row.import.as_ref().map(|import| CodeQueryImportBinder {
            local_name: import.local_name.clone(),
            imported_name: import.imported_name.clone(),
            alias: import.alias.clone(),
            target_segments: import.target_segments.clone(),
            wildcard: import.wildcard,
            wildcard_ambiguous: import.wildcard_ambiguous,
            boundary: import.boundary.label(),
        }),
        shadowed: value.shadowed,
        reached_from_ast_id: value.reached_from.clone(),
    }
}

/// The public projection of one candidate row, minus the declaration rendering
/// its `Unit` shape needs, which only the engine can do.
pub(super) fn public_candidate(
    value: &CandidateValue,
    range: CodeQueryRange,
    candidate: CodeQueryCandidateRef,
    canonical_member_id: Option<String>,
    owner: Option<CodeQueryDeclaration>,
) -> CodeQueryResolutionCandidate {
    let row = &value.occurrence;
    let trace = &value.candidate;
    let member = trace.member.as_deref();
    CodeQueryResolutionCandidate {
        id: value.id(),
        ast_id: row.ast_id(),
        path: super::rel_path_string(&row.file),
        language: crate::analyzer::common::language_for_file(&row.file).config_label(),
        range,
        start_byte: row.range.start_byte,
        end_byte: row.range.end_byte,
        ordinal: value.ordinal,
        tier: trace.tier.map(|tier| tier.label()),
        outcome: trace.outcome.label(),
        rejection_reason: trace.outcome.rejection().map(|reason| reason.label()),
        boundary: trace.boundary.label(),
        visibility: trace.visibility.label(),
        trace_completeness: value.completeness.label(),
        candidate,
        external_target: trace.external_target.clone(),
        canonical_member_id,
        owner,
        hierarchy_depth: member.map(|member| member.hierarchy_depth),
        dispatch_tier: member.map(|member| member.dispatch_tier.label()),
        applicability: member.map(|member| member.applicability.label()),
    }
}

/// The public projection of one hierarchy-hop row, minus the declaration
/// rendering its endpoints need, which only the engine can do.
pub(super) fn public_candidate_hop(
    value: &CandidateHopValue,
    range: CodeQueryRange,
    from: Option<CodeQueryDeclaration>,
    to: Option<CodeQueryDeclaration>,
) -> CodeQueryCandidateHop {
    let row = &value.occurrence;
    CodeQueryCandidateHop {
        id: value.id(),
        candidate_id: value.candidate_id(),
        ast_id: row.ast_id(),
        path: super::rel_path_string(&row.file),
        language: crate::analyzer::common::language_for_file(&row.file).config_label(),
        range,
        start_byte: row.range.start_byte,
        end_byte: row.range.end_byte,
        hop: value.hop.hop,
        relation: value.hop.relation.label(),
        from,
        to,
    }
}

/// The candidate shapes that carry no workspace declaration, expressed once so
/// `candidate-target` and the projection agree about which rows it can answer.
pub(super) fn candidate_unit(candidate: &TraceCandidateRef) -> Option<&crate::analyzer::CodeUnit> {
    match candidate {
        TraceCandidateRef::Unit(unit) => Some(unit),
        TraceCandidateRef::Intrinsic { .. }
        | TraceCandidateRef::Modeled { .. }
        | TraceCandidateRef::Lexical(_)
        | TraceCandidateRef::Binding { .. }
        | TraceCandidateRef::ImportBinder { .. }
        | TraceCandidateRef::ExternalRoute { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn rust_placement_incompleteness_is_operational() {
        use brokk_bifrost_analysis::analyzer::structural::lexical_environment::EnvironmentIncompleteReason;
        use brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop;
        use brokk_bifrost_rql::{DiagnosticExecutionCause, Incompleteness};
        // Content gaps can be retained; provider stops cannot authorize reuse.
        assert_eq!(
            super::environment_incompleteness(&[
                EnvironmentIncompleteReason::PlacementUnpublished(
                    ProviderProofStop::RustPlacementUnpublished,
                )
            ]),
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        );
    }

    #[test]
    #[hardwon("#15379: a binding seed proof cannot discharge mixed or operational inventory gaps")]
    fn binding_seed_gap_requires_only_source_identity_gaps() {
        use EnvironmentIncompleteReason::*;
        use brokk_bifrost_core::analyzer::structural::spec::{BindingWorkBound, BindingWorkLimit};

        let bounded = BoundedWorkLimit(BindingWorkLimit {
            bound: BindingWorkBound::OrPatternCandidates,
            limit: 1,
            value: 2,
        });
        let gap = |reasons, unsupported_axes| EnvironmentCompleteness::Incomplete {
            unsupported_axes,
            reasons,
        };
        assert!(binding_seed_identity_gap(&gap(
            vec![BindingIdentityUnknown],
            vec![]
        )));
        assert!(!binding_seed_identity_gap(
            &EnvironmentCompleteness::Complete
        ));
        assert!(!binding_seed_identity_gap(&gap(vec![], vec![])));
        for reason in [
            AxisUnsupported(EnvironmentAxis::Scopes),
            AxisUnsupported(EnvironmentAxis::BindingIntervals),
            NoStructuralAdapter,
            FactsUnavailable,
            SyntaxUnavailable,
            BindingRoleUnknown,
            bounded,
            BindingActivationUnknown,
            ImportTargetUnstructured,
        ] {
            assert!(!binding_seed_identity_gap(&gap(
                vec![reason.clone()],
                vec![]
            )));
            assert!(!binding_seed_identity_gap(&gap(
                vec![BindingIdentityUnknown, reason],
                vec![]
            )));
        }
        assert!(!binding_seed_identity_gap(&gap(
            vec![BindingIdentityUnknown],
            vec![EnvironmentAxis::Scopes],
        )));
    }

    #[test]
    fn fixed_anchor_bounds_are_deterministic_and_separately_named() {
        use super::super::tests::inline_project::InlineTestProject;
        use crate::analyzer::AnalyzerConfig;
        use brokk_bifrost_core::analyzer::structural::spec::{BindingWorkBound, BindingWorkLimit};
        let cases = [
            (
                vec!["A(x)".to_owned(); 129],
                BindingWorkBound::OrPatternCandidates,
                128,
            ),
            (
                vec![format!("A(x) /*{}*/", "a".repeat(8_192)), "B(x)".to_owned()],
                BindingWorkBound::OrPatternBytes,
                8_192,
            ),
            (
                vec![
                    format!("Outer({})", vec!["A(x)"; 128].join("|")),
                    "Other(A(x))".to_owned(),
                ],
                BindingWorkBound::OrPatternCandidates,
                128,
            ),
        ];
        for (alternatives, bound, limit) in cases {
            for embedded in [false, true] {
                let pattern = alternatives.join(" | ");
                let expression = format!("match v {{ {pattern} => () }}");
                let expression = if embedded {
                    format!("format!(\"{{}}\", {{ {expression} }})")
                } else {
                    expression
                };
                let source =
                    format!("enum E {{ A(i32), B(i32) }} fn f(v: E) {{ let _ = {expression}; }}");
                let project = InlineTestProject::with_language(Language::Rust)
                    .file("main.rs", &source)
                    .build();
                let workspace = project.workspace_analyzer(AnalyzerConfig::default());
                let token = CancellationToken::default();
                assert!(matches!(
                    workspace
                        .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
                        .unwrap(),
                    brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
                ));
                assert!(workspace.analyzer().all_declarations().next().is_some());
                let file = project.file("main.rs");
                let provider = workspace
                    .analyzer()
                    .structural_fact_providers()
                    .into_iter()
                    .find(|provider| provider.structural_language() == Language::Rust)
                    .unwrap();
                let facts_before = provider.structural_facts(&file).unwrap();
                let rows_before = facts_before.persisted_rows().unwrap();
                let identity_before = facts_before.source_identity();
                let selection_before = facts_before.selection_digest();
                let mut previous = None;
                for _ in 0..2 {
                    let result = environment_for_file(workspace.analyzer(), &file);
                    let EnvironmentCompleteness::Incomplete { reasons, .. } = &result.completeness
                    else {
                        panic!("bound must remain incomplete")
                    };
                    let stops: Vec<_> = reasons
                        .iter()
                        .filter_map(|reason| match reason {
                            EnvironmentIncompleteReason::BoundedWorkLimit(stop) => Some(*stop),
                            _ => None,
                        })
                        .collect();
                    assert_eq!(stops.len(), 1, "{reasons:?}");
                    assert!(
                        matches!(stops[0], BindingWorkLimit { bound: actual, limit: cap, value } if actual == bound && cap == limit && value > cap)
                    );
                    assert_eq!(
                        reasons.contains(&EnvironmentIncompleteReason::BindingIdentityUnknown),
                        embedded,
                        "{reasons:?}"
                    );
                    // Anchor stops and semantic Open are both source-determined.
                    assert!(!reasons.contains(&EnvironmentIncompleteReason::BindingRoleUnknown));
                    let bound_only = environment_incompleteness(&[
                        EnvironmentIncompleteReason::BoundedWorkLimit(stops[0]),
                    ]);
                    assert_eq!(bound_only, brokk_bifrost_rql::Incompleteness::Content);
                    assert_eq!(bound_only.execution_cause(), None);
                    let expected_cause = None;
                    assert_eq!(
                        environment_incompleteness(reasons).execution_cause(),
                        expected_cause,
                        "{reasons:?}"
                    );
                    let mut diagnostics = Vec::new();
                    EnvironmentTraversalCache::default().report_completeness(
                        &file,
                        &result,
                        &[EnvironmentAxis::BindingIntervals],
                        &mut diagnostics,
                    );
                    assert_eq!(diagnostics.len(), 1);
                    assert_eq!(
                        diagnostics[0].code,
                        CodeQueryDiagnosticCode::EnvironmentBoundedWorkLimit
                    );
                    assert_eq!(diagnostics[0].impact, CodeQueryDiagnosticImpact::Incomplete);
                    assert_eq!(
                        diagnostics[0].incompleteness.execution_cause(),
                        expected_cause
                    );
                    assert!(diagnostics[0].message.contains("bounded_work_limit"));
                    if let Some(previous) = &previous {
                        assert_eq!(previous, reasons);
                    }
                    previous = Some(reasons.clone());
                    // Query-time anchor stops have no source/provenance writer.
                    // The complete persisted payload (including role/coverage rows)
                    // and the provider's admitted snapshot must stay unchanged.
                    let facts_after = provider.structural_facts(&file).unwrap();
                    assert!(std::sync::Arc::ptr_eq(&facts_before, &facts_after));
                    assert_eq!(facts_after.source_identity(), identity_before);
                    assert_eq!(facts_after.selection_digest(), selection_before);
                    assert_eq!(facts_after.persisted_rows().unwrap(), rows_before);
                }
            }
        }
    }

    #[test]
    fn exact_anchor_bounds_keep_embedded_forest_roots_separate() {
        use super::super::tests::inline_project::InlineTestProject;
        use crate::analyzer::AnalyzerConfig;
        let unpadded = "A(x) /**/ | B(x)";
        for pattern in [
            format!("A(x) /*{}*/ | B(x)", "a".repeat(8_192 - unpadded.len())),
            std::iter::repeat_n("A(x)", 128)
                .collect::<Vec<_>>()
                .join("|"),
        ] {
            let operand = format!("format!(\"{{}}\", {{ match v {{ {pattern} => () }} }})");
            let source = format!("fn f(v: i32) {{ let _ = {operand}; let _ = {operand}; }}");
            let project = InlineTestProject::with_language(Language::Rust)
                .file("main.rs", &source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let result = environment_for_file(workspace.analyzer(), &project.file("main.rs"));
            if let EnvironmentCompleteness::Incomplete { reasons, .. } = &result.completeness {
                assert!(
                    !reasons.iter().any(|reason| matches!(
                        reason,
                        EnvironmentIncompleteReason::BoundedWorkLimit(_)
                    )),
                    "{reasons:?}"
                );
            }
            // Semantic Open macro roles may withhold environment rows. Check
            // the equality boundary directly on each admitted fragment rather
            // than inventing completed identities for those stored roles.
            let spec =
                brokk_bifrost_analysis::analyzer::structural_spec_for(Language::Rust).unwrap();
            let tree =
                brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language(
                    &project.file("main.rs"),
                    Language::Rust,
                    &source,
                )
                .unwrap();
            let forest =
                brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxForest::parse(
                    spec,
                    tree.root_node(),
                    &source,
                    source.len().saturating_mul(4),
                    None,
                )
                .unwrap();
            let mut candidate_roots = std::collections::BTreeSet::new();
            let mut canonical_anchors = std::collections::BTreeSet::new();
            for fragment in forest.trees() {
                let mut pending = vec![fragment.root()];
                let mut binders = Vec::new();
                while let Some(node) = pending.pop() {
                    if node.kind() == "identifier" && source.get(node.byte_range()) == Some("x") {
                        binders.push(node);
                    }
                    let mut cursor = node.walk();
                    pending.extend(node.named_children(&mut cursor));
                }
                if binders.is_empty() {
                    continue;
                }
                candidate_roots.insert(fragment.range.start_byte);
                let answers = spec.logical_binding_anchors_checked(&binders, &source);
                assert_eq!(answers.len(), binders.len());
                assert!(answers.iter().all(Result::is_ok), "{answers:?}");
                let first = binders
                    .iter()
                    .min_by_key(|binder| binder.start_byte())
                    .unwrap();
                let expected = (first.start_byte(), first.end_byte());
                let actual: std::collections::BTreeSet<_> = answers
                    .into_iter()
                    .map(|answer| {
                        answer
                            .expect("equality has no work stop")
                            .expect("the checked fragment proves its local binder identity")
                    })
                    .collect();
                assert_eq!(
                    actual,
                    std::collections::BTreeSet::from([expected]),
                    "all alternatives within one fragment share its first source anchor"
                );
                assert!(
                    canonical_anchors.insert(*actual.first().unwrap()),
                    "different forest roots must not receive the same anchor"
                );
            }
            assert_eq!(
                candidate_roots.len(),
                2,
                "both forest roots were checked independently"
            );
            assert_eq!(
                canonical_anchors.len(),
                2,
                "both actual identities remain distinct"
            );
        }
    }

    #[test]
    #[hardwon("63ef9ddc7d01: source-only identity gaps were mislabeled Provider")]
    fn inconsistent_or_pattern_identity_gap_repeats_from_source() {
        use super::super::tests::inline_project::InlineTestProject;
        use crate::analyzer::AnalyzerConfig;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "main.rs",
                "enum E { A(i32), B(i32) } fn f(v: E) { match v { E::A(x) | E::B(y) => {} } }",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let token = CancellationToken::default();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        assert!(workspace.analyzer().all_declarations().next().is_some());
        let file = project.file("main.rs");
        for _ in 0..2 {
            let result = environment_for_file(workspace.analyzer(), &file);
            let EnvironmentCompleteness::Incomplete { reasons, .. } = &result.completeness else {
                panic!("inconsistent binder alternatives must remain incomplete");
            };
            assert!(reasons.contains(&EnvironmentIncompleteReason::BindingIdentityUnknown));
            assert_eq!(
                environment_incompleteness(reasons),
                brokk_bifrost_rql::Incompleteness::Content
            );
        }
    }

    #[test]
    #[hardwon("63ef9ddc7d01: source-only identity gaps were mislabeled Provider")]
    fn identity_gap_is_content_but_operational_reasons_dominate() {
        use EnvironmentIncompleteReason::*;
        use brokk_bifrost_rql::{DiagnosticExecutionCause, Incompleteness};
        assert_eq!(
            environment_incompleteness(&[BindingIdentityUnknown]),
            Incompleteness::Content
        );
        let work_limit = brokk_bifrost_core::analyzer::structural::spec::BindingWorkLimit {
            bound: brokk_bifrost_core::analyzer::structural::spec::BindingWorkBound::OrPatternCandidates,
            limit: 128, value: 129,
        };
        assert_eq!(
            environment_incompleteness(&[BoundedWorkLimit(work_limit)]),
            Incompleteness::Content
        );
        assert_eq!(
            environment_incompleteness(&[BoundedWorkLimit(work_limit), BindingActivationUnknown]),
            Incompleteness::Operational(DiagnosticExecutionCause::Provider)
        );
        assert_eq!(
            environment_incompleteness(&[BoundedWorkLimit(work_limit), BindingRoleUnknown]),
            Incompleteness::Operational(DiagnosticExecutionCause::Provider)
        );

        for reason in [
            BindingRoleUnknown,
            NoStructuralAdapter,
            FactsUnavailable,
            SyntaxUnavailable,
            BindingActivationUnknown,
            ImportTargetUnstructured,
        ] {
            for reasons in [
                vec![BindingIdentityUnknown, reason.clone()],
                vec![reason, BindingIdentityUnknown],
            ] {
                assert_eq!(
                    environment_incompleteness(&reasons),
                    Incompleteness::Operational(DiagnosticExecutionCause::Provider)
                );
            }
        }
    }

    #[test]
    fn or_pattern_keeps_selected_occurrence_beside_canonical_identity() {
        use super::super::tests::inline_project::InlineTestProject;
        use crate::analyzer::AnalyzerConfig;

        let source = "enum E { A(i32), B(i32) } fn f(v: E) { match v { E::A(x) | E::B(x) => {} } }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("main.rs");
        let result = Arc::new(environment_for_file(workspace.analyzer(), &file));
        let first = source.find("A(x)").unwrap() + 2;
        let second = source.find("B(x)").unwrap() + 2;
        let index = result
            .bindings
            .iter()
            .position(|row| row.range.start_byte == second)
            .unwrap();
        let value = BindingValue {
            file,
            result,
            index,
            shadowed: false,
            reached_from: None,
        };
        assert_eq!(value.row().range.start_byte, second);
        assert_eq!(value.selected_row().range.start_byte, second);
        assert_eq!(value.canonical_row().range.start_byte, first);
    }

    #[test]
    #[hardwon(
        "#5559: a file-only environment/index hit did not certify the target source revision"
    )]
    fn python_return_binding_proof_rejects_stale_environment_rows() {
        use super::super::tests::inline_project::InlineTestProject;
        use crate::analyzer::AnalyzerConfig;

        let source = "def factory(marker):\n    def inner():\n        pass\n    return inner\n";
        let line_starts = super::super::python_rule_facts::build_line_table(source);
        let lines = super::super::python_rule_facts::SourceLines::new(source, &line_starts);
        let project = InlineTestProject::with_language(Language::Python)
            .file("factory.py", source)
            .file("other.py", "pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("factory.py");
        let content = ContentIdentity::hash_bytes(source.as_bytes());
        let mut context = super::super::semantic::SemanticQueryContext::new(
            &workspace,
            None,
            super::super::CodeQuerySemanticLimits::default(),
        );
        let procedures = context.procedure_of_source_range(
            &file,
            Range {
                start_byte: 0,
                end_byte: source.len() - 1,
                start_line: 1,
                end_line: 4,
            },
            content,
        );
        let [procedure] = procedures.as_slice() else {
            panic!("one exact factory")
        };
        let environment = environment_for_file(analyzer, &file);
        let mut cache = EnvironmentTraversalCache::default();
        assert!(
            cache
                .python_variable_index_for(analyzer, &file, content, lines, &environment)
                .is_some()
        );
        assert!(
            cache
                .python_return_binding_proof_for(analyzer, procedure)
                .is_some()
        );
        // Keep the populated index, but force proof acquisition to inspect
        // poisoned file-only environment entries before any cached-index hit.
        cache.python_return_binding_proof = CaptureScopedMemo::default();
        let stale = ContentIdentity::hash_bytes(b"another source revision");
        let mut bad = environment.clone();
        bad.scopes[1].content_identity = stale;
        cache.files.read_mut(&memo_attribution(analyzer), |files| {
            files.insert(file.clone(), Arc::new(bad))
        });
        assert!(
            cache
                .python_return_binding_proof_for(analyzer, procedure)
                .is_none()
        );
        // Function declarations do not create activation rows in this producer.
        // Poison a real parameter binding rather than assuming a first row.
        let marker = environment
            .bindings
            .iter()
            .position(|binding| binding.name == "marker")
            .expect("factory parameter has a binding row");
        let mut bad = environment.clone();
        bad.bindings[marker].content_identity = stale;
        cache.files.read_mut(&memo_attribution(analyzer), |files| {
            files.insert(file.clone(), Arc::new(bad))
        });
        assert!(
            cache
                .python_return_binding_proof_for(analyzer, procedure)
                .is_none()
        );
        let mut bad = environment.clone();
        bad.bindings[marker].file = project.file("other.py");
        cache.files.read_mut(&memo_attribution(analyzer), |files| {
            files.insert(file.clone(), Arc::new(bad))
        });
        assert!(
            cache
                .python_return_binding_proof_for(analyzer, procedure)
                .is_none()
        );
        let mut bad = environment.clone();
        bad.scopes.clear();
        cache.files.read_mut(&memo_attribution(analyzer), |files| {
            files.insert(file.clone(), Arc::new(bad))
        });
        assert!(
            cache
                .python_return_binding_proof_for(analyzer, procedure)
                .is_none()
        );
        assert!(
            cache
                .python_variable_index_for(analyzer, &file, stale, lines, &environment)
                .is_none()
        );
        cache.files.read_mut(&memo_attribution(analyzer), |files| {
            files.insert(file.clone(), Arc::new(environment))
        });
        assert!(
            cache
                .python_return_binding_proof_for(analyzer, procedure)
                .is_some()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21815: repeated trace read failures retained uncharged diagnostics until result assembly"
    )]
    fn trace_read_gaps_share_charged_groups_without_losing_sites_or_reasons() {
        use super::super::tests::inline_project::InlineTestProject;
        use super::super::{ReuseVerdict, SeedMemo, pipeline, row_relations};
        use crate::analyzer::{AnalyzerConfig, QueryReadIncomplete};
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        use brokk_bifrost_rql_api::structural::results::GapSiteCapture;

        let project = InlineTestProject::new()
            .file("main.py", "def f(): pass\nf()\nf()\nf()\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("main.py");
        let mut cache = EnvironmentTraversalCache::default();
        let mut traced = cache.traced_occurrences_for(analyzer, &file, None).unwrap();
        let rows: Vec<_> = Arc::make_mut(&mut traced)
            .rows
            .iter_mut()
            .filter(|row| row.raw_spelling == "f" && row.candidates.is_some())
            .collect();
        assert_eq!(rows.len(), 3);
        // Inject two distinct failures with the same Provider cause in the
        // query-local trace. Visit the later duplicate first.
        let mut inputs = Vec::new();
        for (index, row) in rows.into_iter().enumerate() {
            row.candidates.as_mut().unwrap().read_incompleteness = Some(if index == 2 {
                QueryReadIncomplete::SemanticModelsPending
            } else {
                QueryReadIncomplete::ProviderNotPrepared
            });
            inputs.push(row.clone());
        }
        cache.traced.read_mut(&memo_attribution(analyzer), |memo| {
            memo.insert(file.clone(), traced)
        });
        let mut groups = pipeline::OccurrenceTargetGroups::new();
        let budget = ExecutionMemoryBudget::new(1 << 20, None);
        let mut diagnostics = Vec::new();
        let mut seed_cache = SeedMemo::default();
        let mut reuse = ReuseVerdict::Content;
        let capture = GapSiteCapture::enter();
        let mut charges = Vec::new();
        for index in [1, 0, 2] {
            let mut exhausted = false;
            let mut unknown = false;
            row_relations::candidate_expansions(
                analyzer,
                &mut cache,
                &inputs[index],
                &brokk_bifrost_rql::CandidateFilter::default(),
                None,
                &mut diagnostics,
                &mut exhausted,
                Some(&mut unknown),
                &mut groups,
                &budget,
                &mut seed_cache,
                &mut reuse,
            );
            assert!(unknown && !exhausted);
            charges.push(budget.local_live_bytes());
        }
        assert!(
            diagnostics.is_empty(),
            "{} immediate diagnostics, charges {charges:?}",
            diagnostics.len()
        );
        assert!(charges[0] > 0 && charges[0] == charges[1] && charges[2] > charges[1]);
        pipeline::flush_occurrence_target_sites(
            &mut groups,
            analyzer,
            &mut diagnostics,
            &mut reuse,
        );
        assert_eq!(diagnostics.len(), 2);
        for (reason, index) in [("ProviderNotPrepared", 0), ("SemanticModelsPending", 2)] {
            let diagnostic = diagnostics
                .iter()
                .find(|d| d.message.contains(reason))
                .unwrap();
            assert_eq!(
                diagnostic.code,
                CodeQueryDiagnosticCode::ResolutionTraceIncomplete
            );
            assert_eq!(
                diagnostic.source.as_ref().unwrap().start_byte,
                inputs[index].range.start_byte
            );
        }
        let (sites, omitted) = capture.finish().select(10);
        assert_eq!((sites.len(), omitted), (3, 0));
        assert!(budget.local_live_bytes() > 0);
        drop(diagnostics);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21815: a full prose allowance on top of each formatted trace read gap exhausted the step early"
    )]
    fn trace_read_gaps_fit_two_short_reasons_across_files() {
        use super::super::tests::inline_project::InlineTestProject;
        use super::super::{ReuseVerdict, SeedMemo, pipeline, row_relations::TraceReadReporter};
        use crate::analyzer::{AnalyzerConfig, QueryReadIncomplete};
        use brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES;
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        use brokk_bifrost_rql_api::structural::results::UndecidedCallSites;

        let project = InlineTestProject::new()
            .file("a.py", "def f(): pass\nf()\n")
            .file("b.py", "def g(): pass\ng()\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let mut cache = EnvironmentTraversalCache::default();
        let mut groups = pipeline::OccurrenceTargetGroups::new();
        let cases = [
            (
                project.file("a.py"),
                QueryReadIncomplete::ProviderNotPrepared,
            ),
            (
                project.file("b.py"),
                QueryReadIncomplete::SemanticModelsPending,
            ),
        ];
        // Allow both groups' non-message storage and only 1 KiB for their prose.
        let overhead: usize = cases
            .iter()
            .map(|(file, _)| {
                pipeline::occurrence_target_group_bytes(&groups, file)
                    - 2 * MAX_DIAGNOSTIC_MESSAGE_BYTES
            })
            .sum();
        let budget = ExecutionMemoryBudget::new(overhead + 1024, None);
        let mut diagnostics = Vec::new();
        let mut seed_cache = SeedMemo::default();
        let mut reuse = ReuseVerdict::Content;
        for (file, reason) in cases {
            let traced = cache.traced_occurrences_for(analyzer, &file, None).unwrap();
            let row = traced
                .rows
                .iter()
                .find(|row| row.candidates.is_some())
                .unwrap();
            let mut trace = row.candidates.clone().unwrap();
            trace.read_incompleteness = Some(reason);
            let reporter = TraceReadReporter {
                groups: &mut groups,
                memory_budget: &budget,
                seed_cache: &mut seed_cache,
                diagnostics: &mut diagnostics,
                reuse: &mut reuse,
            };
            assert!(
                reporter.record(analyzer, row, &trace),
                "{file:?}: {diagnostics:#?}"
            );
        }
        let admitted = budget.local_live_bytes();
        pipeline::flush_occurrence_target_sites(
            &mut groups,
            analyzer,
            &mut diagnostics,
            &mut reuse,
        );
        assert_eq!(diagnostics.len(), 2);
        let mut retained = 0;
        let mut prose = 0;
        for (diagnostic, (path, reason)) in diagnostics.iter().zip([
            ("a.py", "ProviderNotPrepared"),
            ("b.py", "SemanticModelsPending"),
        ]) {
            let source = diagnostic.source.as_ref().unwrap();
            assert_eq!(source.path, path);
            assert!(diagnostic.message.contains(reason));
            prose += diagnostic.message.capacity();
            retained += size_of::<CodeQueryDiagnostic>()
                + source.path.capacity()
                + UndecidedCallSites::allocation_overhead();
        }
        assert_eq!(admitted, overhead + prose);
        assert_eq!(budget.local_live_bytes(), retained + prose);
        drop(diagnostics);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21805: candidates-of returned a silent empty answer for an open member selection"
    )]
    fn query_local_traced_file_keeps_selection_classes() {
        use super::super::tests::{ensure_test_semantic_ir, inline_project::InlineTestProject};
        use crate::analyzer::AnalyzerConfig;
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        let source = format!(
            "for _ in range(1):\n    def f(): pass\n\ndef g():\n{}",
            "    f()\n".repeat(100)
        );
        let project = InlineTestProject::new()
            .file("main.py", source)
            .file("App.kt", "class Callable { operator fun invoke(value: Int): Int = value }\nclass App { val named: Callable = Callable(); fun use() = named(1) }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        ensure_test_semantic_ir(&workspace);
        let analyzer = workspace.analyzer();
        let shared = Arc::new(Mutex::new(EnvironmentTraversalStore::default()));
        let mut cache = EnvironmentTraversalCache::with_shared_store(Arc::clone(&shared), true);
        // Shared replay admits complete products only; incomplete traces stay in
        // the query-local cache and must still preserve each original class.
        for (path, expected) in [
            ("main.py", Some(DerivationExecutionCause::Provider)),
            ("App.kt", Some(DerivationExecutionCause::Provider)),
        ] {
            let file = project.file(path);
            let first = cache.traced_occurrences_for(analyzer, &file, None).unwrap();
            let rows: Vec<_> = first
                .rows
                .iter()
                .filter(|row| {
                    row.selection_incompleteness
                        .is_some_and(|gap| gap.execution_cause == expected)
                })
                .collect();
            if rows.is_empty() {
                panic!(
                    "{path}: {:#?}",
                    first
                        .rows
                        .iter()
                        .map(|r| (&r.raw_spelling, r.selection_incompleteness))
                        .collect::<Vec<_>>()
                );
            }
            if path == "main.py" {
                assert!(
                    first
                        .rows
                        .iter()
                        .filter(|r| r.selection_incompleteness.is_some())
                        .count()
                        >= 100
                );
            }
            let before = shared.lock().unwrap().stats();
            // Select the first open reference, then a later one from the same
            // query-local cached trace. Kotlin has one open reference.
            for row in [rows[0], rows[rows.len() - 1]] {
                let mut groups = super::super::pipeline::OccurrenceTargetGroups::new();
                let bytes = super::super::pipeline::occurrence_target_group_bytes(&groups, &file);
                let budget =
                    brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::new(
                        bytes, None,
                    );
                let mut diagnostics = Vec::new();
                let mut seed_cache = super::super::SeedMemo::default();
                let mut exhausted = false;
                let mut reuse = super::super::ReuseVerdict::Content;
                super::super::row_relations::candidate_expansions(
                    analyzer,
                    &mut cache,
                    row,
                    &brokk_bifrost_rql::CandidateFilter::default(),
                    None,
                    &mut diagnostics,
                    &mut exhausted,
                    None,
                    &mut groups,
                    &budget,
                    &mut seed_cache,
                    &mut reuse,
                );
                super::super::pipeline::flush_occurrence_target_sites(
                    &mut groups,
                    analyzer,
                    &mut diagnostics,
                    &mut reuse,
                );
                assert!(!exhausted, "{diagnostics:#?}");
                let label = if path == "main.py" {
                    "python_lexical_selection_open"
                } else {
                    "UnsupportedCallApplicability"
                };
                assert!(
                    diagnostics.iter().any(|d| d.message.contains(&format!(
                        "candidate selection is incomplete: {label} (operational:provider)"
                    ))),
                    "{diagnostics:#?}"
                );
                let second = cache.traced_occurrences_for(analyzer, &file, None).unwrap();
                assert!(Arc::ptr_eq(&first, &second));
                assert_eq!(shared.lock().unwrap().stats(), before);
            }
        }
    }

    #[test]
    fn file_windows_keep_eight_entries_and_preserve_reporting_and_joined_scopes() {
        use super::super::tests::inline_project::InlineTestProject;
        use crate::analyzer::AnalyzerConfig;

        let mut project = InlineTestProject::with_language(Language::Python);
        for index in 0..9 {
            project = project.file(format!("f{index}.py"), "value = 1\n");
        }
        let project = project.build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let shared = Arc::new(Mutex::new(EnvironmentTraversalStore::default()));
        let mut cache = EnvironmentTraversalCache::with_shared_store(Arc::clone(&shared), true);
        let kept = project.file("f8.py");
        let evicted = project.file("f0.py");
        cache.record_joined_scope(analyzer, &kept, 0);
        cache.reporting.reported.insert((
            kept.clone(),
            CodeQueryDiagnosticCode::EnvironmentAxisUnsupported,
            false,
        ));
        cache
            .reporting
            .reported_axes
            .insert((Language::Python, EnvironmentAxis::Scopes));
        let mut newest = None;
        for index in 0..9 {
            let file = project.file(format!("f{index}.py"));
            newest = Some(cache.environment_for(analyzer, &file));
        }
        let newest = newest.expect("nine files");
        let store_len = shared
            .lock()
            .unwrap()
            .files
            .account(|entries| entries.lock().unwrap().len());
        assert_eq!(store_len, FILE_WINDOW_LRU_CAPACITY);
        assert_eq!(
            cache.files.account(|files| files.len()),
            FILE_WINDOW_LRU_CAPACITY
        );
        assert!(Arc::ptr_eq(
            &cache.environment_for(analyzer, &kept),
            &newest
        ));
        let rebuilt = cache.environment_for(analyzer, &evicted);
        let fresh = environment_for_file(analyzer, &evicted);
        assert_eq!(format!("{rebuilt:?}"), format!("{fresh:?}"));
        assert_eq!(
            cache.files.account(|files| files.len()),
            FILE_WINDOW_LRU_CAPACITY
        );
        assert_eq!(
            shared
                .lock()
                .unwrap()
                .files
                .account(|entries| entries.lock().unwrap().len()),
            FILE_WINDOW_LRU_CAPACITY
        );
        assert_eq!(
            cache.joined_scopes(analyzer, &kept),
            Some([0].into_iter().collect())
        );
        assert!(cache.reporting.reported.contains(&(
            kept,
            CodeQueryDiagnosticCode::EnvironmentAxisUnsupported,
            false
        )));
        assert!(
            cache
                .reporting
                .reported_axes
                .contains(&(Language::Python, EnvironmentAxis::Scopes))
        );
    }
}
