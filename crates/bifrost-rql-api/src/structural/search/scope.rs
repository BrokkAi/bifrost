use super::call_binding_receipts::CallBindingReadReceipts;
use super::call_reachability_operands::CallReachabilityOperands;
use super::control_demand::ControlReachesDemand;
use super::owned_calls::OwnedCallAnchors;
use super::reached_sinks::ReachedSinkSites;
#[cfg(feature = "test-support")]
use super::test_hooks::{CallBindingCandidateProbe, CallReachabilityDemandProbe};
use crate::engine::handle::BackendArc;
use crate::query::{CodeQuery, CodeQueryPlanSource, SetOperator};
use crate::structural::identifier_dictionary::IdentifierDictionary;
use crate::structural::identifier_typos::IdentifierTypoTable;
use brokk_bifrost_analysis::analyzer::usages::call_relations::CallTargetOutcomeCache;
use brokk_bifrost_analysis::analyzer::{IAnalyzer, Language, ProjectFile};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryBudgetExceeded};
use brokk_bifrost_core::hash::HashMap;
use std::sync::{Arc, Mutex};

/// Observes a native row before its compact, reusable projection discards the
/// structural producer. The observer is execution-local and never serialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum NativeProducerProvenance {
    Observed(Language),
    Replayed,
    Unavailable,
}

#[doc(hidden)]
pub trait NativeProducerObserver: std::fmt::Debug + Send + Sync {
    fn observe(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        producer: NativeProducerProvenance,
        cancellation: Option<&CancellationToken>,
    ) -> bool;

    /// Called when a producer pass stops before starting its next row.
    fn interrupted(&self) {}
}

/// The two retained-prefix captures the executor attaches to a scope. Their
/// payloads hold pipeline rows, so only the backend can name them; scope
/// clones share them exactly as clones shared the `Arc`s they replace.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct ScopeBackendState {
    pub intersect_operands: Option<BackendArc>,
    pub intersect_prefix_capture: Option<BackendArc>,
}

/// Which files a query's seed enumeration runs over.
///
/// The default is the whole analyzed file set, which is byte for byte the
/// behavior every existing entry point has. A narrowed scope replaces the
/// enumeration only: `seed_files` is the exact file set the seed scanners
/// consider (still filtered by language and `where_globs`, still ordered by
/// each family's own comparator), and `workspace_files` is the whole-workspace
/// enumeration those scanners still need for answers a slice must not narrow --
/// the structural seed's diagnostic-only language walk and its per-provider
/// file counts. The caller computes `workspace_files` once and hands the same
/// slice to every unit, which is what keeps unit-wise execution linear in the
/// file count instead of quadratic.
#[derive(Debug, Clone)]
pub struct CodeQueryExecutionScope<'a> {
    native_producer_observer: Option<Arc<dyn NativeProducerObserver>>,
    #[doc(hidden)]
    pub barrier_out_at_sinks: bool,
    #[doc(hidden)]
    pub control_reaches_demand: Option<Result<Arc<ControlReachesDemand>, MemoryBudgetExceeded>>,
    #[doc(hidden)]
    pub refusal_subject_limit: Option<usize>,
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub reachability_probe: Option<CallReachabilityDemandProbe>,
    #[doc(hidden)]
    pub sink_sites: Option<Arc<ReachedSinkSites>>,
    isolated_call_binding_receipts: Option<CallBindingReadReceipts>,
    call_binding_receipts: Option<CallBindingReadReceipts>,
    owned_call_anchors: Option<Arc<OwnedCallAnchors>>,
    #[cfg(feature = "test-support")]
    binding_candidate_probe: Option<CallBindingCandidateProbe>,
    seed_files: Option<&'a [ProjectFile]>,
    depth_bound_status: bool,
    workspace_files: Option<&'a [ProjectFile]>,
    /// The refused sources a seed-restricted execution that is not a unit
    /// reports as its own gaps: a policy evaluated under a scope document,
    /// whose seed files are the analyzed files the document admits and whose
    /// refused sources are the ones it admits (#14646).
    scoped_refused_sources: Option<&'a [String]>,
    /// For the same scope-document evaluation, the embedded-template files
    /// (reference-only sibling extensions such as `.erb`) its document
    /// admits, which the seed step reports as unsearched (#11370, #14646).
    scoped_template_files: Option<&'a [ProjectFile]>,
    branch_path: &'a [usize],
    /// Ancestor union suffix steps appended to a flattened leaf. They run on
    /// rows normally but cannot narrow diagnostics across the original set.
    inherited_suffix_steps: usize,
    depth_key_rewrites: Option<Arc<HashMap<String, String>>>,
    /// Optional compilation-local call-target outcomes shared by selector
    /// scans. The analyzer and model authority are rechecked at query entry.
    shared_call_target_outcomes: Option<CallTargetOutcomeCache>,
    backend: ScopeBackendState,
    #[doc(hidden)]
    pub reachability_operands: Option<Arc<CallReachabilityOperands>>,
    except_left_capture: Option<Arc<Mutex<Option<bool>>>>,
    /// Words the host accepts as spelled correctly, for relations that guess
    /// at misspellings. A result that consulted it is valid only for this
    /// dictionary, so a host that caches results keys them by its digest.
    identifier_dictionary: Option<&'a IdentifierDictionary>,
    /// The run's known identifier misspellings, which a rules pack supplies.
    /// Without one, relations that report misspellings report nothing and
    /// say so; a host that caches results keys them by its digest.
    identifier_typos: Option<&'a IdentifierTypoTable>,
    /// The file whose call sites a reverse-in-file plan answers. Seeds then
    /// range over the workspace: the operand denotes the targets everywhere.
    reverse_entered_file: Option<&'a ProjectFile>,
    /// Whether the execution counts the sites its anchor seeds select into
    /// `CodeQueryBudgetedWork::candidate_sites`. An execution that exists only
    /// to answer a non-anchor operand, such as the sinks of a call
    /// reachability relation, turns this off so its seeds are not candidates.
    candidate_census: bool,
    /// Prepared operands replay execution gaps only. The enclosing query
    /// publishes obligations from skipped steps separately for display.
    #[doc(hidden)]
    pub publish_residual_capabilities: bool,
    execution_memory_budget: Option<Arc<ExecutionMemoryBudget>>,
    /// The host's build-phase token for semantic IR preparation, when it has
    /// one. A query repeats this value on every unit slice so the ensure
    /// flight survives the request deadline; a library or CLI caller leaves it
    /// `None` and the executor uses an independent, uncancelled token.
    semantic_ir_build_cancellation: Option<CancellationToken>,
}

impl Default for CodeQueryExecutionScope<'_> {
    fn default() -> Self {
        Self::whole_workspace()
    }
}

impl<'a> CodeQueryExecutionScope<'a> {
    #[doc(hidden)]
    pub fn with_native_producer_observer(
        mut self,
        observer: Arc<dyn NativeProducerObserver>,
    ) -> Self {
        self.native_producer_observer = Some(observer);
        self
    }

    #[doc(hidden)]
    pub fn native_producer_observer(&self) -> Option<&Arc<dyn NativeProducerObserver>> {
        self.native_producer_observer.as_ref()
    }

    #[doc(hidden)]
    pub fn with_native_producer_observer_from(mut self, source: &Self) -> Self {
        self.native_producer_observer = source.native_producer_observer.clone();
        self
    }
    /// Policy-declared pointer provenance behavior; direct RQL defaults off.
    pub const fn with_barrier_out_at_sinks(mut self, enabled: bool) -> Self {
        self.barrier_out_at_sinks = enabled;
        self
    }

    pub fn refusal_subject_limit(&self) -> Option<usize> {
        self.refusal_subject_limit
    }

    /// Mark a policy execution with the host's existing report allowance.
    /// Evidence stays full through query and unit merges; policy rendering
    /// applies the host budget once. None selects ordinary unit/direct mode,
    /// without transient site keys. This adds no query or completion limit.
    pub fn with_refusal_subject_limit(mut self, limit: Option<usize>) -> Self {
        self.refusal_subject_limit = limit;
        self
    }

    /// Attach a policy-proved demand to the terminal reaches operation.
    pub fn with_control_reaches_demand(
        mut self,
        demand: Option<Result<Arc<ControlReachesDemand>, MemoryBudgetExceeded>>,
    ) -> Self {
        self.control_reaches_demand = demand;
        self
    }

    pub fn with_execution_memory_budget(mut self, budget: Arc<ExecutionMemoryBudget>) -> Self {
        self.execution_memory_budget = Some(budget);
        self
    }

    #[doc(hidden)]
    pub fn execution_memory_budget(&self) -> Option<&Arc<ExecutionMemoryBudget>> {
        self.execution_memory_budget.as_ref()
    }

    /// Attach the host's build-phase cancellation token for semantic IR
    /// preparation. It is independent of the request token: the ensure flight
    /// keeps lowering and committing after the request returns.
    #[doc(hidden)]
    pub fn with_semantic_ir_build_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.semantic_ir_build_cancellation = Some(cancellation);
        self
    }

    #[doc(hidden)]
    pub fn semantic_ir_build_cancellation(&self) -> Option<&CancellationToken> {
        self.semantic_ir_build_cancellation.as_ref()
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn with_call_reachability_probe(mut self, probe: CallReachabilityDemandProbe) -> Self {
        self.reachability_probe = Some(probe);
        self
    }

    /// Opt in only after proving a complete structural call inventory. The
    /// sink belongs to this execution; default queries do not capture it.
    #[doc(hidden)]
    pub fn with_call_binding_receipts(mut self, receipts: CallBindingReadReceipts) -> Self {
        self.call_binding_receipts = Some(receipts);
        self
    }

    /// Run only the binding step inside a candidate boundary. The caller
    /// must restrict this execution to exactly one certified syntax candidate.
    #[doc(hidden)]
    pub fn with_isolated_call_binding_receipts(
        mut self,
        receipts: CallBindingReadReceipts,
    ) -> Self {
        self.isolated_call_binding_receipts = Some(receipts.clone());
        self.call_binding_receipts = Some(receipts);
        self
    }

    #[doc(hidden)]
    pub fn isolated_call_binding_receipts(&self) -> Option<CallBindingReadReceipts> {
        self.isolated_call_binding_receipts.clone()
    }

    #[doc(hidden)]
    pub fn call_binding_receipts(&self) -> Option<CallBindingReadReceipts> {
        self.call_binding_receipts.clone()
    }

    /// Restrict only structurally proven site-local call selectors. Lookup
    /// authority and file-wide uncertainty remain the whole workspace/file.
    #[doc(hidden)]
    pub fn with_owned_call_anchors(mut self, anchors: Arc<OwnedCallAnchors>) -> Self {
        self.owned_call_anchors = Some(anchors);
        self
    }

    #[doc(hidden)]
    pub fn owned_call_anchors(&self) -> Option<&Arc<OwnedCallAnchors>> {
        self.owned_call_anchors.as_ref()
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn with_binding_candidate_probe(mut self, probe: CallBindingCandidateProbe) -> Self {
        self.binding_candidate_probe = Some(probe);
        self
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn binding_candidate_probe(&self) -> Option<CallBindingCandidateProbe> {
        self.binding_candidate_probe.clone()
    }

    /// Answer a reverse-in-file plan for the call sites in `file`. Only a
    /// caller that partitions such a plan by caller file creates this scope;
    /// a one-file seed restriction keeps its ordinary meaning.
    pub const fn for_reverse_entered_file(
        file: &'a ProjectFile,
        workspace_files: &'a [ProjectFile],
    ) -> Self {
        let mut scope = Self::whole_workspace();
        scope.workspace_files = Some(workspace_files);
        scope.reverse_entered_file = Some(file);
        scope
    }

    #[doc(hidden)]
    pub const fn reverse_entered_file(&self) -> Option<&'a ProjectFile> {
        self.reverse_entered_file
    }

    /// Do not count this execution's seeds as candidate sites. For an execution
    /// that answers a non-anchor operand (the sinks of a call reachability
    /// relation); its product then contributes a measured zero to a sum.
    #[doc(hidden)]
    pub const fn without_candidate_census(mut self) -> Self {
        self.candidate_census = false;
        self
    }

    #[doc(hidden)]
    pub const fn counts_candidate_sites(&self) -> bool {
        self.candidate_census
    }

    /// Compute traversal completion evidence for a consumer that requests it.
    /// Direct RQL defaults to enabled; policy hosts use their completion declaration.
    #[doc(hidden)]
    pub const fn with_depth_bound_status(mut self, enabled: bool) -> Self {
        self.depth_bound_status = enabled;
        self
    }

    #[doc(hidden)]
    pub const fn computes_depth_bound_status(&self) -> bool {
        self.depth_bound_status
    }

    #[doc(hidden)]
    pub fn depth_bound_key(&self, key: &str) -> String {
        self.depth_key_rewrites
            .as_ref()
            .and_then(|rewrites| rewrites.get(key))
            .cloned()
            .unwrap_or_else(|| key.to_owned())
    }

    /// Enumerate seeds over the analyzer's whole analyzed file set.
    pub const fn whole_workspace() -> Self {
        Self {
            native_producer_observer: None,
            #[cfg(feature = "test-support")]
            binding_candidate_probe: None,
            #[cfg(feature = "test-support")]
            reachability_probe: None,
            sink_sites: None,
            control_reaches_demand: None,
            refusal_subject_limit: None,
            isolated_call_binding_receipts: None,
            call_binding_receipts: None,
            owned_call_anchors: None,
            seed_files: None,
            depth_bound_status: true,
            barrier_out_at_sinks: false,
            workspace_files: None,
            branch_path: &[],
            inherited_suffix_steps: 0,
            depth_key_rewrites: None,
            shared_call_target_outcomes: None,
            backend: ScopeBackendState {
                intersect_operands: None,
                intersect_prefix_capture: None,
            },
            reachability_operands: None,
            except_left_capture: None,
            identifier_dictionary: None,
            identifier_typos: None,
            reverse_entered_file: None,
            candidate_census: true,
            publish_residual_capabilities: true,
            scoped_refused_sources: None,
            scoped_template_files: None,
            execution_memory_budget: None,
            semantic_ir_build_cancellation: None,
        }
    }

    /// Enumerate seeds over exactly `seed_files`, with `workspace_files` as the
    /// already-computed whole-workspace enumeration.
    pub const fn for_seed_files(
        seed_files: &'a [ProjectFile],
        workspace_files: &'a [ProjectFile],
    ) -> Self {
        Self::for_seed_files_with_branch_path(seed_files, workspace_files, &[])
    }

    /// Narrow starting files while retaining the original workspace view for
    /// diagnostics and dependency resolution, and all other execution options.
    #[doc(hidden)]
    pub fn restrict_seed_files<'b>(
        self,
        seed_files: &'b [ProjectFile],
    ) -> CodeQueryExecutionScope<'b>
    where
        'a: 'b,
    {
        let mut scope: CodeQueryExecutionScope<'b> = self;
        assert!(
            scope
                .seed_files
                .is_none_or(|original| { seed_files.iter().all(|file| original.contains(file)) })
        );
        scope.seed_files = Some(seed_files);
        scope
    }

    /// Enumerate one seed file while retaining the authored union branch path.
    #[doc(hidden)]
    pub const fn for_seed_files_with_branch_path(
        seed_files: &'a [ProjectFile],
        workspace_files: &'a [ProjectFile],
        branch_path: &'a [usize],
    ) -> Self {
        let mut scope = Self::whole_workspace();
        scope.seed_files = Some(seed_files);
        scope.workspace_files = Some(workspace_files);
        scope.branch_path = branch_path;
        scope
    }

    /// Attach the policy compilation's call-target cache when it has an
    /// attested workspace authority.
    #[doc(hidden)]
    pub fn with_optional_shared_call_target_outcomes(
        mut self,
        outcomes: Option<&CallTargetOutcomeCache>,
    ) -> Self {
        self.shared_call_target_outcomes = outcomes.cloned();
        self
    }

    #[doc(hidden)]
    pub fn with_shared_call_target_outcomes_from(mut self, source: &Self) -> Self {
        self.shared_call_target_outcomes = source.shared_call_target_outcomes.clone();
        self.owned_call_anchors = source.owned_call_anchors.clone();
        self.call_binding_receipts = source.call_binding_receipts.clone();
        self.isolated_call_binding_receipts = source.isolated_call_binding_receipts.clone();
        self
    }

    /// Accept `dictionary`'s words in relations that guess at misspellings.
    pub const fn with_identifier_dictionary(
        mut self,
        dictionary: &'a IdentifierDictionary,
    ) -> Self {
        self.identifier_dictionary = Some(dictionary);
        self
    }

    /// Report the misspellings `typos` lists in relations that look for them.
    pub const fn with_identifier_typos(mut self, typos: &'a IdentifierTypoTable) -> Self {
        self.identifier_typos = Some(typos);
        self
    }

    /// Carry the host's spelling inputs, the dictionary and the typo table,
    /// into a scope derived from `source`.
    #[doc(hidden)]
    pub fn with_spelling_inputs_from(mut self, source: &Self) -> Self {
        self.identifier_dictionary = source.identifier_dictionary;
        self.identifier_typos = source.identifier_typos;
        self
    }

    /// The known misspellings, absent when the host activated no table.
    #[doc(hidden)]
    pub const fn identifier_typos(&self) -> Option<&'a IdentifierTypoTable> {
        self.identifier_typos
    }

    /// The accepted identifier words, empty when the host supplied none.
    #[doc(hidden)]
    pub fn identifier_dictionary(&self) -> &'a IdentifierDictionary {
        static EMPTY: IdentifierDictionary = IdentifierDictionary::EMPTY;
        self.identifier_dictionary.unwrap_or(&EMPTY)
    }

    /// An independent ordinary plan inside a projecting operator. Preserve
    /// workspace inputs, but not the caller's seed/candidate restrictions or
    /// retained-prefix capture hooks: those belong to the outer plan.
    #[doc(hidden)]
    pub fn nested_workspace_plan(&self) -> Self {
        let mut scope = Self::whole_workspace();
        scope.workspace_files = self.workspace_files;
        scope.depth_bound_status = self.depth_bound_status;
        scope.shared_call_target_outcomes = self.shared_call_target_outcomes().cloned();
        scope.identifier_dictionary = self.identifier_dictionary;
        scope.identifier_typos = self.identifier_typos;
        // A nested plan is a non-anchor operand (the sinks of a reachability
        // relation); its seeds are not the query's candidates.
        scope.candidate_census = false;
        #[cfg(feature = "test-support")]
        {
            scope.reachability_probe = self.reachability_probe.clone();
        }
        scope
    }

    /// The exact files seed enumeration is restricted to, if any.
    pub fn seed_files(&self) -> Option<&[ProjectFile]> {
        self.sink_sites
            .as_ref()
            .map(|sites| sites.files())
            .or(self.seed_files)
    }

    /// The whole-workspace enumeration, if the caller already computed it.
    #[doc(hidden)]
    pub const fn workspace_files(&self) -> Option<&'a [ProjectFile]> {
        self.workspace_files
    }

    /// Report `refused_sources`, workspace-relative paths, as this
    /// seed-restricted execution's refused-source gaps. For a policy that a
    /// scope document narrows: its seeds are the admitted analyzed files, and
    /// these are the admitted refused sources, which no seed scan can see.
    #[doc(hidden)]
    pub const fn with_scoped_refused_sources(mut self, refused_sources: &'a [String]) -> Self {
        self.scoped_refused_sources = Some(refused_sources);
        self
    }

    #[doc(hidden)]
    pub const fn scoped_refused_sources(&self) -> Option<&'a [String]> {
        self.scoped_refused_sources
    }

    /// Report `template_files` as the embedded templates this seed-restricted
    /// scope-document evaluation leaves unsearched; the whole-workspace seed
    /// step reports every such file, and a restricted one otherwise reports
    /// none.
    #[doc(hidden)]
    pub const fn with_scoped_template_files(mut self, template_files: &'a [ProjectFile]) -> Self {
        self.scoped_template_files = Some(template_files);
        self
    }

    #[doc(hidden)]
    pub const fn scoped_template_files(&self) -> Option<&'a [ProjectFile]> {
        self.scoped_template_files
    }

    /// The authored branch path for a narrowed union leaf.
    #[doc(hidden)]
    pub const fn branch_path(&self) -> &'a [usize] {
        self.branch_path
    }

    #[doc(hidden)]
    pub const fn inherited_suffix_steps(&self) -> usize {
        self.inherited_suffix_steps
    }

    /// The ancestor union suffix steps a flattened leaf inherits.
    #[doc(hidden)]
    pub const fn with_inherited_suffix_steps(mut self, steps: usize) -> Self {
        self.inherited_suffix_steps = steps;
        self
    }

    /// Rewrite the traversal keys a flattened leaf reports depth answers under.
    #[doc(hidden)]
    pub fn with_depth_key_rewrites(mut self, rewrites: Arc<HashMap<String, String>>) -> Self {
        self.depth_key_rewrites = Some(rewrites);
        self
    }

    #[doc(hidden)]
    pub fn shared_call_target_outcomes(&self) -> Option<&CallTargetOutcomeCache> {
        // This cache replays one accumulated read set for the whole file.
        // A procedure-owned query must neither import foreign call-resolution
        // reads nor make its accounting depend on earlier procedure visits.
        // Keep its call-target cache query-local instead; ordinary file queries
        // retain the existing compilation-wide sharing.
        if self.owned_call_anchors.is_some() {
            None
        } else {
            self.shared_call_target_outcomes.as_ref()
        }
    }

    #[doc(hidden)]
    pub fn capture_except_left(&mut self, query: &CodeQuery) -> Option<Arc<Mutex<Option<bool>>>> {
        if !self.computes_depth_bound_status()
            || !matches!(
                query.plan.source,
                CodeQueryPlanSource::Set {
                    op: SetOperator::Except,
                    ..
                }
            )
        {
            return None;
        }
        let capture = Arc::new(Mutex::new(None));
        self.except_left_capture = Some(capture.clone());
        Some(capture)
    }

    #[doc(hidden)]
    pub fn record_except_left(&self, complete_empty: bool) {
        if let Some(capture) = &self.except_left_capture {
            *capture.lock().expect("except capture lock is not poisoned") = Some(complete_empty);
        }
    }

    /// Bind validated typed operands without importing their read receipts into
    /// this continuation's traversal ledger.
    pub fn with_call_reachability_operands(
        mut self,
        operands: Arc<CallReachabilityOperands>,
    ) -> Self {
        self.reachability_operands = Some(operands);
        self
    }

    /// The executor's retained-prefix captures.
    #[doc(hidden)]
    pub const fn backend_state(&self) -> &ScopeBackendState {
        &self.backend
    }

    #[doc(hidden)]
    pub const fn backend_state_mut(&mut self) -> &mut ScopeBackendState {
        &mut self.backend
    }
}
