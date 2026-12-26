//! SQL-free Python selected-operation capability and request-local answers.
use super::cache::ForwardCandidateArtifactCacheHandle;
use super::native::{NativeReferenceTypesOutcome, SelectedNativeReferenceUnits};
use super::*;
use crate::resolution::{FactBatchedReferenceAnswer, HierarchyProjection};
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionCallableReceiverOrigin, ResolutionSiteId,
};
use brokk_bifrost_core::analyzer::usages::{
    inverted_edges::RelativeImportRouteEvidence, scan_scope::UsageScanScope,
};
use brokk_bifrost_core::analyzer::{ProjectFile, model::DispatchExtensibility};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_semantic_model::analyzer::semantic_model::SemanticModelSymbol;
use brokk_bifrost_store_api::python_unit_summaries::PythonSummaryCoverage;
use brokk_bifrost_store_api::selection::SelectedResolutionLocated;
/// What an identity in the walk denotes, projected while its operation is alive.
#[derive(Debug, Clone, PartialEq)]
#[doc(hidden)]
pub enum PythonHierarchyOwner {
    Source(CodeUnit),
    /// A language-fixed class, such as the implicit `builtins.object`.
    Intrinsic {
        canonical_name: String,
    },
    /// A class declared by the selected semantic models.
    Model(Box<SemanticModelSymbol>),
    /// The walk reached an identity that no selected projection names.
    Unprojected,
}

/// One class hierarchy request. The walk, its identities and its evidence die
/// with the request; nothing here is a cache key.
#[derive(Debug)]
#[doc(hidden)]
pub struct PythonClassHierarchy {
    pub projection: HierarchyProjection,
    /// Every identity in `projection`, projected in the operation that ran it.
    pub owners: Vec<(SemanticId, PythonHierarchyOwner)>,
    /// Unbound bases, as (owner, written ordinal), whose import left the
    /// workspace for a selected external provider.
    pub provider_open: Vec<(SemanticId, u32)>,
    /// Absolute external import names for runtime-base claim diagnostics only.
    pub provider_names: Vec<(SemanticId, u32, String)>,
    /// Source classes in the walk that carry a decorator. A decorator may
    /// return any object, so a decorated class names no class by itself.
    pub decorated: Vec<SemanticId>,
    /// Decorated classes whose every applied decorator is an admitted
    /// base-preserving identity (currently only `typing.final` and
    /// `typing_extensions.final`). The hierarchy may keep walking these bases.
    pub base_preserving: HashSet<SemanticId>,
    /// Nodes whose parent inventory can be changed by a parent write.
    pub parent_write_open: HashSet<SemanticId>,
    /// Whether the root's own header proves how the class is created: ordinary
    /// creation with every decorator admitted as member preserving. No base is
    /// resolved for this, so doubts about bases do not affect it.
    pub root_creation_proven: bool,
}

/// A missing hierarchy identity is content evidence, not an interrupted walk.
#[doc(hidden)]
pub enum PythonHierarchyRead {
    Ready(Box<PythonClassHierarchy>),
    Unavailable,
    Stopped {
        stop: crate::resolution::HierarchyStop,
        hierarchy: Option<Box<PythonClassHierarchy>>,
    },
}

impl PythonClassHierarchy {
    pub fn owner(&self, id: SemanticId) -> &PythonHierarchyOwner {
        self.owners
            .iter()
            .find(|(owner, _)| *owner == id)
            .map(|(_, owner)| owner)
            .unwrap_or(&PythonHierarchyOwner::Unprojected)
    }
}

#[derive(Clone, Debug)]
pub struct PythonSelectedImportBoundary {
    pub fragment: BindingFragmentId,
    pub blob: i64,
    pub import_site: ResolutionSiteId,
    pub form: brokk_bifrost_core::analyzer::resolution_facts::PythonNativeImportForm,
    pub relative_level: u32,
    pub module_segment_count: u32,
    pub binding_event: Option<u32>,
    pub route: Vec<String>,
    pub bound_name: Option<String>,
    /// Prefix retained by the root binder. Unaliased dotted module imports
    /// bind their head; explicit aliases bind the complete module route.
    pub binding_segment_count: u32,
    pub completion: ResolutionCompletion,
}

/// The temporal proof accompanying one selected import along its native route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonExternalSelectionState {
    pub fragment: BindingFragmentId,
    pub blob: i64,
    pub binding_event: u32,
    pub selected_region: Vec<(u64, bool)>,
    pub residual_regions: Vec<Vec<(u64, bool)>>,
    pub unbound_regions: Vec<Vec<(u64, bool)>>,
    pub open: bool,
    pub completion: ResolutionCompletion,
}

impl PythonExternalSelectionState {
    #[doc(hidden)]
    pub fn new(
        fragment: BindingFragmentId,
        blob: i64,
        state: &crate::resolution::temporal_binding::TemporalSelection,
        selected: &crate::resolution::temporal_binding::SelectedOccurrence,
    ) -> Self {
        Self {
            fragment,
            blob,
            binding_event: selected.occurrence,
            selected_region: selected.region.0.clone(),
            residual_regions: state
                .residual
                .iter()
                .map(|region| region.0.clone())
                .collect(),
            unbound_regions: state
                .unbound
                .iter()
                .map(|region| region.0.clone())
                .collect(),
            open: state.open,
            completion: state.completion.clone(),
        }
    }
}

/// Request-local evidence from native reaching-import selection.
#[derive(Clone, Debug)]
pub struct PythonSelectedExternalImport {
    pub boundary: PythonSelectedImportBoundary,
    pub consumed_prefix: Vec<String>,
    pub remaining_member_path: Vec<String>,
    pub completion: ResolutionCompletion,
    pub identity_is_unique: bool,
    /// The import is unique at this read. This supports only a boundary claim;
    /// runtime/model identity still requires identity_is_unique.
    pub boundary_is_unique: bool,
    pub selection: Vec<PythonExternalSelectionState>,
}

impl PythonSelectedExternalImport {
    // Multiple paths can reach one retained route. No earlier observation can
    // hide a later open boundary or a conflicting temporal selection.
    #[doc(hidden)]
    pub fn merge_observation(&mut self, other: Self) {
        let same_selection = self.consumed_prefix == other.consumed_prefix
            && self.completion == other.completion
            && self.boundary.completion == other.boundary.completion
            && self.selection == other.selection;
        self.identity_is_unique &= other.identity_is_unique && same_selection;
        self.boundary_is_unique &= other.boundary_is_unique && same_selection;
        self.boundary.completion = self.boundary.completion.combine(&other.boundary.completion);
        self.completion = self.completion.combine(&other.completion);
        for state in other.selection {
            if !self.selection.contains(&state) {
                self.selection.push(state);
            }
        }
    }
}

pub struct PythonDefinitionAnswer {
    pub modeled_definitions: Vec<(
        SemanticId,
        brokk_bifrost_semantic_model::analyzer::semantic_model::ModelSymbolRef,
        brokk_bifrost_semantic_model::analyzer::semantic_model::SemanticModelSymbol,
    )>,
    pub dispatch_extensibility: Option<DispatchExtensibility>,
    pub reference: SelectedNativeReferenceUnits,
    pub selected_external_imports: Vec<PythonSelectedExternalImport>,
    pub source_root_gap: Option<(String, Vec<String>)>,
}

/// Scan budget, independent of the usages assembler's final result cap.
#[derive(Clone, Copy, Debug)]
pub struct PythonReverseLimits {
    pub max_sites: usize,
}
impl Default for PythonReverseLimits {
    fn default() -> Self {
        Self { max_sites: 100_000 }
    }
}

/// Query-local native answers; production Python find-usages stays on its
/// existing strategy until publication and cost admission are approved.
pub struct PythonNativeReverseResult {
    /// Per-target site cap the store applied while retaining sites. The
    /// analysis layer charges rescued excluded sites against the same cap.
    pub site_limit: usize,
    /// All scoped nomination files, including excluded and unconfirmed sites.
    pub nominated_paths: Vec<String>,
    /// Openness outside the selected environment, reported once per query.
    pub query_obligations: Vec<String>,
    pub targets: Vec<PythonNativeReverseTarget>,
    pub unavailable: Vec<PythonNativeReverseUnavailableTarget>,
    /// Targets not attempted because a preceding target stopped the batch.
    pub unprocessed: Vec<PythonNativeReverseUnavailableTarget>,
    #[doc(hidden)]
    pub inventory: String,
}
pub struct PythonNativeReverseUnavailableTarget {
    pub target: CodeUnit,
    pub reason: String,
}
pub struct PythonNativeReverseTarget {
    pub target: CodeUnit,
    pub authored_definitions: usize,
    pub sites: Vec<PythonNativeReverseSite>,
    pub complete: bool,
    pub obligations: Vec<String>,
    pub confirmation_sql: Option<(u64, u64)>,
    pub confirmation_elapsed: std::time::Duration,
    #[doc(hidden)]
    pub receipt: String,
    #[doc(hidden)]
    pub required_context_count: usize,
}
#[derive(Debug)]
pub struct PythonNativeReverseSite {
    pub path: String,
    pub start: usize,
    pub end: usize,
    pub certain: bool,
    pub potential: bool,
    /// A point-answer relation requiring complete binding and applicability.
    /// Route and target obligations remain in the target's completeness.
    /// Environment-wide openness is retained once on the query result. This
    /// is not a certain negative for consumers outside the selected environment.
    pub excluded: bool,
    /// A site with no reports is undecided with python_reverse_locator_missing,
    /// never excluded.
    pub undecided: bool,
    /// Forward origins from answers matching this target, independent of owner relation.
    pub receiver_origins: Vec<ResolutionCallableReceiverOrigin>,
    pub obligations: Vec<String>,
    /// Unit definitions the site's forward answer selected, projected while
    /// the operation was alive. The analysis layer uses these to retain a site
    /// whose static binding is an override base of the queried target as an
    /// unproven override-dispatch candidate. Empty when no selected target has
    /// a source unit (intrinsic or generated identities) or the site was not
    /// excluded by the static-binding comparison.
    pub bound_targets: Vec<CodeUnit>,
}
impl PythonNativeReverseResult {
    pub fn render(&self) -> String {
        use std::fmt::Write;
        let mut output = self.inventory.clone();
        writeln!(output, "query-obligations={:?}", self.query_obligations).expect("String write");
        for target in &self.targets {
            output.push_str(&target.receipt);
            writeln!(output, "context-obligations={:?}", target.obligations).expect("String write");
            for label in ["certain", "potential", "excluded", "undecided"] {
                let sites = target
                    .sites
                    .iter()
                    .filter(|site| match label {
                        "certain" => site.certain,
                        "potential" => site.potential,
                        "excluded" => site.excluded,
                        _ => site.undecided,
                    })
                    .map(|site| format!("{}:{}..{}", site.path, site.start, site.end))
                    .collect::<Vec<_>>();
                writeln!(output, "{label}={sites:?}").expect("String write");
            }
            for site in &target.sites {
                writeln!(
                    output,
                    "  {}:{}..{} obligations={:?}",
                    site.path, site.start, site.end, site.obligations
                )
                .expect("String write");
            }
            writeln!(
                output,
                "confirmation complete={} contexts={}",
                target.complete, target.required_context_count
            )
            .expect("String write");
        }
        for unavailable in &self.unavailable {
            writeln!(
                output,
                "target {} unavailable={}",
                unavailable.target.fq_name_str(),
                unavailable.reason
            )
            .expect("String write");
        }
        for unprocessed in &self.unprocessed {
            writeln!(
                output,
                "target {} unprocessed={}",
                unprocessed.target.fq_name_str(),
                unprocessed.reason
            )
            .expect("String write");
        }
        output
    }
}

/// Python questions answered within one selected operation.
#[doc(hidden)]
pub trait PythonSelectedOperation<'input>: SelectedOperation<'input> {
    fn python_parent_write_opens(
        &self,
        environment: &PythonSelectedEnvironment,
        session: &ResolutionSession,
    ) -> Result<Option<(bool, bool)>>;
    fn python_model_value_owner(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticModelSymbol>>;
    fn python_exact_model_type_owner(
        &self,
        fqn: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticModelSymbol>>;
    #[allow(clippy::too_many_arguments)]
    fn resolve_native_reference_types_bounded_for_python_request(
        &mut self,
        environment: &PythonSelectedEnvironment,
        locator: &SelectedSemanticLocator,
        definition: Option<SemanticId>,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut ForwardCandidateArtifactCacheHandle,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>>;
    fn python_definition_at(
        &mut self,
        environment: &PythonSelectedEnvironment,
        file: &ProjectFile,
        range: std::ops::Range<usize>,
        session: &ResolutionSession,
    ) -> Result<
        BoundedResolution<
            SelectedResolutionOperationOutcome<SelectedResolutionLocated<PythonDefinitionAnswer>>,
        >,
    >;
    fn python_class_hierarchy(
        &mut self,
        environment: &PythonSelectedEnvironment,
        definition: SemanticId,
        session: &ResolutionSession,
    ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<PythonClassHierarchy>>>;
    fn python_direct_bases(
        &mut self,
        environment: &PythonSelectedEnvironment,
        definition: SemanticId,
        session: &ResolutionSession,
    ) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<PythonClassHierarchy>>>;
    fn python_graph_input_evidence(
        &self,
        environment: &PythonSelectedEnvironment,
        cancellation: &CancellationToken,
    ) -> Result<Option<(Vec<String>, Vec<String>)>>;
    fn python_graph_relative_import_routes(
        &self,
        environment: &PythonSelectedEnvironment,
        answers: &[FactBatchedReferenceAnswer],
    ) -> Result<Vec<RelativeImportRouteEvidence>>;
    #[cfg(any(test, feature = "test-support"))]
    fn python_reverse_targets(
        &self,
        _environment: &PythonSelectedEnvironment,
        _targets: &[CodeUnit],
        _scope: &UsageScanScope<'_>,
        _limits: PythonReverseLimits,
        _session: &ResolutionSession,
    ) -> Result<PythonNativeReverseResult> {
        unimplemented!()
    }
    fn python_reverse_targets_in_scope(
        &self,
        environment: &PythonSelectedEnvironment,
        targets: &[CodeUnit],
        scope: &UsageScanScope<'_>,
        limits: PythonReverseLimits,
    ) -> Result<PythonNativeReverseResult>;
    /// Return targets proved disjoint from every supplied open occurrence.
    fn python_reverse_exclude_open_sites(
        &self,
        _environment: &PythonSelectedEnvironment,
        _targets: &[CodeUnit],
        _open_sites: &[(std::path::PathBuf, usize, usize, Box<str>)],
        _cancellation: &CancellationToken,
    ) -> Result<Option<std::collections::HashSet<CodeUnit>>> {
        Ok(Some(std::collections::HashSet::new()))
    }
    fn python_selected_external_imports(
        &self,
        summary: i64,
        python_version: Option<brokk_bifrost_python::intrinsics::PythonVersion>,
        caller_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<PythonSelectedImportBoundary>>>;
    fn python_summary_coverage(&self, summary: i64) -> Result<PythonSummaryCoverage>;
    #[allow(clippy::type_complexity)]
    fn with_python_direct_bases_callback(
        &mut self,
        environment: &PythonSelectedEnvironment,
        cancellation: &CancellationToken,
        run: &mut dyn FnMut(&mut dyn FnMut(&CodeUnit) -> Result<PythonHierarchyRead>),
    ) -> Result<SelectedResolutionOperationOutcome<()>>;
}
/// Generic callback wrapper for the object-safe Python capability.
#[doc(hidden)]
pub trait PythonSelectedOperationExt<'input>: PythonSelectedOperation<'input> {
    fn with_python_direct_bases<T>(
        &mut self,
        environment: &PythonSelectedEnvironment,
        cancellation: &CancellationToken,
        run: impl FnOnce(&mut dyn FnMut(&CodeUnit) -> Result<PythonHierarchyRead>) -> T,
    ) -> Result<SelectedResolutionOperationOutcome<T>> {
        let mut run = Some(run);
        let mut value = None;
        Ok(
            match self.with_python_direct_bases_callback(
                environment,
                cancellation,
                &mut |reader| {
                    value = Some(run.take().expect("direct bases callback runs once")(reader));
                },
            )? {
                SelectedResolutionOperationOutcome::Native(()) => {
                    SelectedResolutionOperationOutcome::Native(
                        value.expect("native direct bases ran the callback"),
                    )
                }
                SelectedResolutionOperationOutcome::Cancelled(c) => {
                    SelectedResolutionOperationOutcome::Cancelled(c)
                }
                SelectedResolutionOperationOutcome::Stale(r) => {
                    SelectedResolutionOperationOutcome::Stale(r)
                }
                SelectedResolutionOperationOutcome::Unavailable(r) => {
                    SelectedResolutionOperationOutcome::Unavailable(r)
                }
            },
        )
    }
}
impl<'input, T: PythonSelectedOperation<'input> + ?Sized> PythonSelectedOperationExt<'input> for T {}
/// Authority for one selected Python environment within a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonSelectedEnvironment {
    pub summary: i64,
    pub python_version: Option<brokk_bifrost_python::intrinsics::PythonVersion>,
    pub coverage: PythonSummaryCoverage,
}

pub fn namespace_definition_provider()
-> Box<dyn crate::language_support::NamespaceDefinitionClassifier> {
    struct PythonNamespaces;
    impl crate::language_support::NamespaceDefinitionClassifier for PythonNamespaces {
        fn definitions(
            &self,
            selection: &dyn crate::inventory::SelectedMountInventory,
            definitions: &[SemanticId],
            cancellation: &CancellationToken,
        ) -> Result<Vec<SemanticId>> {
            let mut namespaces = Vec::new();
            for &definition in definitions {
                if cancellation.is_cancelled() {
                    break;
                }
                if selection.python_is_module_definition(definition)? {
                    namespaces.push(definition);
                }
            }
            Ok(namespaces)
        }
    }
    Box::new(PythonNamespaces)
}
