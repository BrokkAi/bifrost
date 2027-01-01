use super::i_analyzer::{current_query_cancellation, query_stop_observed};
use crate::analyzer::common::{language_for_file, workspace_language_for_file};
use crate::analyzer::i_analyzer::JavaAnnotationTypeResolution;
use crate::analyzer::i_analyzer::*;
use crate::analyzer::usages::call_conversion::{ConversionUnknown, LocalAssignmentProverResult};
use crate::analyzer::without_project_reads;
use crate::analyzer::{
    AdditionalFileDependencies, AnalyzerConfig, AnalyzerStoreContext, BuildProgress, CloneSmell,
    CloneSmellWeights, CodeUnit, CommentDensityStats, DeclarationInfo, DefinitionLanguageScope,
    ExceptionHandlingAnalysis, ExceptionSmellWeights, FileDependencyFacts, ForwardQueryProvider,
    IAnalyzer, ImportAnalysisProvider, ImportInfo, ImportReachability, Language, Project,
    ProjectFile, QueryReadIncomplete, Range, RelationalBatchOutcome, RelationalDefinitionRequest,
    RelationalDefinitionResult, RelationalDefinitionValue, SearchSymbolCandidates,
    SearchSymbolPatternBatch, SignatureMetadata, SummaryFileProjection, TestAssertionAnalysis,
    TestAssertionSmell, TestAssertionWeights, TestDetectionProvider, TypeAliasProvider,
    TypeHierarchyProvider,
};
use crate::analyzer::{AnalyzerQueryScope, QueryScope};
use crate::cancellation::CancellationToken;
use brokk_bifrost_core::analyzer::capabilities::{
    Cancelled, DescendantIndexScope, HierarchyAnswer, HierarchyQuery, MemberFamilyAncestors,
};
use brokk_bifrost_core::analyzer::project::{
    ObservedWorkspaceFileListing, SharedWorkspaceFileListing,
};
use brokk_bifrost_go::package_discovery::GoBuildConfiguration;
use brokk_bifrost_rust::graph_support::RustCargoRouteError;
use brokk_bifrost_store_api::error::StoreError;

use crate::hash::{HashMap, HashSet};
use crate::profiling;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use rayon::prelude::*;
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// Returns (confirmed importer, unresolved hazard) for an explicit import.
fn jvm_explicit_import_target_match(
    language: Language,
    declared_names: Option<&HashSet<String>>,
    package_segment_count: Option<usize>,
    declared_types: &[Vec<String>],
    import: &ImportInfo,
) -> (bool, bool) {
    if language != Language::Java {
        return (false, true);
    }
    let Some(path) = import.path.as_ref() else {
        return (false, true);
    };
    if declared_types
        .iter()
        .any(|ty| path.segments.starts_with(ty))
    {
        return (true, false);
    }
    // Generated static members inherited through a peer are invisible here;
    // the forward route has the same blind spot.
    let hazard = match (declared_names, package_segment_count) {
        (Some(names), Some(count)) if count < path.segments.len() => path.segments[count..]
            .iter()
            .any(|name| names.contains(name)),
        _ => true,
    };
    (false, hazard)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct LanguageCacheKey(Language);

impl brokk_bifrost_core::retention_budget::RetainedBytes for LanguageCacheKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// A listing cache follows unchanged delegate readers across membership observations.
/// Every retained entry is checked against the requesting reader and store fence.
struct GenerationListingCache {
    entries: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache<
        LanguageCacheKey,
        RetainedListing,
    >,
}

impl std::ops::Deref for GenerationListingCache {
    type Target = brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache<
        LanguageCacheKey,
        RetainedListing,
    >;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

/// One language's analyzed-file listing, retained across requests on the
/// snapshot that derived it (#14587). A request reuses it only after the
/// in-memory basis check and the store fence both pass, so it answers exactly
/// what a cold derivation would.
struct RetainedListing {
    files: Vec<ProjectFile>,
    /// The reads of the derivation, replayed into every request that adopts
    /// the listing so its ledger names what a cold derivation would have.
    receipt: Arc<crate::analyzer::common::QueryCacheBuildReceipt>,
    /// `None` for a fill that a later request cannot validate; such a value
    /// is handed to the request that built it and to concurrent waiters only.
    retention: Option<Arc<crate::analyzer::read_verification::ListingRetention>>,
}

#[cfg(any(test, feature = "test-support"))]
type ListingFillHook = Mutex<Option<Box<dyn FnOnce() + Send>>>;

/// A listing and the basis a later request can reuse it on.
type DerivedListing = (
    Vec<ProjectFile>,
    Option<Arc<crate::analyzer::read_verification::ListingRetention>>,
);

impl brokk_bifrost_core::retention_budget::RetainedBytes for RetainedListing {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.files.retained_bytes()
            + self.receipt.retained_bytes()
            + self
                .retention
                .as_ref()
                .map_or(0, |retention| retention.retained_bytes())
    }
}

/// Resolve a concrete analyzer of type `T` out of a `&dyn IAnalyzer`, whether it is
/// that analyzer directly or a [`MultiAnalyzer`] holding it as a per-language delegate.
///
/// The contract: `T` must be a concrete analyzer type (`RustAnalyzer`,
/// `CppAnalyzer`, ...); `None` means the workspace holds no analyzer of that
/// type, which callers treat as "no declarations of that language exist" --
/// never as an error. This is the one supported downcast from the framework's
/// `&dyn IAnalyzer` into a language analyzer; host crates (e.g. the LSP
/// handlers) call it rather than re-deriving the delegate walk.
pub fn resolve_analyzer<T: Any>(analyzer: &dyn IAnalyzer) -> Option<&T> {
    if let Some(direct) = (analyzer as &dyn Any).downcast_ref::<T>() {
        return Some(direct);
    }
    let multi = (analyzer as &dyn Any).downcast_ref::<MultiAnalyzer>()?;
    multi
        .delegates()
        .values()
        .find_map(|delegate| delegate.as_any().downcast_ref::<T>())
}

#[doc(hidden)]
pub fn forward_query_provider<T: Any + ForwardQueryProvider>(
    analyzer: &dyn IAnalyzer,
) -> Option<&dyn ForwardQueryProvider> {
    resolve_analyzer::<T>(analyzer).map(|value| value as _)
}

/// A language analyzer and the capabilities exposed to the workspace dispatcher.
#[doc(hidden)]
pub struct PairedStampProducer {
    pub storage_language: String,
    pub language: Language,
    pub analysis_epoch: &'static str,
    pub resolution_epoch: &'static str,
}

#[doc(hidden)]
pub enum ImportResolutionInputsDigest {
    NoResolutionInputs,
    Inputs(crate::analyzer::semantic::ids::StableDigest),
    Indeterminate,
}

pub trait LanguageAnalyzer:
    IAnalyzer + crate::analyzer::semantic::ProgramSemanticsProvider + Any + Send + Sync
{
    #[doc(hidden)]
    fn resolution_backfill_provider(
        &self,
    ) -> Option<&dyn crate::analyzer::resolution_backfill::ResolutionBackfillProvider> {
        None
    }
    /// Adopt only preparation evidence that remains valid for this view.
    /// `owner` must be the exact delegate from which this pinned view was
    /// cloned, and must have completed preparation for this language.
    fn inherit_owner_preparation(&self, _owner: &dyn LanguageAnalyzer) {}
    fn seed_epochs(&self) -> Vec<brokk_bifrost_store_api::snapshot::SeedWorkspaceEpochs> {
        Vec::new()
    }
    fn paired_stamp_producers(&self) -> Vec<PairedStampProducer> {
        Vec::new()
    }
    fn primary_storage_language(&self, _file: &ProjectFile) -> Option<&'static str> {
        None
    }
    fn detach_selected_workspace_snapshots(&mut self) {}
    fn require_matching_build_epochs(
        &self,
    ) -> Result<(), brokk_bifrost_store_api::error::StoreError> {
        Ok(())
    }

    fn source_publication_error(&self) -> Option<&brokk_bifrost_store_api::error::StoreError> {
        None
    }
    fn dependency_inputs_changed(&self) -> Option<Box<dyn LanguageAnalyzer>> {
        None
    }
    fn analyzer(&self) -> &dyn IAnalyzer;
    fn program_semantics_provider(
        &self,
    ) -> &dyn crate::analyzer::semantic::ProgramSemanticsProvider;
    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider>;
    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider>;
    fn type_alias_provider(&self) -> Option<&dyn TypeAliasProvider>;
    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider>;
    /// `listing` is the workspace listing read the enclosing update already
    /// took, handed to the delegate so it certifies without a second walk.
    /// Supplied paths have already been resolved against that listing.
    fn update(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&SharedWorkspaceFileListing>,
    ) -> Box<dyn LanguageAnalyzer>;
    /// The same listing-owner predicate used by the delegate's update.
    /// Tree-sitter wrappers override this to use their indexed generation,
    /// whose membership may precede the fan-out's store-context membership.
    fn ignore_inputs_verified(&self) -> bool {
        let analyzer = self.analyzer();
        analyzer
            .generation_membership()
            .listing()
            .is_ok_and(|listing| analyzer.project().listing_ignore_inputs_verified(listing))
    }
    fn update_report(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&SharedWorkspaceFileListing>,
    ) -> (
        Box<dyn LanguageAnalyzer>,
        super::read_verification::UpdateEffects,
    ) {
        (
            LanguageAnalyzer::update(self, changed_files, listing),
            super::read_verification::UpdateEffects::AllMayHaveChanged("unreported delegate"),
        )
    }
    /// Whether listing evidence changed even without a relevant source edit.
    fn listing_changed(&self, _listing: Option<&SharedWorkspaceFileListing>) -> bool {
        false
    }
    fn should_receive_changed_file(&self, language: Language, file: &ProjectFile) -> bool {
        language_for_file(file) == language
            || self.analyzer().is_analyzed(file)
            || self.is_configuration_input(file)
            || self.read_configuration_file(file)
            || self.has_probed_path(file)
    }
    /// Whether this snapshot probed `file` (e.g. a non-`.rs` `#[path]`/`include!`
    /// target in `rust_crate_path_probes`, or an ignore-rule file while a live
    /// partial crate holds non-`.rs` probes).
    fn has_probed_path(&self, _file: &ProjectFile) -> bool {
        false
    }
    fn import_resolution_inputs_digest(&self) -> ImportResolutionInputsDigest {
        ImportResolutionInputsDigest::NoResolutionInputs
    }
    /// Whether this snapshot read `file` as configuration while answering
    /// queries, under a name the fixed configuration inputs do not cover (a
    /// tsconfig reached through `extends`, for example). A change to such a
    /// file can leave the snapshot's cached state stale.
    fn read_configuration_file(&self, _file: &ProjectFile) -> bool {
        false
    }
    /// Whether an update must treat `file` as a configuration input even when
    /// ignore rules keep it out of the selection: the analyzer's own
    /// configuration names, its signature inputs, and the inputs its selected
    /// configuration includes. The one predicate behind every membership
    /// decision, outer and inner.
    fn is_configuration_input(&self, _file: &ProjectFile) -> bool {
        false
    }
    fn update_all_with_progress(
        &self,
        progress: Option<BuildProgress>,
    ) -> Box<dyn LanguageAnalyzer>;
    fn update_all_with_membership(
        &self,
        progress: Option<BuildProgress>,
        membership: Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
    ) -> Box<dyn LanguageAnalyzer>;
    fn with_generation_membership(
        &self,
        membership: Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
    ) -> Box<dyn LanguageAnalyzer>;
    #[cfg(any(test, feature = "test-support"))]
    fn clear_retained_file_states_for_test(&mut self) {
        panic!("language does not support clearing retained source states");
    }
    fn as_any(&self) -> &dyn std::any::Any;
    fn clone_box(&self) -> Box<dyn LanguageAnalyzer>;
    /// Install the composite workspace's pinned JVM snapshot map (`java`,
    /// `kotlin`, `scala`) so query-time JVM readers never consult live heads
    /// (#15006). Non-JVM delegates ignore this.
    fn set_pinned_jvm_workspace_snapshots(
        &mut self,
        _snapshots: Option<Arc<brokk_bifrost_store_api::snapshot::WorkspaceSnapshots>>,
        _identities: Option<Arc<crate::analyzer::content_identity::WorkspaceContentIdentities>>,
    ) {
    }

    /// Clone this delegate into a pinned view of its current generation.
    ///
    /// The default clones the analyzer as it is; a language analyzer that owns
    /// a mutable snapshot cell or a build abort overrides this to detach it, so
    /// the view keeps answering its own generation after the live analyzer
    /// advances. See `TreeSitterAnalyzer::clone_pinned_view`.
    fn clone_pinned_view(&self, _allow_resolution_backfill: bool) -> Box<dyn LanguageAnalyzer> {
        self.clone_box()
    }

    /// Capture the exact source bytes this delegate can no longer re-read once
    /// its project's working tree changes, and stop every live-disk source
    /// fallback. An analyzer already backed by an immutable tree retains
    /// nothing; see `TreeSitterAnalyzer::pin_source_bytes_for_view`.
    fn pin_source_bytes_for_view(
        &mut self,
        _budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        _paths: &Arc<crate::analyzer::PinnedPathIndex>,
        _cancellation: &crate::CancellationToken,
    ) -> Result<(), brokk_bifrost_store_api::error::StoreError> {
        Ok(())
    }

    /// The bytes this delegate retained when pinned, if it retained any.
    fn pinned_source_bytes(
        &self,
    ) -> Option<&crate::analyzer::tree_sitter_analyzer::PinnedSourceBytes> {
        None
    }

    /// Whether this delegate refuses every live-disk source read.
    fn pins_source_against_live_disk(&self) -> bool {
        false
    }

    /// The project view this delegate answers from after
    /// [`Self::pin_source_bytes_for_view`], when that view replaced a live
    /// project. The enclosing workspace installs the same pinned view on its
    /// build context so `analyzer.project()` is pinned too.
    fn pinned_project_view(&self) -> Option<Arc<dyn Project>> {
        None
    }

    /// The identity sources this delegate pinned: its generation's indexed
    /// live snapshot and the bytes retained for files the object database
    /// cannot reproduce. A composite workspace joins every delegate's sources
    /// into one facade, so no delegate's files are invisible to another's.
    fn pinned_delegate_sources(
        &self,
    ) -> Option<(
        Arc<crate::analyzer::store::liveness::LiveSnapshot>,
        Arc<crate::analyzer::tree_sitter_analyzer::PinnedSourceBytes>,
    )> {
        None
    }
}

/// One language analyzer owned by a workspace.
pub struct AnalyzerDelegate {
    inner: Box<dyn LanguageAnalyzer>,
}

impl Clone for AnalyzerDelegate {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone_box(),
        }
    }
}

impl AnalyzerDelegate {
    fn dependency_inputs_changed(&self) -> Self {
        self.inner
            .dependency_inputs_changed()
            .map_or_else(|| self.clone(), |inner| Self { inner })
    }
    #[doc(hidden)]
    pub fn resolution_backfill_provider(
        &self,
    ) -> Option<&dyn crate::analyzer::resolution_backfill::ResolutionBackfillProvider> {
        self.inner.resolution_backfill_provider()
    }
    pub(crate) fn inherit_owner_preparation(&self, owner: &Self) {
        self.inner.inherit_owner_preparation(owner.inner.as_ref());
    }
    pub(crate) fn primary_storage_language(&self, file: &ProjectFile) -> Option<&'static str> {
        self.inner.primary_storage_language(file)
    }
    pub(crate) fn paired_stamp_producers(&self) -> Vec<PairedStampProducer> {
        self.inner.paired_stamp_producers()
    }
    pub(crate) fn seed_epochs(
        &self,
    ) -> Vec<brokk_bifrost_store_api::snapshot::SeedWorkspaceEpochs> {
        self.inner.seed_epochs()
    }
    pub fn new(analyzer: impl LanguageAnalyzer + 'static) -> Self {
        Self {
            inner: Box::new(analyzer),
        }
    }

    #[doc(hidden)]
    pub(crate) fn require_matching_build_epochs(
        &self,
    ) -> Result<(), brokk_bifrost_store_api::error::StoreError> {
        self.inner.require_matching_build_epochs()
    }

    pub(crate) fn source_publication_error(
        &self,
    ) -> Option<&brokk_bifrost_store_api::error::StoreError> {
        self.inner.source_publication_error()
    }

    pub fn analyzer(&self) -> &dyn IAnalyzer {
        LanguageAnalyzer::analyzer(self.inner.as_ref())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn clear_retained_file_states_for_test(&mut self) {
        self.inner.clear_retained_file_states_for_test();
    }

    pub(crate) fn program_semantics_provider(
        &self,
    ) -> &dyn crate::analyzer::semantic::ProgramSemanticsProvider {
        LanguageAnalyzer::program_semantics_provider(self.inner.as_ref())
    }

    pub(crate) fn is_configuration_input(&self, file: &ProjectFile) -> bool {
        LanguageAnalyzer::is_configuration_input(self.inner.as_ref(), file)
    }

    pub(crate) fn has_probed_path(&self, file: &ProjectFile) -> bool {
        LanguageAnalyzer::has_probed_path(self.inner.as_ref(), file)
    }

    /// Clone into a pinned view of this delegate's current generation.
    pub(crate) fn clone_pinned_view(&self, allow_resolution_backfill: bool) -> Self {
        Self {
            inner: LanguageAnalyzer::clone_pinned_view(
                self.inner.as_ref(),
                allow_resolution_backfill,
            ),
        }
    }

    /// Capture this delegate's pinned source bytes, for a view over a live
    /// project that will stop reading the working tree.
    pub(crate) fn pin_source_bytes_for_view(
        &mut self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        paths: &Arc<crate::analyzer::PinnedPathIndex>,
        cancellation: &crate::CancellationToken,
    ) -> Result<(), brokk_bifrost_store_api::error::StoreError> {
        LanguageAnalyzer::pin_source_bytes_for_view(
            self.inner.as_mut(),
            budget,
            paths,
            cancellation,
        )
    }

    pub(crate) fn pinned_source_bytes(
        &self,
    ) -> Option<&crate::analyzer::tree_sitter_analyzer::PinnedSourceBytes> {
        LanguageAnalyzer::pinned_source_bytes(self.inner.as_ref())
    }

    pub(crate) fn pins_source_against_live_disk(&self) -> bool {
        LanguageAnalyzer::pins_source_against_live_disk(self.inner.as_ref())
    }

    pub(crate) fn pinned_delegate_sources(
        &self,
    ) -> Option<(
        Arc<crate::analyzer::store::liveness::LiveSnapshot>,
        Arc<crate::analyzer::tree_sitter_analyzer::PinnedSourceBytes>,
    )> {
        LanguageAnalyzer::pinned_delegate_sources(self.inner.as_ref())
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        LanguageAnalyzer::import_analysis_provider(self.inner.as_ref())
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        LanguageAnalyzer::type_hierarchy_provider(self.inner.as_ref())
    }

    fn type_alias_provider(&self) -> Option<&dyn TypeAliasProvider> {
        LanguageAnalyzer::type_alias_provider(self.inner.as_ref())
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        LanguageAnalyzer::test_detection_provider(self.inner.as_ref())
    }

    fn should_receive_changed_file(&self, language: Language, file: &ProjectFile) -> bool {
        LanguageAnalyzer::should_receive_changed_file(self.inner.as_ref(), language, file)
    }

    pub(crate) fn update_all_with_membership(
        &self,
        progress: Option<BuildProgress>,
        membership: Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
    ) -> Self {
        Self {
            inner: self.inner.update_all_with_membership(progress, membership),
        }
    }
    fn with_generation_membership(
        &self,
        membership: Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
    ) -> Self {
        Self {
            inner: self.inner.with_generation_membership(membership),
        }
    }
    pub fn as_any(&self) -> &dyn std::any::Any {
        LanguageAnalyzer::as_any(self.inner.as_ref())
    }

    pub(crate) fn set_pinned_jvm_workspace_snapshots(
        &mut self,
        snapshots: Option<Arc<brokk_bifrost_store_api::snapshot::WorkspaceSnapshots>>,
        identities: Option<Arc<crate::analyzer::content_identity::WorkspaceContentIdentities>>,
    ) {
        LanguageAnalyzer::set_pinned_jvm_workspace_snapshots(
            self.inner.as_mut(),
            snapshots,
            identities,
        );
    }
}

/// Construct the concrete analyzer serving `language`.
///
/// The language support owns concrete construction; the workspace owns liveness.
pub(crate) fn build_language_delegate(
    language: Language,
    project: Arc<dyn Project>,
    config: AnalyzerConfig,
    mut store_context: AnalyzerStoreContext,
    progress: Option<BuildProgress>,
) -> Result<AnalyzerDelegate, StoreError> {
    let _scope = profiling::scope(format!("WorkspaceAnalyzer::build[{language:?}]"));
    // Each delegate owns its language-specific live-path generation while all
    // delegates share the store and generation identities.
    #[cfg(any(test, feature = "test-support"))]
    let revalidate = store_context.live_paths.revalidates_delegates_for_test();
    #[cfg(not(any(test, feature = "test-support")))]
    let revalidate = false;
    store_context.live_paths = Arc::new(if revalidate {
        crate::analyzer::store::liveness::LivePathMap::default()
    } else {
        crate::analyzer::store::liveness::LivePathMap::trust_filesystem_generation()
    });
    // The workspace captured this generation's membership before the fan-out.
    // Mark it prepared so construction shares that listing instead of
    // enumerating the worktree again for every delegate.
    store_context.prepared_membership = store_context.membership.clone();
    crate::analyzer::languages::language_support_for_hook(language, "build_analyzer")
        .expect("Language::None is filtered before delegate build")
        .build_analyzer(project, config, store_context, progress)
}

/// Construction state retained by a workspace so an incremental update can
/// add a delegate for a language that was not present at startup.
///
/// A delegate owns a language-specific fork of `store_context.live_paths`, but
/// all delegates created for one workspace must continue to share the same
/// store, GC coordinator, liveness source, and analyzer configuration. Keeping
/// that state here avoids silently rebuilding a newly discovered language with
/// default configuration or an unrelated in-memory store. The initial build's
/// progress callback is deliberately absent: it belongs to that one build and
/// must neither be retained nor receive later incremental-work notifications.
#[derive(Clone)]
#[doc(hidden)]
pub struct WorkspaceBuildContext {
    project: Arc<dyn Project>,
    config: AnalyzerConfig,
    store_context: AnalyzerStoreContext,
    #[cfg(any(test, feature = "test-support"))]
    startup_oid_batches: Option<Arc<AtomicUsize>>,
    requested_languages: Option<BTreeSet<Language>>,
    not_selected_languages: Result<BTreeMap<Language, Option<StoreError>>, StoreError>,
    pub(crate) activation_catalog:
        Arc<std::sync::Mutex<Option<crate::analyzer::packs_document::WorkspaceActivationCatalog>>>,
    /// The verified selected configuration of this project view, per language
    /// set, computed once because a view's project does not change.
    import_graph_configuration: ImportGraphConfigurationMemo,
}

type ImportGraphConfigurationMemo = Arc<Mutex<HashMap<Vec<String>, Result<String, String>>>>;

impl WorkspaceBuildContext {
    pub(crate) fn new(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        store_context: AnalyzerStoreContext,
        requested_languages: Option<BTreeSet<Language>>,
    ) -> Self {
        let requested_languages = requested_languages.filter(|languages| !languages.is_empty());
        let not_selected_languages = Self::not_selected_languages(
            project.as_ref(),
            store_context.membership.as_deref(),
            requested_languages.as_ref(),
        );
        Self {
            project,
            config,
            store_context,
            #[cfg(any(test, feature = "test-support"))]
            startup_oid_batches: None,
            requested_languages,
            not_selected_languages,
            activation_catalog: Arc::new(std::sync::Mutex::new(None)),
            import_graph_configuration: Arc::default(),
        }
    }

    fn not_selected_languages(
        project: &dyn Project,
        membership: Option<&crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
        requested: Option<&BTreeSet<Language>>,
    ) -> Result<BTreeMap<Language, Option<StoreError>>, StoreError> {
        let Some(requested) = requested else {
            return Ok(BTreeMap::new());
        };
        let membership = membership.unwrap_or_else(|| {
            crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::unavailable()
                .as_ref()
        });
        let listing = membership
            .listing()
            .map_err(|_| membership.listing_failure())?;
        let candidates = listing
            .files()
            .iter()
            .map(language_for_file)
            .filter(|language| *language != Language::None && !requested.contains(language))
            .collect::<BTreeSet<_>>();
        Ok(candidates
            .into_iter()
            .filter_map(|language| {
                // File tools retain configured exclusions in the listing. Source
                // scope belongs to the Project, and metadata alone is not source.
                let selected = membership
                    .selected_files_of(language)
                    .map(Ok)
                    .unwrap_or_else(|| project.analyzable_files_from(listing.files(), language));
                match selected {
                    Ok(files) if files.is_empty() => None,
                    Ok(_) => Some((language, None)),
                    Err(error) => {
                        Some((
                            language,
                            Some(StoreError::from(error).context(format!(
                                "identifying unselected {language:?} source scope"
                            ))),
                        ))
                    }
                }
            })
            .collect())
    }

    pub(crate) fn require_workspace_languages(
        &self,
        languages: &[Language],
    ) -> Result<(), StoreError> {
        let classification = self.not_selected_languages.as_ref().map_err(Clone::clone)?;
        let not_selected = classification
            .keys()
            .copied()
            .filter(|language| languages.contains(language))
            .collect::<BTreeSet<_>>();
        if not_selected.is_empty() {
            return Ok(());
        }
        let error = StoreError::workspace_languages_not_selected(&not_selected);
        let scope_errors = classification
            .iter()
            .filter(|(language, _)| not_selected.contains(*language))
            .filter_map(|(language, error)| error.as_ref().map(|error| (*language, error)))
            .collect::<BTreeMap<_, _>>();
        Err(if scope_errors.is_empty() {
            error
        } else {
            error.context(format!(
                "source scope could not be certified: {scope_errors:?}"
            ))
        })
    }

    pub(crate) fn require_import_source_selection(
        &self,
        seed_files: Option<&[ProjectFile]>,
    ) -> Result<(), StoreError> {
        let languages = seed_files.map_or_else(
            || Language::ANALYZABLE.to_vec(),
            |files| files.iter().map(workspace_language_for_file).collect(),
        );
        self.require_workspace_languages(&languages)
            .inspect_err(|error| {
                crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(
                    QueryReadIncomplete::StoreFailure(error.clone()),
                );
            })
    }

    pub(crate) fn with_pinned_source_facade(&self, project: Arc<dyn Project>) -> Self {
        assert_eq!(
            self.project.root(),
            project.root(),
            "pinned facade must retain the generation root"
        );
        let mut context = self.clone();
        context.project = project;
        // The pinned facade serves configuration from the stored generation.
        // Fill its own memo through that facade: the original memo may have
        // been filled from live configuration.
        context.import_graph_configuration = Arc::default();
        context
    }

    #[doc(hidden)]
    pub fn project(&self) -> &Arc<dyn Project> {
        &self.project
    }

    /// The configuration this workspace was built from, which is where
    /// behavior a host selects (rather than a per-query budget) lives.
    pub(crate) fn config(&self) -> &AnalyzerConfig {
        &self.config
    }

    pub(crate) fn set_read_only_view(&mut self) {
        self.store_context.read_only_view = true;
        self.store_context.allow_hosted_writes = false;
        self.store_context.allow_pinned_resolution_backfill = false;
    }

    /// The store context every delegate of this workspace was built against.
    pub(crate) fn store_context(&self) -> &AnalyzerStoreContext {
        &self.store_context
    }

    pub(crate) fn retention_budget(
        &self,
    ) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
        self.store_context.store.retention_budget()
    }

    /// The languages this workspace was restricted to, or `None` for every
    /// language the project holds.
    pub(crate) fn requested_languages(&self) -> Option<&BTreeSet<Language>> {
        self.requested_languages.as_ref()
    }

    pub(crate) fn derived_layer_budget_bytes(&self) -> u64 {
        self.config.memo_cache_budget_bytes() / 8
    }

    /// The on-disk path of the analyzer store this workspace was built
    /// against, or `None` when the store lives only in memory.
    pub(crate) fn store_db_path(&self) -> Option<&std::path::Path> {
        self.store_context.store.db_path()
    }

    /// The analyzer store this workspace reads from and publishes to.
    ///
    /// Everything a workspace derives is keyed by content, so a caller that
    /// derives something of its own -- a policy evaluation unit -- publishes
    /// it into the same store rather than opening a second one that would have
    /// to be kept in step with this one.
    pub(crate) fn store(&self) -> &Arc<crate::analyzer::store::AnalyzerStore> {
        &self.store_context.store
    }

    fn read_import_graph(
        &self,
        languages: &[String],
        content_identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
        direction: crate::analyzer::PersistedImportDirection,
        files: &[ProjectFile],
        edge_limit: usize,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::analyzer::PersistedImportAdjacency>>
    {
        let paths = files
            .iter()
            .map(crate::path_utils::rel_path_string)
            .collect::<Vec<_>>();
        let store_direction = match direction {
            crate::analyzer::PersistedImportDirection::Forward => {
                crate::analyzer::store::WorkspaceImportDirection::Forward
            }
            crate::analyzer::PersistedImportDirection::Reverse => {
                crate::analyzer::store::WorkspaceImportDirection::Reverse
            }
        };
        // A view whose configuration cannot be verified admits no stored graph.
        let Ok(config_debug) = self.import_graph_config_debug(languages) else {
            return Ok(None);
        };
        let Some(read) = self.store_context.store.read_workspace_import_graph(
            &self.store_context.workspace_id,
            content_identity.as_bytes(),
            &config_debug,
            languages,
            store_direction,
            &paths,
            edge_limit,
        )?
        else {
            return Ok(None);
        };
        let mut by_file = files
            .iter()
            .cloned()
            .map(|file| (file, Vec::new()))
            .collect::<crate::hash::HashMap<_, _>>();
        let root_file = files.first();
        for (importer, target) in &read.edges {
            let (seed_path, adjacency_path) = match direction {
                crate::analyzer::PersistedImportDirection::Forward => (importer, target),
                crate::analyzer::PersistedImportDirection::Reverse => (target, importer),
            };
            let root_file = root_file.expect("stored adjacency rows require source seeds");
            by_file
                .entry(root_file.with_rel_path(std::path::PathBuf::from(seed_path)))
                .or_insert_with(Vec::new)
                .push(root_file.with_rel_path(std::path::PathBuf::from(adjacency_path)));
        }
        for adjacency in by_file.values_mut() {
            adjacency.sort();
            adjacency.dedup();
        }
        Ok(Some(crate::analyzer::PersistedImportAdjacency {
            rows_read: read.rows_read,
            by_file,
            gaps: read.gaps,
            gap_charges: read.gap_charges,
            exhausted: read.exhausted,
            retention_refused: read.retention_refused,
            reuse: read.reuse,
        }))
    }

    fn read_reverse_import_edges(
        &self,
        languages: &[String],
        content_identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
        files: &[ProjectFile],
        edge_limit: usize,
    ) -> brokk_bifrost_store_api::error::Result<Option<crate::analyzer::PersistedImportAdjacency>>
    {
        let paths = files
            .iter()
            .map(crate::path_utils::rel_path_string)
            .collect::<Vec<_>>();
        let Ok(config) = self.import_graph_config_debug(languages) else {
            return Ok(None);
        };
        let Some(read) = self
            .store_context
            .store
            .read_workspace_reverse_import_edges(
                &self.store_context.workspace_id,
                content_identity.as_bytes(),
                &config,
                languages,
                &paths,
                edge_limit,
            )?
        else {
            return Ok(None);
        };
        let mut by_file = files
            .iter()
            .cloned()
            .map(|file| (file, Vec::new()))
            .collect::<crate::hash::HashMap<_, _>>();
        if let Some(root) = files.first() {
            for (importer, target) in &read.edges {
                by_file
                    .entry(root.with_rel_path(std::path::PathBuf::from(target)))
                    .or_default()
                    .push(root.with_rel_path(std::path::PathBuf::from(importer)));
            }
        }
        for entries in by_file.values_mut() {
            entries.sort();
            entries.dedup();
        }
        Ok(Some(crate::analyzer::PersistedImportAdjacency {
            rows_read: read.rows_read,
            by_file,
            gaps: read.gaps,
            gap_charges: read.gap_charges,
            exhausted: read.exhausted,
            retention_refused: read.retention_refused,
            reuse: read.reuse,
        }))
    }

    /// The analyzer configuration plus the verified selected configuration
    /// inputs of these languages, listed or not: each input's workspace path
    /// and the raw identity of the bytes this view selects, sorted. A stored
    /// graph is admitted only under the same inputs. An input that cannot be
    /// discovered or read through the selected view (refused, nonregular,
    /// indeterminate) is an error, never a missing input or an empty digest.
    fn import_graph_config_debug(
        &self,
        languages: &[String],
    ) -> crate::analyzer::store::Result<String> {
        let mut memo = self
            .import_graph_configuration
            .lock()
            .expect("import graph configuration memo poisoned");
        let signature = memo
            .entry(languages.to_vec())
            .or_insert_with(|| {
                self.selected_configuration_signature(languages)
                    .map_err(|error| error.to_string())
            })
            .clone();
        signature.map_err(StoreError::new)
    }

    fn selected_configuration_signature(&self, languages: &[String]) -> std::io::Result<String> {
        use crate::analyzer::store::WorkspaceConfigurationInput;
        let project = self.project.as_ref();
        without_project_reads(|| {
            let files = project.authoritative_files()?;
            let mut inputs = BTreeSet::new();
            for language in Language::ANALYZABLE.iter().copied().filter(|language| {
                languages
                    .iter()
                    .any(|label| label == language.config_label())
            }) {
                inputs.extend(
                    files
                        .iter()
                        .filter(|file| {
                            WorkspaceConfigurationInput::is_native_input(language, file.rel_path())
                        })
                        .cloned(),
                );
                WorkspaceConfigurationInput::include_native_metadata_paths(
                    project,
                    &files,
                    language,
                    &mut inputs,
                )?;
            }
            let mut hasher = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"bifrost-import-graph-configuration:v1",
            );
            // BTreeSet order is the deterministic path order.
            for file in &inputs {
                let snapshot = crate::analyzer::store::workspace_inputs::metadata_project(
                    project,
                    file.rel_path(),
                )
                .read_file_snapshot(file)?;
                hasher.field("path", crate::path_utils::rel_path_string(file).as_bytes());
                hasher.field("oid", snapshot.oid().as_bytes());
            }
            let digest = hasher.finish();
            Ok(format!(
                "{:?}|configuration:{}",
                self.config,
                digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ))
        })
    }

    fn import_graph_resolver_identity(
        &self,
        languages: &[String],
    ) -> brokk_bifrost_store_api::error::Result<[u8; 32]> {
        self.store_context.store.workspace_import_resolver_identity(
            self.import_graph_config_debug(languages)?,
            languages,
        )
    }

    fn plan_import_graph_refresh(
        &self,
        content_identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
        resolver_identity: &[u8; 32],
        sources: &[crate::analyzer::store::WorkspaceImportGraphSource],
    ) -> brokk_bifrost_store_api::error::Result<
        crate::analyzer::store::WorkspaceImportGraphRefreshPlan,
    > {
        self.store_context
            .store
            .plan_workspace_import_graph_refresh(
                &self.store_context.workspace_id,
                content_identity.as_bytes(),
                resolver_identity,
                sources,
            )
    }

    // Each value is an independent input to this one atomic publication.
    #[allow(clippy::too_many_arguments)]
    fn advance_import_graph_identity(
        &self,
        content_identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
        resolver_identity: &[u8; 32],
        plan: &crate::analyzer::store::WorkspaceImportGraphRefreshPlan,
        sources: &[crate::analyzer::store::WorkspaceImportGraphSource],
    ) -> brokk_bifrost_store_api::error::Result<bool> {
        self.store_context
            .store
            .advance_workspace_import_graph_identity(
                &self.store_context.workspace_id,
                content_identity.as_bytes(),
                resolver_identity,
                plan,
                sources,
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_import_graph_refresh(
        &self,
        content_identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
        resolver_identity: &[u8; 32],
        plan: &crate::analyzer::store::WorkspaceImportGraphRefreshPlan,
        source_count: usize,
        sources: &[crate::analyzer::store::WorkspaceImportGraphSource],
        edges: &[crate::analyzer::PersistedImportEdge],
        dependencies: &[crate::analyzer::PersistedImportDependencies],
    ) -> brokk_bifrost_store_api::error::Result<bool> {
        let edges = edges
            .iter()
            .map(|edge| crate::analyzer::store::WorkspaceImportGraphEdge {
                importer_path: crate::path_utils::rel_path_string(&edge.importer),
                import_ordinal: edge.import_ordinal,
                target_path: crate::path_utils::rel_path_string(&edge.target),
                provenance_json: edge.provenance_json.clone(),
                route_dependencies: edge.route_dependencies.clone(),
            })
            .collect::<Vec<_>>();
        let dependencies = dependencies
            .iter()
            .map(
                |dependency| crate::analyzer::store::WorkspaceImportGraphDependencies {
                    importer_path: crate::path_utils::rel_path_string(&dependency.importer),
                    lookups: dependency
                        .facts
                        .lookups
                        .iter()
                        .map(|lookup| {
                            (
                                lookup.import_ordinal,
                                crate::path_utils::rel_path_string(&lookup.consulted_file),
                                lookup.name.clone(),
                            )
                        })
                        .collect(),
                    missing_module_path_keys: dependency.facts.missing_module_path_keys.clone(),
                },
            )
            .collect::<Vec<_>>();
        self.store_context
            .store
            .publish_workspace_import_graph_refresh(
                &self.store_context.workspace_id,
                content_identity.as_bytes(),
                resolver_identity,
                plan,
                source_count,
                sources,
                &edges,
                &dependencies,
            )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_startup_oid_batch_counter_for_test(
        mut self,
        counter: Option<Arc<AtomicUsize>>,
    ) -> Self {
        self.startup_oid_batches = counter;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn startup_oid_batch_count_for_test(&self) -> usize {
        self.startup_oid_batches
            .as_ref()
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    fn allows_language(&self, language: Language) -> bool {
        language != Language::None
            && self
                .requested_languages
                .as_ref()
                .is_none_or(|languages| languages.contains(&language))
    }

    pub(crate) fn allowed_languages_for_files<'file>(
        &self,
        files: impl Iterator<Item = &'file ProjectFile>,
    ) -> BTreeSet<Language> {
        files
            .map(workspace_language_for_file)
            .filter(|language| self.allows_language(*language))
            .collect()
    }

    pub(crate) fn changed_languages(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
    ) -> BTreeSet<Language> {
        self.allowed_languages_for_files(changed_files.iter().filter(|file| {
            crate::path_utils::project_path_present(&*self.project, file.rel_path())
        }))
    }

    /// The workspace listing read an update takes once: the languages it keeps
    /// alive come from its files, and its delegates certify from the whole of it.
    pub(crate) fn project_listing(
        &self,
    ) -> std::io::Result<(BTreeSet<Language>, ObservedWorkspaceFileListing)> {
        let observed = brokk_bifrost_core::analyzer::project::publishing_workspace_listing(|| {
            self.project.all_files_with_ignore_observation()
        })?;
        Ok((
            self.allowed_languages_for_files(observed.listing.files().iter()),
            observed,
        ))
    }

    pub(crate) fn with_membership(
        &self,
        membership: Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
    ) -> Arc<Self> {
        let mut next = self.clone();
        next.store_context.workspace_listing_complete = membership.listing().is_ok();
        next.not_selected_languages = Self::not_selected_languages(
            next.project.as_ref(),
            Some(&membership),
            next.requested_languages.as_ref(),
        );
        next.store_context.membership = Some(membership);
        next.store_context.workspace_snapshot = None;
        next.import_graph_configuration = Arc::default();
        Arc::new(next)
    }

    pub(crate) fn build_delegate(
        &self,
        language: Language,
    ) -> Result<AnalyzerDelegate, StoreError> {
        self.build_delegate_with_progress(language, None)
    }

    pub(crate) fn build_delegate_with_progress(
        &self,
        language: Language,
        progress: Option<BuildProgress>,
    ) -> Result<AnalyzerDelegate, StoreError> {
        debug_assert!(self.allows_language(language));
        // Each lazy build is its own fan-out. Sharing the retained context's
        // abort would let a panic or abort while building one newly discovered
        // language stop an unrelated lazy build, and would let it stop a
        // pinned view that shares this context, so this delegate takes a
        // private one.
        let mut store_context = self.store_context.clone();
        store_context.build_abort = Arc::new(crate::analyzer::BuildAbort::default());
        build_language_delegate(
            language,
            Arc::clone(&self.project),
            self.config.clone(),
            store_context,
            progress,
        )
    }
}

/// Whether `file` is a configuration input of `language`'s analyzer: a file
/// that is not a source of that language but changes what its analyzer
/// publishes, such as `Cargo.toml` for Rust, `tsconfig.json` for TypeScript,
/// or the JVM toolchain document. This includes every input the store captures
/// as selected configuration, which may be a dotfile the ordinary listing
/// omits. The workspace analyzer routes an edit to such a file to the
/// language's delegate, and the MCP file watcher watches every directory that
/// holds one, so both sides must agree on this one predicate.
pub fn is_language_configuration_input(language: Language, file: &ProjectFile) -> bool {
    crate::analyzer::languages::language_support_for_hook(language, "is_configuration_input")
        .is_some_and(|support| support.is_configuration_input(file))
        || crate::analyzer::store::WorkspaceConfigurationInput::is_native_input(
            language,
            file.rel_path(),
        )
}

/// Whether `file` is a workspace signature file of `language`, such as a
/// Ruby `sig/**/*.rbs` file (#12967). It is not a source and not a
/// configuration input: the delegate publishes its facts and updates its
/// signature inventory without a rebuild. The workspace analyzer routes an
/// edit to one to the delegate, and the MCP file watcher watches every
/// directory that holds one.
pub fn is_language_signature_input(language: Language, file: &ProjectFile) -> bool {
    crate::analyzer::languages::language_support_for_hook(language, "is_signature_input")
        .is_some_and(|support| support.is_signature_input(file))
}

/// The workspace-relative directory a file watcher watches recursively for
/// the signature input `file` of `language`; see
/// [`is_language_signature_input`].
pub fn language_signature_input_root(
    language: Language,
    file: &ProjectFile,
) -> Option<std::path::PathBuf> {
    crate::analyzer::languages::language_support_for_hook(language, "signature_input_root")
        .and_then(|support| support.signature_input_root(file))
}

fn group_files_by_language(
    files: &[ProjectFile],
    mut language_for: impl FnMut(&ProjectFile) -> Language,
) -> BTreeMap<Language, Vec<ProjectFile>> {
    let mut grouped: BTreeMap<Language, Vec<ProjectFile>> = BTreeMap::new();
    for file in files {
        grouped
            .entry(language_for(file))
            .or_default()
            .push(file.clone());
    }
    grouped
}

fn delegate_or_default<T>(
    delegate: Option<&AnalyzerDelegate>,
    query: impl FnOnce(&dyn IAnalyzer) -> T,
) -> T
where
    T: Default,
{
    delegate
        .map(|delegate| query(delegate.analyzer()))
        .unwrap_or_default()
}

pub struct MultiAnalyzer {
    pub(crate) preparation_owner: Option<std::sync::Weak<super::WorkspaceAnalyzer>>,
    pub(crate) generation_snapshot:
        Option<brokk_bifrost_core::budgeted_value_cache::GenerationSnapshot>,
    pub(crate) pending_updates: BTreeSet<ProjectFile>,
    // A failed full capture owes all changes, including paths no watcher reported.
    pub(crate) full_refresh_pending: bool,
    update_error: Option<brokk_bifrost_store_api::error::StoreError>,
    delegates: BTreeMap<Language, AnalyzerDelegate>,
    build_context: Option<Arc<WorkspaceBuildContext>>,
    #[doc(hidden)]
    pub snapshot_caches: Arc<crate::analyzer::AnalyzerSnapshotCaches>,
    derived_layer_budget_bytes: u64,
    query_contexts: Arc<Mutex<Vec<Arc<crate::analyzer::AnalyzerQueryContext>>>>,
    request_memo_owner_id: u64,
    inventory_listing_complete: std::sync::OnceLock<bool>,
    /// How many of the open query contexts carry a read ledger. Tracks
    /// `query_contexts`, which a clone starts empty, so it is minted fresh per
    /// clone rather than shared.
    attached_read_ledgers: Arc<AtomicUsize>,
    // The composite pinned facade has its own slot, distinct from the
    // delegates and the live project; its reads join these query contexts too.
    pinned_project_reads: Option<super::tree_sitter_analyzer::ProjectReadRegistry>,
    /// One delegate's own file list is already sorted and single-language;
    /// `analyzed_files_for_language`'s override only has to look it up, but
    /// still re-sorted it on every call until this memoized it (bifrost#15).
    /// Shared like `snapshot_caches`: cloned by reference across a clone of
    /// the same snapshot, rebuilt fresh whenever the snapshot itself is.
    analyzed_files_by_language: Arc<GenerationListingCache>,
    /// Calls to `resolve_definition_batch_with_source` recorded against this
    /// exact analyzer instance. That function receives whatever `&dyn
    /// IAnalyzer` its caller was given -- for a workspace, this `MultiAnalyzer`
    /// itself, not one of its per-language delegates -- so the count belongs
    /// here rather than being summed from `delegates` the way most other
    /// test-hook counters are. Kept per instance (not a process-wide static)
    /// so a batching test can read it from its own analyzer without another
    /// concurrently running test inflating the count (issue #3010).
    resolve_definition_batch_with_source_call_count: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    jvm_reverse_group_builds: Arc<AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    operand_probe_action: Arc<AtomicU8>,
    /// Runs once at the start of the next cold listing fill, after the
    /// request's probe found nothing and before it acquires the flight. A test
    /// uses it to stand for another request that publishes in between.
    #[cfg(any(test, feature = "test-support"))]
    before_listing_fill_hook: Arc<ListingFillHook>,
    /// Runs once inside the single-flight *leader*, after the listing is
    /// derived and before the leader publishes or abandons it. A test uses it
    /// to hold the leader across a follower's join and cancellation.
    #[cfg(any(test, feature = "test-support"))]
    before_listing_publish_hook: Arc<ListingFillHook>,
    #[cfg(any(test, feature = "test-support"))]
    empty_operand_probe_shortcut_count: Arc<AtomicUsize>,
}

#[cfg(any(test, feature = "test-support"))]
impl Default for MultiAnalyzer {
    fn default() -> Self {
        Self::new(BTreeMap::new())
    }
}

impl Clone for MultiAnalyzer {
    fn clone(&self) -> Self {
        Self {
            preparation_owner: self.preparation_owner.clone(),
            generation_snapshot: self.generation_snapshot.clone(),
            pending_updates: self.pending_updates.clone(),
            full_refresh_pending: self.full_refresh_pending,
            update_error: self.update_error.clone(),
            delegates: self.delegates.clone(),
            build_context: self.build_context.clone(),
            snapshot_caches: Arc::clone(&self.snapshot_caches),
            derived_layer_budget_bytes: self.derived_layer_budget_bytes,
            query_contexts: Arc::new(Mutex::new(Vec::new())),
            request_memo_owner_id: super::i_analyzer::next_request_memo_owner_id(),
            inventory_listing_complete: self.inventory_listing_complete.clone(),
            attached_read_ledgers: Arc::new(AtomicUsize::new(0)),
            pinned_project_reads: self.pinned_project_reads.clone(),
            analyzed_files_by_language: Arc::clone(&self.analyzed_files_by_language),
            resolve_definition_batch_with_source_call_count: Arc::clone(
                &self.resolve_definition_batch_with_source_call_count,
            ),
            #[cfg(any(test, feature = "test-support"))]
            jvm_reverse_group_builds: Arc::clone(&self.jvm_reverse_group_builds),
            #[cfg(any(test, feature = "test-support"))]
            operand_probe_action: Arc::clone(&self.operand_probe_action),
            #[cfg(any(test, feature = "test-support"))]
            before_listing_fill_hook: Arc::clone(&self.before_listing_fill_hook),
            #[cfg(any(test, feature = "test-support"))]
            before_listing_publish_hook: Arc::clone(&self.before_listing_publish_hook),
            #[cfg(any(test, feature = "test-support"))]
            empty_operand_probe_shortcut_count: Arc::clone(
                &self.empty_operand_probe_shortcut_count,
            ),
        }
    }
}

/// The storage languages whose delegates a composite workspace pins together.
const JVM_LANGUAGES: [(Language, &str); 3] = [
    (Language::Java, "java"),
    (Language::Kotlin, "kotlin"),
    (Language::Scala, "scala"),
];

/// The combined Java/Kotlin/Scala snapshot map across every present JVM
/// delegate, including siblings whose own delegate did not publish.
fn combined_jvm_workspace_snapshots(
    delegates: &BTreeMap<Language, AnalyzerDelegate>,
) -> brokk_bifrost_store_api::snapshot::WorkspaceSnapshots {
    let mut combined = brokk_bifrost_store_api::snapshot::WorkspaceSnapshots::default();
    for &(language, storage_language) in &JVM_LANGUAGES {
        if let Some(delegate) = delegates.get(&language)
            && let Some(selected) = delegate.analyzer().selected_workspace_snapshots_for_reads()
            && let Some(snapshot) = selected.get(storage_language)
        {
            combined.insert(storage_language.to_owned(), snapshot.clone());
        }
    }
    combined
}

fn install_pinned_jvm_workspace_snapshots(
    delegates: &mut BTreeMap<Language, AnalyzerDelegate>,
    combined: brokk_bifrost_store_api::snapshot::WorkspaceSnapshots,
) {
    // Pair the identities of this generation with the selected snapshots. A
    // missing delegate identity refuses scope verification instead of attesting
    // only a subset of the selected realm.
    let identities = JVM_LANGUAGES
        .iter()
        .filter_map(|(language, _)| delegates.get(language))
        .map(|delegate| delegate.analyzer().workspace_content_identities())
        .collect::<Option<Vec<_>>>()
        .map(|all| {
            Arc::new(
                crate::analyzer::content_identity::WorkspaceContentIdentities::new(
                    all.into_iter().flat_map(|ids| ids.entries().to_vec()),
                ),
            )
        });
    let pinned = Arc::new(combined);
    for &(language, _) in &JVM_LANGUAGES {
        if let Some(delegate) = delegates.get_mut(&language) {
            delegate
                .set_pinned_jvm_workspace_snapshots(Some(Arc::clone(&pinned)), identities.clone());
        }
    }
}

impl MultiAnalyzer {
    fn missing_dependency_evidence_ecosystems(&self, ecosystems: &[String]) -> Vec<String> {
        crate::analyzer::i_analyzer::missing_dependency_evidence_ecosystems(
            ecosystems,
            &self.languages(),
        )
    }

    /// Arm `hook` to run once at the start of the next cold listing fill.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_before_listing_fill_hook_for_test(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .before_listing_fill_hook
            .lock()
            .expect("listing fill hook mutex poisoned") = Some(Box::new(hook));
    }

    /// Arm `hook` to run once inside the next single-flight listing leader,
    /// after the derivation and before publication. This is where a test can
    /// hold a leader while a follower joins its flight and then cancel the
    /// leader's operation.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_before_listing_publish_hook_for_test(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .before_listing_publish_hook
            .lock()
            .expect("listing publish hook mutex poisoned") = Some(Box::new(hook));
    }

    /// The analyzed files of each of `languages`, in order, each sorted.
    ///
    /// A language this request already holds (a delegate memo, derived or
    /// seeded) answers from it. Otherwise a retained listing whose in-memory
    /// basis still holds is validated against the store with ONE read
    /// transaction for every such language, then adopted; anything that fails
    /// either check is dropped and derived cold once. A language whose fence
    /// fails refills by itself and never costs another language its listing.
    fn language_listings(&self, languages: &[Language]) -> Vec<Vec<ProjectFile>> {
        // The request's own deadline, never the uncancellable default: a
        // listing read waiting on another request's flight must stop when this
        // request does, and must not inherit a sibling operation's token.
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        let mut answers: Vec<Option<Vec<ProjectFile>>> = vec![None; languages.len()];
        let mut probes: Vec<(
            usize,
            brokk_bifrost_core::retention_budget::BudgetedValue<RetainedListing>,
        )> = Vec::new();
        // A requested language with no installed delegate has no listing of
        // its own to name, and its single-language scope key would carry the
        // unattested identity that verification rejects on every revision.
        // One scope over the requested and installed sets attests the present
        // delegates by the whole installed content and changes when an absent
        // requested delegate appears (#16598 review).
        if crate::analyzer::read_attribution_records_reads(|| self.read_ledger_attached())
            && !self.delegates.is_empty()
            && languages
                .iter()
                .any(|language| !self.delegates.contains_key(language))
        {
            let mut attested = languages.to_vec();
            attested.extend(self.delegates.keys().copied());
            attested.sort_unstable();
            attested.dedup();
            let key = self.workspace_scope_read_key(&attested);
            self.record_membership_read(key.clone());
            #[cfg(debug_assertions)]
            if let Some(keys) = crate::analyzer::i_analyzer::innermost_read_ledger() {
                debug_assert!(
                    keys.contains_read_key(&key),
                    "a listing over an absent requested language records its attested scope"
                );
            }
        }
        for (slot, language) in languages.iter().copied().enumerate() {
            let Some(delegate) = self.delegates.get(&language) else {
                answers[slot] = Some(Vec::new());
                continue;
            };
            // The membership obligation is independent of a read ledger: a
            // listing served from a retained entry still depends on the
            // selected source inventory. Take the language, not a composite
            // scope key, which visits every delegate (#16598 review).
            self.record_membership_language_obligation(language);
            if crate::analyzer::read_attribution_records_reads(|| self.read_ledger_attached()) {
                let key = self.workspace_scope_read_key(&[language]);
                self.record_membership_read(key.clone());
                #[cfg(debug_assertions)]
                if let Some(keys) = crate::analyzer::i_analyzer::innermost_read_ledger() {
                    debug_assert!(
                        keys.contains_read_key(&key),
                        "language listing hits retain their scope"
                    );
                }
            }
            let Some(index) = Self::listing_index(delegate, language) else {
                let mut files = delegate.analyzer().analyzed_files();
                files.sort();
                answers[slot] = Some(files);
                continue;
            };
            let key = LanguageCacheKey(language);
            let retained = self
                .analyzed_files_by_language
                .get_ready(&key, &cancellation);
            if let Some(held) = index.request_listing() {
                // The request already holds this listing. It needs no fence
                // when it is the very one the retained entry was seeded from,
                // or when nothing could retain it. Otherwise a delegate read
                // derived it first this request: replace the retained entry
                // with it (a memo hit) rather than leave the language cold
                // for every later request.
                let seeded = retained.as_ref().is_some_and(|entry| {
                    matches!(
                        (&entry.retention, &held.retention),
                        (Some(left), Some(right)) if Arc::ptr_eq(left, right)
                    )
                });
                if seeded || held.retention.is_none() {
                    // Every fill sorts, so the order never depends on which
                    // caller derived the memo.
                    debug_assert!(held.files.is_sorted(), "request listings are sorted");
                    answers[slot] = Some(held.files);
                } else {
                    self.analyzed_files_by_language.invalidate(&key);
                }
                continue;
            }
            match retained {
                Some(entry)
                    if entry
                        .retention
                        .as_ref()
                        .is_some_and(|retention| index.listing_basis_current(retention)) =>
                {
                    probes.push((slot, entry));
                }
                Some(_) => self.analyzed_files_by_language.invalidate(&key),
                None => {}
            }
        }
        let accepted =
            self.fence_listings(&probes.iter().map(|(_, entry)| &**entry).collect::<Vec<_>>());
        for ((slot, entry), accepted) in probes.into_iter().zip(accepted) {
            let language = languages[slot];
            if accepted {
                let index = Self::listing_index(&self.delegates[&language], language)
                    .expect("a probed language has a listing index");
                answers[slot] = Some(Self::adopt_listing(index, &entry));
            } else {
                self.analyzed_files_by_language
                    .invalidate(&LanguageCacheKey(language));
            }
        }
        languages
            .iter()
            .copied()
            .zip(answers)
            .map(|(language, answer)| {
                answer.unwrap_or_else(|| self.fill_language_listing(language))
            })
            .collect()
    }

    /// The union of `languages`' listings, sorted and deduplicated exactly as
    /// [`Self::analyzed_files`] does for the whole workspace.
    fn combined_language_listings(&self, languages: &[Language]) -> Vec<ProjectFile> {
        let mut files: Vec<ProjectFile> = self
            .language_listings(languages)
            .into_iter()
            .flatten()
            .collect();
        files.sort();
        files.dedup();
        files
    }

    fn listing_index(
        delegate: &AnalyzerDelegate,
        language: Language,
    ) -> Option<&dyn crate::analyzer::read_verification::WorkspaceFactIndex> {
        delegate
            .analyzer()
            .workspace_fact_indexes()
            .into_iter()
            .find(|index| index.fact_index_language() == language)
    }

    /// Validate every probed retained listing against the store in one read
    /// transaction per store, returning whether each still holds: no expected
    /// generation moved, every listed key is still published and no omitted
    /// candidate has become published.
    fn fence_listings(&self, probes: &[&RetainedListing]) -> Vec<bool> {
        let retention_of = |probe: usize| {
            probes[probe]
                .retention
                .as_ref()
                .expect("a probed listing carries its retention")
        };
        let mut accepted = vec![false; probes.len()];
        let mut groups: Vec<(Arc<crate::analyzer::store::AnalyzerStore>, Vec<usize>)> = Vec::new();
        for probe in 0..probes.len() {
            // A store that has been dropped leaves its probes rejected.
            let Some(store) = retention_of(probe).store.upgrade() else {
                continue;
            };
            match groups
                .iter_mut()
                .find(|(known, _)| Arc::ptr_eq(known, &store))
            {
                Some((_, members)) => members.push(probe),
                None => groups.push((store, vec![probe])),
            }
        }
        for (store, members) in groups {
            let inputs = members
                .iter()
                .map(|&probe| {
                    let retention = retention_of(probe);
                    brokk_bifrost_store_api::traits::ListingFenceInput {
                        generations: &retention.generations,
                        keys: &retention.keys,
                    }
                })
                .collect::<Vec<_>>();
            // A failed fence leaves every member rejected. Each then refills
            // cold, and that read reports its own store failure on the
            // language that suffered it.
            let Ok(answer) = store.listing_fence(&inputs) else {
                continue;
            };
            for (&probe, moved) in members.iter().zip(&answer.generation_moved) {
                let retention = retention_of(probe);
                let (listed, omitted) = retention.keys.split_at(retention.listed);
                accepted[probe] = !moved
                    && listed.iter().all(|key| answer.present.contains(key))
                    && omitted.iter().all(|key| !answer.present.contains(key));
            }
        }
        accepted
    }

    /// Replay the derivation's reads into this request and seed its delegate
    /// memo, so the request's other listing reads are memo hits.
    fn adopt_listing(
        index: &dyn crate::analyzer::read_verification::WorkspaceFactIndex,
        entry: &RetainedListing,
    ) -> Vec<ProjectFile> {
        entry.receipt.replay();
        if let Some(retention) = &entry.retention {
            index.seed_analyzed_listing(&entry.files, retention, &entry.receipt);
        }
        entry.files.clone()
    }

    /// Derive `language`'s listing cold, once across concurrent requests, and
    /// retain it when a later request can validate it.
    ///
    /// A listing this request did not derive itself (a value another request
    /// published between this request's probe and its acquisition, or a flight
    /// it joined) is another request's answer: it is adopted only if it carries
    /// a basis, the basis is current here and the store fence passes. Anything
    /// else, including every request-owned result, is derived again for this
    /// request alone, without replacing another request's entry.
    fn fill_language_listing(&self, language: Language) -> Vec<ProjectFile> {
        #[cfg(any(test, feature = "test-support"))]
        {
            // Taken before it runs: the hook may start another request, which
            // reaches this point again.
            let hook = self
                .before_listing_fill_hook
                .lock()
                .expect("listing fill hook mutex poisoned")
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let delegate = &self.delegates[&language];
        let index = Self::listing_index(delegate, language)
            .expect("a language without a listing index is answered uncached");
        let cancellation = self.active_query_cancellation().unwrap_or_default();
        let (acquisition, _) = self
            .analyzed_files_by_language
            .acquire(&LanguageCacheKey(language), &cancellation);
        match acquisition {
            brokk_bifrost_core::budgeted_value_cache::BudgetedValueAcquisition::Cached {
                value,
            } => {
                let current = value
                    .retention
                    .as_ref()
                    .is_some_and(|retention| index.listing_basis_current(retention))
                    && self.fence_listings(&[&*value])[0];
                if current {
                    return Self::adopt_listing(index, &value);
                }
                if matches!(
                    value,
                    brokk_bifrost_core::retention_budget::BudgetedValue::Retained(_)
                ) {
                    self.analyzed_files_by_language
                        .invalidate(&LanguageCacheKey(language));
                }
                let (answer, receipt) = self.derive_listing(delegate, index);
                receipt.replay();
                match answer {
                    Ok((files, _)) | Err((files, _)) => files,
                }
            }
            brokk_bifrost_core::budgeted_value_cache::BudgetedValueAcquisition::Leader {
                permit,
            } => {
                // A cancelled leader must release the single-flight slot
                // without publishing. Dropping the permit marks the flight
                // abandoned, so an uncancelled follower retries at once and
                // its complete listing is the one that is cached. This is the
                // first of two checks: the second closes the window between
                // the derivation finishing and the publication.
                if cancellation.is_cancelled() {
                    drop(permit);
                    self.record_query_incomplete(QueryReadIncomplete::Cancelled);
                    return Vec::new();
                }
                let (answer, receipt) = self.derive_listing(delegate, index);
                #[cfg(any(test, feature = "test-support"))]
                {
                    // A test can hold the leader here to observe a follower
                    // joining the flight before this operation is cancelled.
                    let hook = self
                        .before_listing_publish_hook
                        .lock()
                        .expect("listing publish hook mutex poisoned")
                        .take();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                if cancellation.is_cancelled() {
                    drop(permit);
                    self.record_query_incomplete(QueryReadIncomplete::Cancelled);
                    return Vec::new();
                }
                let receipt = Arc::new(receipt);
                match answer {
                    Ok((files, Some(retention))) => {
                        let value = permit.publish_complete(RetainedListing {
                            files,
                            receipt,
                            retention: Some(retention),
                        });
                        value.receipt.replay();
                        value.files.clone()
                    }
                    Ok((files, None)) => {
                        let value = permit.publish_request_owned(RetainedListing {
                            files,
                            receipt,
                            retention: None,
                        });
                        value.receipt.replay();
                        value.files.clone()
                    }
                    Err((files, _)) => {
                        // Never retained: an incomplete fill is answered once.
                        receipt.replay();
                        if receipt.store_failed() {
                            // Concurrent waiters must not take this listing:
                            // dropping the permit sends each to read for
                            // itself and record its own store failure.
                            drop(permit);
                            files
                        } else {
                            permit
                                .publish_request_owned(RetainedListing {
                                    files,
                                    receipt,
                                    retention: None,
                                })
                                .files
                                .clone()
                        }
                    }
                }
            }
            brokk_bifrost_core::budgeted_value_cache::BudgetedValueAcquisition::Cancelled => {
                self.record_query_incomplete(QueryReadIncomplete::Cancelled);
                Vec::new()
            }
            brokk_bifrost_core::budgeted_value_cache::BudgetedValueAcquisition::Rejected => {
                // A follower whose leader could not answer reads for itself on
                // its next attempt; this attempt has no listing to report, and
                // reporting the leader's refusal as a complete empty listing
                // would be a false absence.
                self.record_query_incomplete(QueryReadIncomplete::Cancelled);
                Vec::new()
            }
        }
    }

    /// One cold derivation of `index`'s listing under a capture, sorted.
    /// `Ok` is a complete answer; `Err` is this request's best-effort one.
    fn derive_listing(
        &self,
        delegate: &AnalyzerDelegate,
        index: &dyn crate::analyzer::read_verification::WorkspaceFactIndex,
    ) -> (
        Result<DerivedListing, DerivedListing>,
        crate::analyzer::common::QueryCacheBuildReceipt,
    ) {
        crate::analyzer::common::capture_query_cache_build(self, || {
            crate::analyzer::common::complete_query_cache_fill(self, || {
                let listing = index.analyzed_listing().unwrap_or_else(|| {
                    crate::analyzer::read_verification::AnalyzedListing {
                        files: delegate.analyzer().analyzed_files(),
                        retention: None,
                    }
                });
                let mut files = listing.files;
                files.sort();
                (files, listing.retention)
            })
        })
    }

    /// Run one warm on every delegate in parallel, as maintenance with no
    /// query owner even on a request thread.
    fn warm_each_delegate(&self, warm: impl Fn(&dyn IAnalyzer) + Sync) {
        without_project_reads(|| {
            let _maintenance = brokk_bifrost_core::analyzer::carried_context::push(None);
            let carried_context =
                brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
            self.delegates
                .values()
                .collect::<Vec<_>>()
                .into_par_iter()
                .for_each(|delegate| {
                    carried_context.run(|| without_project_reads(|| warm(delegate.analyzer())))
                });
        })
    }

    #[track_caller]
    fn fallback_read_contexts(&self) -> Vec<Arc<crate::analyzer::AnalyzerQueryContext>> {
        if crate::analyzer::i_analyzer::has_read_attribution_ledgers() {
            Vec::new()
        } else {
            self.query_contexts
                .lock()
                .expect("multi-analyzer query context mutex poisoned")
                .clone()
        }
    }

    pub(crate) fn clone_for_read_attribution(&self) -> Self {
        let mut observer = self.clone();
        observer.query_contexts = Arc::clone(&self.query_contexts);
        observer.attached_read_ledgers = Arc::clone(&self.attached_read_ledgers);
        observer
    }

    pub(crate) fn update_all_with_progress(&self, progress: Option<BuildProgress>) -> Self {
        without_project_reads(|| {
            // Maintenance inputs have no query owner, even on a request thread.
            let _maintenance = brokk_bifrost_core::analyzer::carried_context::push(None);
            let project = self
                .build_context
                .as_ref()
                .map(|context| context.project.as_ref())
                .or_else(|| {
                    self.delegates
                        .values()
                        .next()
                        .map(|delegate| delegate.analyzer().project())
                });
            if let Some(project) = project {
                project.invalidate_cached_file_listing();
            }
            // One acquisition: the files and the rules selecting from them come
            // from the same walk, never a bare listing paired with a later
            // selection.
            let membership = match project {
                Some(project) => {
                    match brokk_bifrost_core::analyzer::project::publishing_workspace_listing(
                        || project.all_files_with_ignore_observation(),
                    ) {
                        Ok(observed) => {
                            crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::observe_captured(
                                observed,
                                project,
                                self.snapshot_caches.retention_budget(),
                            )
                        }
                        Err(error) => {
                            let mut failed = self.failed_update(error, &BTreeSet::new());
                            failed.full_refresh_pending = true;
                            return failed;
                        }
                    }
                }
                None => crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::new(
                    None,
                    self.snapshot_caches.retention_budget(),
                ),
            };
            self.rebuild_with_membership(progress, membership)
        })
    }

    pub(crate) fn with_generation_membership(
        &self,
        membership: Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
    ) -> Self {
        let mut next = self.clone();
        next.build_context = self
            .build_context
            .as_ref()
            .map(|context| context.with_membership(Arc::clone(&membership)));
        next.delegates = self
            .delegates
            .iter()
            .map(|(language, delegate)| {
                (
                    *language,
                    delegate.with_generation_membership(Arc::clone(&membership)),
                )
            })
            .collect();
        next
    }

    pub(crate) fn rebuild_with_membership(
        &self,
        progress: Option<BuildProgress>,
        membership: Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
    ) -> Self {
        if let Some(error) = membership.selection_error() {
            let mut failed = self.failed_update(std::io::Error::from(error), &BTreeSet::new());
            failed.full_refresh_pending = true;
            return failed;
        }
        without_project_reads(|| {
            let _maintenance = brokk_bifrost_core::analyzer::carried_context::push(None);
            let carried_context =
                brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
            let build_context = self
                .build_context
                .as_ref()
                .map(|context| context.with_membership(Arc::clone(&membership)));
            let mut delegates = self.delegates.clone();
            if let Some(context) = &build_context {
                let active_languages = membership
                    .listing()
                    .map(|listing| context.allowed_languages_for_files(listing.files().iter()))
                    .unwrap_or_default();
                delegates.retain(|language, _| active_languages.contains(language));
                for language in active_languages {
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        delegates.entry(language)
                    {
                        let delegate = match context
                            .build_delegate_with_progress(language, progress.clone())
                        {
                            Ok(delegate) => delegate,
                            Err(error) => {
                                let mut failed = self.clone();
                                failed.set_update_failure(error);
                                failed.full_refresh_pending = true;
                                return failed;
                            }
                        };
                        entry.insert(delegate);
                    }
                }
            }
            let delegates = delegates
                .iter()
                .collect::<Vec<_>>()
                .into_par_iter()
                .map(|(language, delegate)| {
                    carried_context.run(|| {
                        without_project_reads(|| {
                            (
                                *language,
                                if self.delegates.contains_key(language) {
                                    delegate.update_all_with_membership(
                                        progress.clone(),
                                        Arc::clone(&membership),
                                    )
                                } else {
                                    delegate.clone()
                                },
                            )
                        })
                    })
                })
                .collect();
            Self::new_with_build_context(delegates, self.derived_layer_budget_bytes, build_context)
                .with_snapshot_caches(self.snapshot_caches.carry_content_keyed_values_forward())
        })
    }

    fn prefetch_delegates(&self, fq_names: &[String]) {
        self.delegates
            .values()
            .for_each(|delegate| IAnalyzer::prefetch_definitions(delegate.analyzer(), fq_names));
    }

    #[cfg(any(test, feature = "test-support"))]
    fn delegate_test_hooks(
        &self,
    ) -> impl Iterator<Item = &dyn crate::analyzer::AnalyzerTestHooks> + '_ {
        self.delegates
            .values()
            .map(|delegate| delegate.analyzer().test_hooks())
    }

    #[cfg(any(test, feature = "test-support"))]
    fn sum_delegate_test_hook_counts(
        &self,
        count: impl Fn(&dyn crate::analyzer::AnalyzerTestHooks) -> usize,
    ) -> usize {
        self.delegate_test_hooks().map(count).sum()
    }

    /// The revisions every language delegate currently reads, one selection per
    /// delegate. A fence that must keep the pre-update revisions readable pins
    /// all of them, not only the one the read-certification accessor reports.
    pub(crate) fn delegate_selected_snapshots(
        &self,
    ) -> Vec<Arc<brokk_bifrost_store_api::snapshot::WorkspaceSnapshots>> {
        self.delegates
            .values()
            .filter_map(|delegate| delegate.analyzer().selected_workspace_snapshots_for_reads())
            .collect()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(delegates: BTreeMap<Language, AnalyzerDelegate>) -> Self {
        Self::new_with_derived_layer_budget(
            delegates,
            crate::analyzer::structural::derived_cache::SnapshotDerivedLayerCache::DEFAULT_CONSTRUCTION_LIMIT_BYTES,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new_with_derived_layer_budget(
        delegates: BTreeMap<Language, AnalyzerDelegate>,
        derived_layer_budget_bytes: u64,
    ) -> Self {
        Self::new_with_build_context(delegates, derived_layer_budget_bytes, None)
    }

    pub(crate) fn new_for_workspace(
        delegates: BTreeMap<Language, AnalyzerDelegate>,
        build_context: Arc<WorkspaceBuildContext>,
    ) -> Self {
        let derived_layer_budget_bytes = build_context.derived_layer_budget_bytes();
        Self::new_with_build_context(delegates, derived_layer_budget_bytes, Some(build_context))
    }

    fn new_with_build_context(
        mut delegates: BTreeMap<Language, AnalyzerDelegate>,
        derived_layer_budget_bytes: u64,
        build_context: Option<Arc<WorkspaceBuildContext>>,
    ) -> Self {
        Self::pin_jvm_workspace_snapshots(&mut delegates);
        let snapshot_caches = match &build_context {
            Some(context) => crate::analyzer::AnalyzerSnapshotCaches::new_with_budget(
                derived_layer_budget_bytes,
                context.retention_budget(),
            ),
            #[cfg(any(test, feature = "test-support"))]
            None => crate::analyzer::AnalyzerSnapshotCaches::new(derived_layer_budget_bytes),
            #[cfg(not(any(test, feature = "test-support")))]
            None => unreachable!("workspace analyzer requires a build context"),
        };
        #[cfg(any(test, feature = "test-support"))]
        let test_budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let budget = match &build_context {
            Some(context) => context.retention_budget(),
            #[cfg(any(test, feature = "test-support"))]
            None => &test_budget,
            #[cfg(not(any(test, feature = "test-support")))]
            None => unreachable!("workspace analyzer requires a build context"),
        };
        Self {
            preparation_owner: None,
            generation_snapshot: super::i_analyzer::current_generation_snapshot(),
            pending_updates: BTreeSet::new(),
            full_refresh_pending: build_context
                .as_ref()
                .is_some_and(|context| !context.store_context.workspace_listing_complete),
            update_error: None,
            delegates,
            build_context: build_context.clone(),
            snapshot_caches: Arc::new(snapshot_caches),
            derived_layer_budget_bytes,
            query_contexts: Arc::new(Mutex::new(Vec::new())),
            request_memo_owner_id: super::i_analyzer::next_request_memo_owner_id(),
            inventory_listing_complete: std::sync::OnceLock::new(),
            attached_read_ledgers: Arc::new(AtomicUsize::new(0)),
            pinned_project_reads: None,
            analyzed_files_by_language: Arc::new(GenerationListingCache {
                entries: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache::new(
                    budget.region("analysis.analyzed_files_by_language", None),
                ),
            }),
            resolve_definition_batch_with_source_call_count: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            jvm_reverse_group_builds: Arc::new(AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            operand_probe_action: Arc::new(AtomicU8::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            before_listing_fill_hook: Arc::new(Mutex::new(None)),
            #[cfg(any(test, feature = "test-support"))]
            before_listing_publish_hook: Arc::new(Mutex::new(None)),
            #[cfg(any(test, feature = "test-support"))]
            empty_operand_probe_shortcut_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Capture the combined Java/Kotlin/Scala snapshot map across every
    /// present JVM delegate and install it on each JVM delegate so query-time
    /// readers stay pinned to this composite generation even when a later
    /// candidate advances store heads (#15006).
    pub(crate) fn pin_jvm_workspace_snapshots(
        delegates: &mut BTreeMap<Language, AnalyzerDelegate>,
    ) {
        if !JVM_LANGUAGES
            .iter()
            .any(|(language, _)| delegates.contains_key(language))
        {
            return;
        }
        let combined = combined_jvm_workspace_snapshots(delegates);
        if combined.is_empty() {
            for &(language, _) in &JVM_LANGUAGES {
                if let Some(delegate) = delegates.get_mut(&language) {
                    delegate.set_pinned_jvm_workspace_snapshots(None, None);
                }
            }
            return;
        }
        install_pinned_jvm_workspace_snapshots(delegates, combined);
    }

    /// Install the JVM pin on a *pinned view*, including an empty map.
    ///
    /// A view with JVM delegates but no selected siblings is the authority for
    /// its generation: an empty pin says "this view selects no JVM revision",
    /// which is a different answer from whatever live heads say later. The
    /// ordinary composite keeps the non-empty-only rule above because a
    /// standalone JVM analyzer legitimately selects heads for its operation.
    pub(crate) fn pin_jvm_workspace_snapshots_for_view(
        delegates: &mut BTreeMap<Language, AnalyzerDelegate>,
    ) {
        if !JVM_LANGUAGES
            .iter()
            .any(|(language, _)| delegates.contains_key(language))
        {
            return;
        }
        let combined = combined_jvm_workspace_snapshots(delegates);
        install_pinned_jvm_workspace_snapshots(delegates, combined);
    }

    /// Adopt the previous generation's content-keyed workspace caches (#2449).
    fn with_snapshot_caches(mut self, caches: crate::analyzer::AnalyzerSnapshotCaches) -> Self {
        self.snapshot_caches = Arc::new(caches);
        self
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn remove_delegate_for_test(&mut self, language: Language) {
        assert!(self.delegates.remove(&language).is_some());
        self.reset_listing_cache();
    }

    pub fn delegates(&self) -> &BTreeMap<Language, AnalyzerDelegate> {
        &self.delegates
    }

    /// The delegates, for installing a pinned view's own generation-wide state
    /// (the composite JVM snapshot map) after cloning.
    pub(crate) fn delegates_mut(&mut self) -> &mut BTreeMap<Language, AnalyzerDelegate> {
        &mut self.delegates
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn test_pending_update_paths(&self) -> &BTreeSet<ProjectFile> {
        &self.pending_updates
    }

    pub(crate) fn clear_update_failure(&mut self) {
        self.update_error = None;
        self.pending_updates.clear();
    }

    pub(crate) fn set_update_failure(&mut self, error: crate::analyzer::store::StoreError) {
        self.update_error = Some(error);
    }

    pub(crate) fn source_publication_error(&self) -> Option<&crate::analyzer::store::StoreError> {
        self.delegates
            .values()
            .find_map(AnalyzerDelegate::source_publication_error)
            .or(self.update_error.as_ref())
    }

    pub(crate) fn has_update_failure(&self) -> bool {
        self.update_error.is_some()
    }

    pub(crate) fn failed_update(
        &self,
        error: impl Into<crate::analyzer::store::StoreError>,
        paths: &BTreeSet<ProjectFile>,
    ) -> Self {
        let mut failed = self.clone();
        failed.update_error = Some(error.into());
        failed.pending_updates.extend(paths.iter().cloned());
        failed
    }

    pub(crate) fn workspace_build_context(&self) -> Option<Arc<WorkspaceBuildContext>> {
        self.build_context.clone()
    }

    #[doc(hidden)]
    pub fn build_context(&self) -> Option<&WorkspaceBuildContext> {
        self.build_context.as_deref()
    }

    pub(crate) fn clone_for_pack_activation(&self) -> Self {
        let mut candidate = self.clone();
        candidate.preparation_owner = None;
        candidate.snapshot_caches = Arc::new(self.snapshot_caches.clone_for_pack_activation());
        for delegate in candidate.delegates.values_mut() {
            delegate.inner.detach_selected_workspace_snapshots();
        }
        candidate
    }

    #[cfg(any(test, feature = "test-support"))]
    fn reset_listing_cache(&mut self) {
        self.analyzed_files_by_language = Arc::new(GenerationListingCache {
            entries: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache::new(
                self.snapshot_caches
                    .retention_budget()
                    .region("analysis.analyzed_files_by_language", None),
            ),
        });
    }

    pub(crate) fn pinned_revision_blobs(&self) -> Option<crate::analyzer::RevisionBlobIdentities> {
        let sources = self
            .delegates
            .values()
            .filter_map(AnalyzerDelegate::pinned_delegate_sources)
            .collect::<Vec<_>>();
        if sources.is_empty() {
            return None;
        }
        let entries = sources
            .iter()
            .flat_map(|(snapshot, _)| {
                snapshot.all_paths().filter_map(|file| {
                    snapshot
                        .oid_for_path(file)
                        .map(|oid| (file.rel_path().to_path_buf(), oid))
                })
            })
            .collect();
        Some(crate::analyzer::RevisionBlobIdentities::closed_selection(
            entries,
        ))
    }

    /// Clone this workspace into a pinned view of its current generation.
    ///
    /// Only content-addressed products stay shared. Everything keyed by
    /// workspace or by request starts fresh, because the live analyzer may
    /// advance while this view answers:
    ///
    /// - each delegate detaches its selected-snapshot cell and build abort;
    /// - listing caches are shared only by views of this membership generation;
    /// - `inventory_listing_complete` remembers one enumeration's completeness;
    /// - `query_contexts` and `attached_read_ledgers` belong to the requests
    ///   that opened them, and a view is a different request;
    /// - `request_memo_owner_id` separates request-owned memo entries.
    pub(crate) fn clone_pinned_view(&self, allow_resolution_backfill: bool) -> Self {
        let mut view = self.clone();
        view.preparation_owner = None;
        if let Some(context) = &mut view.build_context {
            let store_context = &mut Arc::make_mut(context).store_context;
            store_context.read_only_view = true;
            store_context.allow_hosted_writes = false;
            store_context.allow_pinned_resolution_backfill = allow_resolution_backfill;
        }
        view.delegates = self
            .delegates
            .iter()
            .map(|(language, delegate)| {
                (
                    *language,
                    delegate.clone_pinned_view(allow_resolution_backfill),
                )
            })
            .collect();
        view.query_contexts = Arc::new(Mutex::new(Vec::new()));
        view.attached_read_ledgers = Arc::new(AtomicUsize::new(0));
        view.request_memo_owner_id = super::i_analyzer::next_request_memo_owner_id();
        view.inventory_listing_complete = std::sync::OnceLock::new();
        // A pinned view must answer its own JVM siblings, not whichever
        // heads the live composite would consult now.
        Self::pin_jvm_workspace_snapshots_for_view(&mut view.delegates);
        view
    }

    /// Capture each delegate's pinned source bytes for a view over a live
    /// project, after the delegates have been cloned into the view.
    pub(crate) fn pin_source_bytes_for_view(
        &mut self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        cancellation: &crate::CancellationToken,
    ) -> Result<Arc<crate::analyzer::PinnedPathIndex>, brokk_bifrost_store_api::error::StoreError>
    {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "pinning a tree view's source bytes was cancelled",
            ));
        }
        let listing = self.generation_membership().listing().cloned();
        // Immutable tree projects already serve their own paths and never
        // install a pinned facade, so do not duplicate their listing.
        let paths = if self.project().host_external_context().is_some() {
            crate::analyzer::PinnedPathIndex::new(
                self.project().root(),
                &Err(crate::analyzer::tree_sitter_analyzer::GenerationListingUnavailable),
                budget,
            )
        } else {
            let context = self
                .build_context()
                .expect("a pinned view has a build context")
                .store_context();
            let caches = context.shared_file_caches.get_or_init(|| {
                crate::analyzer::tree_sitter_analyzer::SharedAnalyzerFileCaches::new(
                    context.store.retention_budget(),
                )
            });
            crate::analyzer::PinnedPathIndex::from_frozen(
                listing
                    .as_ref()
                    .ok()
                    .map(|listing| {
                        caches.frozen_pinned_paths(self.project().root(), listing, cancellation)
                    })
                    .transpose()?,
                listing.as_ref().ok().map(|listing| {
                    (
                        listing,
                        self.generation_membership().listing_backing_charges(),
                    )
                }),
                budget,
            )
        };
        let refused = self
            .delegates
            .values()
            .flat_map(|delegate| delegate.analyzer().known_refused_sources())
            .map(|(_, entry)| entry.path().to_path_buf())
            .collect();
        paths.register_source_claims(self.delegates.keys().copied().collect(), refused);
        for delegate in self.delegates.values_mut() {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("pinning workspace view"));
            }
            delegate.pin_source_bytes_for_view(budget, &paths, cancellation)?;
        }
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("pinning workspace view"));
        }
        // A mixed-language workspace indexes each file in exactly one
        // delegate. The build context is what `analyzer.project()` consults for
        // listing, configuration and metadata reads, so its facade must carry
        // every delegate's identity source: installing only the first
        // delegate's facade made the other delegates' files unreadable even
        // though the pinned listing still held them.
        let sources = self
            .delegates
            .values()
            .filter_map(AnalyzerDelegate::pinned_delegate_sources)
            .collect::<Vec<_>>();
        if sources.is_empty() {
            return Ok(paths);
        }
        // This is the workspace generation's one listing. Its path index is
        // what makes path observations answer the pinned generation rather
        // than the successor working tree.
        let Some(context) = &self.build_context else {
            return Ok(paths);
        };
        let selections = self.delegate_selected_snapshots();
        let project =
            super::project_read_facade::with_pinned_sources_and_configuration_with_contract(
                Arc::clone(context.project()),
                listing,
                sources,
                Arc::clone(context.store()),
                &paths,
                selections
                    .iter()
                    .flat_map(|selection| selection.values().cloned()),
                self.generation_membership()
                    .configuration_omissions_complete(),
            );
        self.pinned_project_reads = Some(
            super::tree_sitter_analyzer::ProjectReadRegistry::new_with_variant(
                &project,
                self.project_variant_reader(),
            ),
        );
        self.build_context = Some(Arc::new(context.with_pinned_source_facade(project)));
        Ok(paths)
    }

    // Readers retain selected snapshots and weak owners, never an analyzer/project cycle.
    fn project_variant_reader(&self) -> super::tree_sitter_analyzer::ProjectVariantReader {
        let readers = self
            .delegates
            .iter()
            .filter_map(|(language, delegate)| {
                language
                    .uses_configured_parse_variants()
                    .then(|| {
                        delegate
                            .analyzer()
                            .project_parse_variant_reader()
                            .map(|reader| (*language, reader))
                    })
                    .flatten()
            })
            .collect::<BTreeMap<_, _>>();
        Arc::new(move |file| {
            if !file.language().uses_configured_parse_variants() {
                return Ok(Some(brokk_bifrost_core::gitblob::ParseVariant::Empty));
            }
            let Some(reader) = readers.get(&file.language()) else {
                return Ok(None);
            };
            reader(file)
        })
    }

    /// The first delegate's retained pin, when the view captured one.
    pub(crate) fn pinned_source_bytes(
        &self,
    ) -> Option<&crate::analyzer::tree_sitter_analyzer::PinnedSourceBytes> {
        self.delegates
            .values()
            .find_map(AnalyzerDelegate::pinned_source_bytes)
    }

    pub(crate) fn pins_source_against_live_disk(&self) -> bool {
        self.delegates
            .values()
            .any(AnalyzerDelegate::pins_source_against_live_disk)
    }

    /// The delegate language a file's queries route to.
    ///
    /// The extension registry answers for every file it names. A file it does
    /// not name may still be analyzed, because a language claimed it through
    /// its own imports (#1837): route those to the one language that infers
    /// claims, so a query positioned inside an adopted `.inc` reaches the
    /// analyzer that indexed it instead of falling off the routing table.
    ///
    /// An unclaimed-extension file that inference did NOT adopt routes to that
    /// same delegate and finds nothing there, which is the same empty answer it
    /// got when it routed nowhere. Synthetic `__bifrost__/` locators that no
    /// language claims by path are excluded so they route to no delegate
    /// (#16831); real-file dispatch is unchanged. Asking each delegate whether
    /// it analyzed the file would be exact, but that is a store round-trip on a
    /// path every query takes.
    ///
    /// CLAIMS SEAM: see [`crate::analyzer::languages::claim_inferring_languages`].
    /// With two inferring languages this must become a real lookup.
    pub(crate) fn dispatch_language(&self, file: &ProjectFile) -> Language {
        let language = language_for_file(file);
        if language != Language::None {
            return language;
        }
        if brokk_bifrost_core::analyzer::is_synthetic_locator_path(file.rel_path()) {
            return Language::None;
        }
        crate::analyzer::languages::claim_inferring_languages()
            .iter()
            .copied()
            .find(|language| self.delegates.contains_key(language))
            .unwrap_or(Language::None)
    }

    pub(crate) fn delegate_for_file(&self, file: &ProjectFile) -> Option<&AnalyzerDelegate> {
        self.delegates.get(&self.dispatch_language(file))
    }

    /// The prepared syntax the analysis walk holds for `file`. Only Rust
    /// answers today; the differential reads Rust files alone.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn prepared_syntax_for_test(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<crate::analyzer::tree_sitter_analyzer::PreparedSyntaxTree>> {
        let delegate = self.delegate_for_file(file)?;
        crate::analyzer::languages::language_support_for_hook(
            language_for_file(file),
            "prepared_syntax_for_test",
        )?
        .prepared_syntax_for_test(delegate, file)
    }

    fn delegate_for_procedure(
        &self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
    ) -> Option<&AnalyzerDelegate> {
        let file = crate::analyzer::semantic::type_flow::file_for_locator(
            workspace,
            procedure.semantics().locator(),
        )?;
        if procedure.artifact().key().mount()
            != crate::analyzer::semantic::WorkspaceMountId::from_root(file.root())
        {
            return None;
        }
        self.delegate_for_file(&file)
    }

    pub(crate) fn program_semantics_provider_for_file(
        &self,
        file: &ProjectFile,
    ) -> Option<&dyn crate::analyzer::semantic::ProgramSemanticsProvider> {
        self.program_semantics_provider_context_for_file(file)
            .map(|(_, provider)| provider)
    }

    pub(crate) fn program_semantics_provider_context_for_file(
        &self,
        file: &ProjectFile,
    ) -> Option<(
        &dyn IAnalyzer,
        &dyn crate::analyzer::semantic::ProgramSemanticsProvider,
    )> {
        let delegate = self.delegate_for_file(file)?;
        Some((delegate.analyzer(), delegate.program_semantics_provider()))
    }

    fn delegate_for_code_unit(&self, code_unit: &CodeUnit) -> Option<&AnalyzerDelegate> {
        self.delegate_for_file(code_unit.source())
    }

    /// Union one lookup's answer across every delegate.
    ///
    /// Rayon's fan-out from a thread that is not already a pool worker injects
    /// the job into the global pool and parks the caller on a latch until a
    /// worker picks it up. That round trip is pure overhead for a workspace with
    /// one language, which is one delegate and therefore one job, and every
    /// symbol lookup paid it (#2115). Run the query inline in that case and fan
    /// out only when there is more than one delegate to spread. Both arms share
    /// this one definition so their results cannot drift.
    fn merged_from_delegates(
        &self,
        query: impl Fn(&dyn IAnalyzer) -> BTreeSet<CodeUnit> + Sync,
    ) -> BTreeSet<CodeUnit> {
        if self.delegates.len() <= 1 {
            let mut merged = BTreeSet::new();
            for delegate in self.delegates.values() {
                merged.extend(query(delegate.analyzer()));
            }
            return merged;
        }
        let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        self.delegates
            .values()
            .collect::<Vec<_>>()
            .into_par_iter()
            .map(|delegate| context.run(|| query(delegate.analyzer())))
            .reduce(BTreeSet::new, |mut acc, found| {
                acc.extend(found);
                acc
            })
    }

    fn for_each_import_provider_group(
        &self,
        files: &[ProjectFile],
        cancellation: &crate::CancellationToken,
        mut visit: impl FnMut(&dyn ImportAnalysisProvider, &[ProjectFile]),
    ) {
        for (language, group) in group_files_by_language(files, language_for_file) {
            if cancellation.is_cancelled() {
                return;
            }
            let Some(provider) = self
                .delegates
                .get(&language)
                .and_then(AnalyzerDelegate::import_analysis_provider)
            else {
                continue;
            };
            visit(provider, &group);
        }
    }

    pub(crate) fn member_family_provider_for_code_unit(
        &self,
        member: &CodeUnit,
    ) -> Option<&dyn crate::analyzer::usages::MemberFamilyProvider> {
        self.delegate_for_code_unit(member)
            .and_then(|delegate| delegate.analyzer().member_family_provider())
    }

    fn any_delegate(&self, predicate: impl Fn(&AnalyzerDelegate) -> bool) -> bool {
        self.delegates.values().any(predicate)
    }
}

/// Preserve a delegate's local file edges and add only peer-language units.
/// When no file route exists, project every resolved unit to its source.
fn workspace_import_files(
    file: &ProjectFile,
    units: &HashSet<CodeUnit>,
    delegate_files: Option<HashSet<ProjectFile>>,
) -> HashSet<ProjectFile> {
    let mut files = match delegate_files {
        Some(mut files) => {
            files.extend(
                units
                    .iter()
                    .map(CodeUnit::source)
                    .filter(|source| source.declaration_language() != file.declaration_language())
                    .cloned(),
            );
            files
        }
        None => units.iter().map(|unit| unit.source().clone()).collect(),
    };
    files.remove(file);
    files
}

fn record_importer_lookup(
    analyzer: &dyn IAnalyzer,
    kind: crate::analyzer::read_ledger::LookupKind,
    target: &ProjectFile,
    referencing: &HashSet<ProjectFile>,
) {
    if crate::analyzer::read_attribution_records_reads(|| analyzer.read_ledger_attached()) {
        analyzer.record_read(crate::analyzer::read_ledger::ReadKey::lookup(
            kind,
            crate::analyzer::read_ledger::LookupQuestion::file(target),
            crate::analyzer::read_ledger::importer_answer_digest(referencing),
        ));
    }
}

impl MultiAnalyzer {
    /// Groupings built by this analyzer and its snapshot clones.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn jvm_reverse_group_builds(&self) -> usize {
        self.jvm_reverse_group_builds.load(Ordering::Relaxed)
    }

    /// Language-local indexes cover imports and same-package references, not
    /// fully qualified uses without an import (see Java and Kotlin import
    /// indexes). Same-package peers below are possible, not confirmed, users.
    /// Kotlin's internal JvmPackageName annotation is outside this model; see
    /// JetBrains/kotlin libraries/stdlib/jvm/runtime/kotlin/jvm/annotations/
    /// JvmPlatformAnnotations.kt (internal actual annotation class).
    /// Unknown Kotlin facade wildcards are possible importers and remain open.
    fn jvm_reverse_import_batch(
        &self,
        targets: &HashSet<ProjectFile>,
        cancellation: &CancellationToken,
    ) -> (HashMap<ProjectFile, HashSet<ProjectFile>>, bool) {
        let mut answers: HashMap<_, HashSet<_>> = targets
            .iter()
            .cloned()
            .map(|target| (target, HashSet::default()))
            .collect();
        let mut complete = true;
        for provider in self
            .delegates
            .values()
            .filter_map(AnalyzerDelegate::import_analysis_provider)
        {
            if cancellation.is_cancelled() {
                return (answers, false);
            }
            let (shares, done) = provider.referencing_files_of_targets(targets, cancellation);
            complete &= done;
            for (target, files) in shares {
                answers
                    .get_mut(&target)
                    .expect("unrequested importer target")
                    .extend(files);
            }
        }
        let is_jvm = |l| matches!(l, Language::Java | Language::Kotlin | Language::Scala);
        if !targets
            .iter()
            .any(|file| is_jvm(file.declaration_language()))
        {
            return (answers, complete && !cancellation.is_cancelled());
        }
        let inventory = SourceInventoryPreflight::acquire(self);
        complete &= inventory.completion.is_complete();
        let files: Vec<_> = inventory
            .rows
            .into_iter()
            .filter(|file| is_jvm(file.declaration_language()))
            .collect();
        let languages: HashSet<_> = files
            .iter()
            .map(ProjectFile::declaration_language)
            .collect();
        if languages.len() <= 1 {
            return (answers, complete && !cancellation.is_cancelled());
        }
        let mut packages = HashMap::default();
        for language in &languages {
            if cancellation.is_cancelled() {
                return (answers, false);
            }
            let group: Vec<_> = files
                .iter()
                .filter(|file| file.declaration_language() == *language)
                .cloned()
                .collect();
            let Some(provider) = self
                .delegates
                .get(language)
                .and_then(AnalyzerDelegate::import_analysis_provider)
            else {
                complete = false;
                continue;
            };
            match provider.import_packages_for_files(&group) {
                Some(rows) => {
                    complete &= rows.len() == group.len();
                    packages.extend(rows);
                }
                None => complete = false,
            }
        }
        let mut facts = HashMap::default();
        for language in &languages {
            if cancellation.is_cancelled() {
                return (answers, false);
            }
            let Some(provider) = self
                .delegates
                .get(language)
                .and_then(AnalyzerDelegate::import_analysis_provider)
            else {
                continue;
            };
            let group: Vec<_> = files
                .iter()
                .filter(|file| file.declaration_language() == *language)
                .cloned()
                .collect();
            // Package candidates are needed only for targets owned by another delegate.
            // Still run the gap inventory for this language even when there are no
            // such targets, because PR-A reports pathless imports globally.
            let target_packages: HashSet<_> = targets
                .iter()
                .filter(|target| {
                    is_jvm(target.declaration_language())
                        && target.declaration_language() != *language
                })
                .filter_map(|target| packages.get(target))
                .collect();
            let default_target = target_packages.iter().any(|package| package.is_empty());
            let mut segments: Vec<Vec<String>> = target_packages
                .iter()
                .filter(|package| !package.is_empty())
                .map(|package| {
                    brokk_bifrost_core::analyzer::fq_name::joined_segments(package, ".")
                        .map(str::to_owned)
                        .collect()
                })
                .collect();
            segments.sort_unstable();
            segments.dedup();
            let Some((files, done)) =
                provider.jvm_import_segment_candidates(&segments, &group, cancellation)
            else {
                complete = false;
                continue;
            };
            complete &= done;
            let mut candidates: HashSet<_> = if target_packages.is_empty() {
                HashSet::default()
            } else {
                files
            };
            candidates.extend(
                group
                    .iter()
                    .filter(|file| {
                        default_target
                            || packages
                                .get(*file)
                                .is_some_and(|package| target_packages.contains(package))
                    })
                    .cloned(),
            );
            let candidates: Vec<_> = candidates
                .into_iter()
                .filter(|file| packages.contains_key(file))
                .collect();
            match provider.package_import_facts_for_files(&candidates) {
                Some(mut rows) => {
                    complete &= rows.len() == candidates.len();
                    for (_, imports) in rows.values_mut() {
                        if cancellation.is_cancelled() {
                            return (answers, false);
                        }
                        // A dotted identifier cannot name a JVM package or class.
                        imports.retain(|import| {
                            !cancellation.is_cancelled()
                                && import.path.as_ref().is_none_or(|path| {
                                    path.segments.iter().all(|segment| !segment.contains('.'))
                                })
                        });
                        if cancellation.is_cancelled() {
                            return (answers, false);
                        }
                    }
                    facts.extend(rows);
                }
                None => complete = false,
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        self.jvm_reverse_group_builds
            .fetch_add(1, Ordering::Relaxed);
        let mut by_package: HashMap<String, HashSet<ProjectFile>> = HashMap::default();
        for (file, (package, imports)) in &facts {
            if cancellation.is_cancelled() {
                return (answers, false);
            }
            by_package
                .entry(package.clone())
                .or_default()
                .insert(file.clone());
            for import in imports {
                if cancellation.is_cancelled() {
                    return (answers, false);
                }
                by_package
                    .entry(String::new())
                    .or_default()
                    .insert(file.clone());
                let Some(path) = &import.path else {
                    complete = false;
                    continue;
                };
                let mut prefix = String::new();
                for segment in &path.segments {
                    if cancellation.is_cancelled() {
                        return (answers, false);
                    }
                    if !prefix.is_empty() {
                        prefix.push('.');
                    }
                    prefix.push_str(segment);
                    by_package
                        .entry(prefix.clone())
                        .or_default()
                        .insert(file.clone());
                }
            }
        }
        let mut resolved = HashMap::default();
        for target in targets {
            let language = target.declaration_language();
            if !is_jvm(language) {
                continue;
            }
            let Some(package) = packages.get(target) else {
                complete = false;
                continue;
            };
            if languages.iter().any(|other| {
                *other != language
                    && (language == Language::Scala
                        || *other == Language::Scala
                        || brokk_bifrost_jvm::intrinsics::language_has_implicit_package(
                            *other, package,
                        ))
            }) {
                complete = false;
            }
            let declarations = (language == Language::Java)
                .then(|| self.selected_file_real_declarations(target).ok())
                .flatten();
            let declared_names = declarations.as_ref().map(|units| {
                units
                    .iter()
                    .map(|(unit, _)| unit.terminal_name().to_owned())
                    .collect::<HashSet<_>>()
            });
            let package_segment_count = declarations.as_ref().and_then(|units| {
                units
                    .iter()
                    .find(|(unit, _)| unit.is_class())
                    .map(|(unit, _)| unit.package_segment_count())
            });
            let declared_types: Vec<_> = declarations
                .as_ref()
                .into_iter()
                .flatten()
                .filter(|(unit, _)| unit.is_class())
                .map(|(unit, _)| unit.fq_segment_texts())
                .collect();
            let type_names: HashSet<_> = self
                .declarations(target)
                .into_iter()
                .filter(CodeUnit::is_class)
                .map(|unit| unit.fq_name())
                .collect();
            for candidate in by_package.get(package).into_iter().flatten() {
                if cancellation.is_cancelled() {
                    return (answers, false);
                }
                if candidate.declaration_language() == language {
                    continue;
                }
                let (_, imports) = &facts[candidate];
                let result = resolved.entry(candidate.clone()).or_insert_with(|| {
                    self.workspace_imported_units_from_infos(candidate, imports)
                });
                let same_package = facts[candidate].0 == *package;
                let mut confirmed = result.units.iter().any(|unit| unit.source() == target);
                let mut wildcard_match = false;
                let mut possible_facade = false;
                let mut unresolved_member = false;
                for import in imports {
                    if cancellation.is_cancelled() {
                        return (answers, false);
                    }
                    let Some(path) = &import.path else {
                        continue;
                    };
                    let name = path.render_segments(".");
                    let under_package = package.is_empty()
                        || name
                            .strip_prefix(package)
                            .is_some_and(|suffix| suffix.starts_with('.'));
                    if import.is_wildcard {
                        if name == *package || type_names.contains(&name) {
                            wildcard_match = true;
                        } else if under_package {
                            if language == Language::Kotlin {
                                possible_facade = true;
                            } else {
                                // A star on a peer type can expose inherited members.
                                unresolved_member = true;
                            }
                        }
                    } else if under_package {
                        // Forward routes can silently omit inherited members and
                        // Kotlin facade aliases, including through a different owner.
                        let (matches, hazard) = jvm_explicit_import_target_match(
                            language,
                            declared_names.as_ref(),
                            package_segment_count,
                            &declared_types,
                            import,
                        );
                        confirmed |= matches;
                        unresolved_member |= hazard;
                    }
                }
                if !result.gaps.is_empty()
                    || (!same_package
                        && !confirmed
                        && !wildcard_match
                        && (possible_facade || unresolved_member))
                {
                    complete = false;
                }
                if same_package
                    || confirmed
                    || wildcard_match
                    || possible_facade
                    || !result.gaps.is_empty()
                {
                    answers
                        .get_mut(target)
                        .expect("requested target")
                        .insert(candidate.clone());
                }
            }
        }
        (answers, complete && !cancellation.is_cancelled())
    }
}

impl ImportAnalysisProvider for MultiAnalyzer {
    fn imported_code_units_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        let query_scope = AnalyzerQueryScope::new(self);
        let token = query_scope.token();
        if let Some(resolver) = crate::analyzer::languages::language_support_for_hook(
            language_for_file(file),
            "workspace_import_resolver",
        )
        .and_then(|support| support.workspace_import_resolver(self))
        {
            // This legacy positive-only API cannot carry gaps; callers requiring
            // completeness use workspace_imported_units_of.
            let infos = self.import_info_of(token, file);
            let resolved = resolver.resolve_file(token, file, &infos);
            if !resolved.gaps.is_empty() {
                self.record_unattributed_read();
            }
            return Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                resolved.units,
            ));
        }
        self.delegate_for_file(file)
            .and_then(AnalyzerDelegate::import_analysis_provider)
            .map(|provider| provider.imported_code_units_of(file))
            .unwrap_or_else(|| {
                Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                    HashSet::default(),
                ))
            })
    }

    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        let targets = HashSet::from_iter([file.clone()]);
        let (mut answers, _) =
            self.referencing_files_of_targets(&targets, &CancellationToken::default());
        answers.remove(file).unwrap_or_default()
    }

    fn extra_possible_referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        let ((extras, complete), _) =
            crate::analyzer::i_analyzer::capture_subsumed_query_reads(self, || {
                let probe = crate::analyzer::common::QueryCacheFill::new(self);
                let extras = self
                    .delegate_for_file(file)
                    .and_then(AnalyzerDelegate::import_analysis_provider)
                    .map(|provider| provider.extra_possible_referencing_files_of(file))
                    .unwrap_or_default();
                let complete = probe.is_read_complete();
                drop(probe);
                (extras, complete)
            });
        if complete {
            record_importer_lookup(
                self,
                crate::analyzer::read_ledger::LookupKind::ExtraPossibleImporters,
                file,
                &extras,
            );
        } else {
            self.record_unattributed_read();
        }
        extras
    }

    fn referencing_files_of_targets(
        &self,
        targets: &HashSet<ProjectFile>,
        cancellation: &CancellationToken,
    ) -> (HashMap<ProjectFile, HashSet<ProjectFile>>, bool) {
        // The private capture contains inventory, bulk package/import facts and
        // candidate forward resolutions. The Importers lookup replay recomputes
        // all of these on the head; its digest subsumes their file reads, allowing
        // reuse when an unrelated body changes. Preserve declaration and signature
        // reads just as the usages funnel does, since a file set cannot encode them.
        let ((answers, complete, deterministic), reads) =
            crate::analyzer::i_analyzer::capture_nested_reads(self, || {
                let probe = crate::analyzer::common::QueryCacheFill::new(self);
                let (answers, complete) = self.jvm_reverse_import_batch(targets, cancellation);
                (answers, complete, probe.is_replay_deterministic())
            });
        for key in reads {
            if matches!(
                key,
                crate::analyzer::read_ledger::ReadKey::Lookup {
                    kind: crate::analyzer::read_ledger::LookupKind::DeclarationFacts
                        | crate::analyzer::read_ledger::LookupKind::SignatureMetadata,
                    ..
                }
            ) {
                self.record_read(key);
            }
        }
        if complete && deterministic {
            for (target, files) in &answers {
                record_importer_lookup(
                    self,
                    crate::analyzer::read_ledger::LookupKind::Importers,
                    target,
                    files,
                );
            }
        } else {
            self.record_unattributed_read();
        }
        (answers, complete && deterministic)
    }

    fn import_target_paths(
        &self,
        file: &ProjectFile,
        import: &ImportInfo,
        is_file: &dyn Fn(&std::path::Path) -> bool,
    ) -> Option<Vec<std::path::PathBuf>> {
        self.import_analysis_provider_for_file(file)
            .and_then(|provider| provider.import_target_paths(file, import, is_file))
    }

    fn import_info_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<ImportInfo> {
        self.import_analysis_provider_for_file(file)
            .map(|provider| provider.import_info_of(token, file))
            .unwrap_or_default()
    }

    fn import_info_of_checked(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Vec<ImportInfo>> {
        self.import_analysis_provider_for_file(file)
            .and_then(|provider| provider.import_info_of_checked(token, file))
    }

    fn import_infos_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, Vec<ImportInfo>>> {
        let query_scope = AnalyzerQueryScope::new(self);
        let token = query_scope.token();
        if files.is_empty() {
            return None;
        }
        // Route each file to its language delegate and prefer that delegate's
        // bulk reader (one store round-trip for the whole group) over the
        // per-file `import_info_of` path the shared candidate walker would
        // otherwise take. Delegates without a bulk model fall back to per-file
        // reads within their own group so the merged map still covers every
        // file, keeping the caller's result identical to the file-at-a-time
        // path while collapsing thousands of single-row queries into one.
        let grouped = group_files_by_language(files, |file| self.dispatch_language(file));
        let mut out: HashMap<ProjectFile, Vec<ImportInfo>> = HashMap::default();
        let mut any = false;
        for (language, group) in grouped {
            let Some(provider) = self
                .delegates
                .get(&language)
                .and_then(AnalyzerDelegate::import_analysis_provider)
            else {
                continue;
            };
            any = true;
            if let Some(map) = provider.import_infos_for_files(&group) {
                out.extend(map);
            } else {
                for file in group {
                    let infos = provider.import_info_of(token, &file);
                    out.insert(file, infos);
                }
            }
        }
        any.then_some(out)
    }

    fn file_dependency_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, FileDependencyFacts>> {
        if files.is_empty() {
            return None;
        }
        let query_scope = AnalyzerQueryScope::new(self);
        let token = query_scope.token();
        let grouped = group_files_by_language(files, |file| self.dispatch_language(file));
        let mut out = HashMap::default();
        let mut any = false;
        for (language, group) in grouped {
            let Some(provider) = self
                .delegates
                .get(&language)
                .and_then(AnalyzerDelegate::import_analysis_provider)
            else {
                continue;
            };
            any = true;
            if let Some(facts) = provider.file_dependency_facts_for_files(&group) {
                // A partial map signals incomplete evidence. Only None
                // requests the per-file fallback.
                out.extend(facts);
            } else {
                // A file whose imports are unavailable stays out of the map,
                // so the caller sees incomplete evidence, not an empty set.
                for file in group {
                    if let Some(imports) = provider.import_info_of_checked(token, &file) {
                        let facts = FileDependencyFacts {
                            imports,
                            contains_tests: None,
                        };
                        out.insert(file, facts);
                    }
                }
            }
        }
        any.then_some(out)
    }

    fn additional_direct_file_dependencies(
        &self,
        files: &[ProjectFile],
        cancellation: &crate::CancellationToken,
    ) -> Option<AdditionalFileDependencies> {
        let grouped = group_files_by_language(files, |file| self.dispatch_language(file));
        let mut out: HashMap<ProjectFile, HashSet<ProjectFile>> = HashMap::default();
        let mut complete = true;
        let mut membership_cause = None;
        for (language, group) in grouped {
            if cancellation.is_cancelled() {
                return None;
            }
            let Some(provider) = self
                .delegates
                .get(&language)
                .and_then(AnalyzerDelegate::import_analysis_provider)
            else {
                continue;
            };
            let Some(outcome) = provider.additional_direct_file_dependencies(&group, cancellation)
            else {
                if cancellation.is_cancelled() {
                    return None;
                }
                complete = false;
                continue;
            };
            complete &= outcome.complete;
            if let Some(cause) = outcome.membership_cause {
                // This is one workspace's C# membership fact. Delegates that
                // forward it must agree; a conflicting cause is a broken view.
                if let Some(previous) = membership_cause {
                    assert_eq!(previous, cause, "conflicting delegate membership causes");
                }
                membership_cause = Some(cause);
            }
            for (file, targets) in outcome.dependencies {
                out.entry(file).or_default().extend(targets);
            }
        }
        Some(AdditionalFileDependencies {
            dependencies: out,
            complete,
            membership_cause,
        })
    }

    fn could_import_file(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> bool {
        self.delegate_for_file(source_file)
            .and_then(AnalyzerDelegate::import_analysis_provider)
            .map(|provider| provider.could_import_file(source_file, imports, target))
            .unwrap_or(false)
    }

    /// The batch that `could_import_file` above is meant to be answered from.
    ///
    /// Without this override the trait's no-op default answers, so a delegate's
    /// own batch -- `RustAnalyzer::prefetch_import_targets`, and the single
    /// chunked seek it stands for -- never runs on a workspace with more than
    /// one language, which is every workspace #1748 was opened about. Measured
    /// at `0086f1e5` on the rustc tree: zero `prefetch_definitions` spans in a
    /// scan whose candidate discovery took 9,648 point `definition_candidates`
    /// reads.
    ///
    /// Grouping is the same as `import_infos_for_files` above, for the same
    /// reason: the question is per language and only that language's delegate
    /// can answer it. `import_infos` goes through whole rather than split per
    /// group -- a delegate reads it by the file keys it was handed, so a subset
    /// would only cost a copy.
    ///
    /// Between groups is the one place this layer can stop. It polls there
    /// because a group is one batched read and the deadline may have expired
    /// during the previous one; it publishes nothing itself, so stopping leaves
    /// each delegate's request memo exactly as that delegate left it -- the
    /// prefix of a cut-short batch is never memoized as absence.
    fn import_walk_contexts(
        &self,
        files: &[ProjectFile],
        cancellation: &crate::CancellationToken,
    ) -> Vec<brokk_bifrost_core::analyzer::capabilities::ImportWalkContext> {
        let mut contexts = Vec::new();
        self.for_each_import_provider_group(files, cancellation, |provider, group| {
            contexts.extend(provider.import_walk_contexts(group, cancellation));
        });
        contexts
    }

    fn prefetch_import_targets(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: &crate::CancellationToken,
    ) {
        self.for_each_import_provider_group(files, cancellation, |provider, group| {
            provider.prefetch_import_targets(group, import_infos, cancellation);
        });
    }

    fn prefetch_preserves_point_answers(&self) -> bool {
        let mut providers = self
            .delegates
            .values()
            .filter_map(AnalyzerDelegate::import_analysis_provider)
            .peekable();
        providers.peek().is_some()
            && providers.all(ImportAnalysisProvider::prefetch_preserves_point_answers)
    }

    fn prefetch_file_dependency_targets(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: &crate::cancellation::CancellationToken,
    ) {
        self.for_each_import_provider_group(files, cancellation, |provider, group| {
            provider.prefetch_file_dependency_targets(group, import_infos, cancellation);
        });
    }

    /// A file whose language has no delegate is undecided, not unreachable:
    /// `unwrap_or` must not manufacture a proof the workspace never made.
    fn import_reachability(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> ImportReachability {
        let verdict = self
            .delegate_for_file(source_file)
            .and_then(AnalyzerDelegate::import_analysis_provider)
            .map(|provider| provider.import_reachability(source_file, imports, target))
            .unwrap_or(ImportReachability::Unknown);
        // A language-local negative cannot rule out workspace peer imports or gaps.
        if verdict == ImportReachability::DoesNotReach
            && crate::analyzer::languages::language_support_for_hook(
                language_for_file(source_file),
                "workspace_import_resolver",
            )
            .and_then(|support| support.workspace_import_resolver(self))
            .is_some()
        {
            ImportReachability::Unknown
        } else {
            verdict
        }
    }

    fn workspace_imported_units_of(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedUnits {
        if let Some(resolver) = crate::analyzer::languages::language_support_for_hook(
            language_for_file(file),
            "workspace_import_resolver",
        )
        .and_then(|support| support.workspace_import_resolver(self))
        {
            let imports = self.import_info_of(token, file);
            return resolver.resolve_file(token, file, &imports);
        }
        self.import_analysis_provider_for_file(file)
            .map(|provider| provider.workspace_imported_units_of(token, file))
            .unwrap_or_default()
    }

    fn workspace_imported_units_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedUnits {
        let scope = AnalyzerQueryScope::new(self);
        if let Some(resolver) = crate::analyzer::languages::language_support_for_hook(
            language_for_file(file),
            "workspace_import_resolver",
        )
        .and_then(|support| support.workspace_import_resolver(self))
        {
            return resolver.resolve(scope.token(), file, imports);
        }
        self.import_analysis_provider_for_file(file)
            .map(|provider| provider.workspace_imported_units_from_infos(file, imports))
            .unwrap_or_default()
    }

    fn workspace_imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedFiles {
        let scope = AnalyzerQueryScope::new(self);
        if let Some(resolver) = crate::analyzer::languages::language_support_for_hook(
            language_for_file(file),
            "workspace_import_resolver",
        )
        .and_then(|support| support.workspace_import_resolver(self))
        {
            let resolved = resolver.resolve(scope.token(), file, imports);
            let delegate_files = self
                .import_analysis_provider_for_file(file)
                .and_then(|provider| provider.imported_files_from_infos(file, imports));
            let files = workspace_import_files(file, &resolved.units, delegate_files);
            return brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedFiles {
                files,
                gaps: resolved.gaps,
            };
        }
        self.import_analysis_provider_for_file(file)
            .map(|provider| provider.workspace_imported_files_from_infos(file, imports))
            .unwrap_or_default()
    }

    /// Prefer workspace-aware resolution, falling back to the language delegate.
    fn imported_code_units_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<Arc<HashSet<CodeUnit>>> {
        let scope = AnalyzerQueryScope::new(self);
        if let Some(resolver) = crate::analyzer::languages::language_support_for_hook(
            language_for_file(file),
            "workspace_import_resolver",
        )
        .and_then(|support| support.workspace_import_resolver(self))
        {
            // This legacy positive-only API cannot carry gaps; completeness-aware
            // callers use workspace_imported_units_from_infos.
            let resolved = resolver.resolve(scope.token(), file, imports);
            if !resolved.gaps.is_empty() {
                self.record_unattributed_read();
            }
            return Some(Arc::new(resolved.units));
        }
        self.import_analysis_provider_for_file(file)
            .and_then(|provider| provider.imported_code_units_from_infos(file, imports))
    }

    /// Preserve delegate file-only targets and add workspace-resolved unit sources
    /// other than the importing file itself.
    fn imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        let scope = AnalyzerQueryScope::new(self);
        if let Some(resolver) = crate::analyzer::languages::language_support_for_hook(
            language_for_file(file),
            "workspace_import_resolver",
        )
        .and_then(|support| support.workspace_import_resolver(self))
        {
            // This legacy positive-only API cannot carry gaps; completeness-aware
            // callers use workspace_imported_files_from_infos.
            let resolved = resolver.resolve(scope.token(), file, imports);
            if !resolved.gaps.is_empty() {
                self.record_unattributed_read();
            }
            let delegate_files = self
                .import_analysis_provider_for_file(file)
                .and_then(|provider| provider.imported_files_from_infos(file, imports));
            return Some(workspace_import_files(
                file,
                &resolved.units,
                delegate_files,
            ));
        }
        self.import_analysis_provider_for_file(file)
            .and_then(|provider| provider.imported_files_from_infos(file, imports))
    }
}

impl MultiAnalyzer {
    pub(crate) fn tier_query_contexts(&self) -> Vec<Arc<crate::analyzer::AnalyzerQueryContext>> {
        self.query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned")
            .clone()
    }

    fn complete_workspace_descendants(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
        token: QueryToken<'_>,
        descendants: HierarchyAnswer,
    ) -> Result<HierarchyAnswer, Cancelled> {
        let descendants = self.merge_workspace_descendants(code_unit, scope, token, descendants)?;
        Ok(self.record_workspace_descendants(code_unit, descendants))
    }

    fn record_workspace_descendants(
        &self,
        code_unit: &CodeUnit,
        descendants: HierarchyAnswer,
    ) -> HierarchyAnswer {
        if !descendants.is_complete() {
            // Typed open answers retain definite edges; do not poison later
            // steps of the same walk with content uncertainty (#12141).
            self.record_unattributed_read();
            return descendants;
        }
        if crate::analyzer::read_attribution_records_reads(|| IAnalyzer::read_ledger_attached(self))
        {
            // Descendants are a cross-file answer: a subclass in a file the
            // reader never mentions can change the result. Replay asks for the
            // whole workspace, so a scoped receipt with excluded descendants
            // fails safe as a recompute; scope-aware receipts are #17622.
            self.record_read(crate::analyzer::read_ledger::ReadKey::lookup(
                crate::analyzer::read_ledger::LookupKind::Descendants,
                crate::analyzer::read_ledger::LookupQuestion::declaration(code_unit),
                Self::descendants_answer_digest(&descendants).expect("complete answer"),
            ));
        }
        descendants
    }

    fn descendants_answer_digest(
        answer: &HierarchyAnswer,
    ) -> Option<crate::analyzer::semantic::ids::StableDigest> {
        answer
            .is_complete()
            .then(|| crate::analyzer::read_ledger::declaration_set_digest(&answer.edges))
    }

    pub(crate) fn descendants_lookup_digest(
        &self,
        code_unit: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<Option<crate::analyzer::semantic::ids::StableDigest>, Cancelled> {
        Ok(Self::descendants_answer_digest(
            &self.whole_workspace_descendants(code_unit, cancellation)?,
        ))
    }

    fn whole_workspace_descendants(
        &self,
        code_unit: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<HierarchyAnswer, Cancelled> {
        let scope = DescendantIndexScope::whole_workspace(cancellation);
        let query_scope = AnalyzerQueryScope::new(self);
        let descendants = match self
            .delegate_for_code_unit(code_unit)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
        {
            Some(provider) => provider.get_direct_descendants_within(code_unit, &scope)?,
            None if cancellation.is_cancelled() => return Err(Cancelled),
            None => HierarchyAnswer::incomplete(
                brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable,
            ),
        };
        self.merge_workspace_descendants(code_unit, &scope, query_scope.token(), descendants)
    }

    fn merge_workspace_descendants(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
        token: QueryToken<'_>,
        mut descendants: HierarchyAnswer,
    ) -> Result<HierarchyAnswer, Cancelled> {
        for language in self.languages() {
            let support = crate::analyzer::languages::language_support_for_hook(
                language,
                "workspace_additional_direct_descendants",
            )
            .expect("registered delegate has language support");
            descendants.merge(
                support.workspace_additional_direct_descendants(self, token, code_unit, scope)?,
            );
        }
        descendants.edges.sort();
        descendants.edges.dedup();
        for group in &mut descendants.ambiguous {
            group.sort();
            group.dedup();
        }
        descendants.ambiguous.sort();
        descendants.ambiguous.dedup();
        Ok(descendants)
    }

    fn with_selected_hierarchy_queries(
        &self,
        root: Option<&CodeUnit>,
        run: &mut dyn FnMut(&mut dyn HierarchyQuery),
    ) {
        let root_language = root.map(|unit| language_for_file(unit.source()));
        let is_jvm = |language| {
            matches!(
                language,
                Language::Java | Language::Kotlin | Language::Scala
            )
        };
        // Callback borrows require eager nesting. A known root enters only its
        // delegate and, for JVM roots, the other JVM realm delegates. A rootless
        // walk enters every delegate. The nesting depth is bounded by languages,
        // not workspace declarations; all query steps remain sequential.
        let providers = self
            .delegates
            .iter()
            .filter_map(|(language, delegate)| {
                let selected = root_language
                    .is_none_or(|root| root == *language || (is_jvm(root) && is_jvm(*language)));
                selected
                    .then(|| {
                        delegate
                            .type_hierarchy_provider()
                            .map(|provider| (*language, provider))
                    })
                    .flatten()
            })
            .collect::<Vec<_>>();
        let mut fallback = UnenteredHierarchyQuery(self);
        nest_hierarchy_queries(&providers, root, &mut fallback, &mut |query| {
            run(&mut WorkspaceHierarchyQuery {
                workspace: self,
                query,
            });
        });
    }
}

// Each level retains one delegate callback borrow until the outer walk ends.
fn nest_hierarchy_queries(
    providers: &[(Language, &dyn TypeHierarchyProvider)],
    root: Option<&CodeUnit>,
    previous: &mut dyn HierarchyQuery,
    run: &mut dyn FnMut(&mut dyn HierarchyQuery),
) {
    if let Some(((language, provider), rest)) = providers.split_first() {
        let mut enter = |query: &mut dyn HierarchyQuery| {
            let mut routed = DelegateHierarchyQuery {
                language: *language,
                query,
                previous,
            };
            nest_hierarchy_queries(rest, root, &mut routed, run);
        };
        match root {
            Some(root) => provider.with_hierarchy_query_for(root, &mut enter),
            None => provider.with_hierarchy_query(&mut enter),
        }
    } else {
        run(previous);
    }
}

struct DelegateHierarchyQuery<'a> {
    language: Language,
    query: &'a mut dyn HierarchyQuery,
    previous: &'a mut dyn HierarchyQuery,
}
impl DelegateHierarchyQuery<'_> {
    fn for_unit(&mut self, unit: &CodeUnit) -> &mut dyn HierarchyQuery {
        if language_for_file(unit.source()) == self.language {
            self.query
        } else {
            self.previous
        }
    }
}
impl HierarchyQuery for DelegateHierarchyQuery<'_> {
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.for_unit(unit).direct_ancestors(unit)
    }
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.for_unit(unit).direct_descendants(unit)
    }
    fn member_family_ancestors(&mut self, unit: &CodeUnit) -> MemberFamilyAncestors {
        self.for_unit(unit).member_family_ancestors(unit)
    }
    fn direct_ancestors_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        self.for_unit(unit).direct_ancestors_within(unit, scope)
    }
    fn direct_descendants_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        self.for_unit(unit).direct_descendants_within(unit, scope)
    }
}

struct UnenteredHierarchyQuery<'a>(&'a MultiAnalyzer);
impl UnenteredHierarchyQuery<'_> {
    fn provider(&self, unit: &CodeUnit) -> Option<&dyn TypeHierarchyProvider> {
        self.0
            .delegate_for_code_unit(unit)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
    }
}
impl HierarchyQuery for UnenteredHierarchyQuery<'_> {
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.provider(unit)
            .map(|provider| provider.get_direct_ancestors(unit))
            .unwrap_or_else(|| HierarchyAnswer::incomplete(brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable))
    }
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        let cancellation = crate::cancellation::CancellationToken::new();
        self.direct_descendants_within(unit, &DescendantIndexScope::whole_workspace(&cancellation))
            .expect("uncancelled hierarchy completes")
    }
    fn member_family_ancestors(&mut self, unit: &CodeUnit) -> MemberFamilyAncestors {
        self.provider(unit)
            .map(|provider| provider.member_family_ancestors(unit))
            .unwrap_or_default()
    }
    fn direct_ancestors_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        self.provider(unit)
            .map(|provider| provider.get_direct_ancestors_within(unit, scope))
            .unwrap_or_else(|| Ok(HierarchyAnswer::incomplete(brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable)))
    }
    fn direct_descendants_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        match self.provider(unit) {
            Some(provider) => provider.get_direct_descendants_within(unit, scope),
            None if scope.cancellation().is_cancelled() => Err(Cancelled),
            None => Ok(HierarchyAnswer { open: vec![brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable], ..HierarchyAnswer::complete(Vec::new()) }),
        }
    }
}

struct WorkspaceHierarchyQuery<'a> {
    workspace: &'a MultiAnalyzer,
    query: &'a mut dyn HierarchyQuery,
}
impl HierarchyQuery for WorkspaceHierarchyQuery<'_> {
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        let scope = AnalyzerQueryScope::new(self.workspace);
        let support = crate::analyzer::languages::language_support_for_hook(
            language_for_file(unit.source()),
            "workspace_direct_ancestors",
        );
        if let Some(ancestors) = support.and_then(|support| {
            support.workspace_direct_ancestors(self.workspace, scope.token(), unit)
        }) {
            return HierarchyAnswer::complete(ancestors);
        }
        self.query.direct_ancestors(unit)
    }
    fn member_family_ancestors(&mut self, unit: &CodeUnit) -> MemberFamilyAncestors {
        let mut ancestors = self.query.member_family_ancestors(unit);
        let answer = self.direct_ancestors(unit);
        ancestors.resolved = answer.edges;
        ancestors.ambiguous = answer.ambiguous;
        ancestors
    }
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        let cancellation = crate::cancellation::CancellationToken::new();
        self.direct_descendants_within(unit, &DescendantIndexScope::whole_workspace(&cancellation))
            .expect("uncancelled hierarchy completes")
    }
    fn direct_ancestors_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        let query_scope = AnalyzerQueryScope::new(self.workspace);
        if let Some(answer) = crate::analyzer::languages::language_support_for_hook(
            language_for_file(unit.source()),
            "workspace_direct_ancestors_within",
        )
        .and_then(|support| {
            support.workspace_direct_ancestors_within(
                self.workspace,
                query_scope.token(),
                unit,
                scope,
            )
        }) {
            return answer.map(HierarchyAnswer::complete).ok_or(Cancelled);
        }
        self.query.direct_ancestors_within(unit, scope)
    }
    fn direct_descendants_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        let query_scope = AnalyzerQueryScope::new(self.workspace);
        let descendants = self.query.direct_descendants_within(unit, scope)?;
        let answer = self.workspace.complete_workspace_descendants(
            unit,
            scope,
            query_scope.token(),
            descendants,
        )?;
        // Descendant queries forward to their provider (including Python's
        // explicit forwarding), so this merged answer is the provider answer.
        Ok(answer)
    }
}

impl TypeHierarchyProvider for MultiAnalyzer {
    fn with_hierarchy_query(&self, run: &mut dyn FnMut(&mut dyn HierarchyQuery)) {
        self.with_selected_hierarchy_queries(None, run);
    }
    fn with_hierarchy_query_for(
        &self,
        root: &CodeUnit,
        run: &mut dyn FnMut(&mut dyn HierarchyQuery),
    ) {
        self.with_selected_hierarchy_queries(Some(root), run);
    }

    fn supports_type_hierarchy(&self, code_unit: &CodeUnit) -> bool {
        self.delegate_for_code_unit(code_unit)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
            .is_some_and(|provider| provider.supports_type_hierarchy(code_unit))
    }

    fn get_direct_ancestors(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        let query_scope = AnalyzerQueryScope::new(self);
        let token = query_scope.token();
        if let Some(ancestors) = crate::analyzer::languages::language_support_for_hook(
            language_for_file(code_unit.source()),
            "workspace_direct_ancestors",
        )
        .and_then(|support| support.workspace_direct_ancestors(self, token, code_unit))
        {
            return HierarchyAnswer::complete(ancestors);
        }
        self.delegate_for_code_unit(code_unit)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
            .map(|provider| provider.get_direct_ancestors(code_unit))
            .unwrap_or_else(|| HierarchyAnswer::incomplete(brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable))
    }

    fn member_family_ancestors(
        &self,
        owner: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::MemberFamilyAncestors {
        let mut ancestors = self
            .delegate_for_code_unit(owner)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
            .map(|provider| provider.member_family_ancestors(owner))
            .unwrap_or_default();
        let answer = self.get_direct_ancestors(owner);
        ancestors.resolved = answer.edges;
        ancestors.ambiguous = answer.ambiguous;
        ancestors
    }

    fn member_family_inventory_matches(
        &self,
        member: &CodeUnit,
        inventory: &[brokk_bifrost_core::analyzer::capabilities::PlatformInventoryMethod],
    ) -> bool {
        self.delegate_for_code_unit(member)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
            .is_none_or(|provider| provider.member_family_inventory_matches(member, inventory))
    }

    fn member_family_parameter_types(
        &self,
        member: &CodeUnit,
    ) -> Option<Vec<brokk_bifrost_core::analyzer::capabilities::MemberFamilyParameterType>> {
        self.delegate_for_code_unit(member)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
            .and_then(|provider| provider.member_family_parameter_types(member))
    }

    fn member_family_supertype_arguments(
        &self,
        subtype: &CodeUnit,
        supertype: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::MemberFamilySupertypeArguments {
        self.delegate_for_code_unit(subtype)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
            .map_or(
                brokk_bifrost_core::analyzer::capabilities::MemberFamilySupertypeArguments::Unknown,
                |provider| provider.member_family_supertype_arguments(subtype, supertype),
            )
    }

    fn get_direct_descendants(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        let cancellation = crate::cancellation::CancellationToken::default();
        self.get_direct_descendants_within(
            code_unit,
            &crate::analyzer::DescendantIndexScope::whole_workspace(&cancellation),
        )
        .expect("uncancelled hierarchy completes")
    }

    fn get_direct_ancestors_within(
        &self,
        code_unit: &CodeUnit,
        scope: &crate::analyzer::DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        let query_scope = AnalyzerQueryScope::new(self);
        let token = query_scope.token();
        if let Some(ancestors) = crate::analyzer::languages::language_support_for_hook(
            language_for_file(code_unit.source()),
            "workspace_direct_ancestors_within",
        )
        .and_then(|support| {
            support.workspace_direct_ancestors_within(self, token, code_unit, scope)
        }) {
            return ancestors
                .map(HierarchyAnswer::complete)
                .ok_or(brokk_bifrost_core::analyzer::capabilities::Cancelled);
        }
        match self
            .delegate_for_code_unit(code_unit)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
        {
            Some(provider) => provider.get_direct_ancestors_within(code_unit, scope),
            None => Ok(HierarchyAnswer::incomplete(brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable)),
        }
    }

    fn get_direct_descendants_within(
        &self,
        code_unit: &CodeUnit,
        scope: &crate::analyzer::DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        if scope.variant()
            == brokk_bifrost_core::analyzer::capabilities::DescendantIndexVariant::WholeWorkspace
        {
            let descendants = self.whole_workspace_descendants(code_unit, scope.cancellation())?;
            return Ok(self.record_workspace_descendants(code_unit, descendants));
        }
        let query_scope = AnalyzerQueryScope::new(self);
        let token = query_scope.token();
        let descendants = match self
            .delegate_for_code_unit(code_unit)
            .and_then(AnalyzerDelegate::type_hierarchy_provider)
        {
            Some(provider) => provider.get_direct_descendants_within(code_unit, scope)?,
            None if scope.cancellation().is_cancelled() => {
                return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
            }
            None => HierarchyAnswer { open: vec![brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable], ..HierarchyAnswer::complete(Vec::new()) },
        };
        self.complete_workspace_descendants(code_unit, scope, token, descendants)
    }
}

/// Method families across the whole workspace (#1477 M4).
///
/// The delegation mirrors `TypeHierarchyProvider`'s, and for the same reason:
/// a Kotlin class can override a Java method, so the ancestor and descendant
/// edges a family walk needs are exactly the realm-aware ones only the
/// multi-analyzer resolves. The per-language relation therefore receives
/// `self` as its hierarchy source rather than the owning delegate.
///
/// Language support is stated per member, never defaulted: a member whose
/// language has no landed family answers `unsupported`, even though this
/// composite exposes a provider for the workspace as a whole.
/// Java and Scala keep explicit arms because their relations need the
/// *composite* hierarchy: a Kotlin class can extend a Java class and a Scala
/// class can extend a Java class, so passing `self` as the hierarchy source is
/// the whole reason the relation takes it separately.
///
/// Every other language's family is answered by its own delegate. That is what
/// a structural relation like Go's requires -- its satisfaction index is built
/// from Go sources alone -- and it is also right for C#, whose types no other
/// realm can extend.
impl crate::analyzer::usages::MemberFamilyProvider for MultiAnalyzer {
    fn with_member_owner_selection_batch(
        &self,
        member: &CodeUnit,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        callback: &mut dyn FnMut(),
    ) {
        if let Some(provider) = self.member_family_provider_for_code_unit(member) {
            provider.with_member_owner_selection_batch(member, cancellation, callback);
        } else {
            callback();
        }
    }

    fn member_owner_selections(
        &self,
        member: &CodeUnit,
        receiver: brokk_bifrost_core::analyzer::structural::callable::CalleeTypeShape,
        concrete_self: Option<&crate::analyzer::usages::member_family::ResolvedMemberSelf>,
        call_site: &brokk_bifrost_core::analyzer::usages::reference_site::SourceLocationRequest,
    ) -> crate::analyzer::usages::member_family::MemberOwnerSelections {
        crate::analyzer::languages::language_support_for_hook(
            language_for_file(member.source()),
            "workspace_member_owner_selections",
        )
        .map(|support| {
            support.workspace_member_owner_selections(
                self,
                member,
                receiver,
                concrete_self,
                call_site,
            )
        })
        .unwrap_or_else(|| {
            self.member_family_provider_for_code_unit(member)
                .map(|provider| {
                    provider.member_owner_selections(member, receiver, concrete_self, call_site)
                })
                .unwrap_or_else(
                    crate::analyzer::usages::member_family::MemberOwnerSelections::unsupported,
                )
        })
    }

    fn member_family_capability(
        &self,
        member: &CodeUnit,
    ) -> crate::analyzer::structural::resolution::MemberFamilyCapability {
        crate::analyzer::languages::language_support_for_hook(
            language_for_file(member.source()),
            "workspace_member_family_capability",
        )
        .map(|support| support.workspace_member_family_capability(self, member))
        .unwrap_or_else(|| {
            self.member_family_provider_for_code_unit(member)
                .map(|provider| provider.member_family_capability(member))
                .unwrap_or(
                    crate::analyzer::structural::resolution::MemberFamilyCapability::Unsupported,
                )
        })
    }

    fn member_family(
        &self,
        member: &CodeUnit,
        cancellation: Option<&crate::cancellation::CancellationToken>,
    ) -> crate::analyzer::usages::MemberFamilyAnswer {
        crate::analyzer::languages::language_support_for_hook(
            language_for_file(member.source()),
            "workspace_member_family",
        )
        .map(|support| support.workspace_member_family(self, member, cancellation))
        .unwrap_or_else(|| {
            self.member_family_provider_for_code_unit(member)
                .map(|provider| provider.member_family(member, cancellation))
                .unwrap_or_else(crate::analyzer::usages::MemberFamilyAnswer::unsupported_answer)
        })
    }

    fn external_member_family(
        &self,
        identity: &brokk_bifrost_jvm::realm::JvmExternalMemberIdentity,
        max_visits: usize,
        cancellation: Option<&crate::cancellation::CancellationToken>,
    ) -> crate::analyzer::usages::ExternalMemberFamilyAnswer {
        // A call site's identity carries the language of the analyzer that
        // published the boundary, so each JVM analyzer answers for its own call
        // sites. Every arm refuses a mixed realm the same way: one language's
        // supertype facts alone cannot enumerate the other language's
        // declarations, a Kotlin class can extend a Java class (and the
        // reverse), and a Scala class can extend either, so no arm may prove
        // the boundary from one analyzer's tree alone (#3452, #3453, #3454).
        crate::analyzer::languages::language_support_for_hook(
            identity.language(),
            "workspace_external_member_family",
        )
        .map(|support| {
            support.workspace_external_member_family(self, identity, max_visits, cancellation)
        })
        .unwrap_or_else(crate::analyzer::usages::ExternalMemberFamilyAnswer::unsupported)
    }
}

impl TypeAliasProvider for MultiAnalyzer {
    fn is_type_alias(&self, code_unit: &CodeUnit) -> bool {
        self.delegate_for_code_unit(code_unit)
            .and_then(AnalyzerDelegate::type_alias_provider)
            .map(|provider| provider.is_type_alias(code_unit))
            .unwrap_or(false)
    }
}

impl TestDetectionProvider for MultiAnalyzer {}

use crate::analyzer::CodeUnitIndex;

impl CodeUnitIndex for MultiAnalyzer {
    fn requested_languages(&self) -> Option<&BTreeSet<Language>> {
        self.build_context
            .as_ref()
            .and_then(|context| context.requested_languages())
    }

    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
        self.delegate_for_file(file)
            .and_then(|delegate| delegate.analyzer().enclosing_code_unit(file, range))
    }

    fn enclosing_code_unit_for_lines(
        &self,
        file: &ProjectFile,
        start_line: usize,
        end_line: usize,
    ) -> Option<CodeUnit> {
        self.delegate_for_file(file).and_then(|delegate| {
            delegate
                .analyzer()
                .enclosing_code_unit_for_lines(file, start_line, end_line)
        })
    }

    fn top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit> {
        delegate_or_default(self.delegate_for_file(file), |analyzer| {
            analyzer.top_level_declarations(file)
        })
    }

    fn summary_file_projection(&self, file: &ProjectFile) -> Option<Arc<SummaryFileProjection>> {
        self.delegate_for_file(file)
            .and_then(|delegate| delegate.analyzer().summary_file_projection(file))
    }

    fn analyzed_files(&self) -> Vec<ProjectFile> {
        // One visible parent for the per-language listing: on an 11-language
        // workspace this was 11 whole-workspace scans and 11 store queries,
        // and #1738's worst route span held nothing but this.
        let _scope = crate::profiling::scope("analyzer::analyzed_files.fan_out");
        let languages = self.delegates.keys().copied().collect::<Vec<_>>();
        self.combined_language_listings(&languages)
    }

    /// One language's listing, from the same retained listing as
    /// [`Self::analyzed_files`] (#14587): reused across requests on this
    /// snapshot after a store fence, derived once when it cannot be. A caller
    /// that asks once per candidate declaration neither re-sorts nor re-reads
    /// the store (bifrost#15, #1738).
    fn analyzed_files_for_language(&self, language: Language) -> Vec<ProjectFile> {
        self.language_listings(&[language])
            .pop()
            .expect("one listing per requested language")
    }

    /// Several languages' listings from ONE batched fence, in path order.
    ///
    /// `language_listings` groups the retained-listing probes by store and
    /// fences each store once, so a request that names a set of languages must
    /// pass the whole set here instead of calling the single-language entry
    /// point once per language (#16598 review).
    fn analyzed_files_for_languages(&self, languages: &[Language]) -> Vec<ProjectFile> {
        if languages.is_empty() {
            return self.analyzed_files();
        }
        self.combined_language_listings(languages)
    }

    fn indexed_source(&self, file: &ProjectFile) -> Option<String> {
        self.delegate_for_file(file)
            .and_then(|delegate| delegate.analyzer().indexed_source(file))
    }

    fn shared_usage_parse(
        &self,
        file: &ProjectFile,
        source: std::borrow::Cow<'_, str>,
        spec_id: &'static str,
        spec: brokk_bifrost_core::analyzer::usages::parsed_tree::ParseSpec<'_>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        std::sync::Arc<dyn brokk_bifrost_core::analyzer::usages::parsed_tree::ParsedTreeHandle>,
        brokk_bifrost_core::analyzer::usages::parsed_tree::UsageParseFailure,
    > {
        // A file no delegate owns is parsed uncached, as the trait default does;
        // it must not turn into a parse failure.
        match self.delegate_for_file(file) {
            Some(delegate) => {
                delegate
                    .analyzer()
                    .shared_usage_parse(file, source, spec_id, spec, cancellation)
            }
            None => {
                if cancellation.is_cancelled() {
                    return Err(
                        brokk_bifrost_core::analyzer::usages::parsed_tree::UsageParseFailure::Cancelled,
                    );
                }
                brokk_bifrost_core::analyzer::usages::parsed_tree::parse_tree_sitter_source_result(
                    source.into_owned(),
                    spec,
                )
                .map(|parsed| {
                    std::sync::Arc::new(parsed)
                        as std::sync::Arc<
                            dyn brokk_bifrost_core::analyzer::usages::parsed_tree::ParsedTreeHandle,
                        >
                })
            }
        }
    }

    fn location_declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
        delegate_or_default(self.delegate_for_file(file), |analyzer| {
            analyzer.location_declarations(file)
        })
    }

    fn location_ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
        self.delegate_for_code_unit(code_unit)
            .map(|delegate| delegate.analyzer().location_ranges(code_unit))
            .unwrap_or_default()
    }

    fn owns_source_file(&self, file: &ProjectFile) -> bool {
        self.delegates
            .values()
            .any(|delegate| delegate.analyzer().owns_source_file(file))
    }

    fn known_refused_sources(
        &self,
    ) -> Vec<(
        Language,
        brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedFile,
    )> {
        let mut refused = Vec::new();
        for delegate in self.delegates.values() {
            refused.extend(delegate.analyzer().known_refused_sources());
        }
        refused.sort();
        refused.dedup();
        refused
    }

    fn indexed_source_files(&self) -> crate::analyzer::QueryBatch<ProjectFile> {
        use brokk_bifrost_core::analyzer::query_batch::{
            KnownNonIndexedFile, KnownNonIndexedReason,
        };

        let mut inventory = crate::analyzer::QueryBatch::complete(Vec::new(), 0);
        for delegate in self.delegates.values() {
            inventory = inventory.merge(delegate.analyzer().indexed_source_files());
        }
        // Re-classify workspace listing omissions under the workspace-wide
        // predicate rather than keeping per-delegate language classifications
        // (for example, an omitted `foo.js` in a Rust-only workspace hides a
        // workspace source even though Rust alone does not own `.js`).
        inventory
            .known_non_indexed
            .retain(|entry| !matches!(entry.reason(), KnownNonIndexedReason::ListingOmission(_)));
        let present_languages: Vec<Language> = self.delegates.keys().copied().collect();
        let cached_omissions = self
            .build_context
            .as_ref()
            .and_then(|context| context.store_context.membership.as_ref())
            .and_then(|membership| membership.listing().ok())
            .map(|listing| Ok(Some(Arc::clone(listing.omissions()))))
            .unwrap_or_else(|| self.project().cached_omissions_if_available());
        match cached_omissions {
            Ok(Some(omissions)) => {
                for omission in omissions.iter() {
                    match KnownNonIndexedFile::classify_listing_omission(omission.clone(), |o| {
                        crate::analyzer::languages::omission_hides_workspace_source(
                            present_languages.iter().copied(),
                            o,
                        )
                    }) {
                        Ok(known) => inventory.known_non_indexed.push(known),
                        Err(reason) => {
                            inventory.complete = false;
                            inventory.incomplete_reasons.push(reason);
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(_) => {
                inventory.complete = false;
                inventory.incomplete_reasons.push(
                    brokk_bifrost_core::analyzer::query_batch::QueryIncompleteReason::unknown_inventory(),
                );
            }
        }
        let mut seen = std::collections::HashSet::new();
        inventory.rows.retain(|file| seen.insert(file.clone()));
        inventory.known_non_indexed.sort();
        inventory.known_non_indexed.dedup();
        inventory.incomplete_reasons.sort();
        inventory.incomplete_reasons.dedup();
        debug_assert!(inventory.complete || !inventory.incomplete_reasons.is_empty());
        inventory
    }

    fn indexed_blob_oid(&self, file: &ProjectFile) -> Option<git2::Oid> {
        self.delegate_for_file(file)
            .and_then(|delegate| delegate.analyzer().indexed_blob_oid(file))
    }

    fn indexed_source_matches(&self, file: &ProjectFile, source: &str) -> bool {
        self.delegate_for_file(file)
            .is_some_and(|delegate| delegate.analyzer().indexed_source_matches(file, source))
    }

    fn render_source_fragment(
        &self,
        code_unit: &CodeUnit,
        source: String,
        declaration_start: usize,
    ) -> String {
        match self.delegate_for_code_unit(code_unit) {
            Some(delegate) => {
                delegate
                    .analyzer()
                    .render_source_fragment(code_unit, source, declaration_start)
            }
            None => source,
        }
    }

    fn is_analyzed(&self, file: &ProjectFile) -> bool {
        self.delegate_for_file(file)
            .is_some_and(|delegate| delegate.analyzer().is_analyzed(file))
    }

    /// Every delegate sees the whole candidate list and keeps the ones it owns,
    /// so the workspace answer costs one store query per language over the
    /// matched files -- not one whole-workspace enumeration per language, which
    /// is what asking `analyzed_files` here used to cost (#1738).
    fn retain_analyzed(&self, candidates: &[ProjectFile]) -> Vec<ProjectFile> {
        let mut analyzed: Vec<_> = self
            .delegates
            .values()
            .flat_map(|delegate| delegate.analyzer().retain_analyzed(candidates))
            .collect();
        analyzed.sort();
        analyzed.dedup();
        analyzed
    }

    fn languages(&self) -> BTreeSet<Language> {
        self.delegates.keys().copied().collect()
    }

    fn project(&self) -> &dyn Project {
        // A pinned view replaces the build context's project with one composite
        // facade over every delegate's identity sources and installs
        // `pinned_project_reads` on it; answering from the first delegate
        // instead would hide the other languages' files from a direct
        // `analyzer.project()` read. An ordinary workspace keeps delegating to
        // the first delegate's project, which may wrap the raw `build_context`
        // project (for example Python's `SelectedConfigurationProject`).
        if self.pinned_project_reads.is_some()
            && let Some(context) = &self.build_context
        {
            return context.project().as_ref();
        }
        self.delegates
            .values()
            .next()
            .expect("MultiAnalyzer requires at least one delegate")
            .analyzer()
            .project()
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        Box::new(
            self.delegates
                .values()
                .flat_map(|delegate| delegate.analyzer().all_declarations()),
        )
    }

    fn all_declarations_for_languages(
        &self,
        languages: &[Language],
    ) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        let languages = languages.to_vec();
        Box::new(
            self.delegates
                .iter()
                .filter(move |(language, _)| languages.contains(language))
                .flat_map(|(_, delegate)| delegate.analyzer().all_declarations()),
        )
    }

    fn declarations_for_files_answer(
        &self,
        files: &[ProjectFile],
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<
        brokk_bifrost_core::analyzer::code_unit_index::FileDeclarationsInventory,
    > {
        use brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome;
        crate::analyzer::i_analyzer::capture_lookup_answer(self, || {
            let grouped = group_files_by_language(files, |file| self.dispatch_language(file));
            let mut inventory =
                brokk_bifrost_core::analyzer::code_unit_index::FileDeclarationsInventory::default();
            // Preserve the full inventory's delegate order, including claimed extensions.
            for (language, delegate) in &self.delegates {
                let Some(group) = grouped.get(language) else {
                    continue;
                };
                match delegate.analyzer().declarations_for_files_answer(group) {
                    LookupOutcome::Found(answer) => {
                        inventory.units.extend(answer.units);
                        inventory.refused.extend(answer.refused);
                    }
                    LookupOutcome::Incomplete(reason) => return LookupOutcome::Incomplete(reason),
                    LookupOutcome::NotFound => unreachable!("an inventory always has a set answer"),
                }
            }
            inventory.refused.sort();
            inventory.refused.dedup();
            LookupOutcome::Found(inventory)
        })
    }

    fn all_declarations_with_primary_ranges(&self) -> Vec<(CodeUnit, Option<Range>)> {
        self.delegates
            .values()
            .flat_map(|delegate| delegate.analyzer().all_declarations_with_primary_ranges())
            .collect()
    }

    fn declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
        delegate_or_default(self.delegate_for_file(file), |analyzer| {
            analyzer.declarations(file)
        })
    }

    fn declares(&self, file: &ProjectFile, unit: &CodeUnit) -> bool {
        self.delegate_for_file(file)
            .is_some_and(|delegate| delegate.analyzer().declares(file, unit))
    }

    /// Routed to the owning delegate so its request-scoped memo answers
    /// (#2679); the trait default on `self` would rebuild uncached per call.
    fn class_range_index(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex> {
        match self.delegate_for_file(file) {
            Some(delegate) => delegate.analyzer().class_range_index(file),
            None => Arc::new(
                brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex::from_class_spans(
                    std::iter::empty(),
                ),
            ),
        }
    }

    fn materialization_records(
        &self,
        file: &ProjectFile,
    ) -> Vec<crate::analyzer::structural::materialization::MaterializationRecord> {
        match self.delegate_for_file(file) {
            Some(delegate) => delegate.analyzer().materialization_records(file),
            None => Vec::new(),
        }
    }

    fn parse_completeness(&self, file: &ProjectFile) -> crate::analyzer::ParseCompleteness {
        match self.delegate_for_file(file) {
            Some(delegate) => delegate.analyzer().parse_completeness(file),
            None => crate::analyzer::ParseCompleteness::Complete,
        }
    }

    /// Every delegate, not the one that owns `unit`: the workspace scan this
    /// replaces spanned every language, so a name declared as a module in two
    /// of them stayed visible in both.
    fn declarations_sharing_name(&self, unit: &CodeUnit) -> Vec<CodeUnit> {
        self.delegates
            .values()
            .flat_map(|delegate| delegate.analyzer().declarations_sharing_name(unit))
            .collect()
    }

    fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        let matches: Vec<_> = self
            .delegates
            .iter()
            .flat_map(|(language, delegate)| {
                let _scope = crate::profiling::scope_with(|| {
                    format!("multi.definitions[{language:?}][{fq_name}]")
                });
                delegate.analyzer().definitions(fq_name)
            })
            .collect();
        if crate::analyzer::read_attribution_records_reads(|| IAnalyzer::read_ledger_attached(self))
        {
            self.record_read(crate::analyzer::read_ledger::ReadKey::lookup(
                crate::analyzer::read_ledger::LookupKind::Definitions,
                crate::analyzer::read_ledger::LookupQuestion::Name {
                    language: None,
                    name: fq_name.into(),
                },
                crate::analyzer::read_ledger::declaration_set_digest(&matches),
            ));
        }
        Box::new(matches.into_iter())
    }

    fn prefetch_definitions(&self, fq_names: &[String]) {
        self.prefetch_delegates(fq_names);
    }

    fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        match self.delegate_for_code_unit(code_unit) {
            Some(delegate) => delegate.analyzer().direct_children(code_unit),
            None => Vec::new(),
        }
    }

    fn direct_children_in_file(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        match self.delegate_for_code_unit(code_unit) {
            Some(delegate) => delegate.analyzer().direct_children_in_file(code_unit),
            None => Vec::new(),
        }
    }

    fn location_children_in_file(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        match self.delegate_for_code_unit(code_unit) {
            Some(delegate) => delegate.analyzer().location_children_in_file(code_unit),
            None => Vec::new(),
        }
    }

    fn parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        self.delegate_for_code_unit(code_unit)
            .and_then(|delegate| delegate.analyzer().parent_of(code_unit))
    }

    fn ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
        self.delegate_for_code_unit(code_unit)
            .map(|delegate| delegate.analyzer().ranges(code_unit))
            .unwrap_or_default()
    }

    fn ranges_with_body_normalized_token_counts(
        &self,
        code_unit: &CodeUnit,
    ) -> Vec<(Range, Option<u32>)> {
        self.delegate_for_code_unit(code_unit)
            .map(|delegate| {
                delegate
                    .analyzer()
                    .ranges_with_body_normalized_token_counts(code_unit)
            })
            .unwrap_or_default()
    }

    fn ranges_with_limit(
        &self,
        code_unit: &CodeUnit,
        max_ranges: usize,
        cancellation: &crate::CancellationToken,
    ) -> (Vec<Range>, usize, bool) {
        self.delegate_for_code_unit(code_unit)
            .map(|delegate| {
                delegate
                    .analyzer()
                    .ranges_with_limit(code_unit, max_ranges, cancellation)
            })
            .unwrap_or_default()
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        self.delegate_for_code_unit(code_unit)
            .and_then(|delegate| delegate.analyzer().get_skeleton(code_unit))
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        self.delegate_for_code_unit(code_unit)
            .and_then(|delegate| delegate.analyzer().get_skeleton_header(code_unit))
    }

    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        self.delegate_for_code_unit(code_unit)
            .and_then(|delegate| delegate.analyzer().get_source(code_unit, include_comments))
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        self.delegate_for_code_unit(code_unit)
            .map(|delegate| delegate.analyzer().get_sources(code_unit, include_comments))
            .unwrap_or_default()
    }

    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
        self.merged_from_delegates(|analyzer| analyzer.search_definitions(pattern, auto_quote))
    }

    fn search_definitions_by_suffix_pattern(
        &self,
        pattern: &str,
        terminal_identifiers: &[String],
        language: Language,
    ) -> BTreeSet<CodeUnit> {
        // The pattern is language-specific, so only that language's delegate
        // can produce matches the caller keeps; fanning out to every delegate
        // multiplied lookup cost by the language count (#1430).
        self.delegates
            .get(&language)
            .map(|delegate| {
                delegate.analyzer().search_definitions_by_suffix_pattern(
                    pattern,
                    terminal_identifiers,
                    language,
                )
            })
            .unwrap_or_default()
    }

    fn lookup_candidates_by_short_name(&self, symbol: &str) -> BTreeSet<CodeUnit> {
        let matches =
            self.merged_from_delegates(|analyzer| analyzer.lookup_candidates_by_short_name(symbol));
        if crate::analyzer::read_attribution_records_reads(|| IAnalyzer::read_ledger_attached(self))
        {
            self.record_read(
                crate::analyzer::read_ledger::declaration_candidates_lookup_key(
                    crate::analyzer::read_ledger::LookupKind::ShortNameCandidates,
                    None,
                    symbol,
                    &matches,
                ),
            );
        }
        matches
    }

    /// Every delegate must be able to answer from an index before a miss is
    /// conclusive: one in-memory delegate's incomplete view would make a
    /// qualified miss mean "not in the indexed languages", not "not in the
    /// workspace".
    fn has_complete_symbol_lookup_index(&self) -> bool {
        self.delegates
            .values()
            .all(|delegate| delegate.analyzer().has_complete_symbol_lookup_index())
    }

    fn lookup_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<CodeUnit> {
        let matches = self
            .merged_from_delegates(|analyzer| analyzer.lookup_candidates_by_identifier(identifier));
        if crate::analyzer::read_attribution_records_reads(|| IAnalyzer::read_ledger_attached(self))
        {
            self.record_read(
                crate::analyzer::read_ledger::declaration_candidates_lookup_key(
                    crate::analyzer::read_ledger::LookupKind::IdentifierCandidates,
                    None,
                    identifier,
                    &matches,
                ),
            );
        }
        matches
    }

    fn lookup_candidates_by_identifier_for_language(
        &self,
        language: Language,
        identifier: &str,
    ) -> BTreeSet<CodeUnit> {
        let matches = self
            .delegates
            .get(&language)
            .map_or_else(BTreeSet::new, |delegate| {
                delegate
                    .analyzer()
                    .lookup_candidates_by_identifier_for_language(language, identifier)
            });
        // Forwarding delegates already record this fact-index receipt during
        // their lookup. Only C++ projects a different candidate set and needs
        // a separate fact-index digest. An absent delegate still records its
        // negative answer so adding the language invalidates that receipt.
        if (language == Language::Cpp || !self.delegates.contains_key(&language))
            && crate::analyzer::read_attribution_records_reads(|| {
                IAnalyzer::read_ledger_attached(self)
            })
        {
            use crate::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
            let kind = LookupKind::IdentifierCandidates;
            let question = LookupQuestion::Name {
                language: Some(language),
                name: identifier.into(),
            };
            // This key names the fact-index answer, exactly as its verifier
            // does. A delegate can project extra candidates (C++ macro fields)
            // whose independent reads were already recorded by the lookup.
            // Digesting `matches` would conflate those two answer domains.
            match crate::analyzer::read_verification::name_candidate_lookup_digest(
                self, kind, &question,
            ) {
                Some(digest) => self.record_read(ReadKey::lookup(kind, question, digest)),
                None => self.record_unattributed_read(),
            }
        }
        matches
    }

    fn lookup_candidates_by_identifiers_for_language(
        &self,
        language: Language,
        identifiers: &HashSet<String>,
        cancellation: Option<&CancellationToken>,
    ) -> HashMap<String, BTreeSet<CodeUnit>> {
        // The per-name fact-index receipt of the singular form is recorded by
        // each delegate's own reads; an absent delegate has nothing to read.
        self.delegates
            .get(&language)
            .map_or_else(HashMap::default, |delegate| {
                delegate
                    .analyzer()
                    .lookup_candidates_by_identifiers_for_language(
                        language,
                        identifiers,
                        cancellation,
                    )
            })
    }

    fn search_definitions_persisted(&self, pattern: &str) -> BTreeSet<CodeUnit> {
        // Fan out to each delegate's `search_definitions_persisted` so the
        // FTS5 path is consulted per-language. The default impl on
        // `IAnalyzer` would otherwise re-dispatch through our own
        // `search_definitions` override, which only hits in-memory state.
        self.merged_from_delegates(|analyzer| analyzer.search_definitions_persisted(pattern))
    }

    fn signatures(&self, code_unit: &CodeUnit) -> Vec<String> {
        delegate_or_default(self.delegate_for_code_unit(code_unit), |analyzer| {
            analyzer.signatures(code_unit)
        })
    }

    fn signature_metadata(&self, code_unit: &CodeUnit) -> Vec<SignatureMetadata> {
        delegate_or_default(self.delegate_for_code_unit(code_unit), |analyzer| {
            analyzer.signature_metadata(code_unit)
        })
    }
}

impl MultiAnalyzer {
    /// The listing this generation offers a request that opens on it, and a
    /// read-verification replay that re-asks it. `None` when the last update
    /// failed (its predecessor's membership describes what that update tried
    /// to read), no delegate names a root, the test disabled the offer, or the
    /// generation did not enumerate one. Never an absent-as-empty listing.
    fn retained_manual_listing(&self) -> Option<SharedWorkspaceFileListing> {
        if self.update_error.is_some() {
            return None;
        }
        let root = self.delegates.values().next()?.analyzer().project().root();
        if crate::analyzer::tree_sitter_analyzer::manual_listing_offer_disabled_for(root) {
            return None;
        }
        self.generation_membership().manual_listing()
    }

    /// Record a membership key on the active read ledgers, without selecting a
    /// declaration/compilation obligation on the owning delegate.
    ///
    /// A file-path listing answers which files exist, which no `#if` branch can
    /// change (#14594), so it names its language scope for invalidation but
    /// must not make an unrelated query inherit the delegate's unseen-branch
    /// gap (#16598). The inventory-completeness obligation is separate and is
    /// recorded by [`IAnalyzer::record_membership_obligation`]; callers that do
    /// not record it themselves must do so first.
    fn record_membership_read(&self, key: crate::analyzer::read_ledger::ReadKey) {
        if crate::analyzer::i_analyzer::record_read_on_attribution_frame(&key)
            || !IAnalyzer::read_ledger_attached(self)
        {
            return;
        }
        let contexts = self
            .query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned")
            .clone();
        crate::analyzer::i_analyzer::record_read_on_active_ledgers(&contexts, key);
    }
}

impl MultiAnalyzer {
    pub(crate) fn ensure_storeless_resolution(
        &self,
        languages: &[Language],
        build: &crate::CancellationToken,
        wait: &crate::CancellationToken,
    ) -> Result<crate::analyzer::ResolutionEnsureOutcome, crate::analyzer::store::StoreError> {
        let mut report = crate::analyzer::ResolutionEnsureReport::default();
        for (language, delegate) in &self.delegates {
            if !languages.contains(language) {
                continue;
            }
            match delegate
                .analyzer()
                .ensure_resolution_for_tool(build, wait)?
            {
                crate::analyzer::ResolutionEnsureOutcome::Ready(next) => {
                    report.published += next.published;
                    report.unchanged_complete += next.unchanged_complete;
                    report.stale_source += next.stale_source;
                    report.stale_epoch += next.stale_epoch;
                    report.statistics_refreshed |= next.statistics_refreshed;
                }
                other => return Ok(other),
            }
        }
        Ok(crate::analyzer::ResolutionEnsureOutcome::Ready(report))
    }
}

impl IAnalyzer for MultiAnalyzer {
    fn rust_declaration_placement_ready(&self) -> bool {
        self.delegates
            .get(&Language::Rust)
            .is_none_or(|delegate| delegate.analyzer().rust_declaration_placement_ready())
    }

    fn rust_placement_retry_owner(&self) -> usize {
        self.delegates
            .get(&Language::Rust)
            .map(|delegate| delegate.analyzer().rust_placement_retry_owner())
            .unwrap_or_else(|| std::ptr::from_ref(self).cast::<()>() as usize)
    }

    fn file_dispatch_language(&self, file: &ProjectFile) -> Language {
        self.dispatch_language(file)
    }

    fn with_batched_route_reads(&self, f: &mut dyn FnMut()) {
        if let Some(delegate) = self.delegates.get(&Language::Rust) {
            delegate.analyzer().with_batched_route_reads(f);
        } else {
            f();
        }
    }
    fn supports_cross_file_children(&self, language: Language) -> bool {
        self.delegates
            .get(&language)
            .is_some_and(|delegate| delegate.analyzer().supports_cross_file_children(language))
    }

    fn ensure_resolution_for_tool(
        &self,
        build: &crate::CancellationToken,
        wait: &crate::CancellationToken,
    ) -> Result<crate::analyzer::ResolutionEnsureOutcome, crate::analyzer::store::StoreError> {
        let languages = self.languages().into_iter().collect::<Vec<_>>();
        self.ensure_resolution_for_languages_for_tool(&languages, build, wait)
    }

    fn ensure_resolution_for_languages_for_tool(
        &self,
        languages: &[Language],
        build: &crate::CancellationToken,
        wait: &crate::CancellationToken,
    ) -> Result<crate::analyzer::ResolutionEnsureOutcome, crate::analyzer::store::StoreError> {
        let _tier_attribution =
            crate::analyzer::i_analyzer::install_tier_attribution(&self.tier_query_contexts());
        let present = self.languages();
        let selected: Vec<_> = languages
            .iter()
            .copied()
            .filter(|language| present.contains(language))
            .collect();
        if selected.is_empty() {
            return Ok(crate::analyzer::ResolutionEnsureOutcome::Ready(
                Default::default(),
            ));
        }
        if self.build_context().is_none() {
            return self.ensure_storeless_resolution(&selected, build, wait);
        }
        crate::analyzer::WorkspaceAnalyzer::Multi(Box::new(self.clone()))
            .ensure_resolution_for_languages(&selected, build, wait)
    }
    fn manual_listing_for_replay(&self) -> Option<SharedWorkspaceFileListing> {
        self.retained_manual_listing()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn indexed_source_read_identity(&self, file: &ProjectFile) -> Option<git2::Oid> {
        self.delegate_for_file(file)
            .and_then(|delegate| delegate.analyzer().indexed_source_read_identity(file))
    }

    fn record_indexed_source_read(
        &self,
        file: &ProjectFile,
        expected: git2::Oid,
    ) -> Option<git2::Oid> {
        self.delegate_for_file(file).and_then(|delegate| {
            delegate
                .analyzer()
                .record_indexed_source_read(file, expected)
        })
    }

    fn selected_source_admission_refused(&self, path: &std::path::Path) -> Option<bool> {
        let mut refused = false;
        for delegate in self.delegates.values() {
            refused |= delegate
                .analyzer()
                .selected_source_admission_refused(path)?;
        }
        Some(refused)
    }

    fn selected_claim_derivations_complete(&self) -> Option<bool> {
        let mut complete = true;
        for delegate in self.delegates.values() {
            complete &= delegate.analyzer().selected_claim_derivations_complete()?;
        }
        Some(complete)
    }

    fn selected_host_generation_complete(&self) -> bool {
        // The aggregate inventory method falls back to the project when its
        // build context has no listing. A pinned-row observer cannot use that
        // fallback, even if each delegate separately has a listing.
        self.build_context
            .as_ref()
            .and_then(|context| context.store_context.membership.as_ref())
            .and_then(|membership| membership.listing().ok())
            .is_some()
            && self
                .delegates
                .values()
                .all(|delegate| delegate.analyzer().selected_host_generation_complete())
            && self.indexed_source_inventory_is_complete()
    }

    fn generation_snapshot(
        &self,
    ) -> Option<&brokk_bifrost_core::budgeted_value_cache::GenerationSnapshot> {
        self.generation_snapshot.as_ref()
    }

    fn rust_fact_source(&self) -> Option<&dyn brokk_bifrost_rust::graph_support::RustFactSource> {
        self.delegates
            .values()
            .find_map(|delegate| delegate.analyzer().rust_fact_source())
    }

    fn indexed_source_inventory_is_complete(&self) -> bool {
        self.delegates.values().all(|d| d.analyzer().indexed_source_inventory_is_complete())
            && *self.inventory_listing_complete.get_or_init(|| {
                let omissions = self.build_context.as_ref()
                    .and_then(|c| c.store_context.membership.as_ref())
                    .and_then(|m| m.listing().ok()).map(|listing| Ok(Some(Arc::clone(listing.omissions()))))
                    .unwrap_or_else(|| self.project().cached_omissions_if_available());
                match omissions {
                    Ok(Some(omissions)) => omissions.iter().all(|omission| {
                        brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedFile::classify_listing_omission(
                            omission.clone(), |o| crate::analyzer::languages::omission_hides_workspace_source(self.delegates.keys().copied(), o)
                        ).is_ok()
                    }),
                    Ok(None) => true,
                    Err(_) => false,
                }
            })
    }

    fn has_selected_path_evidence_denials(&self) -> bool {
        self.delegates
            .values()
            .any(|delegate| delegate.analyzer().has_selected_path_evidence_denials())
    }

    fn additional_render_aliases_may_exist(&self) -> bool {
        self.delegates
            .values()
            .any(|delegate| delegate.analyzer().additional_render_aliases_may_exist())
    }

    fn live_source_render_aliases_may_exist(&self) -> bool {
        self.delegates
            .values()
            .any(|delegate| delegate.analyzer().live_source_render_aliases_may_exist())
    }

    fn source_publication_incomplete_languages(&self) -> Vec<Language> {
        let mut languages = self
            .delegates
            .values()
            .flat_map(|delegate| {
                delegate
                    .analyzer()
                    .source_publication_incomplete_languages()
            })
            .collect::<Vec<_>>();
        languages.sort();
        languages.dedup();
        languages
    }

    fn exclude_open_candidate_sites(
        &self,
        targets: &[CodeUnit],
        open_sites: &[(std::path::PathBuf, usize, usize, Box<str>)],
        cancellation: &CancellationToken,
    ) -> Option<std::collections::HashSet<CodeUnit>> {
        let mut disjoint = self
            .delegates
            .get(&Language::Python)
            .map(|delegate| {
                delegate
                    .analyzer()
                    .exclude_open_candidate_sites(targets, open_sites, cancellation)
            })
            .unwrap_or_else(|| Some(Default::default()))?;
        disjoint.retain(|target| target.source().declaration_language() == Language::Python);
        Some(disjoint)
    }

    fn selected_path_evidence_denials(&self) -> Vec<(Language, ProjectFile)> {
        let mut paths = self
            .delegates
            .values()
            .flat_map(|delegate| delegate.analyzer().selected_path_evidence_denials())
            .collect::<Vec<_>>();
        paths.sort();
        paths.dedup();
        paths
    }

    fn selected_path_evidence_denied(
        &self,
        language: Language,
        rel_path: &std::path::Path,
    ) -> bool {
        self.delegates.get(&language).is_some_and(|delegate| {
            delegate
                .analyzer()
                .selected_path_evidence_denied(language, rel_path)
        })
    }
    fn project_for_language(&self, language: Language) -> &dyn crate::analyzer::Project {
        self.delegates.get(&language).map_or_else(
            || self.project(),
            |delegate| delegate.analyzer().project_for_language(language),
        )
    }

    fn retained_identity_metadata_path(
        &self,
        language: Language,
        file: &ProjectFile,
    ) -> Option<crate::analyzer::read_ledger::MetadataPathState> {
        self.delegates
            .get(&language)?
            .analyzer()
            .retained_identity_metadata_path(language, file)
    }

    fn workspace_package_identity_input_answer(
        &self,
        file: &ProjectFile,
    ) -> Option<crate::analyzer::tree_sitter_analyzer::IdentityWalkAnswer> {
        // A manifest path has no source extension of its own, so ask each
        // language delegate; only the walk that owns it has a captured answer.
        self.delegates.values().find_map(|delegate| {
            delegate
                .analyzer()
                .workspace_package_identity_input_answer(file)
        })
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn selected_callable_result_type_identities(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        member: &crate::analyzer::semantic_model::overlay::ModelSymbolRef,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<(
        Option<(
            Vec<Option<crate::analyzer::resolution::CanonicalTypeIdentity>>,
            usize,
        )>,
        crate::analyzer::reuse_verdict::ReuseVerdict,
    )> {
        self.delegate_for_file(file)?
            .analyzer()
            .selected_callable_result_type_identities(analyzer, file, member, cancellation)
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn explicit_binding_type_identity(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        binding: brokk_bifrost_core::analyzer::model::Range,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<(
        brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution<
            Option<crate::analyzer::resolution::CanonicalTypeIdentity>,
        >,
        crate::analyzer::reuse_verdict::ReuseVerdict,
    )> {
        self.delegate_for_file(file)?
            .analyzer()
            .explicit_binding_type_identity(analyzer, file, source, binding, cancellation)
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn assignment_conversion_types_identical(
        &self,
        result: Option<crate::analyzer::resolution::CanonicalTypeIdentity>,
        binding: Option<crate::analyzer::resolution::CanonicalTypeIdentity>,
    ) -> Option<bool> {
        self.delegates()
            .get(&Language::Go)?
            .analyzer()
            .assignment_conversion_types_identical(result, binding)
    }

    #[allow(clippy::too_many_arguments)]
    fn native_error_bound_function_value_obligations(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        exact_source: &str,
        range: brokk_bifrost_core::analyzer::model::Range,
        binding: &crate::analyzer::lexical_definitions::LexicalDefinition,
        callable_range: brokk_bifrost_core::analyzer::model::Range,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<crate::analyzer::i_analyzer::NativeFunctionValueObligations> {
        self.delegate_for_file(file)?
            .analyzer()
            .native_error_bound_function_value_obligations(
                analyzer,
                file,
                exact_source,
                range,
                binding,
                callable_range,
                cancellation,
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn native_error_function_value_obligations(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        range: brokk_bifrost_core::analyzer::model::Range,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<crate::analyzer::i_analyzer::NativeFunctionValueObligations> {
        self.delegate_for_file(file)?
            .analyzer()
            .native_error_function_value_obligations(analyzer, file, range, cancellation)
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn native_obligation_exclusion(
        &self,
        owner_fqn: &str,
        member: &str,
    ) -> Option<Option<&'static str>> {
        self.delegates()
            .get(&Language::Go)?
            .analyzer()
            .native_obligation_exclusion(owner_fqn, member)
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn native_error_result_obligation(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        result_ordinal: u32,
    ) -> Option<
        Option<brokk_bifrost_core::analyzer::structural::native_obligation::NativeResultObligation>,
    > {
        self.delegate_for_file(target.source())?
            .analyzer()
            .native_error_result_obligation(analyzer, target, result_ordinal)
    }

    fn rust_dispatch_topology(
        &self,
        file: &ProjectFile,
        cancellation: &CancellationToken,
    ) -> Option<RustTopologyAnswer> {
        self.delegate_for_file(file)?
            .analyzer()
            .rust_dispatch_topology(file, cancellation)
    }
    fn rust_drop_proof(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        range: Range,
    ) -> Option<RustDropAnswer> {
        self.delegate_for_file(file)?
            .analyzer()
            .rust_drop_proof(analyzer, file, source, range)
    }
    fn rust_obligation_proof(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        ordinal: u32,
    ) -> Option<RustObligationAnswer> {
        self.delegates
            .get(&Language::Rust)?
            .analyzer()
            .rust_obligation_proof(analyzer, target, ordinal)
    }
    fn rust_field_receiver_declaration(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        content: crate::analyzer::semantic::ContentIdentity,
        receiver: std::ops::Range<usize>,
    ) -> Result<(ProjectFile, std::ops::Range<usize>), RustFieldDeclarationRefusal> {
        self.delegate_for_file(file)
            .ok_or(RustFieldDeclarationRefusal::NotFound)?
            .analyzer()
            .rust_field_receiver_declaration(analyzer, file, content, receiver)
    }
    fn rust_function_never_returns(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
    ) -> Option<RustCallReturnAnswer> {
        self.delegates
            .get(&Language::Rust)?
            .analyzer()
            .rust_function_never_returns(analyzer, target)
    }
    fn rust_never_return_units_in_file(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Option<RustNeverReturnUnits> {
        self.delegates
            .get(&Language::Rust)?
            .analyzer()
            .rust_never_return_units_in_file(analyzer, file)
    }
    fn rust_standard_macro_identities(
        &self,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        source: &str,
        ranges: &[std::ops::Range<usize>],
        token: QueryToken<'_>,
    ) -> Option<Vec<brokk_bifrost_rust::macro_matcher::StandardMacroIdentity>> {
        self.delegate_for_file(file)?
            .analyzer()
            .rust_standard_macro_identities(file, syntax, source, ranges, token)
    }
    fn rust_std_variant_identities(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        source: &str,
        requests: &[RustStdVariantRequest],
        token: QueryToken<'_>,
    ) -> Option<Vec<RustStdVariantAnswer>> {
        self.delegate_for_file(file)?
            .analyzer()
            .rust_std_variant_identities(analyzer, file, syntax, source, requests, token)
    }
    fn rust_failure_identities(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> Option<RustFailureIdentities> {
        self.delegate_for_file(file)?
            .analyzer()
            .rust_failure_identities(workspace, file, syntax)
    }
    fn rust_failure_shapes(
        &self,
        file: &ProjectFile,
        identities: &RustFailureIdentities,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        callable: Range,
    ) -> Option<RustHandlerBranches> {
        self.delegate_for_file(file)?
            .analyzer()
            .rust_failure_shapes(file, identities, syntax, callable)
    }
    fn prepare_macro_inventory(
        &self,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Box<dyn PreparedMacroInventory>> {
        self.delegate_for_file(file)?
            .analyzer()
            .prepare_macro_inventory(file, syntax, keep_going)
    }

    fn go_selected_build_configuration(&self) -> Option<GoBuildConfiguration> {
        self.delegates
            .get(&Language::Go)?
            .analyzer()
            .go_selected_build_configuration()
    }
    fn rust_public_like_declaration(
        &self,
        candidate: &CodeUnit,
    ) -> Option<Result<bool, RustCargoRouteError>> {
        self.delegate_for_file(candidate.source())?
            .analyzer()
            .rust_public_like_declaration(candidate)
    }

    fn failure_handler_file_body_shapes(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<(
        crate::hash::HashMap<
            brokk_bifrost_core::analyzer::model::Range,
            Vec<crate::analyzer::structural::failure_handlers::NativeFailureBranch>,
        >,
        crate::analyzer::reuse_verdict::ReuseVerdict,
    )> {
        self.delegate_for_file(file)?
            .analyzer()
            .failure_handler_file_body_shapes(workspace, file, syntax, cancellation)
    }
    fn build_configuration(
        &self,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Option<crate::analyzer::i_analyzer::FileBuildConfiguration>> {
        self.delegate_for_file(file)?
            .analyzer()
            .build_configuration(token, file)
    }
    fn catch_facts(
        &self,
        workspace: &dyn IAnalyzer,
        file: &ProjectFile,
        syntax: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        catch: brokk_bifrost_core::analyzer::model::Range,
        regions: &brokk_bifrost_core::analyzer::structural::conditional_regions::ConditionalRegions,
    ) -> Option<crate::analyzer::i_analyzer::CatchFacts> {
        self.delegate_for_file(file)?
            .analyzer()
            .catch_facts(workspace, file, syntax, catch, regions)
    }

    fn resolve_attribute_type(
        &self,
        workspace: &dyn IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
        attribute: tree_sitter::Node<'_>,
    ) -> Option<crate::analyzer::i_analyzer::AttributeTypeResolution> {
        self.delegate_for_file(file)?
            .analyzer()
            .resolve_attribute_type(workspace, token, file, source, attribute)
    }

    fn resolve_annotation_type(
        &self,
        workspace: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        annotation_range: &Range,
        cancellation: &crate::CancellationToken,
    ) -> Option<JavaAnnotationTypeResolution> {
        self.delegate_for_file(file)?
            .analyzer()
            .resolve_annotation_type(workspace, file, source, annotation_range, cancellation)
    }

    fn local_assignment_conversion_prover<'a>(
        &'a self,
        workspace: &'a dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
    ) -> LocalAssignmentProverResult<'a> {
        self.delegate_for_file(file)
            .ok_or(ConversionUnknown::UnsupportedLanguage)?
            .analyzer()
            .local_assignment_conversion_prover(workspace, file, source)
    }

    fn reverse_dependency_cone(
        &self,
        targets: &[ProjectFile],
        candidates: &[ProjectFile],
    ) -> Option<Result<bool, String>> {
        self.delegates()
            .get(&Language::Rust)?
            .analyzer()
            .reverse_dependency_cone(targets, candidates)
    }

    fn get_definitions_for_languages(
        &self,
        languages: &[Language],
        fq_name: &str,
    ) -> Vec<CodeUnit> {
        if languages.is_empty() {
            return Vec::new();
        }
        let mut matches = Vec::new();
        let record_reads = crate::analyzer::read_attribution_records_reads(|| {
            IAnalyzer::read_ledger_attached(self)
        });
        let mut seen = std::collections::HashSet::with_capacity(languages.len());
        let mut requested: Vec<Language> = languages
            .iter()
            .copied()
            .filter(|language| seen.insert(*language))
            .collect();
        for (language, delegate) in &self.delegates {
            if !seen.contains(language) {
                continue;
            }
            let delegate_matches: Vec<_> = {
                let _scope = crate::profiling::scope_with(|| {
                    format!("multi.definitions[{language:?}][{fq_name}]")
                });
                delegate.analyzer().definitions(fq_name).collect()
            };
            if record_reads {
                self.record_read(crate::analyzer::read_ledger::ReadKey::lookup(
                    crate::analyzer::read_ledger::LookupKind::Definitions,
                    crate::analyzer::read_ledger::LookupQuestion::Name {
                        language: Some(*language),
                        name: fq_name.into(),
                    },
                    crate::analyzer::read_ledger::declaration_set_digest(&delegate_matches),
                ));
            }
            matches.extend(delegate_matches);
        }
        if record_reads {
            requested.sort_by_key(|language| language.config_label());
            for language in requested {
                if !self.delegates.contains_key(&language) {
                    self.record_read(crate::analyzer::read_ledger::ReadKey::lookup(
                        crate::analyzer::read_ledger::LookupKind::Definitions,
                        crate::analyzer::read_ledger::LookupQuestion::Name {
                            language: Some(language),
                            name: fq_name.into(),
                        },
                        crate::analyzer::read_ledger::declaration_set_digest(&[]),
                    ));
                }
            }
        }
        matches
    }

    #[cfg(feature = "test-support")]
    fn retention_census_for_test(
        &self,
        census: &mut brokk_bifrost_core::retention_census::RetentionCensus,
    ) {
        for delegate in self.delegates.values() {
            delegate.analyzer().retention_census_for_test(census);
        }
        census.record_unknown(
            "analyzer.multi_generation",
            brokk_bifrost_core::retention_census::FamilyLifetime::Persistent,
            brokk_bifrost_core::retention_census::UnknownKind::Coverage,
            "delegate_map_and_merged_projections_not_structurally_walked",
        );
    }

    fn configuration_external_inputs_unchanged(&self) -> bool {
        self.delegates.values().all(|delegate| {
            delegate
                .analyzer()
                .configuration_external_inputs_unchanged()
        })
    }

    fn certify_selected_configuration(
        &self,
        language: Language,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        input_identity: &[u8; 32],
        connection: &dyn brokk_bifrost_core::analyzer::pinned_reads::PinnedSelectionReads,
    ) -> crate::analyzer::store::resolution_operation::ConfigurationCertificate {
        self.delegates.get(&language).map_or(
            crate::analyzer::store::resolution_operation::ConfigurationCertificate::Uncertified,
            |delegate| {
                delegate.analyzer().certify_selected_configuration(
                    language,
                    snapshot,
                    input_identity,
                    connection,
                )
            },
        )
    }

    fn selected_file_real_declarations(
        &self,
        file: &ProjectFile,
    ) -> Result<Vec<(CodeUnit, Vec<crate::analyzer::Range>)>, crate::analyzer::QueryReadIncomplete>
    {
        let delegate = self.delegate_for_file(file).ok_or_else(|| {
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                "selected real declarations have no owning analyzer".into(),
            )
        })?;
        delegate.analyzer().selected_file_real_declarations(file)
    }

    fn declaration_candidates_for_question(
        &self,
        file: &ProjectFile,
        question: &crate::analyzer::read_ledger::LookupQuestion,
    ) -> Option<Vec<CodeUnit>> {
        self.delegate_for_file(file)?
            .analyzer()
            .declaration_candidates_for_question(file, question)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn selected_receiver_proofs_after_transfer_batch_for_test(
        &self,
        file: &ProjectFile,
        questions: &[crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion],
        cancellation: &crate::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<
        Vec<Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>>,
    > {
        let Some(delegate) = self.delegate_for_file(file) else {
            self.refuse_read_reuse();
            return Ok(vec![None; questions.len()]);
        };
        delegate
            .analyzer()
            .selected_receiver_proofs_after_transfer_batch_for_test(file, questions, cancellation)
    }

    fn selected_receiver_proof_read(
        &self,
        file: &ProjectFile,
        question: &crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
        cancellation: &crate::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<
        Option<crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer>,
    > {
        let Some(delegate) = self.delegate_for_file(file) else {
            self.refuse_read_reuse();
            return Ok(None);
        };
        delegate
            .analyzer()
            .selected_receiver_proof_read(file, question, cancellation)
    }

    fn certify_selected_source_file(
        &self,
        expected: &crate::analyzer::store::resolution_operation::SelectedSourceFileCertificate<'_>,
    ) -> bool {
        let Some(delegate) = self.delegate_for_file(expected.file) else {
            self.record_unattributed_read();
            return false;
        };
        delegate.analyzer().certify_selected_source_file(expected)
    }

    fn mutation_fact_blob_key(
        &self,
        file: &ProjectFile,
    ) -> Option<crate::analyzer::store::BlobKey> {
        self.delegate_for_file(file)?
            .analyzer()
            .mutation_fact_blob_key(file)
    }

    fn record_mutation_fact_read(
        &self,
        file: &ProjectFile,
        key: &crate::analyzer::store::BlobKey,
    ) -> bool {
        self.delegate_for_file(file)
            .is_some_and(|delegate| delegate.analyzer().record_mutation_fact_read(file, key))
    }

    fn indexed_source_files_of(
        &self,
        language: Language,
    ) -> crate::analyzer::QueryBatch<ProjectFile> {
        self.delegates.get(&language).map_or_else(
            || crate::analyzer::QueryBatch::incomplete(Vec::new(), 0),
            |delegate| delegate.analyzer().indexed_source_files(),
        )
    }

    fn selected_generation_ignore_rules(&self, language: Language) -> Option<[u8; 32]> {
        self.delegates
            .get(&language)?
            .analyzer()
            .selected_generation_ignore_rules(language)
    }

    fn selected_generation_source(
        &self,
        file: &ProjectFile,
        max_source_bytes: Option<usize>,
    ) -> Result<
        Option<(
            git2::Oid,
            brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot,
        )>,
        crate::analyzer::tree_sitter_analyzer::PreparedSourceFailure,
    > {
        if let Some(delegate) = self.delegate_for_file(file) {
            delegate
                .analyzer()
                .selected_generation_source(file, max_source_bytes)
        } else {
            self.record_unattributed_read();
            self.record_query_incomplete(QueryReadIncomplete::generation_source_unavailable(file));
            Ok(None)
        }
    }

    fn selected_parse_variant(
        &self,
        file: &ProjectFile,
    ) -> Option<brokk_bifrost_core::gitblob::ParseVariant> {
        if !file.language().uses_configured_parse_variants() {
            return Some(brokk_bifrost_core::gitblob::ParseVariant::Empty);
        }
        match self.delegate_for_file(file) {
            Some(delegate) => delegate.analyzer().selected_parse_variant(file),
            None => None,
        }
    }

    fn require_workspace_languages(&self, languages: &[Language]) -> Result<(), StoreError> {
        self.build_context.as_ref().map_or(Ok(()), |context| {
            context.require_workspace_languages(languages)
        })
    }

    fn dynamic_import_sources(
        &self,
        seed_files: Option<&[ProjectFile]>,
    ) -> std::result::Result<Vec<(String, String)>, brokk_bifrost_store_api::error::StoreError>
    {
        let Some(context) = &self.build_context else {
            return Ok(Vec::new());
        };
        context.require_import_source_selection(seed_files)?;
        let seed_paths = seed_files
            .map(|files| {
                files
                    .iter()
                    .map(|file| {
                        Ok((
                            self.delegate_for_file(file)
                                .and_then(|delegate| delegate.primary_storage_language(file))
                                .ok_or_else(|| {
                                    StoreError::new("missing physical import source language")
                                })?
                                .to_owned(),
                            crate::path_utils::rel_path_string(file),
                        ))
                    })
                    .collect::<Result<Vec<_>, StoreError>>()
            })
            .transpose()?;
        let mut snapshots = brokk_bifrost_store_api::snapshot::WorkspaceSnapshots::default();
        for delegate in self.delegates.values() {
            if let Some(selected) = delegate.analyzer().selected_workspace_snapshots_for_reads() {
                for (language, snapshot) in selected.iter() {
                    let previous = snapshots.insert(language.clone(), snapshot.clone());
                    assert!(
                        previous.is_none_or(|previous| previous == *snapshot),
                        "language delegates selected different snapshots for {language}"
                    );
                }
            }
        }
        context
            .store_context
            .store
            .read_dynamic_import_sources(&snapshots, seed_paths.as_deref())
    }

    fn loop_candidates_for(
        &self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<crate::analyzer::LoopCandidates>>,
        crate::analyzer::QueryReadIncomplete,
    > {
        match self.delegate_for_procedure(workspace, procedure) {
            Some(delegate) => {
                delegate
                    .analyzer()
                    .loop_candidates_for(workspace, procedure, cancellation)
            }
            None => Ok(Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::uncharged(
                    crate::analyzer::build_loop_candidates(workspace, procedure, cancellation),
                ),
            )),
        }
    }

    fn statement_assessments_for(
        &self,
        workspace: &crate::analyzer::WorkspaceAnalyzer,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            crate::analyzer::semantic::statement_entries::AccountedStatementAssessments,
        >,
    > {
        match self.delegate_for_procedure(workspace, procedure) {
            Some(delegate) => {
                delegate
                    .analyzer()
                    .statement_assessments_for(workspace, procedure, cancellation)
            }
            None => {
                // No memo captures this build; its verdict joins the current
                // captures, where its ambient marks went.
                let (assessments, reuse) =
                    crate::analyzer::semantic::statement_entries::build_statement_assessments(
                        workspace,
                        procedure,
                        cancellation,
                    );
                self.join_reuse_verdict(reuse);
                Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                    crate::analyzer::semantic::statement_entries::AccountedStatementAssessments::new(
                        assessments,
                    ),
                ))
            }
        }
    }

    fn cpp_expression_source_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::cpp_facts::CppExpressionSourceFacts>> {
        self.delegate_for_file(file)
            .and_then(|delegate| delegate.analyzer().cpp_expression_source_facts(file))
    }

    fn statement_source_facts(
        &self,
        file: &ProjectFile,
        reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::statement_facts::StatementFactRows>> {
        self.delegate_for_file(file)
            .and_then(|delegate| delegate.analyzer().statement_source_facts(file, reuse))
    }

    fn cpp_class_source_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::cpp_facts::CppClassFactRows>> {
        self.delegate_for_file(file)
            .and_then(|delegate| delegate.analyzer().cpp_class_source_facts(file))
    }

    fn cpp_class_declaration_source_facts(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<Vec<brokk_bifrost_core::analyzer::cpp_facts::CppDeclarationSourceFact>>> {
        self.delegate_for_file(file).and_then(|delegate| {
            delegate
                .analyzer()
                .cpp_class_declaration_source_facts(token, file)
        })
    }

    fn cpp_source(&self) -> Option<&dyn brokk_bifrost_cpp::graph_support::CppSource> {
        self.delegates()
            .get(&Language::Cpp)?
            .analyzer()
            .cpp_source()
    }

    fn file_declared_scalar_types(
        &self,
        file: &ProjectFile,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> Option<crate::analyzer::declared_scalar::DeclaredScalarBindings> {
        self.delegate_for_file(file)?
            .analyzer()
            .file_declared_scalar_types(file, procedure, prepared)
    }

    fn cpp_initializer_candidates(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Option<brokk_bifrost_core::analyzer::cpp_facts::CppInitializerCandidates> {
        self.delegates()
            .get(&Language::Cpp)?
            .analyzer()
            .cpp_initializer_candidates(workspace, procedure, cancellation)
    }

    fn c_assignment_candidates(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Option<crate::analyzer::assignment_facts::CAssignmentCandidates> {
        self.delegates()
            .get(&Language::Cpp)?
            .analyzer()
            .c_assignment_candidates(workspace, procedure, cancellation)
    }

    fn cpp_overwritten_local_candidates(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Option<crate::analyzer::assignment_facts::OverwrittenLocalCandidates> {
        self.delegates()
            .get(&Language::Cpp)?
            .analyzer()
            .cpp_overwritten_local_candidates(workspace, procedure, cancellation)
    }

    fn cpp_provenance_for_anchor(
        &self,
        workspace: &crate::analyzer::workspace::WorkspaceAnalyzer,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        anchor: brokk_bifrost_core::analyzer::model::Range,
        rule: brokk_bifrost_core::analyzer::cpp_facts::CppProvenanceRule,
        modeled_key: Option<&crate::analyzer::usages::effects::ModeledProcedureKey>,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Option<brokk_bifrost_core::analyzer::cpp_facts::CppProvenanceOutcome> {
        self.delegates()
            .get(&Language::Cpp)?
            .analyzer()
            .cpp_provenance_for_anchor(
                workspace,
                procedure,
                anchor,
                rule,
                modeled_key,
                cancellation,
            )
    }

    fn cpp_range_fact(
        &self,
        analyzer: &dyn IAnalyzer,
        rule: brokk_bifrost_core::analyzer::cpp_facts::CppRangeRule,
        file: &ProjectFile,
        range: brokk_bifrost_core::analyzer::model::Range,
        cancellation: Option<&crate::CancellationToken>,
    ) -> Option<crate::analyzer::i_analyzer::CppRangeFactResult> {
        self.delegate_for_file(file)?.analyzer().cpp_range_fact(
            analyzer,
            rule,
            file,
            range,
            cancellation,
        )
    }

    fn cpp_native_result_obligation(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        result_ordinal: u32,
    ) -> Option<brokk_bifrost_core::analyzer::cpp_facts::CppNativeObligationProof> {
        self.delegate_for_file(target.source())?
            .analyzer()
            .cpp_native_result_obligation(analyzer, target, result_ordinal)
    }

    fn dependency_file_locations(
        &self,
    ) -> brokk_bifrost_store_api::error::Result<
        Vec<(
            String,
            crate::analyzer::semantic_model::DependencyEvidenceLocation,
        )>,
    > {
        self.dependency_file_locations_for_ecosystems(&[])
    }

    fn dependency_file_locations_for_ecosystems(
        &self,
        ecosystems: &[String],
    ) -> brokk_bifrost_store_api::error::Result<
        Vec<(
            String,
            crate::analyzer::semantic_model::DependencyEvidenceLocation,
        )>,
    > {
        if self.delegates.is_empty()
            || !self
                .missing_dependency_evidence_ecosystems(ecosystems)
                .is_empty()
        {
            crate::analyzer::i_analyzer::refuse_request_row_read_reuse();
            self.join_reuse_verdict(
                crate::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    crate::analyzer::reuse_verdict::ExecutionCause::Other,
                ),
            );
        }
        let allowed =
            crate::analyzer::i_analyzer::dependency_evidence_languages_for_ecosystems(ecosystems);
        let mut result = Vec::new();
        for (language, delegate) in &self.delegates {
            if allowed
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(language))
            {
                continue;
            }
            result.extend(delegate.analyzer().dependency_file_locations()?);
        }
        result.sort_by(|(a, x), (b, y)| {
            a.cmp(b).then_with(|| {
                (
                    x.start_line,
                    x.start_column,
                    x.end_line,
                    x.end_column,
                    x.slice_sha256,
                )
                    .cmp(&(
                        y.start_line,
                        y.start_column,
                        y.end_line,
                        y.end_column,
                        y.slice_sha256,
                    ))
            })
        });
        result.dedup();
        Ok(result)
    }

    fn dependency_file_evidence(
        &self,
    ) -> brokk_bifrost_store_api::error::Result<
        crate::analyzer::semantic_model::DependencyFileEvidence,
    > {
        self.dependency_file_evidence_for_ecosystems(&[])
    }

    fn dependency_file_evidence_for_ecosystems(
        &self,
        ecosystems: &[String],
    ) -> brokk_bifrost_store_api::error::Result<
        crate::analyzer::semantic_model::DependencyFileEvidence,
    > {
        let allowed =
            crate::analyzer::i_analyzer::dependency_evidence_languages_for_ecosystems(ecosystems);
        use crate::analyzer::semantic_model::{
            DependencyEvidenceGap, DependencyEvidenceGapKind, DependencyFileEvidence,
        };
        let mut result = DependencyFileEvidence::default();
        if self.delegates.is_empty() {
            crate::analyzer::i_analyzer::refuse_request_row_read_reuse();
            self.join_reuse_verdict(
                crate::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    crate::analyzer::reuse_verdict::ExecutionCause::Other,
                ),
            );
            result.gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Missing,
                build_file: Default::default(),
                byte_range: 0..0,
                message: "no workspace delegates for selected dependency publication".to_owned(),
            });
        } else {
            let missing = self.missing_dependency_evidence_ecosystems(ecosystems);
            if !missing.is_empty() {
                crate::analyzer::i_analyzer::refuse_request_row_read_reuse();
                self.join_reuse_verdict(
                    crate::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                        crate::analyzer::reuse_verdict::ExecutionCause::Other,
                    ),
                );
            }
            result.gaps.extend(
                missing
                    .into_iter()
                    .map(crate::analyzer::i_analyzer::missing_dependency_publisher_gap),
            );
        }
        for (language, delegate) in &self.delegates {
            if allowed
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(language))
            {
                continue;
            }
            match delegate.analyzer().dependency_file_evidence() {
                Ok(evidence) => {
                    result.rows.extend(evidence.rows);
                    result.gaps.extend(evidence.gaps);
                    result.files_read = result.files_read.saturating_add(evidence.files_read);
                    result.bytes_read = result.bytes_read.saturating_add(evidence.bytes_read);
                }
                Err(error) => result.gaps.push(DependencyEvidenceGap {
                    kind: DependencyEvidenceGapKind::Missing,
                    build_file: Default::default(),
                    byte_range: 0..0,
                    message: format!(
                        "{language:?} selected dependency publication unavailable: {error}"
                    ),
                }),
            }
        }
        result.rows.sort_by_cached_key(|row| row.id());
        // JS and TS publish the same package evidence; this is one fact.
        result.rows.dedup_by(|left, right| left.id() == right.id());
        result.gaps.sort_by(|left, right| {
            left.build_file
                .cmp(&right.build_file)
                .then_with(|| left.message.cmp(&right.message))
        });
        result.gaps.dedup();
        Ok(result)
    }

    fn reference_names_in_files(
        &self,
        request: crate::analyzer::i_analyzer::ReferenceNamesInFilesRequest<'_>,
    ) -> brokk_bifrost_store_api::error::Result<
        crate::analyzer::i_analyzer::ReferenceNamesInFilesResult,
    > {
        let mut groups: BTreeMap<Language, Vec<ProjectFile>> = BTreeMap::new();
        for file in request.files {
            let language = self.dispatch_language(file);
            if !self.delegates.contains_key(&language) {
                return Err(brokk_bifrost_store_api::error::StoreError::new(format!(
                    "reference names in files: unsupported file {file}"
                )));
            }
            groups.entry(language).or_default().push(file.clone());
        }
        let mut result = crate::analyzer::i_analyzer::ReferenceNamesInFilesResult::default();
        for (language, files) in groups {
            let contribution = self.delegates[&language]
                .analyzer()
                .reference_names_in_files(
                    crate::analyzer::i_analyzer::ReferenceNamesInFilesRequest {
                        files: &files,
                        names: request.names,
                    },
                )?;
            for (name, file) in contribution.by_name {
                result.by_name.entry(name).or_insert(file);
            }
        }
        Ok(result)
    }

    fn source_file_inventory(&self) -> crate::analyzer::QueryBatch<ProjectFile> {
        let mut inventory = crate::analyzer::QueryBatch::complete(Vec::new(), 0);
        for delegate in self.delegates.values() {
            inventory = inventory.merge(delegate.analyzer().source_file_inventory());
        }
        inventory.rows.sort();
        inventory.rows.dedup();
        inventory
    }

    #[cfg(any(test, feature = "test-support"))]
    fn test_hooks(&self) -> &dyn crate::analyzer::AnalyzerTestHooks {
        self
    }

    fn claimed_files(&self) -> Vec<ProjectFile> {
        let mut files = self
            .delegates
            .values()
            .flat_map(|delegate| delegate.analyzer().claimed_files())
            .collect::<Vec<_>>();
        files.sort();
        files.dedup();
        files
    }

    fn workspace_declarations_with_primary_ranges(
        &self,
        cancellation: &crate::CancellationToken,
    ) -> Option<crate::analyzer::i_analyzer::DeclarationRangeInventory> {
        let mut declarations = crate::analyzer::i_analyzer::DeclarationRangeInventory::default();
        for delegate in self.delegates.values() {
            let inventory = delegate
                .analyzer()
                .workspace_declarations_with_primary_ranges(cancellation)?;
            declarations.rows.extend(inventory.rows);
            declarations
                .completeness
                .partial_files
                .extend(inventory.completeness.partial_files);
        }
        (!cancellation.is_cancelled()).then_some(declarations)
    }

    fn workspace_declarations_with_primary_ranges_for_languages(
        &self,
        languages: &[Language],
        cancellation: &crate::CancellationToken,
    ) -> Option<crate::analyzer::i_analyzer::DeclarationRangeInventory> {
        let mut inventory = crate::analyzer::i_analyzer::DeclarationRangeInventory::default();
        for (language, delegate) in &self.delegates {
            let analyzer = delegate.analyzer();
            if !languages.contains(language) {
                continue;
            }
            let selected = analyzer.workspace_declarations_with_primary_ranges_for_languages(
                languages,
                cancellation,
            )?;
            inventory.rows.extend(selected.rows);
            inventory
                .completeness
                .partial_files
                .extend(selected.completeness.partial_files);
        }
        (!cancellation.is_cancelled()).then_some(inventory)
    }

    fn property_reaching_provider(
        &self,
    ) -> Option<&dyn crate::analyzer::semantic::PropertyReachingProvider> {
        Some(self)
    }

    fn invalidate_cached_file_identities(&self) {
        self.delegates
            .values()
            .for_each(|delegate| delegate.analyzer().invalidate_cached_file_identities());
    }

    fn invalidate_cached_file_identities_for(&self, changed_files: &BTreeSet<ProjectFile>) {
        self.delegates.values().for_each(|delegate| {
            delegate
                .analyzer()
                .invalidate_cached_file_identities_for(changed_files);
        });
    }

    /// Every delegate shares one `Liveness`, and so one identity scan, for the
    /// workspace: the first delegate that has taken it answers for all of them.
    fn working_tree_identity(&self) -> Option<Arc<crate::gitblob::WorkingTreeIdentity>> {
        self.delegates
            .values()
            .find_map(|delegate| delegate.analyzer().working_tree_identity())
    }

    fn begin_query(&self, context: &Arc<crate::analyzer::AnalyzerQueryContext>) {
        if let Some(error) = &self.update_error {
            context.record_store_error(error.clone());
        }
        // The request pins the listing of the generation it opened on. A
        // generation whose last update failed keeps its predecessor's
        // membership, which no longer describes what that update tried to
        // read, so it offers nothing and its readers walk. A workspace with no
        // delegates has no catalog reader to offer it to.
        context.bind_manual_listing(|| self.retained_manual_listing());
        let mut contexts = self
            .query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned");
        if !contexts.iter().any(|active| Arc::ptr_eq(active, context)) {
            contexts.push(Arc::clone(context));
            if context.read_ledger().is_some() {
                self.attached_read_ledgers.fetch_add(1, Ordering::Relaxed);
            }
        }
        drop(contexts);
        if let Some(reads) = &self.pinned_project_reads {
            reads.begin_query(context);
        }
        self.delegates
            .values()
            .for_each(|delegate| delegate.analyzer().begin_query(context));
        // Delegates hold the same project view, so the request lists the
        // workspace once, whichever delegate a consumer reaches (#13799). The
        // index cell stays the first delegate's; only the listings are shared.
        let mut cells = self
            .delegates
            .values()
            .filter_map(|delegate| delegate.analyzer().workspace_file_index_cell());
        if let Some(first) = cells.next() {
            cells.for_each(|cell| cell.share_listing_with(&first));
        }
        let reader = self.project_variant_reader();
        for delegate in self.delegates.values() {
            delegate
                .analyzer()
                .set_project_parse_variant_reader(Arc::clone(&reader));
        }
        if let Some(registry) = &self.pinned_project_reads {
            registry.set_variant_reader(reader);
        }
    }

    fn end_query(&self, context: &Arc<crate::analyzer::AnalyzerQueryContext>) {
        if let Some(reads) = &self.pinned_project_reads {
            reads.end_query(context);
        }
        self.delegates
            .values()
            .for_each(|delegate| delegate.analyzer().end_query(context));
        let mut contexts = self
            .query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned");
        let before = contexts.len();
        contexts.retain(|active| !Arc::ptr_eq(active, context));
        let retired = contexts.len() < before;
        drop(contexts);
        if retired {
            crate::analyzer::i_analyzer::decrement_attached_read_ledger(
                &self.attached_read_ledgers,
                context,
            );
        }
    }

    /// Record one input read through this facade.
    ///
    /// The delegates keep their own registries and record their own funnels;
    /// this follows the current attribution frame so a key formed above the
    /// delegates is not lost. Broadcast uses the composite registry. Forwarding
    /// as well would only re-record the same key, which a set-valued ledger
    /// would drop anyway.
    fn supports_selected_read_recording(&self) -> bool {
        true
    }

    fn record_read(&self, key: crate::analyzer::read_ledger::ReadKey) {
        self.record_read_obligation(&key);
        self.record_membership_obligation(&key);
        self.record_membership_read(key);
    }

    fn record_read_obligation(&self, key: &crate::analyzer::ReadKey) {
        match key {
            crate::analyzer::ReadKey::File { language, .. } => {
                if let Some(delegate) = self.delegates.get(language) {
                    delegate.analyzer().record_read_obligation(key);
                }
            }
            crate::analyzer::ReadKey::Scope { languages, .. } => {
                for language in languages.iter() {
                    if let Some(delegate) = self.delegates.get(language) {
                        delegate.analyzer().record_read_obligation(key);
                    }
                }
            }
            crate::analyzer::ReadKey::Index { .. }
            | crate::analyzer::ReadKey::PathAbsent { .. }
            | crate::analyzer::ReadKey::Lookup { .. }
            | crate::analyzer::ReadKey::Artifact { .. }
            | crate::analyzer::ReadKey::Models(..)
            | crate::analyzer::ReadKey::Policy { .. }
            | crate::analyzer::ReadKey::Configuration(..)
            | crate::analyzer::ReadKey::Epoch(..) => {}
        }
    }

    fn record_membership_obligation(&self, key: &crate::analyzer::ReadKey) {
        match key {
            crate::analyzer::ReadKey::File { language, .. } => {
                if let Some(delegate) = self.delegates.get(language) {
                    delegate.analyzer().record_membership_obligation(key);
                }
            }
            crate::analyzer::ReadKey::Scope { languages, .. } => {
                for language in languages.iter() {
                    if let Some(delegate) = self.delegates.get(language) {
                        delegate.analyzer().record_membership_obligation(key);
                    }
                }
            }
            crate::analyzer::ReadKey::Index { .. }
            | crate::analyzer::ReadKey::PathAbsent { .. }
            | crate::analyzer::ReadKey::Lookup { .. }
            | crate::analyzer::ReadKey::Artifact { .. }
            | crate::analyzer::ReadKey::Models(..)
            | crate::analyzer::ReadKey::Policy { .. }
            | crate::analyzer::ReadKey::Configuration(..)
            | crate::analyzer::ReadKey::Epoch(..) => {}
        }
    }

    fn record_membership_language_obligation(&self, language: crate::analyzer::Language) {
        if let Some(delegate) = self.delegates.get(&language) {
            delegate
                .analyzer()
                .record_membership_language_obligation(language);
        }
    }

    fn record_read_receipt(&self, keys: &Arc<[crate::analyzer::ReadKey]>) {
        let contexts = self.fallback_read_contexts();
        crate::analyzer::i_analyzer::record_receipt_on_active_ledgers(&contexts, keys);
    }

    fn record_read_snapshot(
        &self,
        receipt: &Arc<
            dyn brokk_bifrost_core::analyzer::memo_attribution::DetachedMemoReads<
                    crate::analyzer::ReadKey,
                >,
        >,
    ) {
        let contexts = self.fallback_read_contexts();
        crate::analyzer::i_analyzer::record_snapshot_on_active_ledgers(&contexts, receipt);
    }

    fn record_read_capture(&self, reads: &crate::analyzer::ReadLedger) {
        let contexts = self.fallback_read_contexts();
        crate::analyzer::i_analyzer::record_capture_on_active_ledgers(&contexts, reads);
    }

    fn relational_frontier_read_recorder(
        &self,
    ) -> crate::analyzer::relational_frontier::FrontierReadRecorder {
        // An ordinary analyzer clone starts a fresh registry. This read-only
        // capability must keep the original registry for explicit broadcast.
        let mut recorder = self.clone();
        recorder.query_contexts = Arc::clone(&self.query_contexts);
        recorder.attached_read_ledgers = Arc::clone(&self.attached_read_ledgers);
        crate::analyzer::relational_frontier::frontier_read_recorder(Arc::new(recorder))
    }

    fn record_unattributed_reads(&self, count: usize) {
        crate::analyzer::i_analyzer::record_unattributed_reads(
            count,
            || IAnalyzer::read_ledger_attached(self),
            || self.fallback_read_contexts(),
        );
    }

    fn refuse_read_reuse(&self) {
        crate::analyzer::i_analyzer::record_reuse_refusal(
            || IAnalyzer::read_ledger_attached(self),
            || self.fallback_read_contexts(),
        );
    }

    fn mark_runtime_cache_touched(&self) {
        crate::analyzer::i_analyzer::record_runtime_cache_touch(
            || IAnalyzer::read_ledger_attached(self),
            || self.fallback_read_contexts(),
        );
    }

    fn join_reuse_verdict(
        &self,
        verdict: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) {
        crate::analyzer::i_analyzer::record_reuse_verdict(
            verdict,
            || IAnalyzer::read_ledger_attached(self),
            || {
                self.query_contexts
                    .lock()
                    .expect("multi-analyzer query context mutex poisoned")
                    .clone()
            },
        );
    }

    fn record_attributed_dependences(
        &self,
        record: crate::analyzer::i_analyzer::AttributeDependences,
        count: usize,
    ) {
        crate::analyzer::i_analyzer::record_attributed_dependence(
            record,
            count,
            || IAnalyzer::read_ledger_attached(self),
            || {
                self.query_contexts
                    .lock()
                    .expect("multi-analyzer query context mutex poisoned")
                    .clone()
            },
        );
    }

    fn records_query_reads(&self) -> bool {
        true
    }

    fn selected_workspace_snapshots_for_reads(
        &self,
    ) -> Option<Arc<brokk_bifrost_store_api::snapshot::WorkspaceSnapshots>> {
        self.delegates
            .get(&Language::Rust)
            .and_then(|delegate| delegate.analyzer().selected_workspace_snapshots_for_reads())
    }

    fn request_workspace_snapshots_for_reads(
        &self,
    ) -> Option<Arc<brokk_bifrost_store_api::snapshot::WorkspaceSnapshots>> {
        self.delegates
            .get(&Language::Rust)
            .and_then(|delegate| delegate.analyzer().request_workspace_snapshots_for_reads())
    }

    fn analyzer_store_for_reads(&self) -> Option<&Arc<crate::analyzer::store::AnalyzerStore>> {
        let mut stores = self
            .delegates
            .values()
            .filter_map(|delegate| delegate.analyzer().analyzer_store_for_reads());
        let first = stores.next()?;
        for other in stores {
            assert!(
                Arc::ptr_eq(first, other),
                "MultiAnalyzer delegates must share one AnalyzerStore"
            );
        }
        Some(first)
    }

    fn read_ledger_attached(&self) -> bool {
        self.attached_read_ledgers.load(Ordering::Relaxed) > 0
    }

    fn request_memo_owner_id(&self) -> u64 {
        self.request_memo_owner_id
    }

    fn read_ledger_contexts(&self) -> Vec<Arc<crate::analyzer::AnalyzerQueryContext>> {
        self.query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned")
            .clone()
    }

    fn current_thread_read_ledger(&self) -> Option<Arc<crate::analyzer::read_ledger::ReadLedger>> {
        crate::analyzer::i_analyzer::current_thread_read_ledger()
    }

    fn prefetch_definitions(&self, fq_names: &[String]) {
        self.prefetch_delegates(fq_names);
    }

    fn prefetch_parse_variants(&self, files: &[ProjectFile]) {
        let mut groups: HashMap<Language, Vec<ProjectFile>> = HashMap::default();
        for file in files {
            groups
                .entry(self.dispatch_language(file))
                .or_default()
                .push(file.clone());
        }
        for (language, paths) in groups {
            if let Some(delegate) = self.delegates.get(&language) {
                delegate.analyzer().prefetch_parse_variants(&paths);
            }
        }
    }

    fn active_query_cancellation(&self) -> Option<crate::CancellationToken> {
        crate::analyzer::i_analyzer::current_query_context_value(|context| {
            context.cancellation().cloned()
        })
    }

    fn active_query_semantic_model_input(
        &self,
    ) -> Option<crate::analyzer::semantic_model::SemanticModelInput> {
        let contexts = self
            .query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned");
        crate::analyzer::i_analyzer::registered_query_context_value(
            |context| {
                contexts
                    .iter()
                    .any(|registered| Arc::ptr_eq(registered, context))
            },
            |context| context.semantic_model_input(),
        )
    }

    fn active_query_semantic_model_overlay_read(
        &self,
    ) -> Option<crate::analyzer::semantic_model::runtime::SemanticModelOverlayRead> {
        let contexts = self
            .query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned");
        crate::analyzer::i_analyzer::registered_query_context_value(
            |context| {
                contexts
                    .iter()
                    .any(|registered| Arc::ptr_eq(registered, context))
            },
            |context| context.semantic_model_overlay_read_override_for_current_thread(),
        )
    }

    fn active_query_semantic_model_overlay(
        &self,
    ) -> Option<Option<Arc<crate::analyzer::semantic_model::SemanticModelOverlay>>> {
        let contexts = self
            .query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned");
        crate::analyzer::i_analyzer::registered_query_context_value(
            |context| {
                contexts
                    .iter()
                    .any(|registered| Arc::ptr_eq(registered, context))
            },
            |context| context.semantic_model_overlay_override_for_current_thread(),
        )
    }

    fn active_query_host_activation_context(
        &self,
    ) -> Option<Option<Arc<crate::analyzer::semantic_model::HostActivationContext>>> {
        let contexts = self
            .query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned");
        crate::analyzer::i_analyzer::registered_query_context_value(
            |context| {
                contexts
                    .iter()
                    .any(|registered| Arc::ptr_eq(registered, context))
            },
            |context| context.host_activation_override_for_current_thread(),
        )
    }

    fn active_query_semantic_model_snapshot(
        &self,
    ) -> Option<Option<Arc<crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>>> {
        let contexts = self
            .query_contexts
            .lock()
            .expect("multi-analyzer query context mutex poisoned");
        crate::analyzer::i_analyzer::registered_query_context_value(
            |context| {
                contexts
                    .iter()
                    .any(|registered| Arc::ptr_eq(registered, context))
            },
            |context| context.active_semantic_model_snapshot_override_for_current_thread(),
        )
    }

    fn relational_definition_batch(
        &self,
        requests: &[RelationalDefinitionRequest],
        cancellation: &crate::CancellationToken,
    ) -> RelationalBatchOutcome {
        if cancellation.is_cancelled() {
            return RelationalBatchOutcome::Cancelled;
        }

        let mut values = requests
            .iter()
            .map(|request| RelationalDefinitionValue::empty_for(&request.query))
            .collect::<Vec<_>>();
        let mut complete = vec![true; requests.len()];
        for (language, delegate) in &self.delegates {
            let delegated = requests
                .iter()
                .enumerate()
                .filter(|(_, request)| match request.language_scope {
                    DefinitionLanguageScope::Workspace => true,
                    DefinitionLanguageScope::Language(requested) => requested == *language,
                })
                .map(|(index, request)| {
                    let mut request = request.clone();
                    request.ordinal = index;
                    request.language_scope = DefinitionLanguageScope::Language(*language);
                    request
                })
                .collect::<Vec<_>>();
            if delegated.is_empty() {
                continue;
            }

            let results = match delegate
                .analyzer()
                .relational_definition_batch(&delegated, cancellation)
            {
                RelationalBatchOutcome::Complete(results) => results,
                RelationalBatchOutcome::Cancelled => return RelationalBatchOutcome::Cancelled,
                RelationalBatchOutcome::Failed(error) => {
                    return RelationalBatchOutcome::Failed(error.with_context(format!(
                        "{language:?} relational definition projection failed"
                    )));
                }
            };
            assert_eq!(
                results.len(),
                delegated.len(),
                "a language projection returns one result per delegated request"
            );
            let mut seen = BTreeSet::new();
            for result in results {
                assert!(
                    seen.insert(result.ordinal),
                    "a language projection returned one request ordinal twice"
                );
                let value = values
                    .get_mut(result.ordinal)
                    .expect("a language projection returned an unknown request ordinal");
                value.merge_from(result.value);
                complete[result.ordinal] &= result.complete;
            }
        }
        if cancellation.is_cancelled() {
            return RelationalBatchOutcome::Cancelled;
        }

        RelationalBatchOutcome::Complete(
            requests
                .iter()
                .zip(values)
                .zip(complete)
                .map(|((request, mut value), complete)| {
                    value.canonicalize();
                    let complete = complete
                        || crate::analyzer::analyzer_definition_lookup::package_exists_value(
                            &value,
                        );
                    RelationalDefinitionResult {
                        ordinal: request.ordinal,
                        value,
                        complete,
                    }
                })
                .collect(),
        )
    }

    /// The first delegate's cell — the same delegate `project()` answers from,
    /// so the memoized index describes exactly the workspace this analyzer
    /// reports. `begin_query` propagates to every delegate, so it is active
    /// whenever this analyzer's own scope is, and it points every delegate's
    /// cell at the first one's workspace listings.
    fn workspace_file_index_cell(&self) -> Option<crate::analyzer::WorkspaceFileIndexCell> {
        self.delegates
            .values()
            .next()?
            .analyzer()
            .workspace_file_index_cell()
    }

    fn workspace_file_inventory_cell(&self) -> Option<crate::analyzer::WorkspaceFileInventoryCell> {
        self.delegates
            .values()
            .next()?
            .analyzer()
            .workspace_file_inventory_cell()
    }

    /// The first delegate's memo, for the same reason as the cell above, and
    /// safely shared with lookups built directly over that delegate: every memo
    /// key names the language its answer was resolved in, and a
    /// language-scoped relational request is projected to exactly that
    /// delegate.
    fn owned_lookup_memo(
        &self,
    ) -> Option<std::sync::Arc<crate::analyzer::read_verification::OwnedLookupMemo>> {
        self.delegates
            .values()
            .next()?
            .analyzer()
            .owned_lookup_memo()
    }

    fn definition_lookup_memo(
        &self,
    ) -> Option<std::sync::Arc<crate::analyzer::DefinitionLookupMemo>> {
        self.delegates
            .values()
            .next()?
            .analyzer()
            .definition_lookup_memo()
    }

    /// Record once on the current scope and its enclosing chain. Delegates
    /// share those contexts, and an empty workspace needs the same recording
    /// path even though it has no delegate.
    fn current_query_read_completion(&self) -> Result<(), QueryReadIncomplete> {
        crate::analyzer::i_analyzer::current_domain_read_completion()
    }

    fn record_query_incomplete(&self, reason: QueryReadIncomplete) {
        crate::analyzer::i_analyzer::record_query_incomplete_on_current_contexts(reason);
    }

    fn warm_query_indexes(&self) {
        self.warm_each_delegate(|analyzer| analyzer.warm_query_indexes());
    }

    fn allows_jvm_external_inventory_writes(&self) -> bool {
        self.build_context.as_ref().map_or_else(
            || !brokk_bifrost_core::hosted_resident::enabled(),
            |context| {
                !context.store_context.read_only_view
                    && (context.store_context.allow_hosted_writes
                        || !brokk_bifrost_core::hosted_resident::enabled())
            },
        )
    }

    fn warm_jvm_external_inventory(&self) {
        if !self.allows_jvm_external_inventory_writes() {
            return;
        }
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            // Stop between delegates when the request is cancelled.
            // Intra-fill cancellation is tracked separately by #21110.
            if super::i_analyzer::current_query_cancellation()
                .is_some_and(|token| token.is_cancelled())
            {
                break;
            }
            if let Some(delegate) = self.delegates.get(&language) {
                delegate.analyzer().warm_jvm_external_inventory();
            }
        }
    }

    fn warm_query_indexes_to_completion(&self) {
        self.warm_each_delegate(|analyzer| analyzer.warm_query_indexes_to_completion());
    }

    fn query_indexes_warm(&self) -> bool {
        self.delegates
            .values()
            .all(|delegate| delegate.analyzer().query_indexes_warm())
    }

    fn external_dispatch_behavior_identity(
        &self,
    ) -> Option<crate::analyzer::semantic::StableDigest> {
        let contributions = self
            .delegates
            .iter()
            .filter_map(|(language, delegate)| {
                delegate
                    .analyzer()
                    .external_dispatch_behavior_identity()
                    .map(|identity| (*language, identity))
            })
            .collect::<Vec<_>>();
        if contributions.is_empty() {
            return None;
        }

        let mut digest = crate::analyzer::semantic::LengthDelimitedDigest::new(
            b"bifrost-multi-analyzer-external-dispatch-behavior/v1",
        );
        for (language, identity) in contributions {
            digest.push(language.config_label().as_bytes());
            digest.push(identity.as_bytes());
        }
        Some(digest.finish())
    }

    fn update_with_listing(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        supplied_listing: Option<&SharedWorkspaceFileListing>,
    ) -> Self {
        IAnalyzer::update_with_listing_report(self, changed_files, supplied_listing).0
    }

    fn update_with_listing_report(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        supplied_listing: Option<&SharedWorkspaceFileListing>,
    ) -> (Self, super::read_verification::UpdateEffects) {
        self.update_with_delegate_reports(changed_files, supplied_listing, |_, _| {})
    }

    fn update_all(&self) -> Self {
        self.update_all_with_progress(None)
    }

    /// A view over the delegates' own indexes, never a merged copy.
    ///
    /// Each shard is built lazily by its delegate on first use, so the cost of
    /// a definition query is exactly the per-language index the delegate would
    /// have built anyway, and it survives every update and overlay snapshot
    /// that retains the delegate.  A delegate whose store read fails degrades
    /// to its own recorded-error fallback shard, which keeps the failure
    /// visible and confined instead of emptying the whole workspace view.
    fn declaration_syntax_kind(&self, code_unit: &CodeUnit) -> Option<&'static str> {
        self.delegate_for_code_unit(code_unit)
            .and_then(|delegate| delegate.analyzer().declaration_syntax_kind(code_unit))
    }

    fn parse_errors(&self, file: &ProjectFile) -> Option<Vec<crate::analyzer::ParseError>> {
        self.delegate_for_file(file)
            .and_then(|delegate| delegate.analyzer().parse_errors(file))
    }

    fn semantic_diagnostics(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> crate::analyzer::SemanticDiagnosticReport {
        let query_scope = AnalyzerQueryScope::new(self);
        let token = query_scope.token();
        let language = language_for_file(file);
        if self.delegates.contains_key(&language) {
            let support = crate::analyzer::languages::language_support_for_hook(
                language,
                "workspace_semantic_diagnostics",
            )
            .expect("registered delegate has language support");
            if let Some(report) = support.workspace_semantic_diagnostics(self, token, file, source)
            {
                return report;
            }
        }
        self.delegate_for_file(file)
            .map(|delegate| delegate.analyzer().semantic_diagnostics(file, source))
            .unwrap_or_default()
    }

    fn import_statements(&self, file: &ProjectFile) -> Vec<String> {
        self.delegate_for_file(file)
            .map(|delegate| delegate.analyzer().import_statements(file))
            .unwrap_or_default()
    }

    fn is_access_expression(&self, file: &ProjectFile, start_byte: usize, end_byte: usize) -> bool {
        self.delegate_for_file(file)
            .map(|delegate| {
                delegate
                    .analyzer()
                    .is_access_expression(file, start_byte, end_byte)
            })
            .unwrap_or(true)
    }

    fn find_nearest_declaration(
        &self,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
        ident: &str,
    ) -> Option<DeclarationInfo> {
        self.delegate_for_file(file).and_then(|delegate| {
            delegate
                .analyzer()
                .find_nearest_declaration(file, start_byte, end_byte, ident)
        })
    }

    fn compute_cognitive_complexities(&self, file: &ProjectFile) -> Vec<(CodeUnit, u32)> {
        self.delegate_for_file(file)
            .map(|delegate| delegate.analyzer().compute_cognitive_complexities(file))
            .unwrap_or_default()
    }

    fn comment_density(&self, code_unit: &CodeUnit) -> Option<CommentDensityStats> {
        self.delegate_for_code_unit(code_unit)
            .and_then(|delegate| delegate.analyzer().comment_density(code_unit))
    }

    fn comment_density_by_top_level(&self, file: &ProjectFile) -> Vec<CommentDensityStats> {
        self.delegate_for_file(file)
            .map(|delegate| delegate.analyzer().comment_density_by_top_level(file))
            .unwrap_or_default()
    }

    fn find_exception_handling_smells(
        &self,
        file: &ProjectFile,
        weights: ExceptionSmellWeights,
    ) -> ExceptionHandlingAnalysis {
        let Some(delegate) = self.delegate_for_file(file) else {
            return ExceptionHandlingAnalysis::Unsupported {
                reason: format!(
                    "no analyzer delegate is available for {}",
                    file.rel_path().display()
                ),
            };
        };
        delegate
            .analyzer()
            .find_exception_handling_smells(file, weights)
    }

    fn find_test_assertion_smells(
        &self,
        file: &ProjectFile,
        weights: TestAssertionWeights,
    ) -> Vec<TestAssertionSmell> {
        self.delegate_for_file(file)
            .map(|delegate| {
                delegate
                    .analyzer()
                    .find_test_assertion_smells(file, weights)
            })
            .unwrap_or_default()
    }

    fn find_test_assertion_smells_limited(
        &self,
        file: &ProjectFile,
        weights: TestAssertionWeights,
        max_candidates: usize,
    ) -> TestAssertionAnalysis {
        self.delegate_for_file(file)
            .map(|delegate| {
                delegate.analyzer().find_test_assertion_smells_limited(
                    file,
                    weights,
                    max_candidates,
                )
            })
            .unwrap_or(TestAssertionAnalysis {
                findings: Vec::new(),
                inspected_candidates: None,
                truncated: false,
            })
    }

    fn find_structural_clone_smells(
        &self,
        file: &ProjectFile,
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        delegate_or_default(self.delegate_for_file(file), |analyzer| {
            analyzer.find_structural_clone_smells(file, weights)
        })
    }

    fn find_structural_clone_smells_for_files(
        &self,
        files: &[ProjectFile],
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        let grouped = group_files_by_language(files, |file| self.dispatch_language(file));

        let mut findings = Vec::new();
        let cancellation = current_query_cancellation();
        for (language, group) in grouped {
            if query_stop_observed(cancellation.as_ref()) {
                break;
            }
            if let Some(delegate) = self.delegates.get(&language) {
                findings.extend(
                    delegate
                        .analyzer()
                        .find_structural_clone_smells_for_files(&group, weights),
                );
            }
        }
        findings
    }

    fn search_symbol_candidates(
        &self,
        patterns: &SearchSymbolPatternBatch,
        cancellation: Option<&crate::CancellationToken>,
    ) -> SearchSymbolCandidates {
        let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        self.delegates
            .values()
            .collect::<Vec<_>>()
            .into_par_iter()
            .map(|delegate| {
                context.run(|| {
                    delegate
                        .analyzer()
                        .search_symbol_candidates(patterns, cancellation)
                })
            })
            .reduce(
                || SearchSymbolCandidates::complete(Vec::new(), 0),
                SearchSymbolCandidates::merge,
            )
    }

    fn search_symbol_candidates_for_languages(
        &self,
        languages: &[Language],
        patterns: &SearchSymbolPatternBatch,
        cancellation: Option<&crate::CancellationToken>,
    ) -> SearchSymbolCandidates {
        let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        self.delegates
            .iter()
            .filter(|(language, _)| languages.contains(language))
            .collect::<Vec<_>>()
            .into_par_iter()
            .map(|(_, delegate)| {
                context.run(|| {
                    delegate
                        .analyzer()
                        .search_symbol_candidates(patterns, cancellation)
                })
            })
            .reduce(
                || SearchSymbolCandidates::complete(Vec::new(), 0),
                SearchSymbolCandidates::merge,
            )
    }

    fn canonical_code_unit(
        &self,
        unit: &CodeUnit,
        cancellation: Option<&crate::CancellationToken>,
    ) -> CodeUnit {
        self.delegate_for_code_unit(unit).map_or_else(
            || unit.clone(),
            |delegate| delegate.analyzer().canonical_code_unit(unit, cancellation),
        )
    }

    fn partial_declaration_parts(&self, code_unit: &CodeUnit) -> Option<Vec<CodeUnit>> {
        self.delegate_for_code_unit(code_unit)?
            .analyzer()
            .partial_declaration_parts(code_unit)
    }

    fn abstract_member_implementations(&self, code_unit: &CodeUnit) -> Option<Vec<CodeUnit>> {
        self.delegate_for_code_unit(code_unit)?
            .analyzer()
            .abstract_member_implementations(code_unit)
    }

    fn declaration_definition_peers(
        &self,
        file: &ProjectFile,
    ) -> Option<crate::analyzer::structural::DeclarationDefinitionPeers> {
        self.delegate_for_file(file)?
            .analyzer()
            .declaration_definition_peers(file)
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        self.delegates
            .values()
            .any(|delegate| delegate.import_analysis_provider().is_some())
            .then_some(self as &dyn ImportAnalysisProvider)
    }

    fn import_analysis_provider_for_file(
        &self,
        file: &ProjectFile,
    ) -> Option<&dyn ImportAnalysisProvider> {
        self.delegate_for_file(file)
            .and_then(AnalyzerDelegate::import_analysis_provider)
    }

    fn exact_receiver_dispatch_provider_for_file(
        &self,
        file: &ProjectFile,
    ) -> Option<&dyn crate::analyzer::i_analyzer::ExactReceiverDispatch> {
        self.delegate_for_file(file)?
            .analyzer()
            .exact_receiver_dispatch_provider_for_file(file)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        self.any_delegate(|delegate| delegate.type_hierarchy_provider().is_some())
            .then_some(self as &dyn TypeHierarchyProvider)
    }

    fn type_alias_provider(&self) -> Option<&dyn TypeAliasProvider> {
        self.any_delegate(|delegate| delegate.type_alias_provider().is_some())
            .then_some(self as &dyn TypeAliasProvider)
    }

    fn member_family_provider(&self) -> Option<&dyn crate::analyzer::usages::MemberFamilyProvider> {
        self.any_delegate(|delegate| delegate.analyzer().member_family_provider().is_some())
            .then_some(self as &dyn crate::analyzer::usages::MemberFamilyProvider)
    }

    fn python_class_hierarchy_provider_for(
        &self,
        declaration: &CodeUnit,
    ) -> Option<&dyn crate::analyzer::usages::python_class_hierarchy::PythonClassHierarchyProvider>
    {
        self.delegate_for_code_unit(declaration)
            .and_then(|delegate| {
                delegate
                    .analyzer()
                    .python_class_hierarchy_provider_for(declaration)
            })
    }

    /// Model ancestry is language-owned and not tied to one file, so the one
    /// delegate that supplies it answers for the workspace.
    fn python_model_ancestry_provider(
        &self,
    ) -> Option<&dyn crate::analyzer::usages::python_class_hierarchy::PythonModelAncestryProvider>
    {
        self.delegates
            .values()
            .find_map(|delegate| delegate.analyzer().python_model_ancestry_provider())
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        self.delegates
            .values()
            .any(|delegate| delegate.test_detection_provider().is_some())
            .then_some(self as &dyn TestDetectionProvider)
    }

    fn structural_fact_providers(
        &self,
    ) -> Vec<&dyn crate::analyzer::structural::StructuralFactProvider> {
        self.delegates
            .values()
            .flat_map(|delegate| delegate.analyzer().structural_fact_providers())
            .collect()
    }

    fn generation_membership(
        &self,
    ) -> &Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership> {
        if let Some(context) = &self.build_context {
            return context.store_context.membership.as_ref().unwrap_or_else(|| crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::unavailable());
        }
        // Test-only manual assembly can join delegates from different snapshots.
        // It owns a generation listing only after all delegates share one record.
        if let Some(first) = self.delegates.values().next() {
            let membership = first.analyzer().generation_membership();
            if self.delegates.values().all(|delegate| {
                Arc::ptr_eq(membership, delegate.analyzer().generation_membership())
            }) {
                return membership;
            }
        }
        crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::unavailable()
    }

    fn snapshot_caches(&self) -> Option<&crate::analyzer::AnalyzerSnapshotCaches> {
        if let Some(context) = self.build_context.as_ref() {
            self.snapshot_caches
                .semantic_models()
                .bind_inventory_store(context.store());
        } else if let Some(store) = self.delegates.values().find_map(|delegate| {
            delegate
                .analyzer()
                .snapshot_caches()
                .and_then(|caches| caches.semantic_models().native_inventory_store())
        }) {
            self.snapshot_caches
                .semantic_models()
                .bind_inventory_store(&store);
        }
        Some(&self.snapshot_caches)
    }

    /// One entry per delegate, or nothing at all.
    ///
    /// A delegate that cannot answer must not simply be left out: a scope
    /// digest over a subset of the languages this analyzer serves would compare
    /// equal to the same subset in a workspace that also holds the missing one,
    /// which is exactly the undersized reuse #2449 forbids. The whole answer
    /// widens instead.
    fn workspace_content_identities(
        &self,
    ) -> Option<crate::analyzer::content_identity::WorkspaceContentIdentities> {
        let mut entries = Vec::with_capacity(self.delegates.len());
        for delegate in self.delegates.values() {
            // The delegates' own per-language digests, not their folded scope
            // identities: folding twice here and once in the composite would
            // make `language(Rust)` on this analyzer differ from
            // `language(Rust)` on the delegate that answered, and a `Scope`
            // read key recorded by one could never be verified by the other.
            let identities = delegate.analyzer().workspace_content_identities()?;
            entries.extend(identities.entries().iter().copied());
        }
        Some(crate::analyzer::content_identity::WorkspaceContentIdentities::new(entries))
    }

    fn read_persisted_import_adjacency(
        &self,
        content_identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
        direction: crate::analyzer::PersistedImportDirection,
        files: &[ProjectFile],
        edge_limit: usize,
    ) -> Result<
        Option<crate::analyzer::PersistedImportAdjacency>,
        brokk_bifrost_store_api::error::StoreError,
    > {
        if files.is_empty() {
            return Ok(Some(crate::analyzer::PersistedImportAdjacency {
                by_file: HashMap::default(),
                gaps: Vec::new(),
                gap_charges: Vec::new(),
                rows_read: 0,
                exhausted: false,
                retention_refused: false,
                reuse: crate::analyzer::reuse_verdict::ReuseVerdict::Content,
            }));
        }
        match &self.build_context {
            Some(context) => {
                let languages = self
                    .delegates
                    .keys()
                    .map(|language| language.config_label().to_owned())
                    .collect::<Vec<_>>();
                context.read_import_graph(
                    &languages,
                    content_identity,
                    direction,
                    files,
                    edge_limit,
                )
            }
            None => Ok(None),
        }
    }

    fn read_persisted_reverse_import_edges(
        &self,
        content_identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
        files: &[ProjectFile],
        edge_limit: usize,
    ) -> Result<
        Option<crate::analyzer::PersistedImportAdjacency>,
        brokk_bifrost_store_api::error::StoreError,
    > {
        let Some(context) = &self.build_context else {
            return Ok(None);
        };
        let languages = self
            .delegates
            .keys()
            .map(|language| language.config_label().to_owned())
            .collect::<Vec<_>>();
        context.read_reverse_import_edges(&languages, content_identity, files, edge_limit)
    }

    fn persisted_import_graph_base(
        &self,
    ) -> Result<crate::analyzer::PersistedImportGraphBase, brokk_bifrost_store_api::error::StoreError>
    {
        let Some(context) = &self.build_context else {
            return Ok(None);
        };
        context
            .store_context
            .store
            .workspace_import_graph_base(&context.store_context.workspace_id)
    }

    fn refresh_persisted_import_graph(
        &self,
        content_identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
        cancellation: Option<&crate::cancellation::CancellationToken>,
        max_files: usize,
        max_edges: usize,
    ) -> Result<
        crate::analyzer::PersistedImportGraphRefreshOutcome,
        brokk_bifrost_store_api::error::StoreError,
    > {
        if let Some(error) = self.source_publication_error() {
            return Err(error.clone());
        }
        let diagnostics = std::env::var_os("BIFROST_IMPORT_GRAPH_REFRESH_DIAGNOSTICS")
            .is_some_and(|value| value == "1");
        let refresh_started = std::time::Instant::now();
        let Some(context) = &self.build_context else {
            return Ok(Default::default());
        };
        if !self.workspace_content_matches(content_identity)
            || cancellation.is_some_and(crate::cancellation::CancellationToken::is_cancelled)
        {
            return Ok(Default::default());
        }

        let mut files = self.analyzed_files();
        files.sort_by_key(crate::path_utils::rel_path_string);
        files.dedup();
        let fact_indexes = self.workspace_fact_indexes();
        let mut indexed_languages = fact_indexes
            .iter()
            .map(|index| index.fact_index_language())
            .collect::<Vec<_>>();
        indexed_languages.sort();
        indexed_languages.dedup();
        let mut workspace_languages = self.languages().into_iter().collect::<Vec<_>>();
        workspace_languages.sort();
        if indexed_languages != workspace_languages {
            return Ok(Default::default());
        }

        let mut blobs_by_path: HashMap<String, Vec<(String, git2::Oid)>> = HashMap::default();
        for index in fact_indexes {
            let language = index.fact_index_language().config_label().to_owned();
            let Some(blobs) = index.analyzed_blobs() else {
                return Ok(Default::default());
            };
            for (file, blob) in blobs {
                blobs_by_path
                    .entry(crate::path_utils::rel_path_string(&file))
                    .or_default()
                    .push((language.clone(), blob));
            }
        }
        let files_by_language = group_files_by_language(&files, language_for_file);
        let mut complete_dependency_paths: HashSet<String> = HashSet::default();
        let mut module_path_keys_by_path: HashMap<String, Vec<String>> = HashMap::default();
        for language_files in files_by_language.values() {
            let Some(provider) = language_files
                .first()
                .and_then(|file| self.import_analysis_provider_for_file(file))
            else {
                continue;
            };
            if !provider.has_complete_import_resolution_dependencies() {
                continue;
            }
            let Some(keys) = provider.import_graph_module_path_keys_for_files(language_files)
            else {
                continue;
            };
            assert_eq!(
                keys.len(),
                language_files.len(),
                "complete import providers return module-path keys for every source"
            );
            for (file, keys) in keys {
                let path = crate::path_utils::rel_path_string(&file);
                complete_dependency_paths.insert(path.clone());
                module_path_keys_by_path.insert(path, keys);
            }
        }
        let mut resolution_inputs = HashMap::default();
        for (language, delegate) in &self.delegates {
            match delegate.inner.import_resolution_inputs_digest() {
                ImportResolutionInputsDigest::NoResolutionInputs => {}
                ImportResolutionInputsDigest::Inputs(digest) => {
                    resolution_inputs.insert(language.config_label().to_owned(), digest);
                }
                ImportResolutionInputsDigest::Indeterminate => return Ok(Default::default()),
            }
        }
        let mut sources = Vec::with_capacity(files.len());
        for file in &files {
            let path = crate::path_utils::rel_path_string(file);
            let Some(mut blobs) = blobs_by_path.remove(&path) else {
                return Ok(Default::default());
            };
            blobs.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
            let mut hasher = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"bifrost-workspace-import-source:v1",
            );
            for (language, blob) in blobs {
                hasher.field(&language, blob.as_bytes());
                if let Some(digest) = resolution_inputs.get(&language) {
                    hasher.field("resolution-inputs", digest.as_bytes());
                }
            }
            let module_path_keys = module_path_keys_by_path.remove(&path).unwrap_or_default();
            let complete_resolution_dependencies = complete_dependency_paths.contains(&path);
            sources.push(crate::analyzer::store::WorkspaceImportGraphSource {
                gaps: None,
                source_path: path,
                source_identity: hasher.finish(),
                module_path_keys,
                complete_resolution_dependencies,
                input_digests: None,
                binding_surface: None,
            });
        }
        if !blobs_by_path.is_empty() {
            return Ok(Default::default());
        }

        let languages = workspace_languages
            .iter()
            .map(|language| language.config_label().to_owned())
            .collect::<Vec<_>>();
        let all_paths = files
            .iter()
            .map(crate::path_utils::rel_path_string)
            .collect::<HashSet<_>>();
        // The work this call consumed, reported whether or not a durable graph results, so
        // the caller charges its budget before any fallback (#14219).
        // The exact-manifest hit below reuses a stored graph, so the selected
        // configuration, listed or not, is verified and folded into the
        // resolver identity first. An unverifiable input is reported and no
        // stored graph is admitted.
        if let Err(error) = context.import_graph_config_debug(&languages) {
            return Ok(crate::analyzer::PersistedImportGraphRefreshOutcome {
                error: Some(error.context("cannot verify the selected configuration inputs")),
                ..Default::default()
            });
        }
        // The resolver identity every attempt must agree on. `sources` carry input
        // digests and binding surfaces computed under it; a changed identity means they
        // describe another resolver, so nothing is published from them.
        let mut total_recomputed_files = 0_usize;
        let mut total_recomputed_imports = 0_usize;
        let mut total_recomputed_edges = 0_usize;
        let resolver_identity = match context.import_graph_resolver_identity(&languages) {
            Ok(identity) => identity,
            Err(error) => {
                return Ok(crate::analyzer::PersistedImportGraphRefreshOutcome {
                    work: crate::analyzer::PersistedImportGraphRefresh {
                        recomputed_files: total_recomputed_files,
                        recomputed_imports: total_recomputed_imports,
                        recomputed_edges: total_recomputed_edges,
                    },
                    error: Some(error),
                    ..Default::default()
                });
            }
        };
        // A changed identity publishes nothing. A failed recheck is a store failure: it
        // ends the attempts and reaches the outcome's error, after the work already
        // consumed, which the outcome still reports.
        let resolver_unchanged = || {
            context
                .import_graph_resolver_identity(&languages)
                .map(|identity| identity == resolver_identity)
        };
        let mut input_digest_ns = 0_u128;
        let mut input_digest_sources = 0_usize;
        let mut surface_ns = 0_u128;
        let mut refused = None;

        // Everything after this point may fail, but the work already consumed is reported
        // with the failure instead of being dropped by `?`: the caller charges it before
        // any fallback (#14219).
        let mut attempts = || -> brokk_bifrost_store_api::error::Result<bool> {
            for attempt in 0..2 {
                if attempt > 0
                    && (!self.workspace_content_matches(content_identity)
                        || cancellation
                            .is_some_and(crate::cancellation::CancellationToken::is_cancelled))
                {
                    return Ok(false);
                }
                if attempt > 0 {
                    if !resolver_unchanged()? {
                        return Ok(false);
                    }
                    // The digests and surfaces of the lost attempt describe the previous
                    // content graph; recompute them for the re-plan.
                    for source in &mut sources {
                        source.input_digests = None;
                        source.binding_surface = None;
                        source.gaps = None;
                    }
                }
                let plan_started = std::time::Instant::now();
                let mut plan = context.plan_import_graph_refresh(
                    content_identity,
                    &resolver_identity,
                    &sources,
                )?;
                if plan.current {
                    return Ok(true);
                }

                let populate_input_digests =
                    |sources: &mut [crate::analyzer::store::WorkspaceImportGraphSource],
                     required_paths: &HashSet<String>,
                     input_digest_ns: &mut u128,
                     input_digest_sources: &mut usize| {
                        let missing_paths = sources
                            .iter()
                            .filter(|source| {
                                source.input_digests.is_none()
                                    && required_paths.contains(&source.source_path)
                            })
                            .map(|source| source.source_path.clone())
                            .collect::<HashSet<_>>();
                        if missing_paths.is_empty() {
                            return;
                        }
                        for language_files in files_by_language.values() {
                            let selected = language_files
                                .iter()
                                .filter(|file| {
                                    missing_paths
                                        .contains(&crate::path_utils::rel_path_string(file))
                                })
                                .cloned()
                                .collect::<Vec<_>>();
                            if selected.is_empty() {
                                continue;
                            }
                            let Some(provider) = language_files
                                .first()
                                .and_then(|file| self.import_analysis_provider_for_file(file))
                            else {
                                continue;
                            };
                            if !provider.has_complete_import_resolution_dependencies() {
                                continue;
                            }
                            let started = std::time::Instant::now();
                            let Some(digests) = provider
                                .import_graph_input_digests_for_files(&selected, cancellation)
                            else {
                                *input_digest_ns =
                                    input_digest_ns.saturating_add(started.elapsed().as_nanos());
                                continue;
                            };
                            *input_digest_ns =
                                input_digest_ns.saturating_add(started.elapsed().as_nanos());
                            assert_eq!(
                                digests.len(),
                                selected.len(),
                                "complete import providers return input digests for every selected source"
                            );
                            *input_digest_sources += digests.len();
                            for (file, input_digests) in digests {
                                let path = crate::path_utils::rel_path_string(&file);
                                let source = sources
                                .iter_mut()
                                .find(|source| source.source_path == path)
                                .expect(
                                    "fingerprinted file belongs to the workspace source inventory",
                                );
                                source.input_digests = Some(input_digests);
                            }
                        }
                    };
                let populate_binding_surfaces =
                    |sources: &mut [crate::analyzer::store::WorkspaceImportGraphSource],
                     required_paths: &HashSet<String>,
                     surface_ns: &mut u128| {
                        let missing_paths = sources
                            .iter()
                            .filter(|source| {
                                source.binding_surface.is_none()
                                    && required_paths.contains(&source.source_path)
                            })
                            .map(|source| source.source_path.clone())
                            .collect::<HashSet<_>>();
                        if missing_paths.is_empty() {
                            return;
                        }
                        for language_files in files_by_language.values() {
                            let selected = language_files
                                .iter()
                                .filter(|file| {
                                    missing_paths
                                        .contains(&crate::path_utils::rel_path_string(file))
                                })
                                .cloned()
                                .collect::<Vec<_>>();
                            if selected.is_empty() {
                                continue;
                            }
                            let Some(provider) = language_files
                                .first()
                                .and_then(|file| self.import_analysis_provider_for_file(file))
                            else {
                                continue;
                            };
                            if !provider.has_complete_import_resolution_dependencies() {
                                continue;
                            }
                            let started = std::time::Instant::now();
                            let Some(surfaces) = provider
                                .import_graph_binding_surfaces_for_files(&selected, cancellation)
                            else {
                                *surface_ns =
                                    surface_ns.saturating_add(started.elapsed().as_nanos());
                                continue;
                            };
                            *surface_ns = surface_ns.saturating_add(started.elapsed().as_nanos());
                            assert_eq!(
                                surfaces.len(),
                                selected.len(),
                                "complete import providers return binding surfaces for every selected source"
                            );
                            for (file, bindings) in surfaces {
                                let path = crate::path_utils::rel_path_string(&file);
                                let source = sources
                                    .iter_mut()
                                    .find(|source| source.source_path == path)
                                    .expect(
                                        "changed binding surface belongs to a workspace source",
                                    );
                                source.binding_surface = Some(
                                bindings
                                    .into_iter()
                                    .flat_map(
                                        crate::analyzer::store::WorkspaceImportGraphBinding::from_provider_surface,
                                    )
                                    .collect(),
                            );
                            }
                        }
                    };

                // A full rebuild resolves every analyzed file and never takes the
                // identity-only path, so its need is known now: refuse it before
                // loading any file's inputs when the allowance cannot hold it.
                if plan.full_rebuild
                    && files.len() > max_files.saturating_sub(total_recomputed_files)
                {
                    refused = Some(crate::analyzer::PersistedImportGraphRefusal {
                        files: files.len(),
                        base: plan.previous_identity.zip(plan.previous_resolver_identity),
                    });
                    return Ok(false);
                }
                let changed_paths: HashSet<String>;
                let required_paths = if plan.full_rebuild {
                    &all_paths
                } else {
                    changed_paths = plan.changed_source_paths.iter().cloned().collect();
                    &changed_paths
                };
                populate_input_digests(
                    &mut sources,
                    required_paths,
                    &mut input_digest_ns,
                    &mut input_digest_sources,
                );
                let plan_ns = plan_started.elapsed().as_nanos();
                let publish_started = std::time::Instant::now();
                if !resolver_unchanged()? {
                    return Ok(false);
                }
                let identity_advanced = context.advance_import_graph_identity(
                    content_identity,
                    &resolver_identity,
                    &plan,
                    &sources,
                )?;
                let publish_ns = publish_started.elapsed().as_nanos();
                if identity_advanced {
                    if diagnostics {
                        eprintln!(
                            "BIFROST_IMPORT_GRAPH_REFRESH total_ns={} plan_ns={} surface_ns=0 input_digest_ns={} resolve_ns=0 publish_ns={} changed_sources={} dirty_importers={} dirty_import_ordinals={} dirty_lookup_ordinals={} input_digest_sources={} resolved_files=0 resolved_imports=0 resolved_edges=0 edge_snapshot_rows=0 dependency_delta_rows=0 dml_rows=0 full_rebuild=false identity_only=true",
                            refresh_started.elapsed().as_nanos(),
                            plan_ns,
                            input_digest_ns,
                            publish_ns,
                            plan.changed_source_paths.len(),
                            plan.dirty_importer_paths.len(),
                            plan.dirty_import_ordinals.len(),
                            plan.dirty_lookup_ordinals.len(),
                            input_digest_sources,
                        );
                    }
                    return Ok(true);
                }
                populate_binding_surfaces(&mut sources, required_paths, &mut surface_ns);
                let was_full_rebuild = plan.full_rebuild;
                plan = context.plan_import_graph_refresh(
                    content_identity,
                    &resolver_identity,
                    &sources,
                )?;
                if !was_full_rebuild && plan.full_rebuild {
                    if files.len() > max_files.saturating_sub(total_recomputed_files) {
                        refused = Some(crate::analyzer::PersistedImportGraphRefusal {
                            files: files.len(),
                            base: plan.previous_identity.zip(plan.previous_resolver_identity),
                        });
                        return Ok(false);
                    }
                    populate_input_digests(
                        &mut sources,
                        &all_paths,
                        &mut input_digest_ns,
                        &mut input_digest_sources,
                    );
                    populate_binding_surfaces(&mut sources, &all_paths, &mut surface_ns);
                    plan = context.plan_import_graph_refresh(
                        content_identity,
                        &resolver_identity,
                        &sources,
                    )?;
                }
                let plan_ns = plan_started.elapsed().as_nanos();
                if plan.full_rebuild {
                    assert_eq!(
                        plan.dirty_importer_paths.len(),
                        files.len(),
                        "a full import graph refresh resolves every analyzed source"
                    );
                }
                if plan.current {
                    return Ok(true);
                }
                let required_paths = if plan.full_rebuild {
                    &all_paths
                } else {
                    required_paths
                };
                if sources.iter().any(|source| {
                    required_paths.contains(&source.source_path)
                        && complete_dependency_paths.contains(&source.source_path)
                        && source.binding_surface.is_none()
                }) {
                    return Ok(false);
                }
                let mut dirty_paths = plan
                    .dirty_importer_paths
                    .iter()
                    .map(String::as_str)
                    .collect::<HashSet<_>>();
                dirty_paths.extend(
                    plan.dirty_import_ordinals
                        .iter()
                        .map(|(path, _)| path.as_str()),
                );
                let dirty_files = files
                    .iter()
                    .filter(|file| {
                        dirty_paths.contains(crate::path_utils::rel_path_string(file).as_str())
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                // Decide from the plan, before resolving anything: a refresh whose stale
                // files do not fit the file allowance cannot publish, so it spends nothing
                // and leaves the whole allowance to the caller's fallback.
                let files_needed = dirty_files.len();
                if files_needed > max_files.saturating_sub(total_recomputed_files) {
                    refused = Some(crate::analyzer::PersistedImportGraphRefusal {
                        files: files_needed,
                        base: plan.previous_identity.zip(plan.previous_resolver_identity),
                    });
                    return Ok(false);
                }
                let mut selected_paths: HashMap<String, Vec<u32>> = HashMap::default();
                for (path, ordinal) in &plan.dirty_import_ordinals {
                    if plan.dirty_importer_paths.binary_search(path).is_ok() {
                        continue;
                    }
                    selected_paths
                        .entry(path.clone())
                        .or_default()
                        .push(*ordinal);
                }
                for ordinals in selected_paths.values_mut() {
                    ordinals.sort_unstable();
                    ordinals.dedup();
                }
                let selected_ordinals = files
                    .iter()
                    .filter_map(|file| {
                        selected_paths
                            .remove(&crate::path_utils::rel_path_string(file))
                            .map(|ordinals| (file.clone(), ordinals))
                    })
                    .collect::<HashMap<_, _>>();
                let mut graph = crate::analyzer::structural::derived_cache::RequestLocalDirectImportGraph::from_files(files.clone());
                let previous_files = graph.resolved_files();
                let previous_imports = graph.resolved_imports();
                let previous_edges = graph.resolved_edges();
                let scope = cancellation.map_or_else(
                    || AnalyzerQueryScope::new(self),
                    |token| AnalyzerQueryScope::with_cancellation(self, token),
                );
                let remaining_files = max_files
                    .saturating_sub(total_recomputed_files)
                    .saturating_add(previous_files);
                let remaining_edges = max_edges
                    .saturating_sub(total_recomputed_edges)
                    .saturating_add(previous_edges);
                let resolve_started = std::time::Instant::now();
                let exhausted = graph.ensure_forward_selected(
                    self,
                    scope.token(),
                    &dirty_files,
                    &selected_ordinals,
                    remaining_files,
                    remaining_edges,
                    cancellation,
                );
                let resolve_ns = resolve_started.elapsed().as_nanos();
                if exhausted
                    || cancellation
                        .is_some_and(crate::cancellation::CancellationToken::is_cancelled)
                    || graph.has_uncertified_files(&dirty_files)
                    || dirty_files
                        .iter()
                        .any(|file| !graph.has_cached_forward(file) || !graph.supports_source(file))
                    || dirty_files.iter().any(|file| {
                        let path = crate::path_utils::rel_path_string(file);
                        complete_dependency_paths.contains(&path)
                            && !graph.has_resolution_dependencies(file)
                    })
                    || !self.workspace_content_matches(content_identity)
                {
                    // The resolution ran; charge it even though nothing is published.
                    total_recomputed_files = total_recomputed_files
                        .saturating_add(graph.resolved_files().saturating_sub(previous_files));
                    total_recomputed_imports = total_recomputed_imports
                        .saturating_add(graph.resolved_imports().saturating_sub(previous_imports));
                    total_recomputed_edges = total_recomputed_edges
                        .saturating_add(graph.resolved_edges().saturating_sub(previous_edges));
                    return Ok(false);
                }
                total_recomputed_files = total_recomputed_files
                    .saturating_add(graph.resolved_files().saturating_sub(previous_files));
                total_recomputed_imports = total_recomputed_imports
                    .saturating_add(graph.resolved_imports().saturating_sub(previous_imports));
                total_recomputed_edges = total_recomputed_edges
                    .saturating_add(graph.resolved_edges().saturating_sub(previous_edges));
                let edges = graph.persisted_edges();
                let dependencies = graph.persisted_resolution_dependencies();
                let gaps = graph
                    .source_gaps()
                    .map(|(file, gaps)| (crate::path_utils::rel_path_string(file), gaps.to_vec()))
                    .collect::<HashMap<_, _>>();
                let dirty = dirty_files
                    .iter()
                    .map(crate::path_utils::rel_path_string)
                    .collect::<HashSet<_>>();
                let selected = selected_ordinals
                    .keys()
                    .map(crate::path_utils::rel_path_string)
                    .collect::<HashSet<_>>();
                for source in &mut sources {
                    if dirty.contains(&source.source_path)
                        && !selected.contains(&source.source_path)
                    {
                        source.gaps =
                            Some(gaps.get(&source.source_path).cloned().unwrap_or_default());
                    }
                }
                let publish_started = std::time::Instant::now();
                if !resolver_unchanged()? {
                    return Ok(false);
                }
                let published = context.publish_import_graph_refresh(
                    content_identity,
                    &resolver_identity,
                    &plan,
                    sources.len(),
                    &sources,
                    &edges,
                    &dependencies,
                )?;
                let publish_ns = publish_started.elapsed().as_nanos();
                if !published {
                    if !plan.full_rebuild && attempt == 0 {
                        continue;
                    }
                    return Ok(false);
                }
                if diagnostics {
                    eprintln!(
                        "BIFROST_IMPORT_GRAPH_REFRESH total_ns={} plan_ns={} surface_ns={} input_digest_ns={} resolve_ns={} publish_ns={} changed_sources={} dirty_importers={} dirty_import_ordinals={} dirty_lookup_ordinals={} input_digest_sources={} resolved_files={} resolved_imports={} resolved_edges={} full_rebuild={} identity_only=false",
                        refresh_started.elapsed().as_nanos(),
                        plan_ns,
                        surface_ns,
                        input_digest_ns,
                        resolve_ns,
                        publish_ns,
                        plan.changed_source_paths.len(),
                        dirty_files.len(),
                        plan.dirty_import_ordinals.len(),
                        plan.dirty_lookup_ordinals.len(),
                        input_digest_sources,
                        total_recomputed_files,
                        total_recomputed_imports,
                        total_recomputed_edges,
                        plan.full_rebuild
                    );
                }
                return Ok(true);
            }
            Ok(false)
        };
        let published = attempts();
        Ok(crate::analyzer::PersistedImportGraphRefreshOutcome {
            work: crate::analyzer::PersistedImportGraphRefresh {
                recomputed_files: total_recomputed_files,
                recomputed_imports: total_recomputed_imports,
                recomputed_edges: total_recomputed_edges,
            },
            durable: matches!(published, Ok(true)),
            refused,
            error: published.err(),
        })
    }

    /// One entry per delegate that publishes one, in delegate order.
    ///
    /// A delegate that publishes none is simply absent, which is why the
    /// caller compares this against `languages()` rather than assuming the
    /// missing language contributed nothing.
    fn external_selection_authorities(
        &self,
    ) -> Vec<&dyn brokk_bifrost_core::analyzer::external_selection::ExternalSelectionAuthority>
    {
        self.delegates
            .values()
            .flat_map(|delegate| delegate.analyzer().external_selection_authorities())
            .collect()
    }

    fn request_row_reader_source(
        &self,
        catalog: &crate::analyzer::semantic_model::catalog::PinnedCatalogSource,
    ) -> Option<Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>> {
        use crate::analyzer::store::model_catalog::RefusingRowReaderSource;
        use brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestionKind;
        let questions = brokk_bifrost_core::analyzer::external_selection::questions(
            &self.external_selection_authorities(),
        );
        for kind in [
            ExternalSelectionQuestionKind::Dependencies,
            ExternalSelectionQuestionKind::Jdk,
        ] {
            if questions
                .iter()
                .filter(|question| question.kind == kind)
                .count()
                > 1
            {
                return Some(Arc::new(RefusingRowReaderSource {
                    reason:
                        brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::jvm(
                            "several JVM selection configurations",
                        ),
                }));
            }
        }
        let mut sources = self
            .delegates
            .values()
            .filter_map(|delegate| delegate.analyzer().request_row_reader_source(catalog));
        let first = sources.next()?;
        if sources.any(|source| source.identity() != first.identity()) {
            Some(Arc::new(RefusingRowReaderSource {
                reason:
                    brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::jvm(
                        "several JVM row-owner providers",
                    ),
            }))
        } else {
            Some(first)
        }
    }

    fn workspace_fact_indexes(
        &self,
    ) -> Vec<&dyn crate::analyzer::read_verification::WorkspaceFactIndex> {
        self.delegates
            .values()
            .flat_map(|delegate| delegate.analyzer().workspace_fact_indexes())
            .collect()
    }

    fn contains_tests(&self, file: &ProjectFile) -> bool {
        self.delegate_for_file(file)
            .map(|delegate| delegate.analyzer().contains_tests(file))
            .unwrap_or(false)
    }

    fn contains_tests_for_changed_file(&self, file: &ProjectFile) -> bool {
        self.delegate_for_file(file)
            .is_some_and(|delegate| delegate.analyzer().contains_tests_for_changed_file(file))
    }

    fn in_test_region(
        &self,
        code_unit: &CodeUnit,
    ) -> Result<bool, crate::analyzer::QueryReadIncomplete> {
        self.delegate_for_file(code_unit.source())
            .map_or(Ok(false), |delegate| {
                delegate.analyzer().in_test_region(code_unit)
            })
    }

    fn file_is_test_only(
        &self,
        file: &ProjectFile,
    ) -> Result<bool, crate::analyzer::QueryReadIncomplete> {
        self.delegate_for_file(file).map_or(Ok(false), |delegate| {
            delegate.analyzer().file_is_test_only(file)
        })
    }

    fn get_test_modules(&self, files: &[ProjectFile]) -> Vec<String> {
        let grouped = group_files_by_language(files, |file| self.dispatch_language(file));

        let mut modules = Vec::new();
        for (language, group) in grouped {
            if let Some(delegate) = self.delegates.get(&language) {
                modules.extend(delegate.analyzer().get_test_modules(&group));
            } else {
                modules.extend(IAnalyzer::get_test_modules(self, &group));
            }
        }
        modules.sort();
        modules.dedup();
        modules
    }

    fn test_files_to_code_units(&self, files: &[ProjectFile]) -> BTreeSet<CodeUnit> {
        let grouped = group_files_by_language(files, |file| self.dispatch_language(file));

        let mut result = BTreeSet::new();
        for (language, group) in grouped {
            if let Some(delegate) = self.delegates.get(&language) {
                result.extend(delegate.analyzer().test_files_to_code_units(&group));
            } else {
                result.extend(IAnalyzer::test_files_to_code_units(self, &group));
            }
        }
        result
    }
}

#[cfg(any(test, feature = "test-support"))]
type BeforeDelegateUpdate = Arc<dyn Fn(Language) + Send + Sync>;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static BEFORE_DELEGATE_UPDATE: std::cell::RefCell<Option<BeforeDelegateUpdate>> =
        const { std::cell::RefCell::new(None) };
}

impl MultiAnalyzer {
    /// Run a real mixed update with a deterministic Rust-before-Python
    /// schedule. The callback runs immediately before each delegate starts.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_ordered_delegate_updates_for_test<T: Send>(
        before: impl Fn(Language) + Send + Sync + 'static,
        update: impl FnOnce() -> T + Send,
    ) -> T {
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("test delegate pool")
            .install(|| {
                struct ClearObserver;
                impl Drop for ClearObserver {
                    fn drop(&mut self) {
                        BEFORE_DELEGATE_UPDATE.with_borrow_mut(|slot| {
                            slot.take().expect("delegate observer installed");
                        });
                    }
                }
                BEFORE_DELEGATE_UPDATE.with_borrow_mut(|slot| {
                    assert!(slot.replace(Arc::new(before)).is_none());
                });
                let _reset = ClearObserver;
                update()
            })
    }

    pub(crate) fn update_with_delegate_reports(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        supplied_listing: Option<&SharedWorkspaceFileListing>,
        mut observe: impl FnMut(Option<Language>, &super::read_verification::UpdateEffects),
    ) -> (Self, super::read_verification::UpdateEffects) {
        use super::read_verification::UpdateEffects;
        if self.build_context.is_none() && self.delegates.is_empty() {
            return (self.clone(), UpdateEffects::no_changes());
        }
        if self.full_refresh_pending {
            let effects = UpdateEffects::UnboundedSources("full delegate refresh");
            observe(None, &effects);
            return (self.update_all_with_progress(None), effects);
        }
        // The membership effect is decided once, after membership_update: an
        // incremental update describes every membership difference as a path of
        // the changed set (reported or folded in), so the delegates' per-path
        // effects cover it; a rebuild may change anything.
        let mut effects = UpdateEffects::no_changes();
        let pending_changes = if supplied_listing.is_some() {
            changed_files.clone()
        } else {
            super::pending_update_paths(changed_files, &self.pending_updates)
        };
        let changed_files = &pending_changes;
        // Refresh inputs belong to no product, even when a query triggered it.
        // The outer scope covers serial discovery; each worker enters its own.
        let mut listing_read_error = None;
        let mut updated = without_project_reads(|| {
            // Maintenance inputs have no query owner, even on a request thread.
            let listings =
                brokk_bifrost_core::analyzer::carried_context::RequestListingsHandle::current();
            let _maintenance = brokk_bifrost_core::analyzer::carried_context::push(None);
            let _listings =
                brokk_bifrost_core::analyzer::carried_context::push_request_listings(&listings);
            let generation = self.generation_snapshot.clone().map(|token| {
                Arc::new(
                    super::i_analyzer::AnalyzerQueryContext::with_generation_snapshot(Some(token)),
                )
            });
            let _generation = generation.as_ref().map(|context| context.enter());
            let _listings = generation.as_ref().map(|_| {
                brokk_bifrost_core::analyzer::carried_context::push_current_request_state_with_listings(
                    &listings,
                )
            });
            let carried_context =
                brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
            let mut delegates = self.delegates.clone();
            if supplied_listing.is_none() {
                if let Some(context) = &self.build_context {
                    context.project.revalidate_symlink_omissions(changed_files);
                } else if let Some(delegate) = self.delegates.values().next() {
                    delegate
                        .analyzer()
                        .project()
                        .revalidate_symlink_omissions(changed_files);
                }
            }
            // The one listing read of this update: it names the live languages and
            // reaches every delegate, so none of them walks the workspace again.
            // A direct update acquires the listing together with the ignore
            // observation it was made under, and membership keeps that pair.
            let mut observed: Option<ObservedWorkspaceFileListing> = None;
            let (mut active_languages, mut listing) = match &self.build_context {
                Some(context) => {
                    let captured = match supplied_listing {
                        Some(listing) => (
                            context.allowed_languages_for_files(listing.files().iter()),
                            listing.clone(),
                        ),
                        None => match context.project_listing() {
                            Ok((languages, acquired)) => {
                                let listing = acquired.listing.clone();
                                observed = Some(acquired);
                                (languages, listing)
                            }
                            Err(error) => {
                                listing_read_error = Some(error.into());
                                return self.clone();
                            }
                        },
                    };
                    (Some(captured.0), Some(captured.1))
                }
                None => {
                    let listing = match supplied_listing {
                        Some(listing) => Some(listing.clone()),
                        None => match self.delegates.values().next() {
                            Some(delegate) => {
                                match brokk_bifrost_core::analyzer::project::publishing_workspace_listing(|| {
                                    delegate
                                        .analyzer()
                                        .project()
                                        .all_files_with_ignore_observation()
                                }) {
                                    Ok(acquired) => {
                                        let listing = acquired.listing.clone();
                                        observed = Some(acquired);
                                        Some(listing)
                                    }
                                    Err(error) => {
                                        listing_read_error = Some(error.into());
                                        return self.clone();
                                    }
                                }
                            }
                            None => None,
                        },
                    };
                    (None, listing)
                }
            };
            // WorkspaceAnalyzer supplies already resolved paths. A direct
            // IAnalyzer update owns that step before sharing its listing too.
            let before_points = listing
                .as_ref()
                .and_then(|listing| self.project().membership_point_observation(listing))
                .map(|proof| proof.lineage);
            let resolved_files = match (supplied_listing, &mut listing, &mut observed) {
                (None, Some(listing), Some(observed)) => {
                    let previous = self
                        .generation_membership()
                        .listing()
                        .unwrap_or(&observed.listing)
                        .clone();
                    match brokk_bifrost_core::analyzer::project::resolve_observed_update_paths_with_refresh(
                        self.build_context.as_ref().map_or(self.project(), |context| context.project().as_ref()),
                        changed_files,
                        &previous,
                        observed,
                        &|file| {
                            self.delegates.values().any(|delegate| {
                                delegate.is_configuration_input(file)
                                    || delegate.has_probed_path(file)
                            })
                        },
                        &|| super::retained_configuration_inputs(self),
                    ) {
                        Ok(files) => {
                            // The refresh may have replaced the observed
                            // listing; the delegates share the refreshed one.
                            *listing = observed.listing.clone();
                            if let Some(context) = &self.build_context {
                                active_languages =
                                    Some(context.allowed_languages_for_files(listing.files().iter()));
                            }
                            files
                        }
                        Err(error) => {
                            listing_read_error = Some(error.into());
                            return self.clone();
                        }
                    }
                }
                _ => changed_files.clone(),
            };
            let mut resolved_files = resolved_files;
            let membership = self
                .generation_membership()
                .listing()
                .ok()
                .filter(|old| {
                    supplied_listing.is_some()
                        && listing.as_ref().is_some_and(|new| {
                            old.ptr_eq(new)
                        })
                })
                .map(|_| Arc::clone(self.generation_membership()))
                .map(Ok)
                .unwrap_or_else(|| match (observed.take(), listing.as_ref()) {
                    (None, Some(supplied)) => {
                        crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::observe_supplied(
                            supplied,
                            self.project(),
                            self.snapshot_caches.retention_budget(),
                        )
                    }
                    (observed, _) => Ok(
                        crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership::observe_update(
                            self.generation_membership(),
                            before_points,
                            observed,
                            &resolved_files,
                            self.project(),
                            self.snapshot_caches.retention_budget(),
                        ),
                    ),
                });
            let membership = match membership {
                Ok(membership) => membership,
                Err(error) => {
                    listing_read_error = Some(error.into());
                    return self.clone();
                }
            };
            if let Some(error) = membership.selection_error() {
                listing_read_error = Some(std::io::Error::from(error).into());
                return self.clone();
            }
            // Delegates receive the listing the shared membership holds, so a
            // fresh capture with equal contents (and different Arcs) is not
            // rejected by their identity check and re-captured per language.
            if let Ok(held) = membership.listing() {
                listing = Some(held.clone());
            }
            if crate::analyzer::tree_sitter_analyzer::membership_update(
                self.generation_membership(),
                &membership,
                &resolved_files,
                self.project(),
                &|file| {
                    self.delegates.values().any(|delegate| {
                        delegate.is_configuration_input(file) || delegate.has_probed_path(file)
                    })
                },
            )
            .apply(&mut resolved_files)
            .is_err()
            {
                effects = UpdateEffects::UnboundedSources("membership rebuild");
                observe(None, &effects);
                return self.rebuild_with_membership(None, membership);
            }
            let changed_files = &resolved_files;
            let build_context = self
                .build_context
                .as_ref()
                .map(|context| context.with_membership(Arc::clone(&membership)));
            let missing_languages = self
                .build_context
                .as_ref()
                .map(|context| context.changed_languages(changed_files))
                .unwrap_or_default()
                .into_iter()
                .filter(|language| !delegates.contains_key(language))
                .collect::<BTreeSet<_>>();
            for language in missing_languages.iter().copied() {
                let delegate = match build_context
                    .as_ref()
                    .expect("missing languages require a workspace build context")
                    .build_delegate(language)
                {
                    Ok(delegate) => delegate,
                    Err(error) => {
                        listing_read_error = Some(error);
                        return self.clone();
                    }
                };
                delegates.insert(language, delegate);
            }

            let ordered = delegates.iter().collect::<Vec<_>>();
            #[cfg(any(test, feature = "test-support"))]
            let before_delegate_update = BEFORE_DELEGATE_UPDATE.with_borrow(Clone::clone);
            #[cfg(any(test, feature = "test-support"))]
            let ordered = if before_delegate_update.is_some() {
                ordered.into_iter().rev().collect::<Vec<_>>()
            } else {
                ordered
            };
            let updated: Vec<(Language, AnalyzerDelegate, bool, UpdateEffects)> = ordered
                .into_par_iter()
                .map(|(language, delegate)| {
                    carried_context.run(|| {
                        without_project_reads(|| {
                            if missing_languages.contains(language) {
                                // Construction indexed the complete current language
                                // file set, including this delta. Applying it again is
                                // redundant and can schedule avoidable store GC work.
                                return (
                                    *language,
                                    delegate.clone(),
                                    false,
                                    UpdateEffects::UnboundedSources("new language delegate"),
                                );
                            }
                            let relevant: BTreeSet<ProjectFile> = changed_files
                                .iter()
                                .filter(|file| {
                                    delegate.should_receive_changed_file(*language, file)
                                })
                                .cloned()
                                .collect();
                            let listing_requires_update = || {
                                use crate::analyzer::tree_sitter_analyzer::{
                                    listing_has_selected_domain_hiding_omission,
                                    listing_may_withdraw_proof,
                                };
                                let analyzer = delegate.analyzer();
                                let indexes = analyzer.workspace_fact_indexes();
                                let holds = indexes
                                    .iter()
                                    .any(|index| index.holds_workspace_listing_proof());
                                let hidden =
                                    indexes.iter().any(|index| index.hiding_omission_hidden());
                                // Hard-won: #13641: rebuild when a hiding omission clears.
                                if holds || hidden {
                                    let withdraws = listing_may_withdraw_proof(
                                        analyzer.project(),
                                        listing.as_ref(),
                                        *language,
                                    )
                                    .unwrap_or(true);
                                    if (holds && withdraws) || (hidden && !withdraws) {
                                        return true;
                                    }
                                }
                                if *language == Language::CSharp && !indexes.is_empty() {
                                    let Ok(selected_hidden) =
                                        listing_has_selected_domain_hiding_omission(
                                            analyzer.project(),
                                            listing.as_ref(),
                                            *language,
                                        )
                                    else {
                                        return true;
                                    };
                                    return indexes.iter().any(|index| {
                                        index.selected_domain_hiding_omission_hidden()
                                            != selected_hidden
                                    });
                                }
                                false
                            };
                            if relevant.is_empty()
                                && !delegate.inner.listing_changed(listing.as_ref())
                                && !listing_requires_update()
                                && delegate.inner.ignore_inputs_verified()
                            {
                                (
                                    *language,
                                    delegate.clone(),
                                    false,
                                    UpdateEffects::no_changes(),
                                )
                            } else {
                                #[cfg(any(test, feature = "test-support"))]
                                if let Some(before) = &before_delegate_update {
                                    before(*language);
                                }
                                let prepared =
                                    delegate.with_generation_membership(Arc::clone(&membership));
                                let (inner, report) =
                                    prepared.inner.update_report(&relevant, listing.as_ref());
                                (*language, AnalyzerDelegate { inner }, true, report)
                            }
                        })
                    })
                })
                .collect();
            let any_delegate_changed =
                !missing_languages.is_empty() || updated.iter().any(|(_, _, changed, _)| *changed);
            let delegates = updated
                .into_iter()
                .map(|(language, delegate, changed, report)| {
                    let delegate = delegate.with_generation_membership(Arc::clone(&membership));
                    // Updates are event-driven; lazy refill avoids re-parsing or
                    // re-indexing, while partial predicates kept missing input paths.
                    let delegate = if !changed && !missing_languages.contains(&language) {
                        delegate.dependency_inputs_changed()
                    } else {
                        delegate
                    };
                    let retired = active_languages
                        .as_ref()
                        .is_some_and(|active| !active.contains(&language));
                    if retired {
                        observe(
                            Some(language),
                            &UpdateEffects::UnboundedSources("retired language delegate"),
                        );
                    } else {
                        observe(Some(language), &report);
                    }
                    effects.combine(report);
                    (language, delegate)
                })
                .filter(|(language, _)| {
                    active_languages
                        .as_ref()
                        .is_none_or(|active| active.contains(language))
                })
                .collect::<BTreeMap<_, _>>();
            let retired_delegate = delegates.len() < self.delegates.len() + missing_languages.len();
            if retired_delegate {
                effects.combine(UpdateEffects::UnboundedSources("retired language delegate"));
            }
            if any_delegate_changed || retired_delegate {
                let mut updated = Self::new_with_build_context(
                    delegates,
                    self.derived_layer_budget_bytes,
                    build_context.clone(),
                )
                // The derived layers and usage graphs are keyed by workspace
                // content (#2449), so a delegate change cannot make one of them
                // wrong. Carrying them across is what lets a Rust edit keep the JVM
                // usage graph and a no-op update keep everything.
                .with_snapshot_caches(self.snapshot_caches.carry_content_keyed_values_forward());
                // The per-language listing is also carried across wrapper
                // reconstruction. Each entry remains conditional on the new
                // delegate's reader basis and store fence before adoption.
                updated.analyzed_files_by_language = Arc::clone(&self.analyzed_files_by_language);
                return updated;
            }
            // No delegate saw a relevant change, so every one of them was cloned
            // and kept its source state. Keeping the workspace-level
            // derived-layer caches too matches that, and matches what a delegate's
            // own no-op update does.  The caches are generation-guarded, so nothing
            // stale can be served through them either way.
            Self {
                preparation_owner: None,
                generation_snapshot: self.generation_snapshot.clone(),
                pending_updates: self.pending_updates.clone(),
                full_refresh_pending: self.full_refresh_pending,
                update_error: self.update_error.clone(),
                delegates,
                build_context: build_context.clone(),
                // Metadata-only generations carry derived products, while
                // activation publication starts fresh for their new owner.
                snapshot_caches: Arc::new(
                    self.snapshot_caches.carry_content_keyed_values_forward(),
                ),
                derived_layer_budget_bytes: self.derived_layer_budget_bytes,
                query_contexts: Arc::new(Mutex::new(Vec::new())),
                request_memo_owner_id: super::i_analyzer::next_request_memo_owner_id(),
                inventory_listing_complete: std::sync::OnceLock::new(),
                attached_read_ledgers: Arc::new(AtomicUsize::new(0)),
                pinned_project_reads: None,
                analyzed_files_by_language: Arc::clone(&self.analyzed_files_by_language),
                resolve_definition_batch_with_source_call_count: Arc::clone(
                    &self.resolve_definition_batch_with_source_call_count,
                ),
                #[cfg(any(test, feature = "test-support"))]
                jvm_reverse_group_builds: Arc::clone(&self.jvm_reverse_group_builds),
                #[cfg(any(test, feature = "test-support"))]
                operand_probe_action: Arc::clone(&self.operand_probe_action),
                #[cfg(any(test, feature = "test-support"))]
                before_listing_fill_hook: Arc::clone(&self.before_listing_fill_hook),
                #[cfg(any(test, feature = "test-support"))]
                before_listing_publish_hook: Arc::clone(&self.before_listing_publish_hook),
                #[cfg(any(test, feature = "test-support"))]
                empty_operand_probe_shortcut_count: Arc::clone(
                    &self.empty_operand_probe_shortcut_count,
                ),
            }
        });
        updated.clear_update_failure();
        updated.update_error = listing_read_error;
        let context = Arc::new(crate::analyzer::AnalyzerQueryContext::default());
        let attribution = context.enter();
        updated.begin_query(&context);
        updated.end_query(&context);
        drop(attribution);
        if context.store_error().is_some() {
            updated.pending_updates = pending_changes;
        }
        if updated.has_update_failure() {
            effects = UpdateEffects::UnboundedSources("delegate update failure");
            observe(None, &effects);
        }
        (updated, effects)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl crate::analyzer::AnalyzerTestHooks for MultiAnalyzer {
    fn override_claim_receipt_for_test(&self, language: Language, receipt: Option<bool>) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.override_claim_receipt_for_test(language, receipt));
    }

    fn mark_workspace_inventory_unaccounted_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.mark_workspace_inventory_unaccounted_for_test());
    }

    fn record_empty_operand_probe_shortcut_for_test(&self) {
        self.empty_operand_probe_shortcut_count
            .fetch_add(1, Ordering::Relaxed);
    }

    fn empty_operand_probe_shortcut_count_for_test(&self) -> usize {
        self.empty_operand_probe_shortcut_count
            .load(Ordering::Relaxed)
    }
    fn arm_operand_probe_action_for_test(&self, action: crate::analyzer::OperandProbeTestAction) {
        let value = match action {
            crate::analyzer::OperandProbeTestAction::Cancel => 1,
            crate::analyzer::OperandProbeTestAction::IncompleteEmpty => 2,
            crate::analyzer::OperandProbeTestAction::ReceiptOnlyEmpty => 3,
        };
        assert_eq!(self.operand_probe_action.swap(value, Ordering::AcqRel), 0);
    }

    fn take_operand_probe_action_for_test(
        &self,
    ) -> Option<crate::analyzer::OperandProbeTestAction> {
        match self.operand_probe_action.swap(0, Ordering::AcqRel) {
            0 => None,
            1 => Some(crate::analyzer::OperandProbeTestAction::Cancel),
            2 => Some(crate::analyzer::OperandProbeTestAction::IncompleteEmpty),
            3 => Some(crate::analyzer::OperandProbeTestAction::ReceiptOnlyEmpty),
            value => panic!("invalid operand probe test action {value}"),
        }
    }

    fn arm_selector_continuation_semantic_cache_invalidation_for_test(&self) {
        self.delegate_test_hooks().for_each(|hooks| {
            hooks.arm_selector_continuation_semantic_cache_invalidation_for_test();
        });
    }

    fn invalidate_selector_continuation_semantic_cache_if_armed_for_test(&self) {
        self.delegate_test_hooks().for_each(|hooks| {
            hooks.invalidate_selector_continuation_semantic_cache_if_armed_for_test();
        });
    }

    fn selector_continuation_semantic_cache_revival_census_for_test(
        &self,
    ) -> crate::analyzer::semantic::SemanticCacheRevivalCensus {
        self.delegate_test_hooks()
            .map(|hooks| hooks.selector_continuation_semantic_cache_revival_census_for_test())
            .fold(
                crate::analyzer::semantic::SemanticCacheRevivalCensus::default(),
                crate::analyzer::semantic::SemanticCacheRevivalCensus::saturating_add,
            )
    }

    fn arm_evaluation_root_continuation_semantic_cache_invalidation_for_test(&self) {
        self.delegate_test_hooks().for_each(|hooks| {
            hooks.arm_evaluation_root_continuation_semantic_cache_invalidation_for_test();
        });
    }

    fn invalidate_evaluation_root_continuation_semantic_cache_if_armed_for_test(&self) {
        self.delegate_test_hooks().for_each(|hooks| {
            hooks.invalidate_evaluation_root_continuation_semantic_cache_if_armed_for_test();
        });
    }

    fn evaluation_root_continuation_semantic_cache_revival_census_for_test(
        &self,
    ) -> crate::analyzer::semantic::SemanticCacheRevivalCensus {
        self.delegate_test_hooks()
            .map(|hooks| {
                hooks.evaluation_root_continuation_semantic_cache_revival_census_for_test()
            })
            .fold(
                crate::analyzer::semantic::SemanticCacheRevivalCensus::default(),
                crate::analyzer::semantic::SemanticCacheRevivalCensus::saturating_add,
            )
    }

    fn semantic_materialization_census_for_test(
        &self,
    ) -> Vec<(
        crate::analyzer::semantic::WorkspaceRelativePath,
        crate::analyzer::semantic::SemanticMaterializationCensus,
    )> {
        let mut census: Vec<_> = self
            .delegate_test_hooks()
            .flat_map(|hooks| hooks.semantic_materialization_census_for_test())
            .collect();
        census.sort_by(|left, right| left.0.cmp(&right.0));
        census
    }

    fn reset_definition_candidates_query_count_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.reset_definition_candidates_query_count_for_test());
    }

    fn definition_candidates_query_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| {
            hooks.definition_candidates_query_count_for_test()
        })
    }

    fn csharp_unseen_branch_query_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| {
            hooks.csharp_unseen_branch_query_count_for_test()
        })
    }

    fn reset_definition_prefetch_batch_count_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.reset_definition_prefetch_batch_count_for_test());
    }

    fn definition_prefetch_batch_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.definition_prefetch_batch_count_for_test())
    }

    fn reset_relational_definition_batch_call_count_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.reset_relational_definition_batch_call_count_for_test());
    }

    fn relational_definition_batch_call_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| {
            hooks.relational_definition_batch_call_count_for_test()
        })
    }

    // `resolve_definition_batch_with_source` is called with whatever
    // `&dyn IAnalyzer` its caller holds, which for a workspace is this
    // `MultiAnalyzer` itself rather than one of `delegates`. The count
    // therefore lives on this instance directly instead of being summed from
    // the delegates the way the other counters above are.
    fn record_resolve_definition_batch_with_source_call_for_test(&self) {
        crate::analyzer::i_analyzer::increment_test_hook_counter(
            &self.resolve_definition_batch_with_source_call_count,
        );
    }

    fn reset_resolve_definition_batch_with_source_call_count_for_test(&self) {
        crate::analyzer::i_analyzer::reset_test_hook_counter(
            &self.resolve_definition_batch_with_source_call_count,
        );
    }

    fn resolve_definition_batch_with_source_call_count_for_test(&self) -> usize {
        self.resolve_definition_batch_with_source_call_count
            .load(Ordering::Relaxed)
    }

    fn reset_full_declaration_scan_count_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.reset_full_declaration_scan_count_for_test());
    }

    fn full_declaration_scan_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.full_declaration_scan_count_for_test())
    }

    fn reset_candidate_hydration_count_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.reset_candidate_hydration_count_for_test());
    }

    fn candidate_hydration_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.candidate_hydration_count_for_test())
    }

    fn full_candidate_hydration_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.full_candidate_hydration_count_for_test())
    }

    fn bulk_candidate_hydration_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.bulk_candidate_hydration_count_for_test())
    }

    fn reset_usage_evidence_cache_stats_for_test(&self) {
        self.snapshot_caches.reset_usage_evidence_stats_for_test();
    }

    fn usage_evidence_cache_stats_for_test(&self) -> crate::analyzer::UsageEvidenceCacheStats {
        self.snapshot_caches.usage_evidence().stats_for_test()
    }

    fn reset_workspace_path_scan_count_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.reset_workspace_path_scan_count_for_test());
    }

    fn workspace_path_scan_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.workspace_path_scan_count_for_test())
    }

    fn reset_scala_project_types_build_count_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.reset_scala_project_types_build_count_for_test());
    }

    fn scala_project_types_build_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.scala_project_types_build_count_for_test())
    }

    fn reset_scala_query_scan_counts_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.reset_scala_query_scan_counts_for_test());
    }

    fn scala_query_parse_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.scala_query_parse_count_for_test())
    }

    fn scala_query_walk_count_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.scala_query_walk_count_for_test())
    }

    fn reset_scala_query_file_facts_touched_for_test(&self) {
        self.delegate_test_hooks()
            .for_each(|hooks| hooks.reset_scala_query_file_facts_touched_for_test());
    }

    fn scala_query_file_facts_touched_for_test(&self) -> usize {
        self.sum_delegate_test_hook_counts(|hooks| hooks.scala_query_file_facts_touched_for_test())
    }
}

#[cfg(test)]
mod single_flight_listing_tests {
    //! A cancelled single-flight listing leader must not publish, and the
    //! follower waiting on its flight must then retry and succeed.

    use super::*;
    use crate::analyzer::test_support::pinned_view_fixture;
    use crate::analyzer::{AnalyzerQueryScope, TestProject};
    use std::sync::Arc;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn single_flight_listing_leader_cancel_follower_retries_without_caching_partial() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("a.rb"), "def a\n  1\nend\n").unwrap();
        std::fs::write(root.join("b.rb"), "def b\n  2\nend\n").unwrap();
        let project: Arc<dyn crate::analyzer::Project> = Arc::new(TestProject::new(
            root,
            pinned_view_fixture::FIXTURE_LANGUAGE,
        ));
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
            AnalyzerConfig::default().retention_budget_bytes(),
        );
        let workspace = crate::analyzer::WorkspaceAnalyzer::build_ephemeral_footgun_with_budget(
            project,
            AnalyzerConfig::default(),
            &budget,
        )
        .expect("the fixture workspace builds");
        let crate::analyzer::WorkspaceAnalyzer::Multi(multi) = &workspace else {
            panic!("the fixture builds one language delegate");
        };
        let key = LanguageCacheKey(pinned_view_fixture::FIXTURE_LANGUAGE);
        let cache = Arc::clone(&multi.analyzed_files_by_language);

        let token_a = crate::CancellationToken::new();
        let token_b = crate::CancellationToken::new();
        let leader_entered_fill = Arc::new(Barrier::new(2));
        let leader_in_fill = Arc::new(AtomicBool::new(false));
        let leader_derived = Arc::new(AtomicBool::new(false));

        // 1. The leader proves it entered `fill_language_listing` before its
        //    acquisition; the main thread waits with it, so the leader is
        //    provably inside its fill.
        let fill_barrier = Arc::clone(&leader_entered_fill);
        let fill_entered = Arc::clone(&leader_in_fill);
        multi.set_before_listing_fill_hook_for_test(move || {
            fill_entered.store(true, Ordering::SeqCst);
            fill_barrier.wait();
        });
        // 2. Once the leader has derived, it holds the flight until a follower
        //    is waiting on it, and then cancels its own operation before any
        //    publication. Both conditions are observed, not timed.
        let publish_leader_derived = Arc::clone(&leader_derived);
        let publish_cache = Arc::clone(&cache);
        let publish_key = key;
        let leader_token = token_a.clone();
        multi.set_before_listing_publish_hook_for_test(move || {
            publish_leader_derived.store(true, Ordering::SeqCst);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
            while publish_cache.waiters_for_test(&publish_key) == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "no follower joined the listing flight"
                );
                std::thread::yield_now();
            }
            leader_token.cancel();
        });

        // Each request has its own request memos; only the single-flight cache
        // is shared, which is exactly the path under test.
        let follower_workspace = workspace.clone();
        let (leader_listing, follower_listing) = std::thread::scope(|scope| {
            let leader = scope.spawn(|| {
                let _scope = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &token_a);
                workspace.analyzer().analyzed_files()
            });
            let entry_deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
            while !leader_in_fill.load(Ordering::SeqCst) {
                assert!(
                    std::time::Instant::now() < entry_deadline,
                    "the leader never entered fill_language_listing"
                );
                std::thread::yield_now();
            }
            leader_entered_fill.wait();
            while !leader_derived.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            let follower = scope.spawn(|| {
                let _scope =
                    AnalyzerQueryScope::with_cancellation(follower_workspace.analyzer(), &token_b);
                follower_workspace.analyzer().analyzed_files()
            });
            (
                leader.join().expect("the cancelled leader returns"),
                follower.join().expect("the follower returns"),
            )
        });
        assert!(
            leader_listing.is_empty(),
            "a cancelled leader reports no listing: {leader_listing:?}"
        );
        let names = |files: &[crate::analyzer::ProjectFile]| {
            let mut names = files
                .iter()
                .map(|file| {
                    file.rel_path()
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or_default()
                        .to_owned()
                })
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        assert_eq!(
            names(&follower_listing),
            ["a.rb", "b.rb"],
            "the follower retries as its own leader and answers completely"
        );

        // The cached value is the follower's complete listing, never the
        // cancelled leader's empty one.
        let cached = cache
            .get_ready(&key, &token_b)
            .expect("the follower's complete listing is cached");
        assert_eq!(
            names(&cached.files),
            ["a.rb", "b.rb"],
            "a cancelled leader must not cache its partial answer"
        );
    }

    #[test]
    fn warm_listing_is_reused_after_empty_update_across_fresh_request_scopes() {
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("a.rb"), "def a\n  1\nend\n").unwrap();
        let project: Arc<dyn crate::analyzer::Project> = Arc::new(TestProject::new(
            root,
            pinned_view_fixture::FIXTURE_LANGUAGE,
        ));
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
            AnalyzerConfig::default().retention_budget_bytes(),
        );
        let workspace = crate::analyzer::WorkspaceAnalyzer::build_ephemeral_footgun_with_budget(
            project,
            AnalyzerConfig::default(),
            &budget,
        )
        .expect("the fixture workspace builds");
        let first_listing = {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            workspace.analyzer().analyzed_files()
        };
        assert_eq!(first_listing.len(), 1);

        let updated = workspace.update(&BTreeSet::new());
        let crate::analyzer::WorkspaceAnalyzer::Multi(multi) = &updated else {
            panic!("the fixture builds one language delegate");
        };

        let cold_fill_observed = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&cold_fill_observed);
        multi.set_before_listing_fill_hook_for_test(move || {
            observed.store(true, Ordering::SeqCst);
        });

        let second_listing = {
            let _scope = AnalyzerQueryScope::new(updated.analyzer());
            updated.analyzer().analyzed_files()
        };
        assert_eq!(second_listing, first_listing);
        assert!(
            !cold_fill_observed.load(Ordering::SeqCst),
            "the updated workspace reuses its warm listing"
        );

        // A separate scope cannot satisfy the query from the previous request's memo.
        let third_listing = {
            let _scope = AnalyzerQueryScope::new(updated.analyzer());
            updated.analyzer().analyzed_files()
        };
        assert_eq!(third_listing, first_listing);
        assert!(
            !cold_fill_observed.load(Ordering::SeqCst),
            "a fresh request scope still reuses the cached listing"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21506: missing publishers must refuse reuse in every capture"
    )]
    fn dependency_file_evidence_21506_missing_publishers_refuse_reuse() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::read_ledger::ReadLedger;
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};

        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Python)),
            language: Language::Python,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let empty = MultiAnalyzer::default();
        let nonempty = MultiAnalyzer::new(BTreeMap::from([(
            Language::Python,
            AnalyzerDelegate::new(delegate),
        )]));
        let wanted = ["cargo".to_string()];
        let expected = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
        for (analyzer, empty_workspace) in [(&empty, true), (&nonempty, false)] {
            for locations in [false, true] {
                let read = || {
                    if locations {
                        let result = if empty_workspace {
                            analyzer.dependency_file_locations()
                        } else {
                            analyzer.dependency_file_locations_for_ecosystems(&wanted)
                        };
                        assert!(result.unwrap().is_empty());
                    } else {
                        let evidence = if empty_workspace {
                            analyzer.dependency_file_evidence()
                        } else {
                            analyzer.dependency_file_evidence_for_ecosystems(&wanted)
                        }
                        .unwrap();
                        assert!(evidence.gaps.iter().any(|gap| gap.kind == crate::analyzer::semantic_model::DependencyEvidenceGapKind::Missing));
                    }
                };
                {
                    let ledger = Arc::new(ReadLedger::new());
                    let _scope =
                        AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
                    read();
                    assert!(ledger.reuse_refused());
                }
                {
                    let evaluation = Arc::new(EvaluationExecution::default());
                    let _evaluation = evaluation.install();
                    read();
                    assert_eq!(evaluation.verdict(), expected);
                }
                {
                    let evaluation = Arc::new(EvaluationExecution::default());
                    let _evaluation = evaluation.install();
                    let ledger = Arc::new(ReadLedger::new());
                    let _scope =
                        AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
                    read();
                    assert!(ledger.reuse_refused());
                    assert_eq!(evaluation.verdict(), expected);
                }
                let (_, receipt) = QueryReadReceipt::capture_deferred(analyzer, read);
                assert_eq!(receipt.reuse_verdict(), expected);
                {
                    let ledger = Arc::new(ReadLedger::new());
                    let _scope =
                        AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
                    std::thread::scope(|threads| {
                        threads.spawn(read).join().unwrap();
                    });
                    assert_eq!(ledger.explicit_verdict(), expected);
                }
            }
        }
        let matching = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Rust)),
            language: Language::Rust,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let analyzer = MultiAnalyzer::new(BTreeMap::from([(
            Language::Rust,
            AnalyzerDelegate::new(matching),
        )]));
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        assert!(
            analyzer
                .dependency_file_locations_for_ecosystems(&wanted)
                .unwrap()
                .is_empty()
        );
        assert_eq!(evaluation.verdict(), ReuseVerdict::Content);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17774: maintenance fan-out leaked reads into a request ledger"
    )]
    fn maintenance_fanout_detaches_request_read_ledger() {
        use crate::analyzer::i_analyzer::AnalyzerQueryScope;
        use crate::analyzer::read_ledger::{ReadKey, ReadLedger};
        use crate::analyzer::semantic::ids::StableDigest;
        let root = tempfile::tempdir().unwrap();
        let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
            language: Language::Java,
            index: None,
            definitions: Vec::new(),
            complete_symbol_index: false,
        };
        let analyzer = MultiAnalyzer::new(BTreeMap::from([(
            Language::Java,
            AnalyzerDelegate::new(delegate),
        )]));
        let ledger = Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
        let maintenance = ReadKey::Configuration(StableDigest::sha256(b"maintenance"));
        let control = ReadKey::Configuration(StableDigest::sha256(b"request"));
        let ran = AtomicBool::new(false);
        analyzer.warm_each_delegate(|_| {
            ran.store(true, Ordering::SeqCst);
            analyzer.record_read(maintenance.clone());
        });
        analyzer.record_read(control.clone());
        assert!(ran.load(Ordering::SeqCst));
        let keys = ledger.keys();
        assert!(
            keys.contains(&control),
            "request read must reach the ledger"
        );
        assert!(
            !keys.contains(&maintenance),
            "maintenance read leaked: {keys:?}"
        );
    }

    struct Provider {
        language: Language,
        entries: AtomicUsize,
        active: AtomicBool,
    }
    struct Query<'a>(&'a Provider);
    impl Drop for Query<'_> {
        fn drop(&mut self) {
            assert!(self.0.active.swap(false, Ordering::SeqCst));
        }
    }
    impl HierarchyQuery for Query<'_> {
        fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
            assert!(self.0.active.load(Ordering::SeqCst));
            assert_eq!(language_for_file(unit.source()), self.0.language);
            HierarchyAnswer::complete(vec![unit.clone()])
        }
        fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
            self.direct_ancestors(unit)
        }
        fn member_family_ancestors(&mut self, unit: &CodeUnit) -> MemberFamilyAncestors {
            assert_eq!(language_for_file(unit.source()), self.0.language);
            MemberFamilyAncestors {
                resolved: vec![unit.clone()],
                ..Default::default()
            }
        }
    }
    impl TypeHierarchyProvider for Provider {
        fn with_hierarchy_query(&self, run: &mut dyn FnMut(&mut dyn HierarchyQuery)) {
            self.entries.fetch_add(1, Ordering::SeqCst);
            assert!(!self.active.swap(true, Ordering::SeqCst));
            run(&mut Query(self));
        }
        fn get_direct_ancestors(&self, _unit: &CodeUnit) -> HierarchyAnswer {
            panic!("entered delegates must use their retained query")
        }
        fn get_direct_descendants(&self, _unit: &CodeUnit) -> HierarchyAnswer {
            panic!("entered delegates must use their retained query")
        }
    }

    #[test]
    fn nested_delegate_queries_remain_live_and_enter_once_across_steps() {
        let provider = |language| Provider {
            language,
            entries: AtomicUsize::new(0),
            active: AtomicBool::new(false),
        };
        let java = provider(Language::Java);
        let scala = provider(Language::Scala);
        let delegates = [
            (Language::Java, &java as &dyn TypeHierarchyProvider),
            (Language::Scala, &scala as &dyn TypeHierarchyProvider),
        ];
        // The base adapter must never be reached for either selected language.
        let mut fallback =
            brokk_bifrost_core::analyzer::capabilities::ForwardingHierarchyQuery(&java);
        let unit = |path| {
            CodeUnit::new(
                ProjectFile::new(std::env::temp_dir(), path),
                brokk_bifrost_core::analyzer::model::CodeUnitType::Class,
                "",
                "Child",
            )
        };
        let java_unit = unit("Child.java");
        let scala_unit = unit("Child.scala");
        nest_hierarchy_queries(&delegates, None, &mut fallback, &mut |query| {
            assert!(java.active.load(Ordering::SeqCst));
            assert!(scala.active.load(Ordering::SeqCst));
            assert_eq!(
                query.direct_ancestors(&java_unit).edges,
                vec![java_unit.clone()]
            );
            assert_eq!(
                query.direct_descendants(&scala_unit).edges,
                vec![scala_unit.clone()]
            );
            assert_eq!(
                query.member_family_ancestors(&java_unit).resolved,
                vec![java_unit.clone()]
            );
            assert_eq!(
                query.direct_ancestors(&scala_unit).edges,
                vec![scala_unit.clone()]
            );
        });
        assert_eq!(java.entries.load(Ordering::SeqCst), 1);
        assert_eq!(scala.entries.load(Ordering::SeqCst), 1);
        assert!(!java.active.load(Ordering::SeqCst));
        assert!(!scala.active.load(Ordering::SeqCst));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16342: a pinned mixed-language workspace read only its first delegate's files"
    )]
    fn mixed_language_pinned_view_reads_every_delegates_files() {
        use crate::analyzer::WorkspaceAnalyzer;
        use crate::analyzer::languages::LanguageSupport as _;
        use crate::analyzer::test_support::pinned_view_fixture;
        use crate::analyzer::tree_sitter_analyzer::ephemeral_store_context_with_budget;
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject};

        const SOURCE_A: &str = "def a_target\n  1\nend\n";
        const SOURCE_B: &str = "def b_target\n  2\nend\n";
        let _rules = pinned_view_fixture::install();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(root.join("a.rb"), SOURCE_A).unwrap();
        std::fs::write(root.join("b.rb"), SOURCE_B).unwrap();

        let config = AnalyzerConfig::default();
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let files: Arc<dyn Project> = Arc::new(FilesystemProject::new(&root).unwrap());
        // A production workspace builds every delegate from its one store
        // context, and a pinned path index requires that single store.
        let workspace_context =
            ephemeral_store_context_with_budget(files.as_ref(), &config, &budget)
                .expect("the workspace's ephemeral store opens");
        let build_delegate = |files: &[&str]| {
            let project: Arc<dyn Project> = Arc::new(FileSetProject::new(
                root.clone(),
                files.iter().copied().map(std::path::PathBuf::from),
            ));
            let context = crate::analyzer::tree_sitter_analyzer::store_context_from_shared_store(
                project.as_ref(),
                Arc::clone(&workspace_context.store),
                true,
            );
            pinned_view_fixture::FixtureSupport
                .build_analyzer(project, config.clone(), context, None)
                .expect("the fixture delegate builds")
        };
        // Each delegate owns exactly one of the two files, as a mixed-language
        // workspace would index each language's files in its own delegate.
        let delegate_a = build_delegate(&["a.rb"]);
        let delegate_b = build_delegate(&["b.rb"]);
        let build_context = Arc::new(WorkspaceBuildContext::new(
            Arc::clone(&files),
            config.clone(),
            workspace_context,
            None,
        ));
        let mut analyzer = MultiAnalyzer::new_for_workspace(
            BTreeMap::from([(Language::Ruby, delegate_a), (Language::Java, delegate_b)]),
            build_context,
        );
        let file_a = ProjectFile::new(root.clone(), "a.rb");
        let file_b = ProjectFile::new(root.clone(), "b.rb");

        analyzer
            .pin_source_bytes_for_view(&budget, &crate::CancellationToken::new())
            .expect("an uncancelled pin succeeds");
        assert!(
            analyzer
                .delegates
                .values()
                .all(|delegate| delegate.pinned_delegate_sources().is_some()),
            "every delegate pins its own identity source"
        );
        // The successor generation overwrites one file and deletes the other
        // after the pin; neither may change what the composite view answers.
        std::fs::write(root.join("a.rb"), "def a_successor\nend\n").unwrap();
        std::fs::remove_file(root.join("b.rb")).unwrap();
        let workspace = WorkspaceAnalyzer::Multi(Box::new(analyzer));

        let snapshot_a = workspace
            .analyzer()
            .project()
            .read_source_snapshot(&file_a)
            .expect("the first delegate's file stays pinned");
        assert_eq!(snapshot_a.source(), SOURCE_A);
        let snapshot_b = workspace
            .analyzer()
            .project()
            .read_source_snapshot(&file_b)
            .expect("the composite project answers the second delegate's file");
        assert_eq!(snapshot_b.source(), SOURCE_B);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

impl brokk_bifrost_core::analyzer::external_selection::ExternalSelectionAuthority
    for MultiAnalyzer
{
    fn jvm_dependency_artifacts_empty(
        &self,
        question: &brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestion,
        selection: &brokk_bifrost_core::analyzer::external_selection::VerifiedSelection,
    ) -> Option<bool> {
        IAnalyzer::external_selection_authorities(self)
            .into_iter()
            .find(|authority| {
                authority
                    .questions()
                    .iter()
                    .any(|candidate| candidate.digest == question.digest)
            })?
            .jvm_dependency_artifacts_empty(question, selection)
    }

    fn basis(
        &self,
        question: &brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestion,
        answer: [u8; 32],
    ) -> Option<brokk_bifrost_core::analyzer::external_selection::JvmDependencyBasis> {
        IAnalyzer::external_selection_authorities(self)
            .into_iter()
            .find(|authority| {
                authority
                    .questions()
                    .iter()
                    .any(|candidate| candidate.digest == question.digest)
            })?
            .basis(question, answer)
    }
    fn answer_under_basis(
        &self,
        question: &brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestion,
        basis: &brokk_bifrost_core::analyzer::external_selection::JvmDependencyBasis,
    ) -> Option<[u8; 32]> {
        IAnalyzer::external_selection_authorities(self)
            .into_iter()
            .find(|authority| {
                authority
                    .questions()
                    .iter()
                    .any(|candidate| candidate.digest == question.digest)
            })?
            .answer_under_basis(question, basis)
    }

    fn questions(
        &self,
    ) -> Vec<brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestion> {
        brokk_bifrost_core::analyzer::external_selection::questions(
            &IAnalyzer::external_selection_authorities(self),
        )
    }

    fn answer(
        &self,
        request: &brokk_bifrost_core::analyzer::outer_request::OuterRequest,
        question: &brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestion,
        retry: &brokk_bifrost_core::analyzer::external_selection::SelectionRetry,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        std::sync::Arc<brokk_bifrost_core::analyzer::external_selection::VerifiedSelection>,
        brokk_bifrost_core::analyzer::external_selection::SelectionRefused,
    > {
        let authority = IAnalyzer::external_selection_authorities(self)
            .into_iter()
            .find(|authority| {
                authority
                    .questions()
                    .iter()
                    .any(|candidate| candidate.digest == question.digest)
            })
            .expect("composite selection question has a delegate");
        authority.answer(request, question, retry, cancellation)
    }
}
