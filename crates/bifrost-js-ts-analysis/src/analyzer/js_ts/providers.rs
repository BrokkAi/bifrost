//! Budgeted, read-attributed query memos shared by the JavaScript and
//! TypeScript analyzers. The language crate supplies the uncached computations.

use crate::analyzer::js_ts::cache::JsTsMemoCaches;
use brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope;

use brokk_bifrost_analysis::analyzer::ReadKey;
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use crate::analyzer::JavascriptAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use crate::analyzer::TypescriptAnalyzer;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::hash::HashMap;

use super::cache::AttributedCache;
use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::weighted_cache::weight_project_file_set;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_js_ts::graph::resolver::{
    JsTsUsageIndex, build_jsts_usage_index, build_jsts_usage_index_with_cancellation,
};

use brokk_bifrost_js_ts::providers::{
    self, JsTsSource, compute_direct_ancestors_with_index, direct_supertype_spellings,
    resolve_import_target_files, resolve_imported_code_units,
};
use std::convert::Infallible;
use std::hash::Hash;
use std::sync::Arc;

struct ReceiverMemoReceipt(brokk_bifrost_analysis::analyzer::common::QueryCacheCompletionReceipt);
impl brokk_bifrost_js_ts::providers::JsTsReceiverMemoReceipt for ReceiverMemoReceipt {
    fn replay(&self) {
        self.0.replay();
    }
    fn reusable(&self) -> bool {
        self.0.reusable()
    }
    fn retained_bytes(&self) -> usize {
        self.0.retained_bytes()
    }
}

pub(crate) fn capture_receiver_memo(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    build: &mut dyn FnMut(),
) -> Option<Arc<dyn brokk_bifrost_js_ts::providers::JsTsReceiverMemoReceipt>> {
    let (_, receipt) =
        brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(analyzer, build);
    Some(Arc::new(ReceiverMemoReceipt(
        receipt.into_completion_receipt(),
    )))
}

const MAX_USAGE_INDEX_RECEIPT_BYTES: usize = 64 * 1024 * 1024;

pub(crate) fn alias_resolver(
    inner: &brokk_bifrost_analysis::analyzer::TreeSitterAnalyzerCore,
    memo_caches: Arc<JsTsMemoCaches>,
) -> Arc<brokk_bifrost_js_ts::tsconfig::AliasResolver> {
    let recorder =
        brokk_bifrost_analysis::analyzer::workspace_authority::js_ts_configuration_read_recorder(
            inner,
            inner.adapter().language(),
        );
    let attribution = inner.clone_for_read_attribution();
    let capture_identity = Arc::new(move || {
        let capability =
            brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(&attribution);
        capability
            .is_capturing()
            .then(|| capability.capture_identity())
            .flatten()
    });
    let admission_analyzer = inner.clone_for_read_attribution();
    let selected_listing = std::sync::OnceLock::new();
    let source_admission = Arc::new(move |file: &ProjectFile| {
        use brokk_bifrost_analysis::analyzer::read_ledger::{
            FactSubject, LookupKind, LookupQuestion, WorkspaceFactFamily,
        };
        let membership = admission_analyzer.store_context.membership.as_ref()?;
        let selected = membership.contains_selected_source(file)?;
        let digest = (*selected_listing.get_or_init(|| membership.selected_listing_digest()))?;
        admission_analyzer.record_read(ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::WorkspaceFileListing,
                language: Language::None,
                subject: FactSubject::Whole,
            },
            digest,
        ));
        Some(selected)
    });
    let authority_analyzer = inner.clone_for_read_attribution();
    let language = inner.adapter().language();
    let authority: brokk_bifrost_js_ts::tsconfig::JsTsModulePathAuthority = Arc::new(move |path| {
        use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
        use brokk_bifrost_analysis::analyzer::{
            FactSubject, LookupKind, LookupQuestion, WorkspaceFactFamily,
        };
        use brokk_bifrost_core::analyzer::project_reads::{
            WorkspacePathKind, observed_path_kind_digest,
        };
        use brokk_bifrost_js_ts::tsconfig::JsTsModulePathLookup as Lookup;
        let analyzer = &authority_analyzer;
        let project = analyzer.project();
        let Some(norm) = brokk_bifrost_core::analyzer_owned_paths::normalize_relative(path) else {
            return Lookup::DelegateToProject;
        };
        let membership = analyzer.generation_membership();
        let kind = match super::cache::decide_folded_module_path(
            membership.as_ref(),
            project,
            &memo_caches,
            &norm,
        ) {
            super::cache::FoldedModulePathDecision::Folded(kind) => kind,
            super::cache::FoldedModulePathDecision::DelegateOutsideFold => {
                return Lookup::DelegateToProject;
            }
            super::cache::FoldedModulePathDecision::DelegateUncertified => {
                let capability = memo_attribution(analyzer);
                if capability.is_capturing() {
                    if capability.capture_identity().is_none() {
                        capability.record_unattributed();
                    } else {
                        analyzer.record_read(ReadKey::lookup(
                            LookupKind::WorkspaceFact,
                            LookupQuestion::WorkspaceFact { language: Language::None, family: WorkspaceFactFamily::WorkspaceOmissionCertification, subject: FactSubject::Whole },
                            StableDigest::from_array(brokk_bifrost_core::analyzer::project_reads::workspace_omission_certification_digest(false)),
                        ));
                    }
                }
                return Lookup::DelegateToProject;
            }
        };
        let capability = memo_attribution(analyzer);
        if capability.is_capturing() {
            if capability.capture_identity().is_none() {
                capability.record_unattributed();
            }
            if kind == WorkspacePathKind::Indeterminate {
                analyzer.record_query_incomplete(brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable("JS/TS module path lookup indeterminate".into()));
            } else if let Some(digest) = observed_path_kind_digest(kind) {
                if cfg!(unix) && norm.as_os_str().as_encoded_bytes().contains(&b'\\') {
                    capability.record_unattributed();
                } else {
                    let file = ProjectFile::new(project.root(), &norm);
                    analyzer.record_read(ReadKey::lookup(
                        LookupKind::WorkspaceFact,
                        LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::JsTsModulePaths,
                            language,
                            subject: FactSubject::FileNamedMember {
                                rel_path: brokk_bifrost_core::path_utils::rel_path_string(&file)
                                    .into(),
                                owner: super::workspace_facts::FOLDED_MODULE_PATH_OWNER.into(),
                                member: "".into(),
                                environment: None,
                            },
                        },
                        StableDigest::from_array(digest),
                    ));
                }
            }
        }
        Lookup::Kind(kind)
    });
    Arc::new(
        brokk_bifrost_js_ts::tsconfig::AliasResolver::new_budgeted(
            inner.shared_project(),
            inner.analyzer_store().retention_budget(),
        )
        .with_configuration_read_recorder(recorder)
        .with_read_capability(
            brokk_bifrost_analysis::analyzer::workspace_authority::erased_read_capability(
                Arc::new(inner.clone_for_read_attribution()),
            ),
        )
        .with_capture_identity(capture_identity)
        .with_source_admission(source_admission)
        .with_module_path_authority(authority),
    )
}

/// A JS/TS source that also owns its memo bucket.
///
/// The crate-side [`JsTsSource`] deliberately cannot name `JsTsMemoCaches`
/// (it is analysis-owned). This supertrait is the analysis-side extension the
/// caching wrappers below need, implemented by both analyzers as one field
/// accessor.
pub(crate) trait JsTsMemoSource: JsTsSource {
    fn memo_caches(&self) -> &JsTsMemoCaches;

    fn usage_failure_memo(&self) -> Option<Arc<UsageFailureMemo>>;
    fn usage_cancelled(&self) -> bool;

    /// Return the analyzer that owns this memo bucket's request-scoped reads.
    ///
    /// The JS/TS source trait lives in the language provider crate and cannot
    /// itself expose the tree-sitter analyzer's read-ledger state. Keeping the
    /// accessor here lets all memo crossings publish the same workspace export
    /// index dependency, including cache hits, without enumerating files again.
    fn analyzer(&self) -> &dyn IAnalyzer;
}

pub(crate) struct UsageFailure {
    receipt: brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
}

impl brokk_bifrost_core::domain_memo::ReplayEntry for UsageFailure {}
impl brokk_bifrost_core::retention_budget::RetainedBytes for UsageFailure {
    fn retained_bytes(&self) -> usize {
        self.receipt.allocated_bytes() + std::mem::size_of::<Self>()
    }
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct UsageFailureKey {
    request: u64,
    generation: u64,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for UsageFailureKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

brokk_bifrost_core::domain_memo_set! {
    pub(crate) struct UsageFailureMemo {
        failures: brokk_bifrost_core::domain_memo::ReplayingRegion<UsageFailureKey, UsageFailure>,
    }
}

fn memoized_value<K, V>(
    host: &dyn JsTsMemoSource,
    cache: &AttributedCache<K, V>,
    key: &K,
    _weight: impl FnOnce(&K, &Arc<V>) -> u32,
    build: impl FnOnce() -> V,
) -> V
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    V: Clone + Send + Sync + brokk_bifrost_core::retention_budget::RetainedBytes + 'static,
{
    let cache_owner = cache;
    let value = cache
        .read(&memo_attribution(host.analyzer()), |cache, capture| {
            if let Some(entry) = AttributedCache::get_entry(cache, key) {
                return Ok::<_, Infallible>(entry);
            }
            let mut install = false;
            let entry = capture.build_weighted(|| {
                let result = brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(
                    host.analyzer(),
                    || Arc::new(build()),
                );
                install = result.is_ok();
                let value = result.unwrap_or_else(|value| value);
                let bytes = brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                    value.as_ref(),
                ) + 256;
                (value, bytes)
            });
            if install {
                Ok(cache_owner.retain_entry(cache, key.clone(), entry))
            } else {
                Ok(Arc::new(entry))
            }
        })
        .expect("infallible memo build");
    (**value).clone()
}

fn memoized_accounted_value(
    host: &dyn JsTsMemoSource,
    cache: &super::cache::ImportedUnitsCache,
    key: &ProjectFile,
    build: impl FnOnce() -> HashSet<CodeUnit>,
) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
    let mut hit = false;
    let value = cache
        .read(&memo_attribution(host.analyzer()), |region, capture| {
            if let Some(entry) = super::cache::ImportedUnitsCache::get_entry(region, key) {
                hit = true;
                return Ok::<_, Infallible>(entry);
            }
            let mut install = false;
            let entry = capture.build_weighted(|| {
                let result = brokk_bifrost_analysis::analyzer::common::replayable_query_cache_value(
                    host.analyzer(),
                    || {
                        let units = build();
                        let bytes =
                            brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                                &units,
                            ) + 512;
                        Arc::new(
                            brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                                cache.budget(),
                                units,
                                bytes,
                            ),
                        )
                    },
                );
                use brokk_bifrost_core::retention_budget::SelfCharged;
                let admitted = result.is_ok();
                let value = result.unwrap_or_else(|value| value);
                install = admitted && value.value().allocation_charge().is_charged();
                // The payload owns its charge; the entry charges only its receipt.
                // The self-charged slot includes the payload in eviction weight.
                let bytes = value.allocated_receipt_bytes() + 256;
                (Arc::new(super::cache::ImportedUnitsValue(value)), bytes)
            });
            Ok(if install {
                cache.retain_entry(region, key.clone(), entry)
            } else {
                Arc::new(entry)
            })
        })
        .expect("infallible memo build");
    if hit {
        for reason in value.0.incomplete_reasons() {
            host.analyzer().record_query_incomplete(reason.clone());
        }
    }
    Arc::clone(value.0.value())
}

/// Build the lock/manifest version view once per analyzer generation and
/// replay the existing workspace inventory and file reads to every capture.
pub(crate) fn npm_version_inventory(
    host: &dyn JsTsMemoSource,
) -> Arc<super::dependency_evidence::WorkspaceNpmVersions> {
    let cache = &host.memo_caches().npm_versions;
    let value = cache
        .read(&memo_attribution(host.analyzer()), |region, capture| {
            if let Some(entry) = AttributedCache::get_entry(region, &()) {
                return Ok::<_, Infallible>(entry);
            }
            let mut install = false;
            let entry = capture.build_weighted(|| {
                let result = brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(
                    host.analyzer(),
                    || {
                        Arc::new(super::dependency_evidence::workspace_npm_versions(
                            host.project(),
                        ))
                    },
                );
                install = result.is_ok();
                let value = result.unwrap_or_else(|value| value);
                let bytes = brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                    value.as_ref(),
                ) + 256;
                (value, bytes)
            });
            Ok(if install {
                cache.retain_entry(region, (), entry)
            } else {
                Arc::new(entry)
            })
        })
        .expect("infallible npm version memo build");
    Arc::clone(&value)
}

/// The one downcast from the framework's `&dyn IAnalyzer` to the JS/TS source
/// surface, for `language`. Every route and SPI boundary that holds only an
/// `IAnalyzer` and needs to call the source-parameterized JS/TS logic comes
/// through here, so `resolve_analyzer::<{Typescript,Javascript}Analyzer>` is
/// written once instead of at each call site.
///
/// `language` selects the analyzer rather than "whichever of the two is
/// present": a workspace can hold both, and the JS and TS analyzers keep
/// separate declaration indices and separate usage indices, so answering a
/// JavaScript question from the TypeScript analyzer would silently read the
/// wrong index.
///
/// `None` when the workspace has no analyzer for `language` -- callers then have
/// no JS/TS declarations to work with either, since every candidate they could
/// produce comes out of that same missing index.
pub(crate) fn resolve_js_ts_source(
    analyzer: &dyn IAnalyzer,
    language: Language,
) -> Option<&dyn JsTsMemoSource> {
    match language {
        Language::TypeScript => {
            Some(resolve_analyzer::<TypescriptAnalyzer>(analyzer)? as &dyn JsTsMemoSource)
        }
        Language::JavaScript => {
            Some(resolve_analyzer::<JavascriptAnalyzer>(analyzer)? as &dyn JsTsMemoSource)
        }
        _ => None,
    }
}

// --- ImportAnalysisProvider ------------------------------------------------

pub(crate) fn imported_code_units_of(
    host: &dyn JsTsMemoSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
    memoized_accounted_value(host, &host.memo_caches().imported_code_units, file, || {
        resolve_imported_code_units(host, file, host.import_info_of(token, file))
    })
}

/// The file-keyed provider memo already owns the complete import answer.
/// Callers use that memo when this info-specific hook returns None.
pub(crate) fn imported_code_units_from_infos(
    _host: &dyn JsTsMemoSource,
    _token: QueryToken<'_>,
    _file: &ProjectFile,
    _imports: &[ImportInfo],
) -> Option<Arc<HashSet<CodeUnit>>> {
    None
}

pub(crate) fn referencing_files_of(
    host: &dyn JsTsMemoSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> HashSet<ProjectFile> {
    memoized_value(
        host,
        &host.memo_caches().referencing_files,
        file,
        weight_project_file_set,
        || {
            let reverse_index = super::workspace_facts::reverse_imports(host, token);
            reverse_index
                .replay()
                .index
                .get(file)
                .map(|files| (**files).clone())
                .unwrap_or_default()
        },
    )
}

pub(crate) fn import_infos_for_files(
    host: &dyn JsTsMemoSource,
    files: &[ProjectFile],
) -> Option<HashMap<ProjectFile, Vec<ImportInfo>>> {
    providers::import_infos_for_files(host, files)
}

pub(crate) fn imported_files_from_infos(
    host: &dyn JsTsMemoSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> Option<HashSet<ProjectFile>> {
    providers::imported_files_from_infos(host, file, imports)
}

/// `imports` is intentionally unused, for the same reason as `imported_code_units_from_infos` above:
/// the cache is keyed by `source_file` and holds every import's resolved target, so reusing it (instead
/// of re-resolving from the passed-in slice) is correct and gets the caching this hook is for.
pub(crate) fn could_import_file(
    host: &dyn JsTsMemoSource,
    token: QueryToken<'_>,
    source_file: &ProjectFile,
    _imports: &[ImportInfo],
    target: &ProjectFile,
) -> bool {
    resolved_import_target_files(host, token, source_file).contains(target)
}

/// The file-path resolution targets of `file`'s own imports (module specifier -> file), cached per
/// file. Without this, `could_import_file` re-ran the resolution for every (candidate, target) pair
/// the shared usages candidate walker checks -- unbounded per-call cost on a large workspace, never
/// cached before this.
///
pub(super) fn resolved_import_target_files(
    host: &dyn JsTsMemoSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> HashSet<ProjectFile> {
    memoized_value(
        host,
        &host.memo_caches().imported_target_files,
        file,
        weight_project_file_set,
        || resolve_import_target_files(host, token, file),
    )
}

// --- Skeletons -------------------------------------------------------------

pub(crate) fn module_import_skeleton(
    host: &dyn JsTsMemoSource,
    code_unit: &CodeUnit,
) -> Option<String> {
    providers::module_import_skeleton(host, code_unit)
}

// --- TypeHierarchyProvider -------------------------------------------------

pub(crate) fn get_direct_ancestors(
    host: &dyn JsTsMemoSource,
    code_unit: &CodeUnit,
) -> HierarchyAnswer {
    get_direct_ancestors_with(host, code_unit, |index, spellings| {
        compute_direct_ancestors_with_index(host, code_unit, index, spellings)
    })
}

fn get_direct_ancestors_with(
    host: &dyn JsTsMemoSource,
    code_unit: &CodeUnit,
    resolve: impl FnOnce(&JsTsUsageIndex, &[String]) -> Vec<CodeUnit>,
) -> HierarchyAnswer {
    use brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason;
    use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
    use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
    let Some(spellings) = direct_supertype_spellings(host, code_unit) else {
        return HierarchyAnswer::incomplete(HierarchyOpenReason::MemberFamily(
            MemberFamilyReason::ProviderUnavailable,
        ));
    };
    if spellings.is_empty() {
        return HierarchyAnswer::complete(Vec::new());
    }
    let key = (code_unit.clone(), spellings);
    let cache = &host.memo_caches().direct_ancestors;
    let value = cache.read(&memo_attribution(host.analyzer()), |region, capture| {
        if let Some(entry) = AttributedCache::get_entry(region, &key) {
            return Ok(entry);
        }
        let mut install = false;
        let entry = capture.try_build_weighted(|| {
            let fill =
                brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(host.analyzer());
            let Some(index) = host.complete_usage_index(None) else {
                host.record_read_gap(QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "JS/TS usage index unavailable".into(),
                ));
                return Err(());
            };
            let value = Arc::new(resolve(&index, &key.1));
            install = fill.is_complete();
            if !fill.is_operationally_complete() {
                return Err(());
            }
            let bytes =
                brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(value.as_ref())
                    + 256;
            Ok::<_, ()>((value, bytes))
        })?;
        if install {
            Ok(cache.retain_entry(region, key, entry))
        } else {
            Ok(Arc::new(entry))
        }
    });
    match value {
        Ok(value) => HierarchyAnswer::complete((**value).clone()),
        Err(()) => HierarchyAnswer::incomplete(HierarchyOpenReason::MemberFamily(
            MemberFamilyReason::ProviderUnavailable,
        )),
    }
}

pub(crate) fn get_direct_descendants(
    host: &dyn JsTsMemoSource,
    code_unit: &CodeUnit,
) -> HierarchyAnswer {
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
    get_direct_descendants_within(
        host,
        code_unit,
        &DescendantIndexScope::whole_workspace(&cancellation),
    )
    .expect("a descendant index that cannot stop always completes")
}

/// The memo exists because the per-class ancestor misses behind this build
/// transitively enter the rayon-built usage index, so the same closure serves
/// both the off-pool and on-pool arms.
pub(crate) fn get_direct_descendants_within(
    host: &dyn JsTsMemoSource,
    code_unit: &CodeUnit,
    scope: &DescendantIndexScope<'_>,
) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
    use brokk_bifrost_core::analyzer::capabilities::{Cancelled, HierarchyOpenReason};
    let descendants = super::workspace_facts::descendants(host, scope);
    if scope.cancellation().is_cancelled() {
        host.analyzer().record_query_incomplete(
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
        );
        host.analyzer().record_unattributed_read();
        return Err(Cancelled);
    }
    let Some(descendants) = descendants else {
        brokk_bifrost_analysis::analyzer::record_descendant_query_failure(host.analyzer());
        return Ok(HierarchyAnswer {
            open: vec![HierarchyOpenReason::DescendantIndexUnavailable],
            ..HierarchyAnswer::complete(Vec::new())
        });
    };
    let answer = descendants
        .replay()
        .as_ref()
        .expect("present descendants")
        .index
        .answer(code_unit);
    if !answer.is_complete() {
        // The answer carries its open candidates; see `complete_descendant_query`.
        host.analyzer().record_unattributed_read();
    }
    Ok(answer)
}

// --- Usage index -----------------------------------------------------------

fn memoized_usage_index(
    host: &dyn JsTsMemoSource,
    cancellation: Option<&CancellationToken>,
    build_parallel: impl FnOnce() -> Option<JsTsUsageIndex>,
    build_serial: impl FnOnce() -> Option<JsTsUsageIndex>,
) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>> {
    let cache = &host.memo_caches().jsts_usage_index;
    if let Some(index) = cache.get(&(), || memo_attribution(host.analyzer())) {
        return Some(Arc::clone(&index));
    }
    let build = || {
        memoized_usage_index_with_receipt_limit(
            host,
            MAX_USAGE_INDEX_RECEIPT_BYTES,
            build_parallel,
            build_serial,
        )
    };
    let Some(memo) = host.usage_failure_memo() else {
        return build();
    };
    let cancelled =
        || host.usage_cancelled() || cancellation.is_some_and(CancellationToken::is_cancelled);
    if cancelled() {
        return build();
    }
    let Some(request) = brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request()
    else {
        return build();
    };
    let key = UsageFailureKey {
        request: request.id(),
        generation: host.analyzer().project().analysis_generation(),
    };
    if memo
        .failures
        .get(&key, |failure| failure.receipt.replay())
        .is_some()
    {
        return None;
    }
    let (index, receipt) =
        brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(host.analyzer(), build);
    if index.is_none()
        && !cancelled()
        && host.analyzer().project().analysis_generation() == key.generation
        && receipt.request_memo_admissible()
        && receipt.allocated_bytes() <= MAX_USAGE_INDEX_RECEIPT_BYTES
    {
        memo.failures.insert(key, UsageFailure { receipt });
    }
    index
}

fn memoized_usage_index_with_receipt_limit(
    host: &dyn JsTsMemoSource,
    receipt_byte_limit: usize,
    build_parallel: impl FnOnce() -> Option<JsTsUsageIndex>,
    build_serial: impl FnOnce() -> Option<JsTsUsageIndex>,
) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>> {
    use brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache;
    let caches = host.memo_caches();
    let cache = &caches.jsts_usage_index;
    let attribution = memo_attribution(host.analyzer());
    let index = cache
        .read(&attribution, |region, capture| {
            if let Some(entry) = BudgetedReplayingAccountedCache::get_entry(region, &()) {
                return Ok(entry);
            }
            let wave = {
                let mut slot = caches.usage_wave.lock().unwrap();
                if let Some(wave) = slot.upgrade() {
                    wave
                } else {
                    let wave =
                        Arc::new(brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo::new());
                    *slot = Arc::downgrade(&wave);
                    wave
                }
            };
            let build = |build: &mut dyn FnMut() -> Option<JsTsUsageIndex>| {
                // The index build runs on rayon workers, so a thread-local frame
                // cannot observe all failures; the counter only gates retention.
                let fill = brokk_bifrost_core::analyzer::configuration::SelectedConfigurationFill::begin_parallel(
                    host.project().selected_failure_counter(),
                );
                let mut entry = capture
                    .try_build(|| {
                        record_usage_index_source_scope(host);
                        #[cfg(any(test, feature = "test-support"))]
                        caches
                            .usage_index_builds
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let index = build().ok_or(())?;
                        let bytes = index.estimated_retained_bytes().saturating_add(256);
                        Ok::<_, ()>(Arc::new(
                            brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                                cache.budget(),
                                index,
                                bytes,
                            ),
                        ))
                    })
                    .ok()?;
                if entry.retained_read_bytes(usage_index_read_key_heap_bytes) > receipt_byte_limit {
                    entry.refuse_replay();
                }
                Some(if fill.finish() {
                    cache.retain_entry(region, (), entry)
                } else {
                    Arc::new(entry)
                })
            };
            let mut parallel = Some(build_parallel);
            let mut serial = Some(build_serial);
            let result = wave.get_or_build_while(
                &|| true,
                || build(&mut || parallel.take().expect("one parallel usage build")()),
                || build(&mut || serial.take().expect("one serial usage build")()),
            );
            result.map(|entry| Arc::clone(entry.as_ref())).ok_or(())
        })
        .ok()?;
    Some(Arc::clone(&index))
}

/// The inventory the JS/TS index is built over: incomplete only for the
/// omissions that can hide a JavaScript or TypeScript source. A symlinked
/// `.py` in a TypeScript workspace is not one; an omitted `.js` is, whichever of
/// the two the workspace holds. The other whole-workspace consumers (dead code,
/// the usage-ranking graph) keep the unfiltered inventory.
pub(crate) fn jsts_source_inventory(
    inner: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore,
) -> brokk_bifrost_core::analyzer::query_batch::QueryBatch<ProjectFile> {
    use brokk_bifrost_analysis::analyzer::languages::omission_hides_source;
    inner.source_file_inventory_where(|omission| {
        omission_hides_source(Language::JavaScript, omission)
            || omission_hides_source(Language::TypeScript, omission)
    })
}

fn record_usage_index_source_scope(host: &dyn JsTsMemoSource) {
    brokk_bifrost_analysis::analyzer::workspace_authority::record_workspace_authority_read(
        host.analyzer(),
        brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::JsTsUsageIndex,
        brokk_bifrost_analysis::analyzer::AuthorityInputs::SourceOf(&[host.language()]),
    );
}

fn usage_index_read_key_heap_bytes(key: &ReadKey) -> usize {
    let mut heap = brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::default();
    brokk_bifrost_analysis::analyzer::store::cache_budget::retained_read_key(&mut heap, key);
    heap.total()
}

/// Lazily-built, analyzer-cached JS/TS usage-resolution maps for the host's
/// language. Built once per cache bucket and reused until `update`/`update_all`
/// installs a fresh bucket.
pub(crate) fn jsts_usage_index(
    host: &dyn JsTsMemoSource,
) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>> {
    let language = host.language();
    memoized_usage_index(
        host,
        None,
        || build_jsts_usage_index(host, host.alias_resolver(), language, true),
        || build_jsts_usage_index(host, host.alias_resolver(), language, false),
    )
}

/// Prepare the usage index before a caller starts its own parallel file scan.
///
/// The ordinary accessor switches to a serial builder when invoked from a
/// rayon worker, which is correct for an incidental nested lookup but turns a
/// large workspace prewarm into a minute-scale serial bottleneck. A graph
/// plugin calls this orchestration-specific entry point before its fan-out, so
/// the memo can safely use the parallel builder without any scan task being
/// able to re-enter the in-flight cell.
pub(crate) fn jsts_usage_index_for_parallel_scan(
    host: &dyn JsTsMemoSource,
) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>> {
    let language = host.language();
    memoized_usage_index(
        host,
        None,
        || build_jsts_usage_index(host, host.alias_resolver(), language, true),
        || build_jsts_usage_index(host, host.alias_resolver(), language, false),
    )
}

pub(crate) fn jsts_usage_index_with_cancellation(
    host: &dyn JsTsMemoSource,
    cancellation: &CancellationToken,
) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsUsageIndex>>> {
    let language = host.language();
    memoized_usage_index(
        host,
        Some(cancellation),
        || {
            build_jsts_usage_index_with_cancellation(
                host,
                host.alias_resolver(),
                language,
                true,
                Some(cancellation),
            )
        },
        || {
            build_jsts_usage_index_with_cancellation(
                host,
                host.alias_resolver(),
                language,
                false,
                Some(cancellation),
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
    use brokk_bifrost_analysis::analyzer::{ReadKey, capture_query_reads};
    use brokk_bifrost_core::analyzer::CodeUnitIndex;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn imported_unit_eviction_rebuilds_the_answer() {
        let (_root, file, analyzer) = crate::test_typescript_project("export class Owner {}\n");
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let cache = super::super::cache::ImportedUnitsCache::with_byte_cap(
            &budget,
            "jsts.test.imported_eviction",
            0,
            |_| 0,
        );
        let builds = std::cell::Cell::new(0);
        let build = || {
            builds.set(builds.get() + 1);
            HashSet::default()
        };
        let first = memoized_accounted_value(&analyzer, &cache, &file, build);
        assert!(first.is_empty());
        drop(first);
        let second = memoized_accounted_value(&analyzer, &cache, &file, build);
        assert!(second.is_empty());
        assert_eq!(builds.get(), 2);
    }

    #[test]
    #[hardwon("#19331: refused imported-unit payloads were retained without a charge")]
    fn imported_unit_payload_charge_and_eviction_weight() {
        use brokk_bifrost_analysis::analyzer::common::BudgetedKey;
        use brokk_bifrost_core::retention_budget::{RetainedBytes, RetentionBudget, SelfCharged};
        let (_root, file, analyzer) = crate::test_typescript_project("export class Owner {}\n");
        let owner = analyzer
            .top_level_declarations(&file)
            .into_iter()
            .find(CodeUnit::is_class)
            .unwrap();
        let build_payload = || {
            let mut units = HashSet::with_capacity_and_hasher(16_384, Default::default());
            units.insert(owner.clone());
            units
        };
        let payload_bytes = build_payload().retained_bytes() + 512;
        assert!(payload_bytes > 16_384);
        let small = RetentionBudget::for_test_capacity(8192);
        let refused = super::super::cache::ImportedUnitsCache::with_byte_cap(
            &small,
            "jsts.test.refused",
            1_000_000,
            |_| 0,
        );
        let builds = std::cell::Cell::new(0);
        for _ in 0..2 {
            let value = memoized_accounted_value(&analyzer, &refused, &file, || {
                builds.set(builds.get() + 1);
                build_payload()
            });
            assert!(!value.allocation_charge().is_charged());
            assert_eq!(value.len(), 1);
        }
        assert_eq!(builds.get(), 2);
        assert_eq!(refused.region().stats().entries, 0);

        let budget = RetentionBudget::for_test_capacity(8_000_000);
        let admitted = super::super::cache::ImportedUnitsCache::with_byte_cap(
            &budget,
            "jsts.test.admitted",
            4_000_000,
            |_| 0,
        );
        let value = memoized_accounted_value(&analyzer, &admitted, &file, build_payload);
        assert!(value.allocation_charge().is_charged());
        let slot = admitted
            .region()
            .get(&BudgetedKey::lookup(file.clone()))
            .expect("payload fits in region");
        assert!(
            slot.eviction_bytes() >= payload_bytes,
            "the region must weigh the charged payload"
        );
        assert!(
            slot.eviction_bytes() > slot.retained_bytes(),
            "payload weight is not a second charge"
        );
        drop(slot);
        let hit = memoized_accounted_value(&analyzer, &admitted, &file, || {
            panic!("admitted payload must hit")
        });
        assert!(Arc::ptr_eq(&value, &hit));
    }

    #[test]
    fn stopped_imported_unit_fills_are_not_retained() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        for reason in [QueryReadIncomplete::Cancelled, QueryReadIncomplete::BudgetRefusal, QueryReadIncomplete::ProofStopped { stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::Unavailable), scope: QueryReadIncomplete::GLOBAL_STOP }] {
            let (_root, file, analyzer) = crate::test_typescript_project("export class Owner {}\n");
            let first_scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            memoized_accounted_value(&analyzer, &analyzer.memo_caches().imported_code_units, &file, || {
                analyzer.record_query_incomplete(reason.clone());
                HashSet::default()
            });
            assert!(first_scope.captured_read_incompleteness().contains(&reason));
            drop(first_scope);
            let second_scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let rebuilt = std::cell::Cell::new(false);
            memoized_accounted_value(&analyzer, &analyzer.memo_caches().imported_code_units, &file, || {
                rebuilt.set(true);
                HashSet::default()
            });
            assert!(rebuilt.get(), "{reason:?}");
            assert!(second_scope.captured_read_incompleteness().is_empty());
        }
    }

    #[test]
    fn dependency_snapshot_keeps_old_fills_out_of_new_bundle() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer;
        let (_root, file, old) = crate::test_typescript_project("export class Owner {}\n");
        let snapshot = old.dependency_inputs_changed().unwrap();
        let new = snapshot
            .as_any()
            .downcast_ref::<crate::TypescriptAnalyzer>()
            .unwrap();
        let first = memoized_accounted_value(
            &old,
            &old.memo_caches().imported_code_units,
            &file,
            HashSet::default,
        );
        let second = memoized_accounted_value(
            new,
            &new.memo_caches().imported_code_units,
            &file,
            HashSet::default,
        );
        assert!(!Arc::ptr_eq(&first, &second));
        let first_again =
            memoized_accounted_value(&old, &old.memo_caches().imported_code_units, &file, || {
                panic!("old snapshot must retain its own fill")
            });
        let second_again =
            memoized_accounted_value(new, &new.memo_caches().imported_code_units, &file, || {
                panic!("new snapshot must retain its own fill")
            });
        assert!(Arc::ptr_eq(&first, &first_again));
        assert!(Arc::ptr_eq(&second, &second_again));
    }

    #[test]
    fn imported_unit_gap_is_replayed_once_on_hit() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::query_read_incomplete::{
            QueryReadIncomplete, SemanticEvidenceGap,
        };
        let (_root, file, analyzer) = crate::test_typescript_project("export class Owner {}\n");
        let reason = QueryReadIncomplete::SemanticEvidenceGap(
            SemanticEvidenceGap::unanalyzed_import_target("Widget.vue"),
        );
        let mut values = Vec::new();
        let mut reasons = Vec::new();
        for iteration in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            values.push(memoized_accounted_value(
                &analyzer,
                &analyzer.memo_caches().imported_code_units,
                &file,
                || {
                    assert_eq!(iteration, 0, "the second query must hit");
                    analyzer.record_query_incomplete(reason.clone());
                    HashSet::default()
                },
            ));
            reasons.push(scope.captured_read_incompleteness());
        }
        assert!(Arc::ptr_eq(&values[0], &values[1]));
        assert_eq!(reasons[0], vec![reason]);
        assert_eq!(reasons[0], reasons[1]);
    }

    #[test]
    fn usage_index_miss_does_not_open_attribution() {
        let (_root, _file, analyzer) = crate::test_typescript_project("export class Owner {}\n");
        let opened = std::cell::Cell::new(false);
        let (index, reads) = capture_query_reads(&analyzer, || {
            analyzer.memo_caches().jsts_usage_index.get(&(), || {
                opened.set(true);
                memo_attribution(&analyzer)
            })
        });
        assert!(index.is_none());
        assert!(!opened.get());
        assert!(reads.keys().is_empty(), "{reads:?}");
        assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
    }

    #[test]
    fn usage_index_failure_is_not_reused_after_generation_advances() {
        use brokk_bifrost_analysis::analyzer::store_support::test_support::operation_fixture_support::MutableGenerationProject;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("app.ts"), "export class Owner {}\n").unwrap();
        let project = MutableGenerationProject::new(root.path(), Language::TypeScript);
        let analyzer = TypescriptAnalyzer::from_project(project.clone());
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&analyzer);
        let builds = std::cell::Cell::new(0);
        let fail = || {
            builds.set(builds.get() + 1);
            None
        };
        assert!(memoized_usage_index(&analyzer, None, fail, fail).is_none());
        assert!(memoized_usage_index(&analyzer, None, fail, fail).is_none());
        assert_eq!(builds.get(), 1, "same-generation failure must be retained");
        {
            let cancellation = CancellationToken::new();
            let _other = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_new_outer_request_and_cancellation(&analyzer, &cancellation);
            assert!(memoized_usage_index(&analyzer, None, fail, fail).is_none());
        }
        assert_eq!(builds.get(), 2, "another request must rebuild");
        assert!(memoized_usage_index(&analyzer, None, fail, fail).is_none());
        assert_eq!(builds.get(), 2, "the original request keeps its failure");
        project.advance();
        let succeed = || {
            builds.set(builds.get() + 1);
            Some(JsTsUsageIndex::default())
        };
        assert!(memoized_usage_index(&analyzer, None, succeed, succeed).is_some());
        assert_eq!(builds.get(), 3, "the new generation must rebuild");
    }

    #[test]
    fn cancelled_usage_build_is_not_memoized() {
        let (_root, _file, analyzer) = crate::test_typescript_project("export class Owner {}\n");
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&analyzer);
        let cancellation = CancellationToken::new();
        let stop = || {
            cancellation.cancel();
            None
        };
        assert!(memoized_usage_index(&analyzer, Some(&cancellation), stop, stop).is_none());
        assert!(jsts_usage_index(&analyzer).is_some());
    }

    #[test]
    fn failed_store_read_is_not_memoized() {
        let (_root, _file, analyzer) = crate::test_typescript_project("export class Owner {}\n");
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&analyzer);
        let fail = || {
            analyzer.inner().record_store_error(
                brokk_bifrost_analysis::analyzer::store::StoreError::new("read failure"),
            );
            None
        };
        assert!(memoized_usage_index(&analyzer, None, fail, fail).is_none());
        assert!(jsts_usage_index(&analyzer).is_some());
    }

    #[test]
    #[hardwon(
        "#2445: the configuration recorder's detached analyzer clone hid helper-thread reads"
    )]
    fn configuration_reads_without_a_carried_capture_refuse_reuse() {
        let (_root, file, analyzer) = crate::test_typescript_project("export class Owner {}\n");
        let aliases = analyzer.alias_resolver();
        aliases.candidate_bases(&file, "@/missing");
        let (_, reads) = capture_query_reads(&analyzer, || {
            std::thread::scope(|threads| {
                threads
                    .spawn(|| aliases.candidate_bases(&file, "@/missing"))
                    .join()
                    .expect("configuration helper panicked")
            })
        });
        assert!(reads.unattributed_reads() > 0, "{reads:?}");
        assert!(
            !reads.keys().is_empty(),
            "the observer must also record covering inputs"
        );
    }

    #[test]
    #[hardwon(
        "#17730: npm dependency alias proof omitted manifest contents or workspace membership on warm hits"
    )]
    fn npm_dependency_proof_records_inventory_and_manifest_inputs_on_warm_hits() {
        use brokk_bifrost_analysis::analyzer::{LookupQuestion, WorkspaceFactFamily};
        use brokk_bifrost_js_ts::tsconfig::NpmModuleOwnership;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("app.ts"), "export const x = 1;").unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"private":true,"dependencies":{"express":"^4"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"moduleResolution":"bundler"}}"#,
        )
        .unwrap();
        let project =
            brokk_bifrost_analysis::analyzer::TestProject::new(root.path(), Language::TypeScript);
        let analyzer = TypescriptAnalyzer::from_project(project);
        let aliases = analyzer.alias_resolver();
        let file = ProjectFile::new(root.path(), "app.ts");
        for _ in 0..2 {
            let (answer, reads) = capture_query_reads(&analyzer, || {
                aliases.npm_module_ownership(&file, "express", Language::TypeScript, None)
            });
            assert_eq!(answer, NpmModuleOwnership::External);
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "package.json")), "{reads:?}");
            assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "tsconfig.json")), "{reads:?}");
            assert!(
                reads.keys().iter().any(|key| matches!(
                    key,
                    ReadKey::Lookup {
                        question: LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::WorkspaceFileInventory,
                            ..
                        },
                        ..
                    }
                )),
                "{reads:?}"
            );
        }
    }

    #[test]
    #[hardwon("#17730: warm npm version proofs must replay lock and workspace inventory reads")]
    fn npm_version_proof_records_lock_and_inventory_on_warm_hits() {
        use brokk_bifrost_analysis::analyzer::{LookupQuestion, WorkspaceFactFamily};
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"root","dependencies":{"express":"^4"}}"#,
        )
        .unwrap();
        std::fs::write(root.path().join("package-lock.json"), r#"{"lockfileVersion":3,"packages":{"":{"name":"root","dependencies":{"express":"^4"}},"node_modules/express":{"version":"4.18.0"}}}"#).unwrap();
        let project =
            brokk_bifrost_analysis::analyzer::TestProject::new(root.path(), Language::TypeScript);
        let analyzer = TypescriptAnalyzer::from_project(project);
        for _ in 0..2 {
            let (versions, reads) =
                capture_query_reads(&analyzer, || npm_version_inventory(&analyzer));
            assert!(versions.admits("express"));
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            for path in ["package.json", "package-lock.json"] {
                assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == path)), "{reads:?}");
            }
            assert!(
                reads.keys().iter().any(|key| matches!(
                    key,
                    ReadKey::Lookup {
                        question: LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::WorkspaceFileInventory,
                            ..
                        },
                        ..
                    }
                )),
                "{reads:?}"
            );
        }
    }

    #[test]
    #[hardwon("#2445: warm JS/TS configuration memos omitted config, extends and manifest inputs")]
    fn configuration_memo_hits_record_precise_facts() {
        use brokk_bifrost_analysis::analyzer::{FactSubject, LookupQuestion, WorkspaceFactFamily};
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src/deep")).unwrap();
        std::fs::write(
            root.path().join("src/deep/app.ts"),
            "export class App {}
",
        )
        .unwrap();
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"extends":"./shared","compilerOptions":{"paths":{"@/*":["src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("shared.json"),
            r#"{"compilerOptions":{"baseUrl":".","lib":["es5"]}}"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"local-package","main":"src/deep/app.ts"}"#,
        )
        .unwrap();
        let project =
            brokk_bifrost_analysis::analyzer::TestProject::new(root.path(), Language::TypeScript);
        let analyzer = TypescriptAnalyzer::from_project(project);
        let aliases = analyzer.alias_resolver();
        let file = ProjectFile::new(root.path(), "src/deep/app.ts");
        let read = || {
            assert_eq!(
                aliases.candidate_bases(&file, "@/deep/app"),
                [
                    std::path::PathBuf::from("src/deep/app"),
                    std::path::PathBuf::from("@/deep/app")
                ]
            );
            assert_eq!(
                aliases.workspace_package_bases(&file, "local-package"),
                [std::path::PathBuf::from("src/deep/app.ts")]
            );
            assert!(aliases.effective_library_selection(&file).is_complete());
            assert!(aliases.read_config_path(&ProjectFile::new(root.path(), "shared.json")));
        };
        // Precise answers are verified by re-answering on head; 9077811a940
        // removed the resolver-wide file union. See
        // module_path_questions_replay_only_selected_answers and
        // workspace_packages::unimported_answer_edit_is_rejected.
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&analyzer, read);
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            let keys = reads.keys();
            assert_eq!(
                keys.iter()
                    .filter(|key| matches!(
                        key,
                        ReadKey::Lookup {
                            question: LookupQuestion::WorkspaceFact {
                                family: WorkspaceFactFamily::JsTsModulePaths
                                    | WorkspaceFactFamily::JsTsWorkspacePackages,
                                ..
                            },
                            ..
                        }
                    ))
                    .count(),
                3,
                "{reads:?}"
            );
            assert!(keys.iter().any(|key| matches!(key,
                ReadKey::Lookup { question: LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::JsTsModulePaths, language: Language::TypeScript,
                    subject: FactSubject::FileNamedMember { rel_path, owner, member, environment: None },
                }, .. } if rel_path.as_ref() == "src/deep/app.ts" && owner.is_empty() && member.as_ref() == "@/deep/app")), "{reads:?}");
            assert!(
                keys.iter().any(|key| matches!(key,
                ReadKey::Lookup { question: LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::JsTsModulePaths, language: Language::TypeScript,
                    subject: FactSubject::File { rel_path },
                }, .. } if rel_path.as_ref() == "src/deep/app.ts")),
                "{reads:?}"
            );
            assert!(
                keys.iter().any(|key| matches!(
                    key,
                    ReadKey::Lookup {
                        question: LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::JsTsWorkspacePackages,
                            language: Language::TypeScript,
                            subject: FactSubject::Whole,
                        },
                        ..
                    }
                )),
                "{reads:?}"
            );
        }
        let (_, package_reads) = capture_query_reads(&analyzer, || {
            assert_eq!(
                aliases.workspace_package_bases(&file, "local-package"),
                [std::path::PathBuf::from("src/deep/app.ts")]
            );
        });
        assert_eq!(package_reads.unattributed_reads(), 0, "{package_reads:?}");
        assert!(package_reads.keys().iter().any(|key| matches!(key,
            ReadKey::Lookup { question: brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact {
                family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::JsTsWorkspacePackages,
                subject: brokk_bifrost_analysis::analyzer::FactSubject::Whole, .. }, .. })), "{package_reads:?}");
        assert!(
            package_reads
                .keys()
                .iter()
                .all(|key| !matches!(key, ReadKey::File { .. } | ReadKey::PathAbsent { .. })),
            "workspace-package Fact must subsume manifest probes: {package_reads:?}"
        );
    }

    #[test]
    fn interrupted_ancestor_fill_is_open_but_reuse_refusal_is_complete() {
        let (_root, file, analyzer) =
            crate::test_typescript_project("export class A {} export class B extends A {}\n");
        let units = analyzer.top_level_declarations(&file);
        let derived = units.iter().find(|unit| unit.identifier() == "B").unwrap();
        let interrupted = get_direct_ancestors_with(&analyzer, derived, |_, _| {
            analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
            );
            Vec::new()
        });
        assert!(!interrupted.is_complete(), "{interrupted:?}");
        let key = (derived.clone(), vec!["A".to_string()]);
        assert!(
            AttributedCache::get_entry(analyzer.memo_caches().direct_ancestors.region(), &key)
                .is_none()
        );
        let refused = get_direct_ancestors_with(&analyzer, derived, |_, _| {
            analyzer.refuse_read_reuse();
            Vec::new()
        });
        assert!(refused.is_complete(), "{refused:?}");
        assert!(
            AttributedCache::get_entry(analyzer.memo_caches().direct_ancestors.region(), &key)
                .is_none()
        );
    }

    #[test]
    fn ancestor_memo_replays_index_reads_without_reacquiring_index() {
        let (_root, file, analyzer) =
            crate::test_typescript_project("export class A {} export class B extends A {}\n");
        let units = analyzer.top_level_declarations(&file);
        let base = units.iter().find(|unit| unit.identifier() == "A").unwrap();
        let derived = units.iter().find(|unit| unit.identifier() == "B").unwrap();
        let (first, cold_reads) =
            capture_query_reads(&analyzer, || get_direct_ancestors(&analyzer, derived));
        assert!(
            first.is_complete() && first.edges.contains(base),
            "{first:?}"
        );
        let caches = analyzer.memo_caches();
        assert!(
            AttributedCache::get_entry(
                caches.direct_ancestors.region(),
                &(derived.clone(), vec!["A".to_string()]),
            )
            .is_some(),
            "the completed ancestor answer must be retained"
        );
        caches.jsts_usage_index.invalidate_all();
        let before = caches
            .usage_index_builds
            .load(std::sync::atomic::Ordering::Relaxed);
        let (second, warm_reads) =
            capture_query_reads(&analyzer, || get_direct_ancestors(&analyzer, derived));
        assert_eq!(first, second);
        assert_eq!(
            before,
            caches
                .usage_index_builds
                .load(std::sync::atomic::Ordering::Relaxed),
            "a warm ancestor hit must not rebuild the invalidated index"
        );
        let warm_keys = warm_reads.keys();
        let index_scope = analyzer.workspace_scope_read_key(&[Language::TypeScript]);
        assert!(
            cold_reads.keys().contains(&index_scope),
            "cold fill must read the JS/TS index source authority: {cold_reads:?}"
        );
        assert!(
            warm_keys.contains(&index_scope),
            "warm hit must replay the JS/TS index source authority: {warm_reads:?}"
        );
        assert!(
            cold_reads.keys().iter().all(|key| warm_keys.contains(key)),
            "cold: {cold_reads:?}; warm: {warm_reads:?}"
        );
        assert_eq!(warm_reads.unattributed_reads(), 0, "{warm_reads:?}");
    }

    #[test]
    #[hardwon("#2445: warm JS/TS usage indexes omitted resolver configuration from their receipts")]
    fn usage_index_warm_hit_replays_configuration_inputs() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src")).unwrap();
        std::fs::write(
            root.path().join("src/app.ts"),
            "import { Owner } from '@/owner'; export class App extends Owner {}\n",
        )
        .unwrap();
        std::fs::write(root.path().join("src/owner.ts"), "export class Owner {}\n").unwrap();
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}"#,
        )
        .unwrap();
        let project =
            brokk_bifrost_analysis::analyzer::TestProject::new(root.path(), Language::TypeScript);
        let analyzer = TypescriptAnalyzer::from_project(project);
        jsts_usage_index(&analyzer).expect("usage index builds");
        let (_, reads) = capture_query_reads(&analyzer, || {
            jsts_usage_index(&analyzer).expect("warm usage index")
        });
        let question = reads.keys().into_iter().find_map(|key| match key {
            ReadKey::Lookup { question: brokk_bifrost_analysis::analyzer::LookupQuestion::WorkspaceFact { family: brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::JsTsModulePaths, subject, .. }, digest, .. } => Some((subject, digest)),
            _ => None,
        }).expect("warm receipt replays the selected alias answer");
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["missing/*"]}}}"#,
        )
        .unwrap();
        let project =
            brokk_bifrost_analysis::analyzer::TestProject::new(root.path(), Language::TypeScript);
        let head = TypescriptAnalyzer::from_project(project);
        let current = super::super::workspace_facts::answer(
            &head,
            brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::JsTsModulePaths,
            Language::TypeScript,
            &question.0,
        )
        .unwrap();
        assert_ne!(
            question.1, current,
            "the warm unit's selected alias answer is stale"
        );
    }

    #[test]
    #[hardwon("#2445: an oversized usage-index receipt must make later hits unattributed")]
    fn oversized_usage_index_receipt_refuses_a_warm_hit() {
        let (_root, _file, analyzer) = crate::test_typescript_project("export class Owner {}\n");
        let language = analyzer.language();
        let (_, first_reads) = capture_query_reads(&analyzer, || {
            memoized_usage_index_with_receipt_limit(
                &analyzer,
                0,
                || build_jsts_usage_index(&analyzer, analyzer.alias_resolver(), language, true),
                || build_jsts_usage_index(&analyzer, analyzer.alias_resolver(), language, false),
            )
            .expect("the best-effort index is returned")
        });
        assert!(
            first_reads.unattributed_reads() > 0,
            "the refused receipt cannot certify the initial publication: {first_reads:?}"
        );

        let (_, warm_reads) = capture_query_reads(&analyzer, || {
            memoized_usage_index_with_receipt_limit(
                &analyzer,
                0,
                || panic!("a missing receipt must not trigger a rebuild"),
                || panic!("a missing receipt must not trigger a rebuild"),
            )
            .expect("the cached best-effort index is returned")
        });
        assert!(warm_reads.unattributed_reads() > 0, "{warm_reads:?}");
        assert!(
            warm_reads.keys().is_empty(),
            "the entry retained no receipt: {warm_reads:?}"
        );
    }

    #[test]
    #[hardwon(
        "#2445: generation cache hits did not replay their build's reads into a later capture"
    )]
    fn memo_bucket_hits_replay_inputs() {
        let (_root, file, analyzer) = crate::test_typescript_project(
            "class Owner {}
",
        );
        let caches = analyzer.memo_caches();
        let keys = (0_u8..4)
            .map(|index| ReadKey::Configuration(StableDigest::sha256([index])))
            .collect::<Vec<_>>();
        let read = || {
            memoized_accounted_value(&analyzer, &caches.imported_code_units, &file, || {
                analyzer.record_read(keys[0].clone());
                HashSet::default()
            });
            memoized_value(
                &analyzer,
                &caches.imported_target_files,
                &file,
                weight_project_file_set,
                || {
                    analyzer.record_read(keys[1].clone());
                    HashSet::default()
                },
            );
            memoized_value(
                &analyzer,
                &caches.referencing_files,
                &file,
                weight_project_file_set,
                || {
                    analyzer.record_read(keys[2].clone());
                    HashSet::default()
                },
            );
            let owner = analyzer
                .top_level_declarations(&file)
                .into_iter()
                .find(CodeUnit::is_class)
                .unwrap();
            memoized_value(
                &analyzer,
                &caches.direct_ancestors,
                &(owner, vec!["Base".to_string()]),
                |_, _| 0,
                || {
                    analyzer.record_read(keys[3].clone());
                    Vec::new()
                },
            );
        };
        read();
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&analyzer, read);
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            let captured = reads.keys();
            assert!(keys.iter().all(|key| captured.contains(key)), "{reads:?}");
        }
    }

    #[test]
    fn file_owned_memo_hits_record_the_selected_source() {
        let source = "import * as fs from 'fs'; fs.readFile = replacement;
";
        let (_root, file, analyzer) = crate::test_typescript_project(source);
        let tree = brokk_bifrost_js_ts::test_support::parse_typescript(source);
        let binder = brokk_bifrost_js_ts::syntax::compute_import_binder(source, &tree);
        let lexical =
            brokk_bifrost_js_ts::syntax::JsTsLexicalBindingIndex::build(tree.root_node(), source);
        let memo = brokk_bifrost_js_ts::syntax::JsTsModuleMemberWriteMemo::default();
        let read = || {
            assert!(analyzer.source_facts(&file).is_some());
            assert!(
                memo.writes(tree.root_node(), source, "fs", &lexical, &binder)
                    .mutation("readFile")
                    .is_some()
            );
        };
        read();
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&analyzer, read);
            assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
            assert!(reads.keys().iter().any(|key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "src/app.ts")), "{reads:?}");
        }
    }
}
