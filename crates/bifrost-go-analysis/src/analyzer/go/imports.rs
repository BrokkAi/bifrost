//! `ImportAnalysisProvider` for Go: the memoization shell around
//! [`brokk_bifrost_go::imports`].
//!
//! The cache shell stays here. Each method fetches or fills a budgeted slot
//! and hands resolution to the Go crate along with the workspace inputs.
use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
use brokk_bifrost_analysis::analyzer::workspace_authority::{AuthorityInputs, memo_attribution};
use brokk_bifrost_analysis::analyzer::{FactSubject, IAnalyzer, Language};

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use brokk_bifrost_core::analyzer::capabilities::ImportReachability;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_go::imports::{
    GoImportTables, dir_suffix_matches, go_directory_sibling_import_files,
    go_import_file_membership, go_import_path, go_imported_code_units_of, go_matching_import_files,
    parent_path_key, path_suffixes,
};
use std::sync::Arc;

use crate::analyzer::go::GoAnalyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

impl ImportAnalysisProvider for GoAnalyzer {
    fn import_walk_contexts(
        &self,
        _files: &[ProjectFile],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Vec<brokk_bifrost_core::analyzer::capabilities::ImportWalkContext> {
        vec![Arc::new(GoImportWalkContext {
            cancellation: cancellation.clone(),
            facts: std::sync::Mutex::new(GoImportWalkSlot::Empty),
            #[cfg(test)]
            build_hook: std::sync::Mutex::new(None),
        })]
    }

    fn import_infos_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<
        brokk_bifrost_core::hash::HashMap<
            ProjectFile,
            Vec<brokk_bifrost_core::analyzer::model::ImportInfo>,
        >,
    > {
        Some(self.inner.bulk_import_infos(files.iter().cloned()))
    }

    fn file_dependency_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<
        brokk_bifrost_core::hash::HashMap<
            ProjectFile,
            brokk_bifrost_core::analyzer::capabilities::FileDependencyFacts,
        >,
    > {
        Some(self.inner.bulk_file_dependency_facts(files.iter().cloned()))
    }

    fn imported_code_units_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        let cache = &self.memo_caches.imported_code_units;
        let entry = cache.read(&memo_attribution(self), |region, capture| {
            if let Some(hit) = brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::get_entry(region, file) {
                return Ok::<_, std::convert::Infallible>(hit);
            }
            let fill = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
            let cancelled = std::cell::Cell::new(false);
            let entry = capture.build(|| {
                let scope = AnalyzerQueryScope::new(self);
                let paths = self.workspace_path_index();
                let imports = self.inner.import_info_of(scope.token(), file);
                let Some(facts) = self.try_import_facts() else {
                    cancelled.set(true);
                    return brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(HashSet::default);
                };
                let tables = Self::import_tables_from_facts(facts);
                let mut historical_units = HashSet::default();
                for import in &imports {
                    let Some(path) = go_import_path(import) else { continue };
                    if let Some(route) = paths.historical_import_route(file, &path) {
                        if import.alias.as_deref() != Some("_") || route.refusal == Some(brokk_bifrost_go::packages::HistoricalGoImportRefusal::RelativeInModuleMode) {
                            self.record_historical_import_incomplete(file, &path, &route);
                        }
                        if import.alias.as_deref() != Some("_") {
                            for target in route.files(&tables, file) {
                                historical_units.extend(self.inner.top_level_declarations(&target).into_iter().filter(|unit| !unit.is_module()));
                            }
                        }
                    } else if matches!(brokk_bifrost_go::packages::go_relative_import_directory(file, &path), Some(None))
                        || (import.alias.as_deref() != Some("_") && paths.unavailable_import_targets(file, &path).next().is_some())
                    {
                        self.record_import_authority_unavailable(file, &path);
                    }
                }
                let units = if paths.has_missing_revision_build_authority() {
                    historical_units
                } else {
                    go_imported_code_units_of(&self.inner, &tables, &paths, file, &imports)
                };
                let bytes = std::mem::size_of::<HashSet<CodeUnit>>()
                    + brokk_bifrost_core::hash::allocated_table_slot_bytes::<CodeUnit>(units.capacity())
                    + units.iter().map(CodeUnit::allocated_bytes).sum::<usize>()
                    + 2 * std::mem::size_of::<usize>();
                Arc::new(brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(cache.budget(), units, bytes))
            });
            if !cancelled.get() && fill.is_complete() && !entry.execution_dependent() {
                Ok(cache.retain_entry(region, file.clone(), entry))
            } else {
                Ok(Arc::new(entry))
            }
        }).unwrap();
        Arc::clone(&entry)
    }

    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        let cache = &self.memo_caches.referencing_files;
        let entry = cache
            .read(&memo_attribution(self), |region, capture| {
                if let Some(hit) =
                    brokk_bifrost_analysis::analyzer::common::BudgetedReplayingCache::get_entry(
                        region, file,
                    )
                {
                    return Ok::<_, std::convert::Infallible>(hit);
                }
                let fill = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                let entry = capture.build_weighted(|| {
                    let value = self
                        .reverse_import_index()
                        .index
                        .get(file)
                        .map(|files| Arc::new((**files).clone()))
                        .unwrap_or_default();
                    let bytes = std::mem::size_of::<HashSet<ProjectFile>>()
                        + brokk_bifrost_core::hash::allocated_table_slot_bytes::<ProjectFile>(
                            value.capacity(),
                        )
                        + value
                            .iter()
                            .map(ProjectFile::allocated_heap_bytes)
                            .sum::<usize>()
                        + 2 * std::mem::size_of::<usize>();
                    (value, bytes)
                });
                if fill.is_complete() && !entry.execution_dependent() {
                    Ok(cache.retain_entry(region, file.clone(), entry))
                } else {
                    Ok(Arc::new(entry))
                }
            })
            .unwrap();
        (**entry).clone()
    }

    fn import_info_of(&self, token: QueryToken<'_>, file: &ProjectFile) -> Vec<ImportInfo> {
        self.inner.import_info_of(token, file)
    }

    fn import_info_of_checked(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Vec<ImportInfo>> {
        self.inner.import_info_of_checked(token, file)
    }

    fn imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        let tables = self.import_tables()?;
        let workspace_paths = self.workspace_path_index();
        if workspace_paths.has_missing_revision_build_authority() {
            if !brokk_bifrost_go::packages::go_package_identity_available_in_project(
                self.inner.project(),
                file,
            ) {
                self.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Go import authority unavailable for {file:?}").into(),
                ));
                return None;
            }
            let mut resolved = HashSet::default();
            let mut unresolved = false;
            for path in imports.iter().filter_map(go_import_path) {
                let route = workspace_paths
                    .historical_import_route(file, &path)
                    .expect("historical workspace has a historical import route");
                unresolved |= self.record_historical_import_incomplete(file, &path, &route);
                resolved.extend(route.files(&tables, file));
            }
            return (!resolved.is_empty() || !unresolved).then_some(resolved);
        }
        let inventory_incomplete = !self.workspace_package_inventory_complete();
        if inventory_incomplete
            && !brokk_bifrost_go::packages::go_package_identity_available_in_project(
                self.inner.project(),
                file,
            )
        {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Go import authority unavailable for {file:?}").into(),
                ),
            );
            return None;
        }
        let mut resolved: HashSet<ProjectFile> = HashSet::default();
        let mut unresolved = false;
        for path in imports.iter().filter_map(go_import_path) {
            let escapes = matches!(
                brokk_bifrost_go::packages::go_relative_import_directory(file, &path),
                Some(None)
            );
            let unavailable = inventory_incomplete
                && workspace_paths
                    .unavailable_import_targets(file, &path)
                    .next()
                    .is_some();
            if escapes || unavailable {
                self.record_import_authority_unavailable(file, &path);
                unresolved = true;
            }
            if escapes || (unavailable && workspace_paths.import_files(file, &path).is_empty()) {
                continue;
            }
            let files = go_matching_import_files(&tables, &workspace_paths, file, &path);
            if files.is_empty() {
                resolved.extend(go_directory_sibling_import_files(
                    &tables,
                    &workspace_paths,
                    file,
                    &path,
                ));
            } else {
                resolved.extend(files);
            }
        }
        (!resolved.is_empty() || !unresolved).then_some(resolved)
    }

    fn could_import_file(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> bool {
        matches!(
            self.import_reachability(source_file, imports, target),
            ImportReachability::Reaches
        )
    }

    /// Go's reachability rule, answered from file and package facts alone.
    ///
    /// A Go file can name a declaration in another file in exactly two ways:
    /// the two files declare the same package (a Go package is the files of
    /// one directory, and nothing else is in scope unqualified), or the file
    /// imports the target's package. Both are decided from persisted package
    /// clauses and the file's own import list, so the whole rule is complete
    /// and `DoesNotReach` is a proof rather than an absence of evidence --
    /// which retires the caller's expansion backstop for Go.
    ///
    /// That backstop was the cost this replaces (#1748): it answered a file
    /// question by materializing the declarations of every file every import
    /// brought in, once per candidate, and on a 20k-file workspace the bounded
    /// file-state cache then read the same states from SQLite over and over.
    /// The declaration-level answer is still available through
    /// [`ImportAnalysisProvider::imported_code_units_of`] for the callers that
    /// genuinely need units.
    ///
    /// The one undecidable case is a target whose package clause was never
    /// persisted. Nothing here can prove either answer for it, so it reports
    /// `Unknown` and the caller expands exactly as before. The count of such
    /// files is reported once per workspace by [`GoAnalyzer::import_facts`].
    fn import_reachability(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> ImportReachability {
        if !brokk_bifrost_go::packages::go_package_identity_available_in_project(
            self.inner.project(),
            source_file,
        ) || !brokk_bifrost_go::packages::go_package_identity_available_in_project(
            self.inner.project(),
            target,
        ) {
            return ImportReachability::Unknown;
        }
        let Some(facts) = self.try_import_facts() else {
            return ImportReachability::Unknown;
        };
        let target_package = facts.package_of(target);
        let same_directory = source_file.parent() == target.parent();
        let same_clause = if same_directory {
            facts
                .declared_package_of_file
                .get(source_file)
                .zip(facts.declared_package_of_file.get(target))
                .map(|(source, target)| source == target)
        } else {
            Some(false)
        };
        let historical = matches!(
            self.inner.project().build_authority(),
            brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision
        );
        let relative_import = imports.iter().filter_map(go_import_path).any(|path| {
            brokk_bifrost_go::packages::go_relative_import_directory(source_file, &path).is_some()
        });
        if same_clause == Some(true) && !historical && !relative_import {
            return ImportReachability::Reaches;
        }
        if historical || !self.workspace_package_inventory_complete() || relative_import {
            let paths = self.workspace_path_index();
            let tables = Self::import_tables_from_facts(facts.clone());
            let mut unknown = same_directory && (same_clause.is_none() || historical);
            let mut reaches = same_clause == Some(true);
            for import in imports {
                let Some(path) = go_import_path(import) else {
                    unknown = true;
                    continue;
                };
                if let Some(route) = paths.historical_import_route(source_file, &path) {
                    if self.record_historical_import_incomplete(source_file, &path, &route) {
                        unknown = true;
                    }
                    match route.membership(&tables, &paths, source_file, target) {
                        Some(true) => reaches = true,
                        Some(false) => {}
                        None => unknown = true,
                    }
                } else {
                    if matches!(
                        brokk_bifrost_go::packages::go_relative_import_directory(
                            source_file,
                            &path
                        ),
                        Some(None)
                    ) {
                        self.record_import_authority_unavailable(source_file, &path);
                        unknown = true;
                    }
                    match go_import_file_membership(&tables, &paths, source_file, &path, target) {
                        Some(true) => reaches = true,
                        Some(false) => {}
                        None => unknown = true,
                    }
                }
            }
            if reaches {
                return ImportReachability::Reaches;
            }
            return if unknown {
                ImportReachability::Unknown
            } else {
                ImportReachability::DoesNotReach
            };
        }
        let tables = Self::import_tables_from_facts(facts.clone());
        let target_parent = parent_path_key(target);
        let reaches = (!same_directory
            && target_package.is_some()
            && target_package == facts.package_of(source_file))
            || (tables.importable(target)
                && imports.iter().any(|import| {
                    go_import_path(import).is_some_and(|path| {
                        target_package == Some(path.as_str())
                            || dir_suffix_matches(&target_parent, &path)
                    })
                }));
        if reaches {
            ImportReachability::Reaches
        } else if target_package.is_some() && (!same_directory || same_clause.is_some()) {
            ImportReachability::DoesNotReach
        } else {
            ImportReachability::Unknown
        }
    }
}

type GoReverseImportIndex = HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>;
pub(crate) struct GoReverseImports {
    index: GoReverseImportIndex,
    pub(super) answer: Option<StableDigest>,
}

impl GoReverseImports {
    pub(crate) fn retained_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<Self>()
            + self.index.capacity().saturating_mul(
                std::mem::size_of::<(ProjectFile, Arc<HashSet<ProjectFile>>)>() + 1,
            );
        for (file, sources) in &self.index {
            bytes = bytes
                .saturating_add(file.allocated_heap_bytes())
                .saturating_add(
                    std::mem::size_of::<HashSet<ProjectFile>>() + 2 * std::mem::size_of::<usize>(),
                )
                .saturating_add(
                    sources
                        .capacity()
                        .saturating_mul(std::mem::size_of::<ProjectFile>() + 1),
                )
                .saturating_add(
                    sources
                        .iter()
                        .map(ProjectFile::allocated_heap_bytes)
                        .sum::<usize>(),
                );
        }
        bytes
    }
}

struct FailedGoReverseImports {
    value: GoReverseImports,
    receipt: brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt,
}

impl brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict for FailedGoReverseImports {
    fn reuse_verdict(&self) -> brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict {
        brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
            &self.receipt,
        )
    }
}

fn reverse_import_value(index: GoReverseImportIndex) -> GoReverseImports {
    use brokk_bifrost_core::path_utils::rel_path_string;
    let mut rows = index
        .iter()
        .map(|(file, sources)| {
            let mut sources = sources.iter().map(rel_path_string).collect::<Vec<_>>();
            sources.sort();
            (rel_path_string(file), sources)
        })
        .collect::<Vec<_>>();
    rows.sort();
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"go-reverse-imports-v1",
    );
    hash.sequence("targets", &rows, |hash, (target, sources)| {
        hash.value(target.as_bytes());
        hash.sequence("sources", sources, |hash, source| {
            hash.value(source.as_bytes())
        });
    });
    GoReverseImports {
        index,
        answer: Some(StableDigest::from_array(hash.finish())),
    }
}

impl GoAnalyzer {
    fn record_import_authority_unavailable(&self, file: &ProjectFile, path: &str) {
        self.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                format!("Go import authority unavailable for {file:?}: {path}").into(),
            ),
        );
    }

    /// Record each partial historical import in the enclosing query ledger.
    fn record_historical_import_incomplete(
        &self,
        file: &ProjectFile,
        path: &str,
        route: &brokk_bifrost_go::packages::HistoricalGoImportRoute,
    ) -> bool {
        if !route.uncertain && route.refusal.is_none() {
            return false;
        }
        let message = if route.refusal
            == Some(brokk_bifrost_go::packages::HistoricalGoImportRefusal::RelativeInModuleMode)
        {
            format!("Go relative import refused in module mode for {file:?}: {path}")
        } else {
            format!("Go import authority unavailable for {file:?}: {path}")
        };
        self.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                message.into(),
            ),
        );
        true
    }

    #[allow(clippy::result_large_err)]
    fn try_reverse_import_value(
        &self,
        build: impl FnOnce() -> GoReverseImportIndex,
    ) -> Result<GoReverseImports, FailedGoReverseImports> {
        let ((index, inventory_complete), receipt) =
            brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(self, || {
                let index = build();
                (index, self.graph_inventory_complete())
            });
        if !receipt.is_complete() || receipt.unattributed_reads() != 0 || !inventory_complete {
            return Err(FailedGoReverseImports {
                value: GoReverseImports {
                    index,
                    answer: None,
                },
                receipt,
            });
        }
        Ok(reverse_import_value(index))
    }

    pub(super) fn reverse_import_index(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<GoReverseImports>> {
        self.memo_caches.reverse_import_index.read(
            &memo_attribution(self),
            |memo| {
                if let Some(hit) = memo.get() {
                    return hit;
                }
                match self.try_reverse_import_value(|| {
                    brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index(
                        &self.inner.all_files(),
                        |candidate| self.imported_code_units_of(candidate),
                        true,
                    )
                }) {
                    Ok(value) => memo.get_or_build_pool_independent(|| value),
                    Err(failure) => {
                        failure.receipt.replay();
                        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                            failure.value,
                        ))
                    }
                }
            },
            |value| match value.answer {
                Some(answer) => AuthorityInputs::Fact {
                    language: Language::Go,
                    subject: FactSubject::Whole,
                    answer,
                },
                None => AuthorityInputs::Unnamed,
            },
        )
    }

    /// Resolve only `file`'s namespace from persisted import and package facts.
    /// This deliberately avoids the whole-workspace package graph used by bulk
    /// usage analysis.
    pub(crate) fn definition_import_namespaces(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> brokk_bifrost_go::imports::GoDefinitionImportNamespaces {
        let namespaces = brokk_bifrost_go::imports::go_definition_import_namespaces_in_project(
            self.inner.project(),
            &self.inner,
            &self.workspace_path_index(),
            |candidate| self.package_clause_of(candidate),
            file,
            &self.inner.import_info_of(token, file),
        );
        if namespaces.imports_incomplete {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Go import authority unavailable for {file:?}").into(),
                ),
            );
        }
        for target in &namespaces.unavailable_targets {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Go package identity unavailable for {target:?}").into(),
                ),
            );
        }
        namespaces
    }

    /// Canonical package identity (import path) of a file, taken from any of
    /// its persisted package-clause fact. This remains available in the
    /// file-dependency build, which intentionally omits declarations.
    pub(crate) fn go_package_of(&self, file: &ProjectFile) -> Option<String> {
        let declared = self.package_clause_for_identity(file)?;
        Some(
            self.workspace_path_index()
                .canonical_package_name(file, &declared),
        )
    }

    fn package_clause_for_identity(&self, file: &ProjectFile) -> Option<String> {
        if !self.package_identity_available(file) {
            return None;
        }
        let declared = self.inner.content_qualifier_of(file)?;
        (!declared.is_empty()).then_some(declared)
    }

    fn package_identity_available(&self, file: &ProjectFile) -> bool {
        if !brokk_bifrost_go::packages::go_package_identity_available_in_project(
            self.inner.project(),
            file,
        ) {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Go package identity unavailable for {file:?}").into(),
                ),
            );
            return false;
        }
        true
    }

    /// The selected historical import candidates and their remaining uncertainty.
    /// Callers that use a partial result must record that uncertainty in their
    /// own read scope. The retained path index replays its reads.
    pub(crate) fn historical_import_route(
        &self,
        source: &ProjectFile,
        import_path: &str,
    ) -> Option<brokk_bifrost_go::packages::HistoricalGoImportRoute> {
        let paths = self.workspace_path_index();
        paths.historical_import_route(source, import_path)
    }

    fn import_tables(&self) -> Option<RetainedGoImportTables> {
        self.try_import_facts().map(Self::import_tables_from_facts)
    }

    fn import_tables_from_facts(facts: GoImportFactsHandle) -> RetainedGoImportTables {
        let tables = GoImportTables {
            package_files: Arc::clone(&facts.package_files),
            declared_package_of_file: Arc::clone(&facts.declared_package_of_file),
            external_test_files: Arc::clone(&facts.external_test_files),
            uncertain_test_files: Arc::clone(&facts.uncertain_test_files),
            dir_parent_files: Arc::clone(&facts.dir_parent_files),
            dir_parent_suffix_files: Arc::clone(&facts.dir_parent_suffix_files),
        };
        RetainedGoImportTables {
            tables,
            _facts: facts,
        }
    }

    /// The workspace import facts, built once. Every table below answers the
    /// same question -- which package does this file declare -- so they are
    /// built in one pass; separately, each read every file's persisted package
    /// clause again.
    #[cfg(test)]
    pub(crate) fn import_facts(&self) -> GoImportFactsHandle {
        self.try_import_facts().expect("test requires import facts")
    }

    pub(super) fn try_import_facts(&self) -> Option<GoImportFactsHandle> {
        use brokk_bifrost_core::analyzer::capabilities::current_import_walk_context;
        let Some(context) = current_import_walk_context::<GoImportWalkContext>() else {
            return Some(self.build_import_facts().0);
        };
        brokk_bifrost_analysis::analyzer::common::import_walk_value(
            self,
            &context.facts,
            &context.cancellation,
            || self.inner.project().analysis_generation(),
            || self.build_import_facts(),
            |facts| GoImportFactsHandle::Walk(Arc::new((**facts).clone())),
        )
    }

    fn build_import_facts(&self) -> (GoImportFactsHandle, bool) {
        let (value, walk_admissible) = self.memo_caches.import_facts.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_budgeted_arc_cell_with_walk_admission(
                    self,
                    memo,
                    || {
                        #[cfg(any(test, feature = "test-support"))]
                        self.memo_caches.import_facts_build_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let completion_scope =
                            AnalyzerQueryScope::capturing_read_incompleteness(self);
                        #[cfg(test)]
                        if let Some(context) = brokk_bifrost_core::analyzer::capabilities::current_import_walk_context::<GoImportWalkContext>()
                            && let Some(hook) = context.build_hook.lock().unwrap().as_ref()
                        {
                            hook(self);
                        }
                        if !self.workspace_package_inventory_complete() {
                            self.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                                brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete,
                            ));
                        }
                        let files = self.inner.all_files();
                        let mut package_of_file: HashMap<ProjectFile, String> = HashMap::default();
                        let mut declared_package_of_file = HashMap::default();
                        let eligible = files.iter().filter(|file| self.package_identity_available(file)).cloned().collect::<Vec<_>>();
                        let clauses = self.inner.content_qualifiers_of(&eligible);
                        let mut paths = None;
                        for file in &eligible {
                            if let Some(declared) = clauses.get(file).filter(|clause| !clause.is_empty()) {
                                let paths = paths.get_or_insert_with(|| self.workspace_path_index());
                                let package = paths.canonical_package_name(file, declared);
                                declared_package_of_file.insert(file.clone(), declared.clone());
                                package_of_file.insert(file.clone(), package);
                            }
                        }
                        let ordinary_clauses: HashSet<_> = declared_package_of_file.iter()
                            .filter(|(file, declared)| brokk_bifrost_go::packages::source_inventory_role(file, declared) == "go")
                            .map(|(file, declared)| (file.parent(), declared.clone())).collect();
                        let external_test_files: HashSet<_> = declared_package_of_file.iter()
                            .filter(|(file, declared)| brokk_bifrost_go::packages::is_external_test_import(
                                file, declared, ordinary_clauses.contains(&(file.parent(), declared.as_str().to_owned()))
                            ))
                            .map(|(file, _)| file.clone()).collect();
                        let uncertain_test_files: HashSet<_> = if matches!(self.inner.project().build_authority(), brokk_bifrost_core::analyzer::project::ProjectBuildAuthority::MissingRevision) {
                            declared_package_of_file.iter().filter(|(file, declared)| {
                                let parent = file.parent();
                                let same = ordinary_clauses.contains(&(parent.clone(), (*declared).clone()));
                                let base = declared.strip_suffix("_test")
                                    .is_some_and(|base| ordinary_clauses.contains(&(parent, base.to_owned())));
                                brokk_bifrost_go::packages::historical_test_role_uncertain(file, declared, same, base)
                            }).map(|(file, _)| file.clone()).collect()
                        } else {
                            HashSet::default()
                        };
                        // A file with no persisted package clause is the one shape
                        // `import_reachability` cannot decide, so name the size of that
                        // tail once per workspace rather than per undecided pair.
                        brokk_bifrost_core::profiling::note_with(|| {
                            format!(
                                "go::import_facts[files={}, without_package_clause={}]",
                                files.len(),
                                files.len() - package_of_file.len()
                            )
                        });

                        let mut package_files: HashMap<String, Vec<ProjectFile>> =
                            HashMap::default();
                        let mut dir_parent_files: HashMap<String, Vec<ProjectFile>> =
                            HashMap::default();
                        let mut dir_parent_suffix_files: HashMap<String, Vec<ProjectFile>> =
                            HashMap::default();
                        for file in &files {
                            let Some(package) = package_of_file.get(file) else {
                                continue;
                            };
                            package_files
                                .entry(package.clone())
                                .or_default()
                                .push(file.clone());
                            let parent = parent_path_key(file);
                            for suffix in path_suffixes(&parent) {
                                dir_parent_suffix_files
                                    .entry(suffix.to_string())
                                    .or_default()
                                    .push(file.clone());
                            }
                            dir_parent_files
                                .entry(parent)
                                .or_default()
                                .push(file.clone());
                        }

                        // The answer certifies the replayed value: package rows
                        // and the stable completion this build recorded.
                        let mut hash =
                            brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                                b"go-import-facts-v2",
                            );
                        let mut rows = package_of_file
                            .iter()
                            .map(|(file, package)| {
                                (
                                    brokk_bifrost_core::path_utils::rel_path_string(file),
                                    package.clone(),
                                )
                            })
                            .collect::<Vec<_>>();
                        rows.sort();
                        hash.sequence("packages", &rows, |hash, (file, package)| {
                            hash.value(file.as_bytes());
                            hash.value(package.as_bytes());
                        });
                        let mut clauses = declared_package_of_file.iter()
                            .map(|(file, clause)| (brokk_bifrost_core::path_utils::rel_path_string(file), clause.clone()))
                            .collect::<Vec<_>>();
                        clauses.sort();
                        hash.sequence("declared-packages", &clauses, |hash, (file, clause)| {
                            hash.value(file.as_bytes());
                            hash.value(clause.as_bytes());
                        });
                        if !uncertain_test_files.is_empty() {
                            let mut uncertain = uncertain_test_files.iter()
                                .map(brokk_bifrost_core::path_utils::rel_path_string).collect::<Vec<_>>();
                            uncertain.sort();
                            hash.sequence("uncertain-test-role", &uncertain, |hash, file| hash.value(file.as_bytes()));
                        }
                        if !external_test_files.is_empty() {
                            let mut external = external_test_files.iter()
                                .map(brokk_bifrost_core::path_utils::rel_path_string)
                                .collect::<Vec<_>>();
                            external.sort();
                            hash.sequence("external-test", &external, |hash, file| hash.value(file.as_bytes()));
                        }
                        let completion = super::workspace_facts::stable_completion(
                            self,
                            completion_scope.captured_read_incompleteness(),
                        );
                        hash.sequence("completion", &completion, |hash, gap| gap.hash_into(hash));
                        let answer = StableDigest::from_array(hash.finish());
                        GoImportFacts {
                            answer,
                            package_of_file: Arc::new(package_of_file),
                            declared_package_of_file: Arc::new(declared_package_of_file),
                            external_test_files: Arc::new(external_test_files),
                            uncertain_test_files: Arc::new(uncertain_test_files),
                            package_files: Arc::new(share(package_files)),
                            dir_parent_files: Arc::new(share(dir_parent_files)),
                            dir_parent_suffix_files: Arc::new(share(dir_parent_suffix_files)),
                        }
                    },
                )
            },
            |value| AuthorityInputs::Fact {
                language: Language::Go,
                subject: FactSubject::Whole,
                answer: value.0.value().answer,
            },
        );
        (GoImportFactsHandle::Shared(value), walk_admissible)
    }
}

// Held facts are always incomplete with the typed gap, valid only for their
// admitted generation; complete facts are never held. One walk answers from
// the inventory as of first demand; the result is already incomplete, and the
// replayed receipt keeps it out of persisted units / cross-request caches.
#[cfg(test)]
type GoImportWalkBuildHook = std::sync::Mutex<Option<Arc<dyn Fn(&GoAnalyzer) + Send + Sync>>>;

struct GoImportWalkContext {
    #[cfg(test)]
    build_hook: GoImportWalkBuildHook,
    cancellation: brokk_bifrost_core::cancellation::CancellationToken,
    facts: std::sync::Mutex<GoImportWalkSlot>,
}

type GoImportWalkSlot =
    brokk_bifrost_analysis::analyzer::common::ImportWalkSlot<GoImportFactsHandle>;

struct RetainedGoImportTables {
    tables: GoImportTables,
    _facts: GoImportFactsHandle,
}
impl std::ops::Deref for RetainedGoImportTables {
    type Target = GoImportTables;
    fn deref(&self) -> &Self::Target {
        &self.tables
    }
}

#[derive(Clone)]
pub(crate) enum GoImportFactsHandle {
    Shared(
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<GoImportFacts>,
            >,
        >,
    ),
    Walk(Arc<GoImportFacts>),
}
impl std::ops::Deref for GoImportFactsHandle {
    type Target = GoImportFacts;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Shared(value) => value.value(),
            Self::Walk(value) => value,
        }
    }
}

/// Every workspace-scale Go import fact, built in one pass over the analyzed
/// file list.
#[derive(Clone)]
pub(crate) struct GoImportFacts {
    pub(super) answer: StableDigest,
    /// Canonical package identity of each file that persisted a package
    /// clause. Absence means the clause was never persisted, which is what
    /// `import_reachability` reports as `Unknown`.
    package_of_file: Arc<HashMap<ProjectFile, String>>,
    declared_package_of_file: Arc<HashMap<ProjectFile, String>>,
    external_test_files: Arc<HashSet<ProjectFile>>,
    uncertain_test_files: Arc<HashSet<ProjectFile>>,
    package_files: Arc<HashMap<String, Arc<Vec<ProjectFile>>>>,
    dir_parent_files: Arc<HashMap<String, Arc<Vec<ProjectFile>>>>,
    dir_parent_suffix_files: Arc<HashMap<String, Arc<Vec<ProjectFile>>>>,
}

impl GoImportFacts {
    pub(crate) fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::hash::allocated_table_slot_bytes;
        let groups = |map: &HashMap<String, Arc<Vec<ProjectFile>>>| {
            allocated_table_slot_bytes::<(String, Arc<Vec<ProjectFile>>)>(map.capacity())
                + map
                    .iter()
                    .map(|(name, files)| {
                        name.capacity()
                            + 2 * std::mem::size_of::<usize>()
                            + std::mem::size_of::<Vec<ProjectFile>>()
                            + files.capacity() * std::mem::size_of::<ProjectFile>()
                            + files
                                .iter()
                                .map(ProjectFile::allocated_heap_bytes)
                                .sum::<usize>()
                    })
                    .sum::<usize>()
        };
        std::mem::size_of::<Self>()
            + allocated_table_slot_bytes::<(ProjectFile, String)>(self.package_of_file.capacity())
            + self
                .package_of_file
                .iter()
                .map(|(file, package)| file.allocated_heap_bytes() + package.capacity())
                .sum::<usize>()
            + allocated_table_slot_bytes::<(ProjectFile, String)>(
                self.declared_package_of_file.capacity(),
            )
            + self
                .declared_package_of_file
                .iter()
                .map(|(file, clause)| file.allocated_heap_bytes() + clause.capacity())
                .sum::<usize>()
            + allocated_table_slot_bytes::<ProjectFile>(self.external_test_files.capacity())
            + self
                .external_test_files
                .iter()
                .map(ProjectFile::allocated_heap_bytes)
                .sum::<usize>()
            + allocated_table_slot_bytes::<ProjectFile>(self.uncertain_test_files.capacity())
            + self
                .uncertain_test_files
                .iter()
                .map(ProjectFile::allocated_heap_bytes)
                .sum::<usize>()
            + groups(&self.package_files)
            + groups(&self.dir_parent_files)
            + groups(&self.dir_parent_suffix_files)
            + 16 * std::mem::size_of::<usize>()
    }

    pub(crate) fn package_of(&self, file: &ProjectFile) -> Option<&str> {
        self.package_of_file.get(file).map(String::as_str)
    }
}

fn share(grouped: HashMap<String, Vec<ProjectFile>>) -> HashMap<String, Arc<Vec<ProjectFile>>> {
    grouped
        .into_iter()
        .map(|(key, files)| (key, Arc::new(files)))
        .collect()
}

#[cfg(test)]
mod tests {

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

    use brokk_bifrost_core::analyzer::model::ImportInfo;

    use brokk_bifrost_core::analyzer::capabilities::ImportReachability;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;
    use brokk_bifrost_go::imports::go_import_path;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_test_macros::hardwon;

    fn test_analyzer(
        files: &[(&str, &str)],
    ) -> (
        crate::inline_project::BuiltInlineTestProject,
        crate::analyzer::go::imports::GoAnalyzer,
    ) {
        let project = files
            .iter()
            .fold(
                InlineTestProject::with_language(Language::Go)
                    .file("go.mod", "module example.com/app\n\ngo 1.22\n"),
                |project, (path, source)| project.file(*path, *source),
            )
            .build();
        let analyzer =
            crate::analyzer::go::imports::GoAnalyzer::new(project.certified_project_dyn());
        (project, analyzer)
    }

    /// Three packages under one module: `app` imports `store`, `unrelated`
    /// imports neither, and `app` has a second file in the same package.
    fn workspace() -> (
        crate::inline_project::BuiltInlineTestProject,
        crate::analyzer::go::imports::GoAnalyzer,
    ) {
        test_analyzer(&[
            (
                "store/store.go",
                "package store\n\ntype Item struct{}\n\nfunc Get() Item { return Item{} }\n",
            ),
            (
                "app/app.go",
                "package app\n\nimport \"example.com/app/store\"\n\nfunc Run() { store.Get() }\n",
            ),
            ("app/helper.go", "package app\n\nfunc Helper() {}\n"),
            (
                "unrelated/other.go",
                "package unrelated\n\nfunc Other() {}\n",
            ),
        ])
    }

    #[track_caller]
    fn file(analyzer: &crate::analyzer::go::imports::GoAnalyzer, rel_path: &str) -> ProjectFile {
        analyzer
            .get_analyzed_files()
            .into_iter()
            .find(|file| file.rel_path().to_string_lossy().replace('\\', "/") == rel_path)
            .unwrap_or_else(|| panic!("fixture has no {rel_path}"))
    }

    fn imports_of(
        analyzer: &crate::analyzer::go::imports::GoAnalyzer,
        file: &ProjectFile,
    ) -> Vec<ImportInfo> {
        let scope = AnalyzerQueryScope::new(analyzer);
        analyzer.import_info_of(scope.token(), file)
    }

    #[test]
    #[hardwon(
        "#19238: incomplete Go import facts rebuilt for every candidate; #19174 r3: nested captures must inherit the inventory receipt"
    )]
    fn walk_context_replays_incomplete_facts_into_nested_capture() {
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        let refused = format!("package bad\nvar {} int\n", "a".repeat(20_000));
        let (project, analyzer) = test_analyzer(&[
            (
                "app/app.go",
                "package app\nimport \"example.com/app/dep\"\nfunc F() { dep.F() }\n",
            ),
            ("dep/dep.go", "package dep\nfunc F() {}\n"),
            ("bad/bad.go", &refused),
        ]);
        let app = file(&analyzer, "app/app.go");
        let dep = file(&analyzer, "dep/dep.go");
        let imports = imports_of(&analyzer, &app);
        let cancellation = CancellationToken::default();
        let contexts = analyzer.import_walk_contexts(std::slice::from_ref(&app), &cancellation);
        let before = analyzer.import_facts_build_count_for_test();
        with_import_walk_contexts(&contexts, || {
            let outer = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            analyzer.import_reachability(&app, &imports, &dep);
            assert!(outer.read_completion().is_err());
            let nested = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&app);
            assert!(units.iter().any(|unit| unit.source() == &dep));
            assert!(nested.read_completion().is_err());
            assert_eq!(analyzer.import_facts_build_count_for_test() - before, 1);
        });
        with_import_walk_contexts(
            &analyzer.import_walk_contexts(std::slice::from_ref(&app), &cancellation),
            || {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                analyzer.import_reachability(&app, &imports, &dep);
                assert!(scope.read_completion().is_err());
            },
        );
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 2);
        std::fs::write(
            project.root().join("bad/bad.go"),
            "package bad\nvar Fixed int\n",
        )
        .unwrap();
        let updated = brokk_bifrost_analysis::analyzer::IAnalyzer::update(
            &analyzer,
            &std::collections::BTreeSet::from([project.file("bad/bad.go")]),
        );
        let contexts = updated.import_walk_contexts(std::slice::from_ref(&app), &cancellation);
        with_import_walk_contexts(&contexts, || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&updated);
            assert_eq!(
                updated.import_reachability(&app, &imports, &dep),
                ImportReachability::Reaches
            );
            // #19368 makes #19223's inventory completeness recover once the
            // refused file parses again, so this fresh walk is complete.
            assert!(scope.read_completion().is_ok());
            assert_eq!(updated.import_facts_build_count_for_test(), 1);
            assert!(
                updated
                    .import_facts()
                    .declared_package_of_file
                    .contains_key(&project.file("bad/bad.go"))
            );
        });
    }

    #[test]
    #[hardwon(
        "#19238+#19174: r3 late refusal must not make a walk's first-demand inventory reusable"
    )]
    fn late_refusal_keeps_walk_inventory_local() {
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        let refused = format!("package bad\nvar {} int\n", "a".repeat(20_000));
        let (project, analyzer) = test_analyzer(&[
            ("app/app.go", "package app\nfunc F() {}\n"),
            ("late/late.go", "package late\nfunc L() {}\n"),
            ("bad/bad.go", &refused),
        ]);
        let app = file(&analyzer, "app/app.go");
        let late = file(&analyzer, "late/late.go");
        let selected = analyzer.inner.file_source(&late).unwrap();
        let oid = analyzer.inner.live_snapshot().oid_for_path(&late).unwrap();
        assert_eq!(
            git2::Oid::hash_object(git2::ObjectType::Blob, selected.as_bytes()).unwrap(),
            oid
        );
        let cancellation = CancellationToken::default();
        let contexts = analyzer.import_walk_contexts(std::slice::from_ref(&app), &cancellation);
        let before = analyzer.import_facts_build_count_for_test();
        let first = with_import_walk_contexts(&contexts, || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let first = analyzer.import_facts();
            assert!(first.declared_package_of_file.contains_key(&late));
            let before_reasons = scope.captured_read_incompleteness();
            std::fs::write(project.root().join("late/late.go"), &refused).unwrap();
            let outcome = analyzer
                .inner
                .prepared_syntax_limited(scope.token(), &late, 1_000_000);
            // #22364: the retained source is the selected generation even
            // when the working tree now contains a refused replacement.
            let (actual_oid, tree) = outcome.unwrap().unwrap();
            assert_eq!(actual_oid, oid);
            assert_eq!(tree.source(), selected);
            assert_ne!(tree.source(), refused);
            assert_eq!(scope.captured_read_incompleteness(), before_reasons);
            let again = analyzer.import_facts();
            assert!(std::sync::Arc::ptr_eq(
                &first.package_of_file,
                &again.package_of_file
            ));
            assert!(again.declared_package_of_file.contains_key(&late));
            first
        });
        let contexts = analyzer.import_walk_contexts(&[app], &cancellation);
        with_import_walk_contexts(&contexts, || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let next = analyzer.import_facts();
            let before_reasons = scope.captured_read_incompleteness();
            assert!(!std::sync::Arc::ptr_eq(
                &first.package_of_file,
                &next.package_of_file
            ));
            let outcome = analyzer
                .inner
                .prepared_syntax_limited(scope.token(), &late, 1_000_000);
            // #22364: the retained source is the selected generation even
            // when the working tree now contains a refused replacement.
            let (actual_oid, tree) = outcome.unwrap().unwrap();
            assert_eq!(actual_oid, oid);
            assert_eq!(tree.source(), selected);
            assert_ne!(tree.source(), refused);
            assert_eq!(scope.captured_read_incompleteness(), before_reasons);
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 2);
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#19238: short-circuited Go importer pairs must not build or report inventory facts")]
    fn unplaceable_pair_short_circuits_without_inventory() {
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::os::unix::fs::symlink;
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/root\n")
            .file("app.go", "package root\nfunc F() {}\n")
            .file("invalid/file.go", "package invalid\nfunc G() {}\n")
            .build();
        symlink("/etc/passwd", project.root().join("invalid/go.mod")).unwrap();
        let analyzer = crate::analyzer::go::GoAnalyzer::new(project.project_dyn());
        let invalid = project.file("invalid/file.go");
        let target = project.file("app.go");
        assert!(
            !brokk_bifrost_go::packages::go_package_identity_available_in_project(
                analyzer.inner.project(),
                &invalid,
            )
        );
        let contexts = analyzer.import_walk_contexts(
            std::slice::from_ref(&invalid),
            &CancellationToken::default(),
        );
        let before = analyzer.import_facts_build_count_for_test();
        with_import_walk_contexts(&contexts, || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert_eq!(
                analyzer.import_reachability(&invalid, &[], &target),
                ImportReachability::Unknown
            );
            assert!(!scope.captured_read_incompleteness().iter().any(|reason| {
                format!("{reason:?}").contains("Go package inventory is incomplete")
            }));
        });
        assert_eq!(analyzer.import_facts_build_count_for_test(), before);
    }

    #[test]
    #[hardwon(
        "#19238: a generation change during import fact construction must not be held for the walk"
    )]
    fn generation_change_rebuilds_within_walk() {
        use brokk_bifrost_analysis::analyzer::store_support::test_support::operation_fixture_support::MutableGenerationProject;
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(root.path().join("app.go"), "package app\nfunc F() {}\n").unwrap();
        let project = Arc::new(MutableGenerationProject::new(root.path(), Language::Go));
        let analyzer = crate::analyzer::go::GoAnalyzer::new(project.clone());
        let file = ProjectFile::new(root.path(), "app.go");
        let contexts = analyzer.import_walk_contexts(&[file], &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        *context.build_hook.lock().unwrap() = Some(Arc::new(move |_| project.advance()));
        let before = analyzer.import_facts_build_count_for_test();
        with_import_walk_contexts(&contexts, || {
            analyzer.import_facts();
            analyzer.import_facts();
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 2);
    }

    #[test]
    #[hardwon("#19238: a later generation must not reuse held incomplete import facts")]
    fn generation_change_after_fill_bypasses_held_facts() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::store_support::test_support::operation_fixture_support::MutableGenerationProject;
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.test/app\n").unwrap();
        std::fs::write(root.path().join("app.go"), "package app\nfunc F() {}\n").unwrap();
        let project = Arc::new(MutableGenerationProject::new(root.path(), Language::Go));
        let analyzer = crate::analyzer::go::GoAnalyzer::new(project.clone());
        let file = ProjectFile::new(root.path(), "app.go");
        let contexts = analyzer
            .import_walk_contexts(std::slice::from_ref(&file), &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        *context.build_hook.lock().unwrap() = Some(Arc::new(|analyzer| {
            analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete,
                ),
            );
        }));
        with_import_walk_contexts(&contexts, || {
            let (initial, initial_receipt) =
                QueryReadReceipt::capture_deferred(&analyzer, || analyzer.import_facts());
            assert!(!initial_receipt.incomplete_reasons().is_empty());
            assert!(matches!(
                *context.facts.lock().unwrap(),
                super::GoImportWalkSlot::Held(super::GoImportFactsHandle::Walk(_), _, _)
            ));
            let before = analyzer.import_facts_build_count_for_test();
            project.advance();
            let (actual, receipt) =
                QueryReadReceipt::capture_deferred(&analyzer, || analyzer.import_facts());
            assert!(matches!(
                *context.facts.lock().unwrap(),
                super::GoImportWalkSlot::Bypass
            ));
            assert_eq!(analyzer.import_facts_build_count_for_test() - before, 1);
            assert!(!Arc::ptr_eq(
                &initial.package_of_file,
                &actual.package_of_file
            ));
            // Bypass takes the ordinary cell path, like the pre-walk implementation.
            let (baseline, baseline_receipt) =
                QueryReadReceipt::capture_deferred(&analyzer, || analyzer.import_facts());
            assert_eq!(actual.answer, baseline.answer);
            assert_eq!(actual.package_of_file, baseline.package_of_file);
            assert_eq!(
                receipt.incomplete_reasons(),
                baseline_receipt.incomplete_reasons()
            );
            assert_eq!(receipt.reuse_verdict(), baseline_receipt.reuse_verdict());
        });
    }

    #[test]
    #[hardwon("#19238: unrelated provider failures must not be held in the import walk")]
    fn provider_failure_rebuilds_within_walk() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let contexts = analyzer.import_walk_contexts(&[app], &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        *context.build_hook.lock().unwrap() = Some(Arc::new(|analyzer| {
            analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete,
                ),
            );
            analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "unrelated provider failure".into(),
                ),
            );
        }));
        let before = analyzer.import_facts_build_count_for_test();
        with_import_walk_contexts(&contexts, || {
            analyzer.import_facts();
            analyzer.import_facts();
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 2);
    }

    #[test]
    #[hardwon(
        "#19238: unexplained execution dependence must not be held with an incomplete inventory"
    )]
    fn unexplained_execution_rebuilds_within_walk() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let contexts = analyzer.import_walk_contexts(&[app], &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        *context.build_hook.lock().unwrap() = Some(Arc::new(|analyzer| {
            analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete,
                ),
            );
            analyzer.mark_execution_dependent();
        }));
        let before = analyzer.import_facts_build_count_for_test();
        with_import_walk_contexts(&contexts, || {
            analyzer.import_facts();
            analyzer.import_facts();
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 2);
    }

    #[test]
    #[hardwon(
        "#19238: an independent execution verdict must replay with held incomplete inventory"
    )]
    fn independent_execution_verdict_replays_to_every_consumer() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let contexts = analyzer.import_walk_contexts(&[app], &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        *context.build_hook.lock().unwrap() = Some(Arc::new(|analyzer| {
            analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete,
                ),
            );
            analyzer.join_reuse_verdict(ReuseVerdict::ExecutionDependent(ExecutionCause::Other));
        }));
        let before = analyzer.import_facts_build_count_for_test();
        with_import_walk_contexts(&contexts, || {
            for _ in 0..2 {
                let (_, receipt) =
                    QueryReadReceipt::capture_deferred(&analyzer, || analyzer.import_facts());
                assert!(receipt.incomplete_reasons().iter().any(|reason| matches!(reason.base_cause(),
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                        brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete
                    )
                )));
                assert_eq!(
                    receipt.reuse_verdict(),
                    ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
                );
                assert!(!receipt.reusable_closed_component());
                assert!(!receipt.reads_allow_request_replay());
            }
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 1);
    }

    #[test]
    #[hardwon("#19238: a structure gap alone must not enter the walk slot")]
    fn structure_gap_without_inventory_gap_is_not_held() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::{IAnalyzer, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let contexts = analyzer
            .import_walk_contexts(std::slice::from_ref(&app), &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        *context.build_hook.lock().unwrap() = Some(Arc::new(move |analyzer| {
            analyzer
                .record_query_incomplete(QueryReadIncomplete::StructureUnavailable(app.clone()));
        }));
        with_import_walk_contexts(&contexts, || {
            let (_, receipt) =
                QueryReadReceipt::capture_deferred(&analyzer, || analyzer.import_facts());
            assert!(receipt.incomplete_reasons().iter().any(|reason| matches!(
                reason.base_cause(),
                QueryReadIncomplete::StructureUnavailable(_)
            )));
        });
        assert!(!matches!(
            *context.facts.lock().unwrap(),
            super::GoImportWalkSlot::Held(..)
        ));
    }

    #[test]
    #[hardwon("#19238: complete import facts use the shared cell within a walk")]
    fn complete_shared_facts_use_cell_within_walk() {
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let contexts = analyzer.import_walk_contexts(&[app], &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        let before = analyzer.import_facts_build_count_for_test();
        with_import_walk_contexts(&contexts, || {
            analyzer.import_facts();
            analyzer.import_facts();
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 1);
        assert!(matches!(
            *context.facts.lock().unwrap(),
            super::GoImportWalkSlot::Bypass
        ));
    }

    #[test]
    #[hardwon("#19238: cancelled import walks must not rebuild workspace facts")]
    fn cancelled_walk_stops_import_fact_consumers() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::{IAnalyzer, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;

        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let dep = file(&analyzer, "store/store.go");
        let imports = imports_of(&analyzer, &app);
        let cancellation = CancellationToken::default();
        let contexts = analyzer.import_walk_contexts(std::slice::from_ref(&app), &cancellation);
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        *context.build_hook.lock().unwrap() = Some(std::sync::Arc::new(|analyzer| {
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
                brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete,
            ));
        }));
        with_import_walk_contexts(&contexts, || {
            analyzer.import_facts();
            assert!(matches!(
                *context.facts.lock().unwrap(),
                super::GoImportWalkSlot::Held(..)
            ));
            let before = analyzer.import_facts_build_count_for_test();
            cancellation.cancel();
            let ((tables, reachability, files), receipt) =
                QueryReadReceipt::capture_deferred(&analyzer, || {
                    (
                        analyzer.import_tables(),
                        analyzer.import_reachability(&app, &imports, &dep),
                        analyzer.imported_files_from_infos(&app, &imports),
                    )
                });
            assert!(tables.is_none());
            assert!(matches!(reachability, super::ImportReachability::Unknown));
            assert!(files.is_none());
            assert!(
                receipt
                    .incomplete_reasons()
                    .contains(&QueryReadIncomplete::Cancelled)
            );
            assert_eq!(analyzer.import_facts_build_count_for_test(), before);
            assert!(matches!(
                *context.facts.lock().unwrap(),
                super::GoImportWalkSlot::Bypass
            ));
        });
    }

    #[test]
    #[hardwon("#19238: a rejected first fill must not panic in the reachability table path")]
    fn rejected_first_fill_reachability_uses_normal_cell_path() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let dep = file(&analyzer, "store/store.go");
        let imports = imports_of(&analyzer, &app);
        let contexts = analyzer
            .import_walk_contexts(std::slice::from_ref(&app), &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        let reason =
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                "provider failed".into(),
            );
        let hook_reason = reason.clone();
        *context.build_hook.lock().unwrap() = Some(Arc::new(move |analyzer| {
            analyzer.record_query_incomplete(hook_reason.clone())
        }));
        let before = analyzer.import_facts_build_count_for_test();
        let (actual, completion) = with_import_walk_contexts(&contexts, || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let value = analyzer.import_reachability(&app, &imports, &dep);
            (value, scope.read_completion())
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 1);
        assert!(matches!(
            *context.facts.lock().unwrap(),
            super::GoImportWalkSlot::Bypass
        ));
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        analyzer.record_query_incomplete(reason);
        let baseline = analyzer.import_reachability(&app, &imports, &dep);
        assert_eq!(actual, baseline);
        assert_eq!(completion, scope.read_completion());
        assert!(completion.is_err());
    }

    #[test]
    #[hardwon(
        "#19238: cap the authority-filtered walk receipt rather than discarded raw fill keys"
    )]
    fn large_raw_receipt_with_small_walk_receipt_is_held() {
        use brokk_bifrost_analysis::analyzer::{IAnalyzer, QueryReadIncomplete, ReadKey};
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::Arc;
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let contexts = analyzer.import_walk_contexts(&[app], &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        *context.build_hook.lock().unwrap() = Some(Arc::new(|analyzer| {
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
                SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete,
            ));
            for n in 0..12_000 {
                analyzer.record_read(ReadKey::PathAbsent {
                    language: Language::Go,
                    rel_path: format!("synthetic/{n:05}/{}", "x".repeat(128)).into(),
                });
            }
        }));
        let before = analyzer.import_facts_build_count_for_test();
        with_import_walk_contexts(&contexts, || {
            let first = analyzer.import_facts();
            match &first {
                super::GoImportFactsHandle::Shared(value) => {
                    assert!(value.retained_receipt_bytes() > 1 << 20)
                }
                _ => panic!("first fill should have its raw shared receipt"),
            }
            analyzer.import_facts();
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 1);
        match &*context.facts.lock().unwrap() {
            super::GoImportWalkSlot::Held(super::GoImportFactsHandle::Walk(_), receipt, _) => {
                assert!(
                    brokk_bifrost_analysis::analyzer::common::walk_receipt_size_admitted(receipt)
                )
            }
            _ => panic!("walk should retain filtered receipt and facts"),
        }
    }

    #[test]
    #[hardwon("#19238: subsequent refused import fact fills must not hold the walk mutex")]
    fn refused_walk_fills_leave_slot_unlocked() {
        use brokk_bifrost_analysis::analyzer::{IAnalyzer, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let contexts = analyzer.import_walk_contexts(&[app], &CancellationToken::default());
        let context = contexts[0]
            .clone()
            .downcast::<super::GoImportWalkContext>()
            .unwrap();
        let weak = Arc::downgrade(&context);
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::clone(&calls);
        *context.build_hook.lock().unwrap() = Some(Arc::new(move |analyzer| {
            if hook_calls.fetch_add(1, Ordering::SeqCst) > 0 {
                assert!(
                    weak.upgrade().unwrap().facts.try_lock().is_ok(),
                    "refused rebuild held the walk mutex"
                );
            }
            analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
                "provider failed".into(),
            ));
        }));
        with_import_walk_contexts(&contexts, || {
            analyzer.import_facts();
        });
        assert!(matches!(
            *context.facts.lock().unwrap(),
            super::GoImportWalkSlot::Bypass
        ));
        with_import_walk_contexts(&contexts, || {
            analyzer.import_facts();
        });
        assert!(calls.load(Ordering::SeqCst) >= 2);
    }

    #[test]
    #[hardwon("#19238: cancellation during an import facts fill must not poison a later walk")]
    fn cancellation_during_fill_does_not_retain_it() {
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let dep = file(&analyzer, "store/store.go");
        let imports = imports_of(&analyzer, &app);
        let token = CancellationToken::cancel_after_checks_for_test(2);
        let contexts = analyzer.import_walk_contexts(std::slice::from_ref(&app), &token);
        let before = analyzer.import_facts_build_count_for_test();
        with_import_walk_contexts(&contexts, || {
            assert_eq!(
                analyzer.import_reachability(&app, &imports, &dep),
                ImportReachability::Unknown
            );
        });
        assert!(token.cancel_after_checks_tripped_for_test());
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 1);
        let contexts = analyzer
            .import_walk_contexts(std::slice::from_ref(&app), &CancellationToken::default());
        with_import_walk_contexts(&contexts, || {
            assert_eq!(
                analyzer.import_reachability(&app, &imports, &dep),
                ImportReachability::Reaches
            );
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 2);
    }

    #[test]
    #[hardwon("#19238: cancellation before first demand must not build or poison later walks")]
    fn cancelled_walk_does_not_build_import_facts() {
        use brokk_bifrost_core::analyzer::capabilities::with_import_walk_contexts;
        use brokk_bifrost_core::cancellation::CancellationToken;
        let (_project, analyzer) = workspace();
        let app = file(&analyzer, "app/app.go");
        let dep = file(&analyzer, "store/store.go");
        let imports = imports_of(&analyzer, &app);
        let cancellation = CancellationToken::default();
        let contexts = analyzer.import_walk_contexts(std::slice::from_ref(&app), &cancellation);
        let before = analyzer.import_facts_build_count_for_test();
        cancellation.cancel();
        with_import_walk_contexts(&contexts, || {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert_eq!(
                analyzer.import_reachability(&app, &imports, &dep),
                ImportReachability::Unknown
            );
            assert!(
                scope
                    .captured_read_incompleteness()
                    .contains(&brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,)
            );
        });
        assert_eq!(analyzer.import_facts_build_count_for_test(), before);
        let contexts = analyzer
            .import_walk_contexts(std::slice::from_ref(&app), &CancellationToken::default());
        with_import_walk_contexts(&contexts, || {
            assert_eq!(
                analyzer.import_reachability(&app, &imports, &dep),
                ImportReachability::Reaches
            );
        });
        assert_eq!(analyzer.import_facts_build_count_for_test() - before, 1);
    }

    #[test]
    #[hardwon("#17042: blank imports retain file dependencies without exposing declarations")]
    fn complete_blank_import_reaches_dependency_file() {
        let (_project, analyzer) = test_analyzer(&[
            (
                "app/main.go",
                "package app\nimport _ \"example.com/app/store\"\nfunc Run() {}\n",
            ),
            ("store/store.go", "package store\nfunc Init() {}\n"),
        ]);
        let source = file(&analyzer, "app/main.go");
        let target = file(&analyzer, "store/store.go");
        let imports = imports_of(&analyzer, &source);
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &target),
            ImportReachability::Reaches
        );
        assert!(
            analyzer
                .imported_files_from_infos(&source, &imports)
                .unwrap()
                .contains(&target)
        );
        assert!(analyzer.imported_code_units_of(&source).is_empty());
    }

    #[test]
    #[hardwon("#17042: an escaping relative import must not erase other file dependencies")]
    fn complete_escaping_import_keeps_other_candidates() {
        let (_project, analyzer) = test_analyzer(&[
            (
                "cmd/named.go",
                "package main\nimport (\n \"example.com/app/store\"\n \"../../escape\"\n)\nfunc Named() { store.F() }\n",
            ),
            (
                "cmd/blank.go",
                "package main\nimport (\n \"../../escape\"\n _ \"example.com/app/store\"\n)\nfunc Blank() {}\n",
            ),
            ("store/store.go", "package store\nfunc F() {}\n"),
        ]);
        let target = file(&analyzer, "store/store.go");
        for (source_path, exposes_units) in [("cmd/named.go", true), ("cmd/blank.go", false)] {
            let source = file(&analyzer, source_path);
            let imports = imports_of(&analyzer, &source);
            let escaped = imports
                .iter()
                .find(|import| go_import_path(import).as_deref() == Some("../../escape"))
                .unwrap()
                .clone();
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let files = analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap();
                assert!(files.contains(&target));
                assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                    if message.contains("../../escape"))));
                assert!(scope.read_completion().is_err());
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let units = analyzer.imported_code_units_of(&source);
                assert_eq!(
                    units.iter().any(|unit| unit.source() == &target),
                    exposes_units
                );
                assert!(scope.read_completion().is_err());
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert_eq!(
                    analyzer.import_reachability(&source, &imports, &target),
                    ImportReachability::Reaches
                );
                assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                    if message.contains("../../escape"))));
                assert!(scope.read_completion().is_err());
            }
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                analyzer
                    .imported_files_from_infos(&source, &[escaped])
                    .is_none()
            );
            assert!(scope.read_completion().is_err());
        }
    }

    #[test]
    #[hardwon("#17042: complete module inventories must not add parent-relative import edges")]
    fn complete_module_parent_relative_does_not_route() {
        let (_project, analyzer) = test_analyzer(&[
            (
                "cmd/main.go",
                "package main\nimport \"../dep\"\nfunc Run() { dep.F() }\n",
            ),
            (
                "cmd/dot.go",
                "package main\nimport \"./../dep\"\nfunc Dot() { dep.F() }\n",
            ),
            ("dep/dep.go", "package dep\nfunc F() {}\n"),
        ]);
        let target = file(&analyzer, "dep/dep.go");
        let paths = analyzer.workspace_path_index();
        let tables = analyzer.import_tables().unwrap();
        for (name, import_path) in [("cmd/main.go", "../dep"), ("cmd/dot.go", "./../dep")] {
            let source = file(&analyzer, name);
            let imports = imports_of(&analyzer, &source);
            assert!(paths.import_files(&source, import_path).is_empty());
            assert!(
                brokk_bifrost_go::imports::go_matching_import_files(
                    &tables,
                    &paths,
                    &source,
                    import_path
                )
                .is_empty()
            );
            assert!(!brokk_bifrost_go::imports::go_import_matches_file(
                &tables,
                &paths,
                &source,
                import_path,
                &target
            ));
            assert_ne!(
                brokk_bifrost_go::imports::go_import_file_membership(
                    &tables,
                    &paths,
                    &source,
                    import_path,
                    &target
                ),
                Some(true)
            );
            assert!(
                !analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap()
                    .contains(&target)
            );
            assert!(
                !analyzer
                    .imported_code_units_of(&source)
                    .iter()
                    .any(|unit| unit.source() == &target)
            );
            assert_ne!(
                analyzer.import_reachability(&source, &imports, &target),
                ImportReachability::Reaches
            );
        }
    }

    #[test]
    #[hardwon("#17042: complete source-only relative imports retain their routed positives")]
    fn complete_source_only_relative_import_remains_routed() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "cmd/main.go",
                "package main\nimport \"./dep\"\nfunc Run() { dep.F() }\n",
            )
            .file(
                "cmd/blank.go",
                "package main\nimport _ \"./dep\"\nfunc SideEffect() {}\n",
            )
            .file("cmd/dep/dep.go", "package dep\nfunc F() {}\n")
            .build();
        let analyzer = crate::analyzer::go::GoAnalyzer::new(project.project_dyn());
        let source = file(&analyzer, "cmd/main.go");
        let target = file(&analyzer, "cmd/dep/dep.go");
        let imports = imports_of(&analyzer, &source);
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &target),
            ImportReachability::Reaches
        );
        assert!(
            analyzer
                .imported_files_from_infos(&source, &imports)
                .unwrap()
                .contains(&target)
        );
        assert!(
            analyzer
                .imported_code_units_of(&source)
                .iter()
                .any(|unit| unit.source() == &target)
        );
        // The relative-import branch also retains blank file dependencies.
        let blank = file(&analyzer, "cmd/blank.go");
        let blank_imports = imports_of(&analyzer, &blank);
        assert_eq!(
            analyzer.import_reachability(&blank, &blank_imports, &target),
            ImportReachability::Reaches
        );
        assert!(
            analyzer
                .imported_files_from_infos(&blank, &blank_imports)
                .unwrap()
                .contains(&target)
        );
        assert!(analyzer.imported_code_units_of(&blank).is_empty());
    }

    #[test]
    #[hardwon("#17042: complete source-only relative imports respect internal visibility")]
    fn complete_relative_import_respects_internal_directory() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "work/client/main.go",
                "package main\nimport \"../lib/internal/dep\"\nfunc Run() { dep.F() }\n",
            )
            .file(
                "work/lib/client.go",
                "package lib\nimport \"./internal/dep\"\nfunc Run() { dep.F() }\n",
            )
            .file("work/lib/internal/dep/dep.go", "package dep\nfunc F() {}\n")
            .build();
        let analyzer = crate::analyzer::go::GoAnalyzer::new(project.project_dyn());
        let target = file(&analyzer, "work/lib/internal/dep/dep.go");
        let paths = analyzer.workspace_path_index();
        let tables = analyzer.import_tables().unwrap();
        for (name, path, allowed) in [
            ("work/client/main.go", "../lib/internal/dep", false),
            ("work/lib/client.go", "./internal/dep", true),
        ] {
            let source = file(&analyzer, name);
            let imports = imports_of(&analyzer, &source);
            assert_eq!(paths.import_files(&source, path).contains(&target), allowed);
            assert_eq!(
                brokk_bifrost_go::imports::go_matching_import_files(&tables, &paths, &source, path)
                    .contains(&target),
                allowed
            );
            assert_eq!(
                brokk_bifrost_go::imports::go_import_matches_file(
                    &tables, &paths, &source, path, &target
                ),
                allowed
            );
            assert_eq!(
                brokk_bifrost_go::imports::go_import_file_membership(
                    &tables, &paths, &source, path, &target
                ) == Some(true),
                allowed
            );
            assert_eq!(
                analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap()
                    .contains(&target),
                allowed
            );
            assert_eq!(
                analyzer
                    .imported_code_units_of(&source)
                    .iter()
                    .any(|unit| unit.source() == &target),
                allowed
            );
            assert_eq!(
                analyzer.import_reachability(&source, &imports, &target)
                    == ImportReachability::Reaches,
                allowed
            );
        }
    }

    #[test]
    #[hardwon("#17042: same directory reachability compares the declared package clauses")]
    fn same_directory_reachability_uses_declared_clause() {
        let (_project, analyzer) = test_analyzer(&[
            ("mixed/a.go", "package alpha\nfunc Alpha() {}\n"),
            ("mixed/b.go", "package beta\nfunc Beta() {}\n"),
            ("same/base.go", "package foo_test\nfunc Base() {}\n"),
            (
                "same/internal_test.go",
                "package foo_test\nfunc Internal() {}\n",
            ),
        ]);
        let a = file(&analyzer, "mixed/a.go");
        let b = file(&analyzer, "mixed/b.go");
        let ordinary = file(&analyzer, "same/base.go");
        let internal = file(&analyzer, "same/internal_test.go");
        assert_eq!(analyzer.go_package_of(&a), analyzer.go_package_of(&b));
        assert_eq!(
            analyzer.import_reachability(&a, &[], &b),
            ImportReachability::DoesNotReach
        );
        assert_eq!(
            analyzer.import_reachability(&ordinary, &[], &internal),
            ImportReachability::Reaches
        );
    }

    #[test]
    #[hardwon("#17042: a nested module must not be routed as an ancestor module package")]
    fn complete_imports_skip_other_nested_module() {
        let (_project, analyzer) = test_analyzer(&[
            (
                "main.go",
                "package main\nimport \"example.com/app/sub\"\nfunc Run() { sub.Right() }\n",
            ),
            ("sub/go.mod", "module example.test/other\n"),
            ("sub/wrong.go", "package sub\nfunc Wrong() {}\n"),
            ("actual/go.mod", "module example.com/app/sub\n"),
            ("actual/right.go", "package sub\nfunc Right() {}\n"),
        ]);
        let source = file(&analyzer, "main.go");
        let right = file(&analyzer, "actual/right.go");
        let wrong = file(&analyzer, "sub/wrong.go");
        let paths = analyzer.workspace_path_index();
        assert!(paths.is_complete());
        assert_eq!(
            paths.import_files(&source, "example.com/app/sub"),
            vec![right.clone()]
        );
        let imports = imports_of(&analyzer, &source);
        let matches = analyzer
            .imported_files_from_infos(&source, &imports)
            .unwrap();
        assert!(matches.contains(&right));
        assert!(!matches.contains(&wrong));
        let units = analyzer.imported_code_units_of(&source);
        assert!(units.iter().any(|unit| unit.source() == &right));
        assert!(!units.iter().any(|unit| unit.source() == &wrong));
        assert!(analyzer.referencing_files_of(&right).contains(&source));
        assert!(!analyzer.referencing_files_of(&wrong).contains(&source));
    }

    #[test]
    #[hardwon("#17042: complete inventory retains all files of an exact package identity")]
    fn complete_imports_include_shared_exact_identity_and_exclude_external_tests() {
        let (_project, analyzer) = test_analyzer(&[
            (
                "main.go",
                "package main\nimport \"example.test/dep\"\nfunc Run() { dep.Right() }\n",
            ),
            ("actual/go.mod", "module example.test/dep\n"),
            ("actual/right.go", "package dep\nfunc Right() {}\n"),
            (
                "actual/internal_test.go",
                "package dep\nfunc InternalHelper() {}\n",
            ),
            (
                "actual/external_test.go",
                "package dep_test\nfunc ExternalHelper() {}\n",
            ),
            (
                "vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            (
                "vendor/example.test/dep/vendor.go",
                "package dep\nfunc Vendor() {}\n",
            ),
            (
                "third_party/example.test/dep/other.go",
                "package dep\nfunc Other() {}\n",
            ),
        ]);
        let source = file(&analyzer, "main.go");
        let right = file(&analyzer, "actual/right.go");
        let internal = file(&analyzer, "actual/internal_test.go");
        let external = file(&analyzer, "actual/external_test.go");
        let vendor = file(&analyzer, "vendor/example.test/dep/vendor.go");
        let suffix_only = file(&analyzer, "third_party/example.test/dep/other.go");
        assert!(analyzer.workspace_path_index().is_complete());
        // A vendor listing gives this file the same canonical import path as
        // the selected module. The legacy exact table retains both files.
        assert_eq!(
            analyzer.go_package_of(&vendor).as_deref(),
            Some("example.test/dep")
        );
        assert_eq!(
            analyzer.go_package_of(&right).as_deref(),
            Some("example.test/dep")
        );
        let imports = imports_of(&analyzer, &source);
        let matches = analyzer
            .imported_files_from_infos(&source, &imports)
            .unwrap();
        assert!(matches.contains(&right));
        assert!(matches.contains(&internal));
        assert!(!matches.contains(&external));
        assert!(matches.contains(&vendor));
        assert!(!matches.contains(&suffix_only));
        assert_ne!(
            analyzer.import_reachability(&source, &imports, &external),
            ImportReachability::Reaches
        );
        let units = analyzer.imported_code_units_of(&source);
        assert!(units.iter().any(|unit| unit.source() == &right));
        assert!(!units.iter().any(|unit| unit.source() == &external));
        assert!(units.iter().any(|unit| unit.source() == &vendor));
        assert!(!units.iter().any(|unit| unit.source() == &suffix_only));
        assert!(analyzer.referencing_files_of(&right).contains(&source));
        assert!(!analyzer.referencing_files_of(&external).contains(&source));
        assert!(analyzer.referencing_files_of(&vendor).contains(&source));
        assert!(
            !analyzer
                .referencing_files_of(&suffix_only)
                .contains(&source)
        );
    }

    #[test]
    #[hardwon("#17042: external tests must not leak through complete suffix imports")]
    fn complete_suffix_import_excludes_external_test_package() {
        let (_project, analyzer) = test_analyzer(&[
            (
                "main.go",
                "package main\nimport \"example.test/dep\"\nfunc Run() { dep.Run() }\n",
            ),
            (
                "third_party/example.test/dep/dep.go",
                "package dep\nfunc Run() {}\n",
            ),
            (
                "third_party/example.test/dep/internal_test.go",
                "package dep\nfunc Internal() {}\n",
            ),
            (
                "third_party/example.test/dep/external_test.go",
                "package dep_test\nfunc External() {}\n",
            ),
        ]);
        let source = file(&analyzer, "main.go");
        let ordinary = file(&analyzer, "third_party/example.test/dep/dep.go");
        let internal = file(&analyzer, "third_party/example.test/dep/internal_test.go");
        let external = file(&analyzer, "third_party/example.test/dep/external_test.go");
        assert!(analyzer.workspace_path_index().is_complete());
        let imports = imports_of(&analyzer, &source);
        let matched = analyzer
            .imported_files_from_infos(&source, &imports)
            .unwrap();
        assert!(matched.contains(&ordinary));
        assert!(matched.contains(&internal));
        assert!(!matched.contains(&external));
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &external),
            ImportReachability::DoesNotReach
        );
        let units = analyzer.imported_code_units_of(&source);
        assert!(units.iter().any(|unit| unit.source() == &ordinary));
        assert!(!units.iter().any(|unit| unit.source() == &external));
        assert!(analyzer.referencing_files_of(&ordinary).contains(&source));
        assert!(!analyzer.referencing_files_of(&external).contains(&source));
    }

    #[test]
    #[hardwon("#17042: provisional directory names must not join confirmed import packages")]
    fn historical_import_collision_keeps_confirmed_package_only() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, Project, ProjectBuildAuthority, ProjectFileSnapshot,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use std::collections::BTreeSet;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;

        struct Historical(FileSetProject);
        impl Project for Historical {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                // The wrapped file set stands for a complete historical listing.
                Ok(
                    brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing::new(
                        std::sync::Arc::new(self.all_files()?),
                        std::sync::Arc::default(),
                    ),
                )
            }
            fn configuration_listing_omissions_complete(&self) -> bool {
                true
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                self.0.lookup_literal(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectFileSnapshot> {
                // Compare paths, not strings: a Windows relative path is
                // spelled with `\`.
                if [
                    Path::new("unreadable/go.mod"),
                    Path::new("vendorblocked/vendor/modules.txt"),
                ]
                .contains(&file.rel_path())
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "fixture manifest denied",
                    ));
                }
                std::fs::read(file.abs_path()).map(ProjectFileSnapshot::disk)
            }
            fn build_authority(&self) -> ProjectBuildAuthority<'_> {
                ProjectBuildAuthority::MissingRevision
            }
        }
        let repo = tempfile::tempdir().unwrap();
        let files = [
            (
                "main.go",
                "package main\nimport \"example.test/dep\"\nfunc Main() { dep.Confirmed() }\n",
            ),
            (
                "cmd/main.go",
                "package main\nimport \"example.test/dep\"\nfunc Run() { dep.Confirmed() }\n",
            ),
            (
                "cmd/confirmed.go",
                "package main\nimport \"example.test/root/sub\"\nfunc ConfirmedImport() { sub.Right() }\n",
            ),
            (
                "cmd/unresolved.go",
                "package main\nimport \"example.test/unobserved\"\nfunc Unresolved() {}\n",
            ),
            (
                "cmd/relative.go",
                "package main\nimport \"./localdep\"\nfunc Relative() {}\n",
            ),
            (
                "cmd/near.go",
                "package main\nimport \"example.test/good\"\nfunc Near() {}\n",
            ),
            (
                "cmd/miss.go",
                "package main\nimport \"./nothing\"\nfunc Miss() {}\n",
            ),
            (
                "cmd/blocked.go",
                "package main\nimport \"../private/internal/lib\"\nfunc Blocked() { lib.Hidden() }\n",
            ),
            (
                "private/internal/lib/lib.go",
                "package lib\nfunc Hidden() {}\n",
            ),
            ("cmd/localdep/dep.go", "package localdep\nfunc Local() {}\n"),
            (
                "cmd/vendor/example.test/good/good.go",
                "package good\nfunc Good() {}\n",
            ),
            ("cmd/vendor/example.test/good/empty.go", "package good\n"),
            (
                "cmd/platform_client.go",
                "package main\nimport \"./platform\"\nfunc PlatformClient() {}\n",
            ),
            (
                "cmd/platform/dep_linux.go",
                "package alpha\nfunc Linux() {}\n",
            ),
            (
                "cmd/platform/helper_linux.go",
                "package alpha\nfunc LinuxHelper() {}\n",
            ),
            (
                "cmd/platform/dep_windows.go",
                "package beta\nfunc Windows() {}\n",
            ),
            (
                "cmd/platform/other_test.go",
                "package gamma\nfunc OnlyTest() {}\n",
            ),
            ("cmd/helper.go", "package main\nfunc Helper() {}\n"),
            ("cmd/conflict.go", "package other\nfunc Conflict() {}\n"),
            (
                "cmd/vendor/example.test/dep/external_test.go",
                "package dep_test\nfunc NearExternal() {}\n",
            ),
            (
                "example.test/only/only_test.go",
                "package only_test\nfunc Only() {}\n",
            ),
            ("nested/go.mod", "module example.test/dep\n"),
            ("nested/dep.go", "package dep\nfunc Confirmed() {}\n"),
            ("sub/go.mod", "module example.test/other\n"),
            ("sub/wrong.go", "package sub\nfunc Wrong() {}\n"),
            ("real/go.mod", "module example.test/root/sub\n"),
            ("real/right.go", "package sub\nfunc Right() {}\n"),
            (
                "example.test/dep/dep.go",
                "package dep\nfunc Unrelated() {}\n",
            ),
        ];
        for (path, source) in files {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let project = Historical(
            FileSetProject::new(repo.path(), files.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        );
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(project));
        let source = file(&analyzer, "cmd/main.go");
        let confirmed = file(&analyzer, "nested/dep.go");
        let provisional = file(&analyzer, "example.test/dep/dep.go");
        let near_external = file(&analyzer, "cmd/vendor/example.test/dep/external_test.go");
        let paths = analyzer.workspace_path_index();
        assert_eq!(
            paths.canonical_package_name(&confirmed, "dep"),
            "example.test/dep"
        );
        assert_eq!(
            paths.canonical_package_name(&provisional, "dep"),
            "example.test/dep"
        );
        let real = file(&analyzer, "real/right.go");
        assert_eq!(
            paths.import_files(&source, "example.test/root/sub"),
            vec![real.clone()]
        );
        let confirmed_importer = file(&analyzer, "cmd/confirmed.go");
        let confirmed_imports = imports_of(&analyzer, &confirmed_importer);
        assert!(
            analyzer
                .historical_import_route(&confirmed_importer, "example.test/root/sub")
                .unwrap()
                .uncertain
        );
        assert!(
            analyzer
                .historical_import_route(&confirmed_importer, "./localdep")
                .unwrap()
                .uncertain
        );
        assert!(
            analyzer
                .historical_import_route(&confirmed_importer, "example.test/good")
                .unwrap()
                .uncertain
        );
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let files = analyzer
                .imported_files_from_infos(&confirmed_importer, &confirmed_imports)
                .unwrap();
            assert!(files.contains(&real));
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&confirmed_importer);
            assert!(units.iter().any(|unit| unit.source() == &real));
            assert!(scope.read_completion().is_err());
        }
        let platform_client = file(&analyzer, "cmd/platform_client.go");
        let linux = file(&analyzer, "cmd/platform/dep_linux.go");
        let linux_helper = file(&analyzer, "cmd/platform/helper_linux.go");
        let windows = file(&analyzer, "cmd/platform/dep_windows.go");
        let test_only = file(&analyzer, "cmd/platform/other_test.go");
        let platform_imports = imports_of(&analyzer, &platform_client);
        assert_eq!(
            analyzer.import_reachability(&linux, &[], &windows),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&linux, &[], &linux_helper),
            ImportReachability::Reaches
        );
        assert_eq!(
            analyzer.import_reachability(&platform_client, &platform_imports, &windows),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&platform_client, &platform_imports, &linux),
            ImportReachability::Unknown
        );
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let imported = analyzer
                .imported_files_from_infos(&platform_client, &platform_imports)
                .unwrap();
            assert!(imported.contains(&linux));
            assert!(imported.contains(&linux_helper));
            assert!(imported.contains(&windows));
            assert!(!imported.contains(&test_only));
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&platform_client);
            assert!(units.iter().any(|unit| unit.source() == &linux));
            assert!(units.iter().any(|unit| unit.source() == &linux_helper));
            assert!(units.iter().any(|unit| unit.source() == &windows));
            assert!(!units.iter().any(|unit| unit.source() == &test_only));
            assert!(scope.read_completion().is_err());
        }
        for target in [&linux, &linux_helper, &windows] {
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert!(
                    analyzer
                        .referencing_files_of(target)
                        .contains(&platform_client)
                );
                assert!(scope.read_completion().is_err());
            }
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                !analyzer
                    .referencing_files_of(&test_only)
                    .contains(&platform_client)
            );
            assert!(scope.read_completion().is_err());
        }
        let unresolved = file(&analyzer, "cmd/unresolved.go");
        let unresolved_imports = imports_of(&analyzer, &unresolved);
        let route = analyzer
            .historical_import_route(&unresolved, "example.test/unobserved")
            .unwrap();
        assert!(route.uncertain && route.representatives.is_empty());
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                analyzer
                    .imported_files_from_infos(&unresolved, &unresolved_imports)
                    .is_none()
            );
            assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                if message.contains("Go import authority unavailable"))));
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(analyzer.imported_code_units_of(&unresolved).is_empty());
            assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                if message.contains("Go import authority unavailable"))));
            assert!(scope.read_completion().is_err());
        }
        // A blank import still establishes package files even when another
        // route is unavailable; input order cannot erase those positives.
        let importer = file(&analyzer, "cmd/near.go");
        let empty = file(&analyzer, "cmd/vendor/example.test/good/empty.go");
        let mut known = imports_of(&analyzer, &importer).remove(0);
        known.alias = Some("_".into());
        let unknown = unresolved_imports[0].clone();
        for imports in [vec![known.clone(), unknown.clone()], vec![unknown, known]] {
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let imported = analyzer
                    .imported_files_from_infos(&importer, &imports)
                    .unwrap();
                assert!(imported.contains(&empty));
                assert!(scope.read_completion().is_err());
            }
        }
        let mut another_unknown = unresolved_imports[0].clone();
        another_unknown.path.as_mut().unwrap().segments =
            vec!["example.test".into(), "another".into()];
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        assert!(
            analyzer
                .imported_files_from_infos(
                    &importer,
                    &[unresolved_imports[0].clone(), another_unknown]
                )
                .is_none()
        );
        for path in ["example.test/unobserved", "example.test/another"] {
            assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                if message.contains(path))));
        }
        drop(scope);
        for (source_path, target_path) in [
            ("cmd/relative.go", "cmd/localdep/dep.go"),
            ("cmd/near.go", "cmd/vendor/example.test/good/good.go"),
        ] {
            let importer = file(&analyzer, source_path);
            let target = file(&analyzer, target_path);
            let imported = analyzer
                .imported_files_from_infos(&importer, &imports_of(&analyzer, &importer))
                .unwrap();
            assert!(imported.contains(&target));
        }
        let miss = file(&analyzer, "cmd/miss.go");
        let miss_imports = imports_of(&analyzer, &miss);
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                analyzer
                    .imported_files_from_infos(&miss, &miss_imports)
                    .is_none()
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(analyzer.imported_code_units_of(&miss).is_empty());
            assert!(scope.read_completion().is_err());
        }
        let blocked = file(&analyzer, "cmd/blocked.go");
        let hidden = file(&analyzer, "private/internal/lib/lib.go");
        let blocked_imports = imports_of(&analyzer, &blocked);
        let route = analyzer
            .historical_import_route(&blocked, "../private/internal/lib")
            .unwrap();
        assert!(route.uncertain && route.representatives.is_empty());
        assert_eq!(
            route.refusal,
            Some(brokk_bifrost_go::packages::HistoricalGoImportRefusal::InternalVisibility)
        );
        assert_eq!(
            analyzer.import_reachability(&blocked, &blocked_imports, &hidden),
            ImportReachability::Unknown
        );
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                analyzer
                    .imported_files_from_infos(&blocked, &blocked_imports)
                    .is_none()
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                !analyzer
                    .imported_code_units_of(&blocked)
                    .iter()
                    .any(|unit| unit.source() == &hidden)
            );
            assert!(scope.read_completion().is_err());
        }
        let imports = imports_of(&analyzer, &source);
        let helper = file(&analyzer, "cmd/helper.go");
        let only_test = file(&analyzer, "example.test/only/only_test.go");
        let conflict = file(&analyzer, "cmd/conflict.go");
        assert_eq!(
            analyzer.import_reachability(&source, &[], &conflict),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&source, &[], &helper),
            ImportReachability::Reaches
        );
        assert_eq!(
            analyzer.import_reachability(&source, &[], &provisional),
            ImportReachability::DoesNotReach
        );
        let mut established = imports[0].clone();
        established.path.as_mut().unwrap().segments =
            vec!["example.test".into(), "root".into(), "sub".into()];
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert_eq!(
                analyzer.import_reachability(&source, &[established.clone()], &real),
                ImportReachability::Unknown
            );
            assert!(scope.read_completion().is_err());
        }
        assert_eq!(
            analyzer.import_reachability(&source, &[established.clone()], &provisional),
            ImportReachability::Unknown
        );
        let mut relative_import = imports[0].clone();
        relative_import.path.as_mut().unwrap().segments = vec![".".into(), "localdep".into()];
        assert_eq!(
            analyzer.import_reachability(&source, &[relative_import.clone()], &provisional),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &confirmed),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &provisional),
            ImportReachability::Unknown
        );
        let mut only_import = imports[0].clone();
        only_import.path.as_mut().unwrap().segments = vec!["example.test".into(), "only".into()];
        assert_eq!(
            analyzer.import_reachability(&source, &[only_import], &only_test),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &near_external),
            ImportReachability::Unknown
        );
        let mut malformed = imports[0].clone();
        malformed.path = None;
        assert_eq!(
            analyzer.import_reachability(&source, &[malformed], &provisional),
            ImportReachability::Unknown
        );
        let mut missing = imports[0].clone();
        missing.path.as_mut().unwrap().segments = vec!["example.test".into(), "missing".into()];
        assert_eq!(
            analyzer.import_reachability(&source, &[missing], &provisional),
            ImportReachability::Unknown
        );
        let before = analyzer.full_hydration_count_for_test();
        assert_eq!(
            analyzer.import_reachability(&source, &[], &provisional),
            ImportReachability::DoesNotReach
        );
        assert_eq!(
            analyzer.import_reachability(&source, &[relative_import], &provisional),
            ImportReachability::Unknown
        );
        assert_eq!(analyzer.full_hydration_count_for_test(), before);
        assert!(paths.import_files(&source, "example.test/dep").is_empty());
        assert!(
            paths
                .unavailable_import_targets(&source, "example.test/dep")
                .any(|file| file == &near_external)
        );
        assert!(
            analyzer
                .imported_files_from_infos(&source, &imports)
                .is_none()
        );
        let tables = analyzer.import_tables().unwrap();
        for target in [&confirmed, &provisional, &near_external] {
            assert!(!brokk_bifrost_go::imports::go_import_matches_file(
                &tables,
                &paths,
                &source,
                "example.test/dep",
                target
            ));
        }
        let units = analyzer.imported_code_units_of(&source);
        assert!(!units.iter().any(|unit| unit.source() == &confirmed));
        assert!(!units.iter().any(|unit| unit.source() == &provisional));
        assert!(!analyzer.referencing_files_of(&confirmed).contains(&source));

        // A routed vendor directory shadows both the confirmed module and a
        // provisional literal directory, even though all three names match.
        let vendor_file = repo.path().join("vendor/example.test/dep/dep.go");
        std::fs::create_dir_all(vendor_file.parent().unwrap()).unwrap();
        std::fs::write(&vendor_file, "package dep\nfunc Vendor() {}\n").unwrap();
        std::fs::write(
            vendor_file.parent().unwrap().join("internal_test.go"),
            "package dep\nfunc InternalTestHelper() {}\n",
        )
        .unwrap();
        std::fs::write(
            vendor_file.parent().unwrap().join("external_test.go"),
            "package dep_test\nfunc ExternalTestHelper() {}\n",
        )
        .unwrap();
        let listing = repo.path().join("vendor/modules.txt");
        std::fs::write(&listing, "# example.test/dep v1.0.0\nexample.test/dep\n").unwrap();
        let selected = files.iter().map(|(path, _)| PathBuf::from(path)).chain([
            PathBuf::from("vendor/modules.txt"),
            PathBuf::from("vendor/example.test/dep/dep.go"),
            PathBuf::from("vendor/example.test/dep/internal_test.go"),
            PathBuf::from("vendor/example.test/dep/external_test.go"),
        ]);
        let project = Historical(
            FileSetProject::new(repo.path(), selected).with_missing_revision_build_authority(),
        );
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(project));
        let source = file(&analyzer, "cmd/main.go");
        let vendor = file(&analyzer, "vendor/example.test/dep/dep.go");
        let internal_test = file(&analyzer, "vendor/example.test/dep/internal_test.go");
        let external_test = file(&analyzer, "vendor/example.test/dep/external_test.go");
        let confirmed = file(&analyzer, "nested/dep.go");
        let provisional = file(&analyzer, "example.test/dep/dep.go");
        let near_external = file(&analyzer, "cmd/vendor/example.test/dep/external_test.go");
        let paths = analyzer.workspace_path_index();
        assert_eq!(
            paths.canonical_package_name(&vendor, "dep"),
            "vendor/example.test/dep"
        );
        assert_eq!(
            paths.canonical_package_name(&provisional, "dep"),
            "example.test/dep"
        );
        let imports = imports_of(&analyzer, &source);
        assert!(paths.import_files(&source, "example.test/dep").is_empty());
        assert!(
            paths
                .unavailable_import_targets(&source, "example.test/dep")
                .any(|file| file == &near_external)
        );
        assert!(
            analyzer
                .imported_files_from_infos(&source, &imports)
                .is_none()
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &vendor),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &internal_test),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &external_test),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &near_external),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &confirmed),
            ImportReachability::Unknown
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &provisional),
            ImportReachability::Unknown
        );
        // Repeated reads must retain the incomplete route, including through
        // the imported-units and reverse-import memoization layers.
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                analyzer
                    .imported_files_from_infos(&source, &imports)
                    .is_none()
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&source);
            assert!(!units.iter().any(|unit| unit.source() == &vendor));
            assert!(!units.iter().any(|unit| unit.source() == &confirmed));
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(!analyzer.referencing_files_of(&vendor).contains(&source));
            assert!(scope.read_completion().is_err());
        }

        // An ordinary nearer package still shadows the farther copy.
        let near = repo.path().join("cmd/vendor/example.test/dep/dep.go");
        std::fs::write(&near, "package dep_test\nfunc Near() {}\n").unwrap();
        let selected = files.iter().map(|(path, _)| PathBuf::from(path)).chain([
            PathBuf::from("cmd/vendor/example.test/dep/dep.go"),
            PathBuf::from("vendor/modules.txt"),
            PathBuf::from("vendor/example.test/dep/external_test.go"),
        ]);
        let project = Historical(
            FileSetProject::new(repo.path(), selected).with_missing_revision_build_authority(),
        );
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(project));
        let source = file(&analyzer, "cmd/main.go");
        let near = file(&analyzer, "cmd/vendor/example.test/dep/dep.go");
        let internal_named_test = file(&analyzer, "cmd/vendor/example.test/dep/external_test.go");
        let farther_test = file(&analyzer, "vendor/example.test/dep/external_test.go");
        let imports = imports_of(&analyzer, &source);
        let matched = analyzer
            .imported_files_from_infos(&source, &imports)
            .unwrap();
        assert!(matched.contains(&near));
        assert!(matched.contains(&internal_named_test));
        assert!(!matched.contains(&farther_test));
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &farther_test),
            ImportReachability::Unknown
        );
        let units = analyzer.imported_code_units_of(&source);
        assert!(
            units
                .iter()
                .any(|unit| unit.source() == &internal_named_test)
        );
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &internal_named_test),
            ImportReachability::Unknown
        );

        // Both source and target have selected own manifests. A target with
        // only a selected test file still leaves the module route incomplete.
        let modules = tempfile::tempdir().unwrap();
        let module_files = [
            ("go.mod", "module example.test/app\n"),
            (
                "main.go",
                "package main\nimport \"example.test/dep\"\nfunc Use() { dep.F() }\n",
            ),
            ("dep/go.mod", "module example.test/dep\n"),
            ("dep/only_test.go", "package dep_test\nfunc Only() {}\n"),
            ("confirmed/go.mod", "module example.test/dep\n"),
            ("confirmed/dep.go", "package dep\nfunc F() {}\n"),
        ];
        for (path, source) in module_files {
            let path = modules.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        for include_positive in [false, true] {
            let selected = module_files
                .iter()
                .filter(|(path, _)| include_positive || !path.starts_with("confirmed/"))
                .map(|(path, _)| PathBuf::from(path));
            let project = Historical(
                FileSetProject::new(modules.path(), selected)
                    .with_missing_revision_build_authority(),
            );
            let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(project));
            let source = file(&analyzer, "main.go");
            let witness = file(&analyzer, "dep/only_test.go");
            let route = analyzer
                .historical_import_route(&source, "example.test/dep")
                .unwrap();
            assert!(route.uncertain);
            assert_eq!(route.representatives.is_empty(), !include_positive);
            assert!(route.unavailable.contains(&witness));
            let imports = imports_of(&analyzer, &source);
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let matched = analyzer.imported_files_from_infos(&source, &imports);
                if include_positive {
                    let confirmed = file(&analyzer, "confirmed/dep.go");
                    assert!(matched.unwrap().contains(&confirmed));
                } else {
                    assert!(matched.is_none());
                }
                assert!(scope.read_completion().is_err());
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let units = analyzer.imported_code_units_of(&source);
                if include_positive {
                    let confirmed = file(&analyzer, "confirmed/dep.go");
                    assert!(units.iter().any(|unit| unit.source() == &confirmed));
                } else {
                    assert!(units.is_empty());
                }
                assert!(scope.read_completion().is_err());
            }
        }

        // Two selected module roots may claim the same import path. Both
        // provide positive files, but neither is an established unique route.
        let competing = tempfile::tempdir().unwrap();
        let competing_files = [
            ("go.mod", "module example.test/app\n"),
            (
                "main.go",
                "package main\nimport \"example.test/dep\"\nfunc Use() { dep.First() }\n",
            ),
            (
                "dot.go",
                "package main\nimport . \"example.test/dep\"\nfunc Dot() { Second() }\n",
            ),
            ("first/go.mod", "module example.test/dep\n"),
            ("first/dep.go", "package dep\nfunc First() {}\n"),
            ("second/go.mod", "module example.test/dep\n"),
            ("second/dep.go", "package dep\nfunc Second() {}\n"),
        ];
        for (path, source) in competing_files {
            let path = competing.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(
                competing.path(),
                competing_files.map(|(path, _)| PathBuf::from(path)),
            )
            .with_missing_revision_build_authority(),
        )));
        let source = file(&analyzer, "main.go");
        let dot = file(&analyzer, "dot.go");
        let first = file(&analyzer, "first/dep.go");
        let second = file(&analyzer, "second/dep.go");
        let imports = imports_of(&analyzer, &source);
        let route = analyzer
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain);
        for target in [&first, &second] {
            assert!(route.representatives.contains(target));
            assert_eq!(
                analyzer.import_reachability(&source, &imports, target),
                ImportReachability::Unknown
            );
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let files = analyzer
                .imported_files_from_infos(&source, &imports)
                .unwrap();
            assert!(files.contains(&first) && files.contains(&second));
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&source);
            assert!(units.iter().any(|unit| unit.source() == &first));
            assert!(units.iter().any(|unit| unit.source() == &second));
            assert!(scope.read_completion().is_err());
        }
        for target in [&first, &second] {
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert!(analyzer.referencing_files_of(target).contains(&source));
                assert!(scope.read_completion().is_err());
            }
        }
        for importer in [&source, &dot] {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let namespaces = analyzer.definition_import_namespaces(scope.token(), importer);
            assert!(namespaces.imports_incomplete);
            if importer == &dot {
                assert!(namespaces.dot_imports_incomplete);
            }
            assert!(scope.read_completion().is_err());
        }

        // An unreadable competing manifest leaves the selected known module
        // usable as a positive, but cannot establish it as the only route.
        let repo = tempfile::tempdir().unwrap();
        let fixtures = [
            ("go.mod", "module example.test/app\n"),
            (
                "main.go",
                "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
            ),
            ("known/go.mod", "module example.test/dep\n"),
            ("known/dep.go", "package dep\nfunc F() {}\n"),
            ("unreadable/go.mod", "module example.test/dep\n"),
            ("unreadable/dep.go", "package dep\nfunc Other() {}\n"),
        ];
        for (path, text) in fixtures {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(repo.path(), fixtures.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        )));
        // The selected unreadable configuration refuses this analyzer's
        // source publication; path-index tests cover the retained route.
        let source = ProjectFile::new(repo.path(), "main.go");
        assert!(!analyzer.get_analyzed_files().contains(&source));

        // A denied selected vendor listing cannot erase readable dependency
        // files or make their namespace exact.
        let repo = tempfile::tempdir().unwrap();
        let fixtures = [
            ("vendorblocked/go.mod", "module example.test/app\ngo 1.23\n"),
            (
                "vendorblocked/main.go",
                "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
            ),
            (
                "vendorblocked/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            (
                "vendorblocked/vendor/example.test/dep/dep.go",
                "package dep\nfunc F() {}\n",
            ),
        ];
        for (path, text) in fixtures {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(repo.path(), fixtures.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        )));
        let source = ProjectFile::new(repo.path(), "vendorblocked/main.go");
        // A denied configuration refuses this source publication. Path-index
        // tests cover the retained candidate without bypassing that refusal.
        assert!(!analyzer.get_analyzed_files().contains(&source));

        // A historical source-only vendor directory is a candidate without
        // proof that it is the effective vendor root, with or without a listing.
        for include_listing in [false, true] {
            let repo = tempfile::tempdir().unwrap();
            let fixtures = [
                (
                    "main.go",
                    "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
                ),
                (
                    "vendor/modules.txt",
                    "# example.test/dep v1.0.0\nexample.test/dep\n",
                ),
                (
                    "vendor/example.test/dep/dep.go",
                    "package dep\nfunc F() {}\n",
                ),
            ];
            for (path, text) in fixtures {
                if path == "vendor/modules.txt" && !include_listing {
                    continue;
                }
                let path = repo.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            let selected = fixtures
                .iter()
                .filter(|(path, _)| *path != "vendor/modules.txt" || include_listing)
                .map(|(path, _)| PathBuf::from(path));
            let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
                FileSetProject::new(repo.path(), selected).with_missing_revision_build_authority(),
            )));
            let source = file(&analyzer, "main.go");
            let target = file(&analyzer, "vendor/example.test/dep/dep.go");
            let imports = imports_of(&analyzer, &source);
            let route = analyzer
                .historical_import_route(&source, "example.test/dep")
                .unwrap();
            assert!(route.uncertain && route.vendor_unconfirmed);
            assert!(route.representatives.contains(&target));
            assert_eq!(
                analyzer.import_reachability(&source, &imports, &target),
                ImportReachability::Unknown
            );
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let files = analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap();
                assert!(files.contains(&target));
                assert!(scope.read_completion().is_err());
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let units = analyzer.imported_code_units_of(&source);
                assert!(units.iter().any(|unit| unit.source() == &target));
                assert!(scope.read_completion().is_err());
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert!(analyzer.referencing_files_of(&target).contains(&source));
                assert!(scope.read_completion().is_err());
            }
        }

        // Missing or nonconfirming listings leave the same uncertainty;
        // a listing that confirms the package is an established control.
        for (include_listing, listed) in [(false, false), (true, false), (true, true)] {
            let repo = tempfile::tempdir().unwrap();
            let listing = if listed {
                "# example.test/dep v1.0.0\nexample.test/dep\n"
            } else {
                "# example.test/other v1.0.0\nexample.test/other\n"
            };
            let fixtures = [
                ("go.mod", "module example.test/app\ngo 1.23\n"),
                (
                    "main.go",
                    "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
                ),
                (
                    "blank.go",
                    "package main\nimport _ \"example.test/dep\"\nfunc SideEffect() {}\n",
                ),
                ("vendor/modules.txt", listing),
                ("competing/go.mod", "module example.test/dep\n"),
                ("competing/dep.go", "package dep\nfunc Other() {}\n"),
                (
                    "vendor/example.test/dep/dep.go",
                    "package dep\nfunc F() {}\n",
                ),
            ];
            for (path, text) in fixtures {
                if path == "vendor/modules.txt" && !include_listing {
                    continue;
                }
                let path = repo.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
                FileSetProject::new(
                    repo.path(),
                    fixtures
                        .iter()
                        .filter(|(path, _)| *path != "vendor/modules.txt" || include_listing)
                        .map(|(path, _)| PathBuf::from(path)),
                )
                .with_missing_revision_build_authority(),
            )));
            let source = file(&analyzer, "main.go");
            let blank = file(&analyzer, "blank.go");
            let target = file(&analyzer, "vendor/example.test/dep/dep.go");
            let competing = file(&analyzer, "competing/dep.go");
            let imports = imports_of(&analyzer, &source);
            let route = analyzer
                .historical_import_route(&source, "example.test/dep")
                .unwrap();
            assert_eq!(route.uncertain, !listed);
            assert!(route.representatives.contains(&target));
            assert_eq!(route.representatives.contains(&competing), !listed);
            for _ in 0..2 {
                for (candidate, known) in [
                    (&target, ImportReachability::Reaches),
                    (&competing, ImportReachability::DoesNotReach),
                ] {
                    let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                    assert_eq!(
                        analyzer.import_reachability(&source, &imports, candidate),
                        if listed {
                            known
                        } else {
                            ImportReachability::Unknown
                        }
                    );
                    if !listed {
                        assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                            if message.contains("example.test/dep"))));
                        assert!(scope.read_completion().is_err());
                    }
                }
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let files = analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap();
                assert!(files.contains(&target));
                assert_eq!(files.contains(&competing), !listed);
                assert_eq!(scope.read_completion().is_ok(), listed);
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let units = analyzer.imported_code_units_of(&source);
                assert!(units.iter().any(|unit| unit.source() == &target));
                assert_eq!(
                    units.iter().any(|unit| unit.source() == &competing),
                    !listed
                );
                assert_eq!(scope.read_completion().is_ok(), listed);
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert!(analyzer.referencing_files_of(&target).contains(&source));
                assert_eq!(
                    analyzer.referencing_files_of(&competing).contains(&source),
                    !listed
                );
                if !listed {
                    assert!(scope.read_completion().is_err());
                }
            }
            let blank_imports = imports_of(&analyzer, &blank);
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert_eq!(
                    analyzer.import_reachability(&blank, &blank_imports, &target),
                    if listed {
                        ImportReachability::Reaches
                    } else {
                        ImportReachability::Unknown
                    }
                );
                assert_eq!(scope.read_completion().is_ok(), listed);
            }
            let files = analyzer
                .imported_files_from_infos(&blank, &blank_imports)
                .unwrap();
            assert!(files.contains(&target));
            assert!(analyzer.imported_code_units_of(&blank).is_empty());
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let namespaces = analyzer.definition_import_namespaces(scope.token(), &source);
            assert_eq!(namespaces.imports_incomplete, !listed);
            assert_eq!(scope.read_completion().is_ok(), listed);
        }

        // A nearer unconfirmed vendor route may be ignored by the real build;
        // keep the observed farther vendor and named-module alternatives open.
        let repo = tempfile::tempdir().unwrap();
        let fixtures = [
            (
                "cmd/main.go",
                "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
            ),
            (
                "cmd/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            (
                "cmd/vendor/example.test/dep/near.go",
                "package dep\nfunc Near() {}\n",
            ),
            (
                "vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            (
                "vendor/example.test/dep/far.go",
                "package dep\nfunc Far() {}\n",
            ),
            ("alternate/go.mod", "module example.test/dep\n"),
            ("alternate/dep.go", "package dep\nfunc Alternative() {}\n"),
        ];
        for (path, text) in fixtures {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(repo.path(), fixtures.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        )));
        let source = file(&analyzer, "cmd/main.go");
        let near = file(&analyzer, "cmd/vendor/example.test/dep/near.go");
        let far = file(&analyzer, "vendor/example.test/dep/far.go");
        let alternate = file(&analyzer, "alternate/dep.go");
        let imports = imports_of(&analyzer, &source);
        let route = analyzer
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        for candidate in [&near, &far, &alternate] {
            assert!(route.representatives.contains(candidate));
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert_eq!(
                    analyzer.import_reachability(&source, &imports, candidate),
                    ImportReachability::Unknown
                );
                assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                    if message.contains("example.test/dep"))));
                assert!(scope.read_completion().is_err());
            }
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let files = analyzer
                .imported_files_from_infos(&source, &imports)
                .unwrap();
            assert!(
                [&near, &far, &alternate]
                    .iter()
                    .all(|file| files.contains(*file))
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&source);
            assert!(
                [&near, &far, &alternate]
                    .iter()
                    .all(|file| units.iter().any(|unit| unit.source() == *file))
            );
            assert!(scope.read_completion().is_err());
        }
        for candidate in [&near, &far, &alternate] {
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert!(analyzer.referencing_files_of(candidate).contains(&source));
                assert!(scope.read_completion().is_err());
            }
        }

        // A same-path module remains a candidate when the selected vendor
        // listing is missing or names an omitted vendor package. Only a
        // selected listing excluding it establishes the module route.
        for (include_listing, listed) in [(false, false), (true, false), (true, true)] {
            let repo = tempfile::tempdir().unwrap();
            let listing = if listed {
                "# example.test/dep v1.0.0\nexample.test/dep\n"
            } else {
                "# example.test/other v1.0.0\nexample.test/other\n"
            };
            let fixtures = [
                ("go.mod", "module example.test/app\ngo 1.23\n"),
                (
                    "main.go",
                    "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
                ),
                ("vendor/modules.txt", listing),
                ("alternate/go.mod", "module example.test/dep\n"),
                ("alternate/dep.go", "package dep\nfunc F() {}\n"),
            ];
            for (path, text) in fixtures {
                if path == "vendor/modules.txt" && !include_listing {
                    continue;
                }
                let path = repo.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
                FileSetProject::new(
                    repo.path(),
                    fixtures
                        .iter()
                        .filter(|(path, _)| *path != "vendor/modules.txt" || include_listing)
                        .map(|(path, _)| PathBuf::from(path)),
                )
                .with_missing_revision_build_authority(),
            )));
            let source = file(&analyzer, "main.go");
            let alternate = file(&analyzer, "alternate/dep.go");
            let imports = imports_of(&analyzer, &source);
            let route = analyzer
                .historical_import_route(&source, "example.test/dep")
                .unwrap();
            let uncertain = !include_listing || listed;
            assert!(route.representatives.contains(&alternate));
            assert_eq!(route.uncertain, uncertain);
            assert_eq!(route.vendor_unconfirmed, uncertain);
            assert_eq!(
                analyzer.import_reachability(&source, &imports, &alternate),
                if uncertain {
                    ImportReachability::Unknown
                } else {
                    ImportReachability::Reaches
                }
            );
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let files = analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap();
                assert!(files.contains(&alternate));
                assert_eq!(scope.read_completion().is_err(), uncertain);
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let units = analyzer.imported_code_units_of(&source);
                assert!(units.iter().any(|unit| unit.source() == &alternate));
                assert_eq!(scope.read_completion().is_err(), uncertain);
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let namespaces = analyzer.definition_import_namespaces(scope.token(), &source);
                assert_eq!(namespaces.imports_incomplete, uncertain);
                assert_eq!(scope.read_completion().is_err(), uncertain);
            }
        }

        // An enclosing module and its nonmatching listing do not prove the
        // caller has no omitted nearer module and nearer vendor directory.
        let repo = tempfile::tempdir().unwrap();
        let fixtures = [
            ("go.mod", "module example.test/app\ngo 1.23\n"),
            (
                "cmd/main.go",
                "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
            ),
            (
                "vendor/modules.txt",
                "# example.test/other v1.0.0\nexample.test/other\n",
            ),
            ("alternate/go.mod", "module example.test/dep\n"),
            ("alternate/dep.go", "package dep\nfunc F() {}\n"),
        ];
        for (path, text) in fixtures {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(repo.path(), fixtures.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        )));
        let source = file(&analyzer, "cmd/main.go");
        let alternate = file(&analyzer, "alternate/dep.go");
        let imports = imports_of(&analyzer, &source);
        let route = analyzer
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert!(route.representatives.contains(&alternate));
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert_eq!(
                analyzer.import_reachability(&source, &imports, &alternate),
                ImportReachability::Unknown
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap()
                    .contains(&alternate)
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                analyzer
                    .imported_code_units_of(&source)
                    .iter()
                    .any(|unit| unit.source() == &alternate)
            );
            assert!(scope.read_completion().is_err());
        }

        // An omitted nearer manifest can change the effective vendor root,
        // even when the selected listing itself confirms the dependency.
        for (near, own_manifest) in [(true, false), (true, true), (false, false)] {
            let repo = tempfile::tempdir().unwrap();
            let fixtures = [
                ("go.mod", "module example.test/root\ngo 1.23\n"),
                ("cmd/go.mod", "module example.test/cmd\ngo 1.23\n"),
                (
                    "cmd/main.go",
                    "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
                ),
                (
                    "cmd/vendor/modules.txt",
                    "# example.test/dep v1.0.0\nexample.test/dep\n",
                ),
                (
                    "cmd/vendor/example.test/dep/dep.go",
                    "package dep\nfunc F() {}\n",
                ),
                (
                    "vendor/modules.txt",
                    "# example.test/dep v1.0.0\nexample.test/dep\n",
                ),
                (
                    "vendor/example.test/dep/dep.go",
                    "package dep\nfunc F() {}\n",
                ),
            ];
            for (path, text) in fixtures {
                let path = repo.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            let selected = fixtures
                .iter()
                .filter(|(path, _)| {
                    (*path != "cmd/go.mod" || own_manifest)
                        && (!path.starts_with("cmd/vendor/") || near)
                })
                .map(|(path, _)| PathBuf::from(path));
            let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
                FileSetProject::new(repo.path(), selected).with_missing_revision_build_authority(),
            )));
            let source = file(&analyzer, "cmd/main.go");
            let target = file(
                &analyzer,
                if near {
                    "cmd/vendor/example.test/dep/dep.go"
                } else {
                    "vendor/example.test/dep/dep.go"
                },
            );
            let imports = imports_of(&analyzer, &source);
            let route = analyzer
                .historical_import_route(&source, "example.test/dep")
                .unwrap();
            assert!(route.representatives.contains(&target));
            assert_eq!(route.uncertain, !own_manifest);
            assert_eq!(
                analyzer.import_reachability(&source, &imports, &target),
                if own_manifest {
                    ImportReachability::Reaches
                } else {
                    ImportReachability::Unknown
                }
            );
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let files = analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap();
                assert!(files.contains(&target));
                assert_eq!(scope.read_completion().is_ok(), own_manifest);
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let units = analyzer.imported_code_units_of(&source);
                assert!(units.iter().any(|unit| unit.source() == &target));
                assert_eq!(scope.read_completion().is_ok(), own_manifest);
            }
        }

        // A vendor tree outside a selected caller module cannot displace a
        // separately selected module with the requested import path.
        for (own_vendor, outer_listing) in [(false, false), (false, true), (true, true)] {
            let repo = tempfile::tempdir().unwrap();
            let fixtures = [
                ("go.mod", "module example.test/root\ngo 1.23\n"),
                ("cmd/go.mod", "module example.test/cmd\ngo 1.23\n"),
                (
                    "cmd/main.go",
                    "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
                ),
                ("alternate/go.mod", "module example.test/dep\n"),
                ("alternate/dep.go", "package dep\nfunc F() {}\n"),
                (
                    "vendor/modules.txt",
                    "# example.test/dep v1.0.0\nexample.test/dep\n",
                ),
                (
                    "vendor/example.test/dep/dep.go",
                    "package dep\nfunc Outer() {}\n",
                ),
                (
                    "cmd/vendor/modules.txt",
                    "# example.test/dep v1.0.0\nexample.test/dep\n",
                ),
                (
                    "cmd/vendor/example.test/dep/dep.go",
                    "package dep\nfunc Local() {}\n",
                ),
            ];
            for (path, text) in fixtures {
                let path = repo.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            let selected = fixtures
                .iter()
                .filter(|(path, _)| {
                    (*path != "vendor/modules.txt" || outer_listing)
                        && (!path.starts_with("cmd/vendor/") || own_vendor)
                })
                .map(|(path, _)| PathBuf::from(path));
            let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
                FileSetProject::new(repo.path(), selected).with_missing_revision_build_authority(),
            )));
            let source = file(&analyzer, "cmd/main.go");
            let outer = file(&analyzer, "vendor/example.test/dep/dep.go");
            let alternate = file(&analyzer, "alternate/dep.go");
            let selected_target = if own_vendor {
                file(&analyzer, "cmd/vendor/example.test/dep/dep.go")
            } else {
                alternate.clone()
            };
            let imports = imports_of(&analyzer, &source);
            let route = analyzer
                .historical_import_route(&source, "example.test/dep")
                .unwrap();
            assert!(route.representatives.contains(&selected_target));
            assert!(!route.representatives.contains(&outer));
            if own_vendor {
                assert!(!route.uncertain && !route.vendor_unconfirmed);
                assert_eq!(
                    analyzer.import_reachability(&source, &imports, &selected_target),
                    ImportReachability::Reaches
                );
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let files = analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap();
                assert!(files.contains(&selected_target));
                assert!(!files.contains(&outer));
                if route.uncertain {
                    assert!(scope.read_completion().is_err());
                }
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let units = analyzer.imported_code_units_of(&source);
                assert!(units.iter().any(|unit| unit.source() == &selected_target));
                assert!(!units.iter().any(|unit| unit.source() == &outer));
                if route.uncertain {
                    assert!(scope.read_completion().is_err());
                }
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert!(
                    analyzer
                        .referencing_files_of(&selected_target)
                        .contains(&source)
                );
                assert!(!analyzer.referencing_files_of(&outer).contains(&source));
                // The proven own-root route need not record a read gap just
                // because a historical workspace cannot cache the index.
                if route.uncertain {
                    assert!(scope.read_completion().is_err());
                }
            }
        }

        // Selected enclosing manifests prohibit both forms of relative
        // dependency import even when the manifest is unnamed or invalid.
        for manifest in [
            "module example.test/root\n",
            "go 1.22\n",
            "module invalid extra\n",
        ] {
            let module_mode = tempfile::tempdir().unwrap();
            let fixtures = [
                ("go.mod", manifest),
                ("cmd/go.mod", "module example.test/cmd\ngo 1.23\n"),
                (
                    "cmd/vendor/modules.txt",
                    "# example.test/good v1.0.0\nexample.test/good\n",
                ),
                (
                    "cmd/main.go",
                    "package main\nimport (\"./dep\"; \"../dep\")\nfunc Use() {}\n",
                ),
                (
                    "cmd/blank.go",
                    "package main\nimport _ \"./dep\"\nfunc Blank() {}\n",
                ),
                ("cmd/dep/dep.go", "package dep\nfunc Near() {}\n"),
                ("cmd/vendor/example.test/good/good.go", "package good\n"),
                ("dep/dep.go", "package dep\nfunc Parent() {}\n"),
            ];
            for (path, source) in fixtures {
                let path = module_mode.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, source).unwrap();
            }
            let project = Historical(
                FileSetProject::new(
                    module_mode.path(),
                    fixtures.map(|(path, _)| PathBuf::from(path)),
                )
                .with_missing_revision_build_authority(),
            );
            let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(project));
            let source = file(&analyzer, "cmd/main.go");
            let near = file(&analyzer, "cmd/dep/dep.go");
            let parent = file(&analyzer, "dep/dep.go");
            let imports = imports_of(&analyzer, &source);
            let blank = file(&analyzer, "cmd/blank.go");
            let blank_imports = imports_of(&analyzer, &blank);
            assert_eq!(
                analyzer.import_reachability(&blank, &blank_imports, &near),
                ImportReachability::Unknown
            );
            let blank_scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(analyzer.imported_code_units_of(&blank).is_empty());
            assert!(blank_scope.read_completion().is_err());
            drop(blank_scope);
            let good = file(&analyzer, "cmd/vendor/example.test/good/good.go");
            let refused = imports[0].clone();
            let mut known = refused.clone();
            known.path.as_mut().unwrap().segments = vec!["example.test".into(), "good".into()];
            let known_route = analyzer
                .historical_import_route(&source, "example.test/good")
                .unwrap();
            assert!(!known_route.uncertain && !known_route.vendor_unconfirmed);
            assert!(known_route.representatives.contains(&good));
            let refused_path = brokk_bifrost_go::imports::go_import_path(&refused).unwrap();
            for mixed in [[refused.clone(), known.clone()], [known, refused]] {
                for _ in 0..2 {
                    let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                    assert_eq!(
                        analyzer.import_reachability(&source, &mixed, &good),
                        ImportReachability::Reaches
                    );
                    assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                        if message.contains("Go relative import refused in module mode") && message.contains(&refused_path))));
                    assert!(scope.read_completion().is_err());
                }
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert_eq!(
                    analyzer.import_reachability(&source, &mixed, &source),
                    ImportReachability::Reaches
                );
                assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                    if message.contains("Go relative import refused in module mode") && message.contains(&refused_path))));
                assert!(scope.read_completion().is_err());
            }
            assert_eq!(imports.len(), 2);
            let paths = analyzer.workspace_path_index();
            assert!(paths.historical_has_selected_module_manifest(&source));
            assert_eq!(paths.import_files(&source, "./dep"), vec![near.clone()]);
            for (written, target) in [("./dep", &near), ("../dep", &parent)] {
                let import = imports
                    .iter()
                    .find(|import| {
                        brokk_bifrost_go::imports::go_import_path(import).as_deref()
                            == Some(written)
                    })
                    .unwrap();
                assert_eq!(
                    analyzer.import_reachability(&source, std::slice::from_ref(import), target),
                    ImportReachability::Unknown
                );
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert!(
                    analyzer
                        .imported_files_from_infos(&source, &imports)
                        .is_none()
                );
                assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                    if message.contains("Go relative import refused in module mode"))));
                assert!(scope.read_completion().is_err());
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let units = analyzer.imported_code_units_of(&source);
                assert!(
                    !units
                        .iter()
                        .any(|unit| unit.source() == &near || unit.source() == &parent)
                );
                assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                    if message.contains("Go relative import refused in module mode"))));
                assert!(scope.read_completion().is_err());
            }
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(!analyzer.referencing_files_of(&near).contains(&source));
            assert!(scope.read_completion().is_err());
        }

        // A historical nonrelative miss remains open even when the caller is
        // the only selected source and its own module metadata is known.
        for own_manifest in [false, true] {
            let repo = tempfile::tempdir().unwrap();
            let source_text = "package main\nimport \"example.test/missing\"\nfunc Run() {}\n";
            std::fs::write(repo.path().join("main.go"), source_text).unwrap();
            let mut selected = vec![PathBuf::from("main.go")];
            if own_manifest {
                std::fs::write(repo.path().join("go.mod"), "module example.test/app\n").unwrap();
                selected.push(PathBuf::from("go.mod"));
            }
            let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
                FileSetProject::new(repo.path(), selected).with_missing_revision_build_authority(),
            )));
            let source = file(&analyzer, "main.go");
            let imports = imports_of(&analyzer, &source);
            let route = analyzer
                .historical_import_route(&source, "example.test/missing")
                .unwrap();
            assert!(route.uncertain && route.representatives.is_empty());
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert!(
                    analyzer
                        .imported_files_from_infos(&source, &imports)
                        .is_none()
                );
                assert!(scope.read_completion().is_err());
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                assert!(analyzer.imported_code_units_of(&source).is_empty());
                assert!(scope.read_completion().is_err());
            }
        }

        // An admission-refused ordinary source in the nearer vendor directory
        // prevents the farther selected vendor package becoming authoritative.
        let repo = tempfile::tempdir().unwrap();
        let refused = format!("package dep\nvar data{} int\n", "A".repeat(20_000));
        let fixtures = [
            ("cmd/go.mod", "module example.test/app\n"),
            (
                "cmd/main.go",
                "package main\nimport \"example.test/dep\"\nfunc Run() { dep.F() }\n",
            ),
            ("cmd/vendor/example.test/dep/oversized.go", refused.as_str()),
            ("alternate/go.mod", "module example.test/dep\n"),
            ("alternate/dep.go", "package dep\nfunc Alternative() {}\n"),
            (
                "vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            (
                "vendor/example.test/dep/dep.go",
                "package dep\nfunc F() {}\n",
            ),
        ];
        for (path, source) in fixtures {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(repo.path(), fixtures.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        )));
        let source = file(&analyzer, "cmd/main.go");
        let farther = file(&analyzer, "vendor/example.test/dep/dep.go");
        let alternate = file(&analyzer, "alternate/dep.go");
        let refused_file =
            ProjectFile::new(repo.path(), "cmd/vendor/example.test/dep/oversized.go");
        let imports = imports_of(&analyzer, &source);
        let route = analyzer
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.representatives.is_empty());
        assert!(route.unavailable.contains(&refused_file));
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &farther),
            ImportReachability::Unknown
        );
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(
                analyzer
                    .imported_files_from_infos(&source, &imports)
                    .is_none()
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&source);
            assert!(
                !units
                    .iter()
                    .any(|unit| unit.source() == &farther || unit.source() == &alternate)
            );
            assert!(scope.read_completion().is_err());
        }

        // A readable sibling remains a positive even though the refused
        // source leaves that selected vendor package incomplete.
        let readable_path = "cmd/vendor/example.test/dep/readable.go";
        std::fs::write(
            repo.path().join(readable_path),
            "package dep\nfunc Near() {}\n",
        )
        .unwrap();
        let selected = fixtures
            .iter()
            .map(|(path, _)| PathBuf::from(path))
            .chain([PathBuf::from(readable_path)]);
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(repo.path(), selected).with_missing_revision_build_authority(),
        )));
        let source = file(&analyzer, "cmd/main.go");
        let readable = file(&analyzer, readable_path);
        let farther = file(&analyzer, "vendor/example.test/dep/dep.go");
        let alternate = file(&analyzer, "alternate/dep.go");
        let imports = imports_of(&analyzer, &source);
        let route = analyzer
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.representatives.contains(&readable));
        assert!(route.unavailable.contains(&refused_file));
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let files = analyzer
                .imported_files_from_infos(&source, &imports)
                .unwrap();
            assert!(files.contains(&readable));
            assert!(!files.contains(&farther) && !files.contains(&alternate));
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&source);
            assert!(units.iter().any(|unit| unit.source() == &readable));
            assert!(
                !units
                    .iter()
                    .any(|unit| unit.source() == &farther || unit.source() == &alternate)
            );
            assert!(scope.read_completion().is_err());
        }

        // A refused intermediate vendor directory is a barrier: keep its
        // readable sibling, but do not walk through it to a farther copy.
        let repo = tempfile::tempdir().unwrap();
        let refused = format!("package dep\nvar data{} int\n", "A".repeat(20_000));
        let fixtures = [
            (
                "a/b/main.go",
                "package main\nimport \"example.test/dep\"\nfunc Run() {}\n",
            ),
            (
                "a/b/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            (
                "a/b/vendor/example.test/dep/near.go",
                "package dep\nfunc Near() {}\n",
            ),
            (
                "a/vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            ("a/vendor/example.test/dep/refused.go", refused.as_str()),
            (
                "a/vendor/example.test/dep/readable.go",
                "package dep\nfunc Middle() {}\n",
            ),
            ("alternate/go.mod", "module example.test/dep\n"),
            ("alternate/dep.go", "package dep\nfunc Alternative() {}\n"),
            (
                "vendor/modules.txt",
                "# example.test/dep v1.0.0\nexample.test/dep\n",
            ),
            (
                "vendor/example.test/dep/far.go",
                "package dep\nfunc Far() {}\n",
            ),
        ];
        for (path, text) in fixtures {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(repo.path(), fixtures.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        )));
        let source = file(&analyzer, "a/b/main.go");
        let near = file(&analyzer, "a/b/vendor/example.test/dep/near.go");
        let middle = file(&analyzer, "a/vendor/example.test/dep/readable.go");
        let far = file(&analyzer, "vendor/example.test/dep/far.go");
        let alternate = file(&analyzer, "alternate/dep.go");
        let refused = ProjectFile::new(repo.path(), "a/vendor/example.test/dep/refused.go");
        let imports = imports_of(&analyzer, &source);
        let route = analyzer
            .historical_import_route(&source, "example.test/dep")
            .unwrap();
        assert!(route.uncertain && route.vendor_unconfirmed);
        assert!(route.representatives.contains(&near) && route.representatives.contains(&middle));
        assert!(!route.representatives.contains(&far));
        assert!(!route.representatives.contains(&alternate));
        assert!(route.unavailable.contains(&refused));
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let files = analyzer
                .imported_files_from_infos(&source, &imports)
                .unwrap();
            assert!(files.contains(&near) && files.contains(&middle));
            assert!(!files.contains(&far) && !files.contains(&alternate));
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&source);
            assert!(units.iter().any(|unit| unit.source() == &near));
            assert!(units.iter().any(|unit| unit.source() == &middle));
            assert!(
                !units
                    .iter()
                    .any(|unit| unit.source() == &far || unit.source() == &alternate)
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(analyzer.referencing_files_of(&near).contains(&source));
            assert!(analyzer.referencing_files_of(&middle).contains(&source));
            assert!(!analyzer.referencing_files_of(&far).contains(&source));
            assert!(!analyzer.referencing_files_of(&alternate).contains(&source));
            assert!(scope.read_completion().is_err());
        }

        // An unrelated ordinary clause cannot classify a test-only suffix
        // clause as external: its matching ordinary source may be omitted.
        let repo = tempfile::tempdir().unwrap();
        let fixtures = [
            (
                "main.go",
                "package main\nimport \"./dep\"\nfunc Run() { dep.F() }\n",
            ),
            ("dep/base_linux.go", "package base\nfunc F() {}\n"),
            (
                "dep/internal_linux_test.go",
                "package base\nfunc Internal() {}\n",
            ),
            (
                "dep/external_linux_test.go",
                "package base_test\nfunc External() {}\n",
            ),
            (
                "dep/special_windows_test.go",
                "package special_test\nfunc Special() {}\n",
            ),
        ];
        for (path, text) in fixtures {
            let path = repo.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(Historical(
            FileSetProject::new(repo.path(), fixtures.map(|(path, _)| PathBuf::from(path)))
                .with_missing_revision_build_authority(),
        )));
        let source = file(&analyzer, "main.go");
        let base = file(&analyzer, "dep/base_linux.go");
        let internal = file(&analyzer, "dep/internal_linux_test.go");
        let external = file(&analyzer, "dep/external_linux_test.go");
        let special = file(&analyzer, "dep/special_windows_test.go");
        let imports = imports_of(&analyzer, &source);
        let facts = analyzer.import_facts();
        assert!(!facts.uncertain_test_files.contains(&internal));
        assert!(!facts.uncertain_test_files.contains(&external));
        assert!(facts.uncertain_test_files.contains(&special));
        assert_eq!(
            analyzer.import_reachability(&source, &imports, &special),
            ImportReachability::Unknown
        );
        // The target is a known external test, but the overall relative
        // import route remains incomplete while historical module mode is unknown.
        let paths = analyzer.workspace_path_index();
        let tables = analyzer.import_tables().unwrap();
        let route = paths.historical_import_route(&source, "./dep").unwrap();
        assert_eq!(
            route.membership(&tables, &paths, &source, &external),
            Some(false)
        );
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert_eq!(
                analyzer.import_reachability(&source, &imports, &external),
                ImportReachability::Unknown
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let files = analyzer
                .imported_files_from_infos(&source, &imports)
                .unwrap();
            assert!(files.contains(&base) && files.contains(&internal));
            assert!(!files.contains(&external) && !files.contains(&special));
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let units = analyzer.imported_code_units_of(&source);
            assert!(units.iter().any(|unit| unit.source() == &base));
            assert!(units.iter().any(|unit| unit.source() == &internal));
            assert!(
                !units
                    .iter()
                    .any(|unit| unit.source() == &external || unit.source() == &special)
            );
            assert!(scope.read_completion().is_err());
        }
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert!(!analyzer.referencing_files_of(&special).contains(&source));
            assert!(scope.read_completion().is_err());
        }

        // A known external test is not an alternative importable package.
        let clean = tempfile::tempdir().unwrap();
        let clean_files = [
            ("other/go.mod", "module example.test/other\n"),
            (
                "main.go",
                "package main\nimport \"./dep\"\nfunc Run() { dep.F() }\n",
            ),
            (
                "child/client.go",
                "package main\nimport \"../dep\"\nfunc Run() { dep.F() }\n",
            ),
            ("dep/dep.go", "package dep\nfunc F() {}\n"),
            ("dep/helper_windows.go", "package dep\nfunc Helper() {}\n"),
            (
                "dep/external_test.go",
                "package dep_test\nfunc External() {}\n",
            ),
        ];
        for (path, source) in clean_files {
            let path = clean.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let project = Historical(
            FileSetProject::new(
                clean.path(),
                clean_files.map(|(path, _)| PathBuf::from(path)),
            )
            .with_missing_revision_build_authority(),
        );
        let analyzer = crate::analyzer::go::GoAnalyzer::new(Arc::new(project));
        let target = file(&analyzer, "dep/dep.go");
        let external = file(&analyzer, "dep/external_test.go");
        let helper = file(&analyzer, "dep/helper_windows.go");
        for (source_path, import_path) in [("main.go", "./dep"), ("child/client.go", "../dep")] {
            let source = file(&analyzer, source_path);
            let imports = imports_of(&analyzer, &source);
            for candidate in [&target, &helper] {
                for _ in 0..2 {
                    let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                    assert_eq!(
                        analyzer.import_reachability(&source, &imports, candidate),
                        ImportReachability::Unknown
                    );
                    assert!(scope.captured_read_incompleteness().iter().any(|cause| matches!(cause,
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(message)
                        if message.contains(import_path))));
                    assert!(scope.read_completion().is_err());
                }
            }
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert_eq!(
                analyzer.import_reachability(&source, &imports, &source),
                ImportReachability::Reaches
            );
            assert!(scope.read_completion().is_err());
            drop(scope);
            assert!(
                analyzer
                    .historical_import_route(&source, import_path)
                    .unwrap()
                    .uncertain
            );
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let matched = analyzer
                    .imported_files_from_infos(&source, &imports)
                    .unwrap();
                assert!(matched.contains(&target));
                assert!(matched.contains(&helper));
                assert!(!matched.contains(&external));
                assert!(scope.read_completion().is_err());
            }
            for _ in 0..2 {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let units = analyzer.imported_code_units_of(&source);
                assert!(units.iter().any(|unit| unit.source() == &target));
                assert!(units.iter().any(|unit| unit.source() == &helper));
                assert!(!units.iter().any(|unit| unit.source() == &external));
                assert!(scope.read_completion().is_err());
            }
        }
    }

    #[test]
    #[hardwon(
        "#1748: reachability regressed when it scanned declarations instead of package file facts"
    )]
    fn reachability_is_decided_from_package_facts() {
        let (_project, analyzer) = workspace();
        let store = file(&analyzer, "store/store.go");
        let app = file(&analyzer, "app/app.go");
        let helper = file(&analyzer, "app/helper.go");
        let unrelated = file(&analyzer, "unrelated/other.go");

        assert_eq!(
            analyzer.import_reachability(&app, &imports_of(&analyzer, &app), &store),
            ImportReachability::Reaches,
            "app imports store"
        );
        assert_eq!(
            analyzer.import_reachability(&helper, &imports_of(&analyzer, &helper), &app),
            ImportReachability::Reaches,
            "a Go file names its own package's declarations without importing them"
        );
        // A proven negative, not merely an absence of evidence: this is what
        // lets the candidate walk skip its declaration-expansion backstop.
        assert_eq!(
            analyzer.import_reachability(&unrelated, &imports_of(&analyzer, &unrelated), &store),
            ImportReachability::DoesNotReach,
            "unrelated imports nothing"
        );
        assert!(!analyzer.could_import_file(
            &unrelated,
            &imports_of(&analyzer, &unrelated),
            &store
        ));
    }

    /// Cost pin for #1748: reachability reads file and package facts only, so
    /// once the workspace facts are warm no pair costs a file-state hydration.
    /// Before this change every undecided pair materialized the declarations
    /// of every file the candidate's imports brought in.
    #[test]
    #[hardwon("#1748: warm reachability queries repeatedly hydrated workspace files")]
    fn reachability_hydrates_no_file_state_once_warm() {
        let (_project, analyzer) = workspace();
        let files: Vec<ProjectFile> = [
            "store/store.go",
            "app/app.go",
            "app/helper.go",
            "unrelated/other.go",
        ]
        .into_iter()
        .map(|rel_path| file(&analyzer, rel_path))
        .collect();
        let imports: Vec<Vec<ImportInfo>> = files
            .iter()
            .map(|file| imports_of(&analyzer, file))
            .collect();
        // Warm the workspace package facts, which read each file's persisted
        // package clause once.
        analyzer.import_reachability(&files[1], &imports[1], &files[0]);

        let before = analyzer.full_hydration_count_for_test();
        for (source, source_imports) in files.iter().zip(&imports) {
            for target in &files {
                analyzer.import_reachability(source, source_imports, target);
            }
        }
        assert_eq!(
            analyzer.full_hydration_count_for_test(),
            before,
            "reachability must answer from file and package facts alone"
        );
    }
}
