//! The analyzer-owned half of Python's import analysis: the per-file memo
//! caches and the reverse-import index behind [`ImportAnalysisProvider`].
//!
//! Every resolution rule these methods apply lives in
//! [`brokk_bifrost_python::imports`]; what stays here is the memoization and the
//! bulk store reads, which need `PythonAnalyzer`'s own cells and
//! `TreeSitterAnalyzer`.

use super::bundle_fill;
use crate::analyzer::python::PythonAnalyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_python::declarations::python_module_name;
use brokk_bifrost_python::imports::{
    PythonImportDetails, python_import_details, resolve_import_bindings_with_roots,
    resolve_import_files_batched_with_roots, resolve_imports_batched,
    resolve_python_module_specifier,
};
use std::sync::Arc;

impl PythonAnalyzer {
    /// Replay a warm entry, but keep a prefetched cold answer operation-local.
    pub(super) fn imported_code_units_without_fill(
        &self,
        file: &ProjectFile,
        roots: &dyn brokk_bifrost_python::source_support::PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        bundle_fill("imported_code_units", || {
            let memos = self.memos();
            let memo = &memos.imported_code_units;
            if let Some(value) = memo.get(file, || super::memo_attribution(self)) {
                return Arc::clone(&value);
            }
            let scope = AnalyzerQueryScope::new(self);
            let (units, receipt) =
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                    self,
                    || {
                        resolve_import_bindings_with_roots(self, scope.token(), file, roots)
                            .into_values()
                            .collect::<HashSet<CodeUnit>>()
                    },
                );
            receipt.replay(self);
            let bytes =
                brokk_bifrost_core::analyzer::weighted_cache::weight_code_unit_set_ref(&units)
                    as usize;
            Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                    memo.budget(),
                    units,
                    bytes,
                ),
            )
        })
    }

    pub(super) fn imported_code_units_with_roots(
        &self,
        file: &ProjectFile,
        roots: &dyn brokk_bifrost_python::source_support::PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        bundle_fill("imported_code_units", || {
            let scope = AnalyzerQueryScope::new(self);
            let token = scope.token();
            let memos = self.memos();
            let memo = &memos.imported_code_units;
            let value = memo.read(&super::memo_attribution(self), |region, capture| {
                let entry = if let Some(entry) = brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::get_entry(region, file) {
                    entry
                } else {
                    #[allow(clippy::result_large_err)]
                    let (attempt, receipt) = brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(self, || {
                        brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(self, || {
                            capture.build(|| {
                                let units: HashSet<CodeUnit> = resolve_import_bindings_with_roots(self, token, file, roots).into_values().collect();
                                let bytes = brokk_bifrost_core::analyzer::weighted_cache::weight_code_unit_set_ref(&units) as usize;
                                Arc::new(brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(memo.budget(), units, bytes))
                            })
                        })
                    });
                    match attempt {
                        Ok(entry) => memo.retain_entry(region, file.clone(), entry),
                        Err(entry) => { receipt.replay(); Arc::new(entry) }
                    }
                };
                Ok::<_, std::convert::Infallible>(entry)
            }).expect("imported units memo is infallible");
            Arc::clone(&value)
        })
    }
}

impl ImportAnalysisProvider for PythonAnalyzer {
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
        self.imported_code_units_with_roots(
            file,
            &brokk_bifrost_python::source_support::UncachedImportRoots,
        )
    }

    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        bundle_fill("referencing_files", || {
            let value = super::cache::read_budgeted_memo(
                self,
                &self.memos().referencing_files,
                file.clone(),
                || {
                    Arc::new(
                        self.build_reverse_import_index()
                            .get(file)
                            .map(|files| (**files).clone())
                            .unwrap_or_default(),
                    )
                },
                super::weight_project_file_set,
            );
            (**value).clone()
        })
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

    /// Flattens every import's resolved targets without collapsing by binding name -- unlike
    /// `imported_code_units_of`, whose result is built from a binding-name-keyed map and would
    /// silently drop one target when two imports share a local binding (e.g. a try/except fallback
    /// import), losing a real dependency edge. This is `could_import_file`'s fallback, called once
    /// per non-matching candidate file across the whole workspace, so resolving from the
    /// already-fetched `imports` via the batched path (not re-fetching, not re-resolving per import)
    /// is what keeps that walk affordable.
    fn imported_code_units_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<Arc<HashSet<CodeUnit>>> {
        Some(Arc::new(
            resolve_imports_batched(self, file, imports)
                .into_iter()
                .flatten()
                .map(|(_, code_unit)| code_unit)
                .collect(),
        ))
    }

    fn for_each_import_edge_facts_from_infos(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        selected_ordinals: &HashMap<ProjectFile, Vec<u32>>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        visit: &mut dyn FnMut(
            &ProjectFile,
            Vec<brokk_bifrost_core::analyzer::capabilities::ImportedFileEdgeFacts>,
            brokk_bifrost_core::analyzer::capabilities::ImportFileCompleteness,
        ) -> bool,
    ) -> brokk_bifrost_core::analyzer::capabilities::ImportEdgeFactsVisit {
        use brokk_bifrost_core::analyzer::capabilities::{
            ImportEdgeFactsVisit, ImportFileCompleteness, ImportedFileEdgeFacts,
        };
        if !selected_ordinals.is_empty() {
            return ImportEdgeFactsVisit::Unsupported;
        }
        let scope = cancellation.map_or_else(
            || AnalyzerQueryScope::new(self),
            |cancellation| AnalyzerQueryScope::with_cancellation(self, cancellation),
        );
        let token = scope.token();
        let roots = super::BuildImportRoots::new();
        let resolver = super::OperationRoots {
            analyzer: self,
            roots: &roots,
            prefetched: None,
        };
        let mut any_partial = false;
        for file in files {
            if cancellation
                .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
            {
                return ImportEdgeFactsVisit::Complete;
            }
            let owned_imports;
            let imports = if let Some(imports) = import_infos.and_then(|infos| infos.get(file)) {
                imports.as_slice()
            } else {
                owned_imports = self.import_info_of(token, file);
                &owned_imports
            };
            let resolved = resolve_import_files_batched_with_roots(self, file, imports, &resolver);
            let completeness = if resolved.withheld {
                any_partial = true;
                ImportFileCompleteness::Partial
            } else {
                ImportFileCompleteness::Complete
            };
            let provenance = if imports.is_empty() {
                serde_json::json!({ "kind": "provider_resolved_import_edge" })
            } else {
                serde_json::json!({
                    "kind": "structured_import_facts",
                    "facts": imports
                })
            };
            let edges = resolved
                .files
                .into_iter()
                .map(|target| (target, vec![provenance.clone()]))
                .collect();
            if !visit(
                file,
                vec![ImportedFileEdgeFacts {
                    import_ordinal: u32::MAX,
                    edges,
                }],
                completeness,
            ) {
                return ImportEdgeFactsVisit::Complete;
            }
        }
        if any_partial {
            ImportEdgeFactsVisit::Partial
        } else {
            ImportEdgeFactsVisit::Complete
        }
    }

    fn imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        let answer = self.workspace_imported_files_from_infos(file, imports);
        if answer.gaps.is_empty() {
            return Some(answer.files);
        }
        use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
        self.inner
            .record_query_incomplete(QueryReadIncomplete::SemanticEvidenceGap(
                format!("Python imports incomplete for {file:?}: {:?}", answer.gaps).into(),
            ));
        None
    }

    fn workspace_imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> brokk_bifrost_core::analyzer::capabilities::WorkspaceImportedFiles {
        use brokk_bifrost_core::analyzer::capabilities::{
            WorkspaceImportGap, WorkspaceImportGapCause, WorkspaceImportedFiles,
        };
        if imports.is_empty() {
            return WorkspaceImportedFiles::default();
        }
        let roots = super::BuildImportRoots::new();
        let resolver = super::OperationRoots {
            analyzer: self,
            roots: &roots,
            prefetched: None,
        };
        let resolved = resolve_import_files_batched_with_roots(self, file, imports, &resolver);
        let gaps = if resolved.withheld {
            vec![WorkspaceImportGap {
                cause: WorkspaceImportGapCause::PythonImportRootUnavailable,
            }]
        } else {
            Vec::new()
        };
        WorkspaceImportedFiles {
            files: resolved.files,
            gaps,
        }
    }

    /// Without this, `scan_usages` falls back to `import_info_of` one file at
    /// a time across the whole workspace (see #602) -- the other languages
    /// already implement this bulk hook.
    fn import_infos_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, Vec<ImportInfo>>> {
        Some(self.inner.bulk_import_infos(files.iter().cloned()))
    }

    fn could_import_file(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> bool {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        // Relative imports keep their own per-import resolution (including the conservative
        // "unresolvable -> assume yes" fallback) since that's specific to each import, not a
        // file-wide property. Non-relative imports are checked once against the cached, file-wide
        // resolved-target set below rather than re-resolving every import on every call -- the
        // final answer is the same disjunction either way, just evaluated in a different order.
        for import in imports {
            let Some(details) = python_import_details(import) else {
                continue;
            };
            if let PythonImportDetails::FromImport { module, name, .. } = &details
                && module.starts_with('.')
            {
                let Some(resolved_module) =
                    resolve_python_module_specifier(self.project(), source_file, module)
                else {
                    return true;
                };
                let candidate_module = format!("{resolved_module}.{name}");
                if python_module_name(self.project(), target)
                    .is_ok_and(|name| name == candidate_module || name == resolved_module)
                {
                    return true;
                }
            }
        }
        self.resolve_import_target_files(token, source_file)
            .contains(target)
    }
}
