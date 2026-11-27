//! `ImportAnalysisProvider` for Go: the memoization shell around
//! [`brokk_bifrost_go::imports`].
//!
//! Only the caching stays here. `GoMemoCaches` is moka-backed and moka is
//! deliberately kept out of `brokk-bifrost-go` and out of core, so each method
//! below fetches or fills a cache slot and hands the actual resolution to the
//! Go crate along with the file list and workspace path index it needs.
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
    GoImportTables, dir_suffix_matches, go_directory_sibling_import_files, go_import_path,
    go_imported_code_units_of, go_matching_import_files, go_relevant_imports_for, parent_path_key,
    path_suffixes,
};
use std::sync::Arc;

use crate::analyzer::go::GoAnalyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

impl ImportAnalysisProvider for GoAnalyzer {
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
        {
            let entry = self
                .memo_caches
                .imported_code_units
                .read(&memo_attribution(self), |cache, capture| {
                    if let Some(cached) = cache.get(file) {
                        return Ok::<_, std::convert::Infallible>(cached);
                    }
                    let cache_fill =
                        brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                    let entry = Arc::new(capture.build_weighted(|| {
                        let scope = AnalyzerQueryScope::new(self);
                        let value =
                            Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                                go_imported_code_units_of(
                                    &self.inner,
                                    &self.import_tables(),
                                    file,
                                    &self.inner.import_info_of(scope.token(), file),
                                ),
                            ));
                        let bytes =
                            brokk_bifrost_core::analyzer::weighted_cache::weight_code_unit_set_ref(
                                &value,
                            ) as usize;
                        (value, bytes)
                    }));
                    if cache_fill.is_complete() {
                        cache.insert(file.clone(), Arc::clone(&entry));
                    }
                    Ok(entry)
                })
                .unwrap();
            Arc::clone(&entry)
        }
    }

    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        let entry = self
            .memo_caches
            .referencing_files
            .read(&memo_attribution(self), |cache, capture| {
                if let Some(cached) = cache.get(file) {
                    return Ok::<_, std::convert::Infallible>(cached);
                }
                let cache_fill =
                    brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                let entry = Arc::new(capture.build_weighted(|| {
                    let value = self
                        .reverse_import_index()
                        .index
                        .get(file)
                        .cloned()
                        .unwrap_or_default();
                    let bytes =
                        brokk_bifrost_core::analyzer::weighted_cache::weight_project_file_set(
                            file, &value,
                        ) as usize;
                    (value, bytes)
                }));
                if cache_fill.is_complete() {
                    cache.insert(file.clone(), Arc::clone(&entry));
                }
                Ok(entry)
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
        if !self.workspace_package_inventory_complete() {
            let index = self.workspace_path_index();
            if !brokk_bifrost_go::packages::go_package_identity_available(file)
                || imports.iter().filter_map(go_import_path).any(|path| {
                    index
                        .unavailable_import_targets(file, &path)
                        .next()
                        .is_some()
                })
            {
                self.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Go import authority unavailable for {file:?}").into_boxed_str(),
                ));
                return None;
            }
        }
        let tables = self.import_tables();
        let mut resolved: HashSet<ProjectFile> = HashSet::default();
        let mut unresolved: Vec<String> = Vec::new();
        for path in imports.iter().filter_map(go_import_path) {
            let files = go_matching_import_files(&tables, file, &path);
            if files.is_empty() {
                unresolved.push(path);
            } else {
                resolved.extend(files);
            }
        }
        if !unresolved.is_empty() {
            // Only the fallback needs the whole analyzed file list, and it
            // needs it once for the call -- not once per unresolved import.
            // `all_files` is the store-validated listing, so repeating it per
            // import made an unresolved stdlib import cost a workspace walk.
            let all_files = self.inner.all_files();
            for path in unresolved {
                resolved.extend(go_directory_sibling_import_files(
                    &self.workspace_path_index(),
                    &all_files,
                    file,
                    &path,
                ));
            }
        }
        Some(resolved)
    }

    fn relevant_imports_for(&self, code_unit: &CodeUnit) -> HashSet<String> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        let source = self.inner.get_source(code_unit, false).unwrap_or_default();
        go_relevant_imports_for(
            &source,
            &self.inner.import_info_of(token, code_unit.source()),
        )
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
        if !brokk_bifrost_go::packages::go_package_identity_available(source_file)
            || !brokk_bifrost_go::packages::go_package_identity_available(target)
        {
            return ImportReachability::Unknown;
        }
        let facts = self.import_facts();
        let target_package = facts.package_of(target);
        let target_parent = parent_path_key(target);
        let reaches = (target_package.is_some() && target_package == facts.package_of(source_file))
            || imports.iter().any(|import| {
                go_import_path(import).is_some_and(|path| {
                    target_package == Some(path.as_str())
                        || dir_suffix_matches(&target_parent, &path)
                })
            });
        if reaches {
            ImportReachability::Reaches
        } else if target_package.is_some() {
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

struct FailedGoReverseImports {
    value: Arc<GoReverseImports>,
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
                value: Arc::new(GoReverseImports {
                    index,
                    answer: None,
                }),
                receipt,
            });
        }
        Ok(reverse_import_value(index))
    }

    pub(super) fn reverse_import_index(&self) -> Arc<GoReverseImports> {
        self.memo_caches.reverse_import_index.read(
            &memo_attribution(self),
            |memo| {
                let parallel = || {
                    self.try_reverse_import_value(|| {
                        brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index(
                            &self.inner.all_files(),
                            |candidate| self.imported_code_units_of(candidate),
                            true,
                        )
                    })
                };
                let serial = || {
                    self.try_reverse_import_value(|| {
                        brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index(
                            &self.inner.all_files(),
                            |candidate| self.imported_code_units_of(candidate),
                            false,
                        )
                    })
                };
                memo.get_or_try_build_wave(parallel, serial)
                    .unwrap_or_else(|failure| {
                        failure.receipt.replay();
                        Arc::clone(&failure.value)
                    })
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
        let namespaces = brokk_bifrost_go::imports::go_definition_import_namespaces(
            &self.inner,
            &self.workspace_path_index(),
            |candidate| self.package_clause_of(candidate),
            file,
            &self.inner.import_info_of(token, file),
        );
        for target in &namespaces.unavailable_targets {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Go package identity unavailable for {target:?}").into_boxed_str(),
                ),
            );
        }
        namespaces
    }

    /// Canonical package identity (import path) of a file, taken from any of
    /// its persisted package-clause fact. This remains available in the
    /// file-dependency build, which intentionally omits declarations.
    pub(crate) fn go_package_of(&self, file: &ProjectFile) -> Option<String> {
        if !brokk_bifrost_go::packages::go_package_identity_available(file) {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    format!("Go package identity unavailable for {file:?}").into_boxed_str(),
                ),
            );
            return None;
        }
        let declared = self.inner.content_qualifier_of(file)?;
        (!declared.is_empty()).then(|| {
            self.workspace_path_index()
                .canonical_package_name(file, &declared)
        })
    }

    fn import_tables(&self) -> GoImportTables {
        let facts = self.import_facts();
        GoImportTables {
            package_files: Arc::clone(&facts.package_files),
            dir_parent_files: Arc::clone(&facts.dir_parent_files),
            dir_parent_suffix_files: Arc::clone(&facts.dir_parent_suffix_files),
        }
    }

    /// The workspace import facts, built once. Every table below answers the
    /// same question -- which package does this file declare -- so they are
    /// built in one pass; separately, each read every file's persisted package
    /// clause again.
    pub(crate) fn import_facts(&self) -> Arc<GoImportFacts> {
        self.memo_caches.import_facts.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::replayable_query_cache_cell(
                    self,
                    memo,
                    || {
                        let completion_scope =
                            AnalyzerQueryScope::capturing_read_incompleteness(self);
                        if !self.workspace_package_inventory_complete() {
                            self.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                                "Go package inventory is incomplete".into(),
                            ));
                        }
                        let files = self.inner.all_files();
                        let mut package_of_file: HashMap<ProjectFile, String> = HashMap::default();
                        for file in &files {
                            if let Some(package) = self.go_package_of(file) {
                                package_of_file.insert(file.clone(), package);
                            }
                        }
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
                        let completion = super::workspace_facts::stable_completion(
                            self,
                            completion_scope.captured_read_incompleteness(),
                        );
                        hash.sequence("completion", &completion, |hash, gap| gap.hash_into(hash));
                        let answer = StableDigest::from_array(hash.finish());
                        Arc::new(GoImportFacts {
                            answer,
                            package_of_file,
                            package_files: Arc::new(share(package_files)),
                            dir_parent_files: Arc::new(share(dir_parent_files)),
                            dir_parent_suffix_files: Arc::new(share(dir_parent_suffix_files)),
                        })
                    },
                )
            },
            |value| AuthorityInputs::Fact {
                language: Language::Go,
                subject: FactSubject::Whole,
                answer: value.answer,
            },
        )
    }
}

/// Every workspace-scale Go import fact, built in one pass over the analyzed
/// file list.
pub(crate) struct GoImportFacts {
    pub(super) answer: StableDigest,
    /// Canonical package identity of each file that persisted a package
    /// clause. Absence means the clause was never persisted, which is what
    /// `import_reachability` reports as `Unknown`.
    package_of_file: HashMap<ProjectFile, String>,
    package_files: Arc<HashMap<String, Arc<Vec<ProjectFile>>>>,
    dir_parent_files: Arc<HashMap<String, Arc<Vec<ProjectFile>>>>,
    dir_parent_suffix_files: Arc<HashMap<String, Arc<Vec<ProjectFile>>>>,
}

impl GoImportFacts {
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
        let analyzer = crate::analyzer::go::imports::GoAnalyzer::new(project.project_dyn());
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
