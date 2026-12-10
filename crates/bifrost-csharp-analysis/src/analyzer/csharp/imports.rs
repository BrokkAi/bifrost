//! C#'s `ImportAnalysisProvider` impl and the memo cells behind it.
//!
//! What a `using` directive *says* -- namespace, static-member target, or alias
//! -- moved to [`brokk_bifrost_csharp::imports`]; the caching, the reverse
//! import index and the implicit same-namespace reference index stay here
//! because they read the analyzer's own cells.

use brokk_bifrost_analysis::analyzer::workspace_authority::{AuthorityInputs, memo_attribution};

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::CodeUnitType;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use brokk_bifrost_core::analyzer::capabilities::ImportReachability;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::hash::HashSet;
use std::collections::BTreeSet;
use std::sync::Arc;

use crate::analyzer::csharp::CSharpAnalyzer;

use brokk_bifrost_csharp::graph_support::compute_implicit_reference_index;

use brokk_bifrost_csharp::graph_support::csharp_import_reachability;

use brokk_bifrost_csharp::graph_support::visible_type_candidates;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_csharp::imports::{csharp_using_alias_from_import, csharp_using_namespace};
impl ImportAnalysisProvider for CSharpAnalyzer {
    fn file_dependency_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<
        brokk_bifrost_core::hash::HashMap<
            ProjectFile,
            brokk_bifrost_core::analyzer::capabilities::FileDependencyFacts,
        >,
    > {
        let mut facts = self.inner.bulk_file_dependency_facts(files.iter().cloned());
        let test_files = self.hierarchy_test_files();
        for (file, facts) in &mut facts {
            if test_files.value().contains(file) {
                facts.contains_tests = Some(true);
            }
        }
        Some(facts)
    }

    fn imported_code_units_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        {
            self.memo_caches.imported_code_units.read(
                &memo_attribution(self),
                |imported_code_units_memo| {
                    let scope = AnalyzerQueryScope::new(self);
                    let token = scope.token();
                    if let Some(cached) = imported_code_units_memo.get(file) {
                        return cached;
                    }
                    let cache_fill =
                        brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                    let namespaces = self.using_namespaces_of(token, file);
                    let aliases = self.using_aliases_of(token, file);
                    if namespaces.is_empty() && aliases.is_empty() {
                        let empty = HashSet::default();
                        return Arc::new(
                            brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                                imported_code_units_memo.budget(),
                                empty,
                                brokk_bifrost_core::allocation_size::allocation_size(
                                    std::mem::size_of::<
                                        brokk_bifrost_core::retention_budget::Accounted<
                                            HashSet<CodeUnit>,
                                        >,
                                    >() + 2 * std::mem::size_of::<usize>(),
                                ),
                            ),
                        );
                    }
                    let mut imported: HashSet<CodeUnit> = HashSet::default();
                    for namespace in &namespaces {
                        imported.extend(
                            self.inner
                                .class_declarations_in_package(namespace)
                                .iter()
                                .cloned(),
                        );
                    }
                    for target in aliases.values() {
                        imported.extend(visible_type_candidates(self, token, file, target));
                    }
                    if cache_fill.is_complete() {
                        return imported_code_units_memo.insert(file.clone(), imported);
                    }
                    let bytes = (super::cache::estimate_code_unit_set(&imported) as usize)
                        .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
                            std::mem::size_of::<
                                brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>,
                            >() + 2 * std::mem::size_of::<usize>(),
                        ));
                    Arc::new(
                        brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                            imported_code_units_memo.budget(),
                            imported,
                            bytes,
                        ),
                    )
                },
                |_| self.membership_authority_inputs(),
            )
        }
    }

    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        self.memo_caches.referencing_files.read(
            &memo_attribution(self),
            |referencing_files_memo| {
                self.memo_caches.reverse_import_index.read(
                    &memo_attribution(self),
                    |reverse_import_index_memo| {
                        let scope = AnalyzerQueryScope::new(self);
                        let token = scope.token();
                        if let Some(cached) = referencing_files_memo.get(file) {
                            return (**cached).clone();
                        }
                        let cache_fill =
                            brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
                        let target_classes = self
                            .declarations(file)
                            .into_iter()
                            .filter(|unit| unit.kind() == CodeUnitType::Class)
                            .collect::<Vec<_>>();
                        let target_namespaces: HashSet<String> = target_classes
                            .iter()
                            .map(|unit| unit.package_name().to_string())
                            .collect();
                        if target_namespaces.is_empty() {
                            return HashSet::default();
                        }
                        let parallel = || {
                            brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index(
                                &self.inner.all_files(),
                                |candidate| self.imported_code_units_of(candidate),
                                true,
                            )
                        };
                        let serial = || {
                            brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index(
                                &self.inner.all_files(),
                                |candidate| self.imported_code_units_of(candidate),
                                false,
                            )
                        };
                        let reverse_index =
                            brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool(
                                self,
                                reverse_import_index_memo,
                                parallel,
                                serial,
                            );
                        let mut result = reverse_index
                            .get(file)
                            .map(|files| (**files).clone())
                            .unwrap_or_default();

                        if let Some(files) = self.implicit_reference_index(token).get(file) {
                            result.extend(files.iter().cloned());
                        }

                        if cache_fill.is_complete() {
                            referencing_files_memo.insert(file.clone(), result.clone());
                        }
                        result
                    },
                    |_| self.membership_authority_inputs(),
                )
            },
            |_| self.membership_authority_inputs(),
        )
    }

    fn import_info_of(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Vec<brokk_bifrost_core::analyzer::model::ImportInfo> {
        self.inner.import_info_of(token, file)
    }

    fn import_info_of_checked(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Vec<brokk_bifrost_core::analyzer::model::ImportInfo>> {
        self.inner.import_info_of_checked(token, file)
    }

    fn import_infos_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, Vec<ImportInfo>>> {
        Some(self.inner.bulk_import_infos(files.iter().cloned()))
    }

    fn imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        let files_by_namespace = self.file_dependencies_by_namespace();
        let mut imported = HashSet::default();
        let namespaces = imports
            .iter()
            .filter_map(csharp_using_namespace)
            .collect::<HashSet<_>>();
        for namespace in namespaces {
            if let Some(files) = files_by_namespace.get(&namespace) {
                imported.extend(files.iter().cloned());
            }
        }

        let aliases = imports
            .iter()
            .filter_map(csharp_using_alias_from_import)
            .collect::<HashMap<_, _>>();
        if !aliases.is_empty() {
            let scope = AnalyzerQueryScope::new(self);
            let token = scope.token();
            for target in aliases.values() {
                imported.extend(
                    visible_type_candidates(self, token, file, target)
                        .into_iter()
                        .map(|unit| unit.source().clone()),
                );
            }
        }
        Some(imported)
    }

    fn prefetch_file_dependency_targets(
        &self,
        _files: &[ProjectFile],
        _imports: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: &CancellationToken,
    ) {
        if !cancellation.is_cancelled() {
            let _ = self.file_dependencies_by_namespace();
        }
    }

    fn additional_direct_file_dependencies(
        &self,
        files: &[ProjectFile],
        cancellation: &CancellationToken,
    ) -> Option<brokk_bifrost_core::analyzer::capabilities::AdditionalFileDependencies> {
        if cancellation.is_cancelled() {
            return None;
        }
        // Global usings belong to the compilation, including source files
        // outside this dependency query's requested subset. Never memoize a
        // partial publication as an authoritative global-using inventory.
        let inventory =
            brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer::source_file_inventory(
                &self.inner,
            );
        let imports = self.inner.bulk_import_infos(inventory.rows.iter().cloned());
        let imports_complete =
            inventory.complete && inventory.rows.iter().all(|file| imports.contains_key(file));
        let mut global_using_files = imports
            .into_iter()
            .filter(|(_, imports)| imports.iter().any(|import| import.is_global))
            .map(|(file, _)| file)
            .collect::<Vec<_>>();
        global_using_files.sort();
        global_using_files.dedup();
        if cancellation.is_cancelled() {
            return None;
        }
        // Global usings reach only sources of their own compilation; the
        // membership rows are published with this revision. Completeness
        // comes from those rows even when no selected source declares a
        // global using: an explicitly included source the revision does not
        // select, or a recorded gap, can still hold one.
        let (dependencies, membership_complete, membership_cause) = self
            .global_using_dependencies(files, global_using_files.as_slice())
            .unwrap_or_default();
        if cancellation.is_cancelled() {
            return None;
        }
        let mut answer = if imports_complete && membership_complete {
            brokk_bifrost_core::analyzer::capabilities::AdditionalFileDependencies::complete(
                dependencies,
            )
        } else {
            brokk_bifrost_core::analyzer::capabilities::AdditionalFileDependencies::incomplete(
                dependencies,
            )
        };
        answer.membership_cause = membership_cause;
        Some(answer)
    }

    /// Derived from [`Self::import_reachability`] rather than written
    /// separately: the two spellings answer one question, and only the
    /// three-valued one distinguishes a proven "no" from an undecided one.
    fn could_import_file(
        &self,
        source_file: &ProjectFile,
        imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
        target: &ProjectFile,
    ) -> bool {
        matches!(
            self.import_reachability(source_file, imports, target),
            ImportReachability::Reaches
        )
    }

    fn import_reachability(
        &self,
        source_file: &ProjectFile,
        imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
        target: &ProjectFile,
    ) -> ImportReachability {
        let index = self.reachability_index();
        match (index.get(source_file), index.get(target)) {
            (Some(source), Some(target)) => csharp_import_reachability(source, imports, target),
            _ => ImportReachability::Unknown,
        }
    }
}

impl CSharpAnalyzer {
    fn reachability_index(
        &self,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            HashMap<ProjectFile, brokk_bifrost_csharp::graph_support::CSharpReachabilityFacts>,
        >,
    > {
        self.memo_caches.reachability.read(
            &memo_attribution(self),
            |reachability_memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_on_dedicated_pool(
                    self,
                    reachability_memo,
                    || {
                        let scope = AnalyzerQueryScope::new(self);
                        let files = self.inner.all_files();
                        let mut identifiers =
                            self.inner.bulk_type_identifiers(files.iter().cloned());
                        let imports = self.inner.bulk_import_infos(files.iter().cloned());
                        let mut declarations: HashMap<ProjectFile, Vec<CodeUnit>> =
                            HashMap::default();
                        for unit in self.inner.all_declarations() {
                            declarations
                                .entry(unit.source().clone())
                                .or_default()
                                .push(unit);
                        }
                        files
                            .into_iter()
                            .map(|file| {
                                let facts =
                                brokk_bifrost_csharp::graph_support::CSharpReachabilityFacts::build(
                                    self,
                                    scope.token(),
                                    &file,
                                    declarations.remove(&file).unwrap_or_default(),
                                    identifiers.remove(&file),
                                    imports.get(&file).map(Vec::as_slice).unwrap_or_default(),
                                );
                                (file, facts)
                            })
                            .collect()
                    },
                )
            },
            |_| AuthorityInputs::SourceOf(&[brokk_bifrost_core::analyzer::model::Language::CSharp]),
        )
    }

    pub(crate) fn referencing_candidate_files(
        &self,
        seed_files: &BTreeSet<ProjectFile>,
        cancellation: Option<&CancellationToken>,
    ) -> Option<HashSet<ProjectFile>> {
        let mut candidates = HashSet::default();
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Some(candidates);
        }
        let index = self.reachability_index();
        let targets = seed_files
            .iter()
            .map(|file| index.get(file))
            .collect::<Option<Vec<_>>>()?;
        for (file, source) in index.iter() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                break;
            }
            // This reproduces the generic importer's final candidate set,
            // without strengthening the public three-valued reachability proof.
            // Its Unknown backstop imports only namespace classes and resolved
            // type aliases. Both are already positive cases of Reaches, so
            // expanding those classes cannot add a target after this check.
            if targets.iter().any(|target| {
                csharp_import_reachability(source, &[], target) == ImportReachability::Reaches
            }) {
                candidates.insert(file.clone());
            }
        }
        Some(candidates)
    }

    fn file_dependencies_by_namespace(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, Arc<Vec<ProjectFile>>>>>
    {
        self.memo_caches.file_dependencies_by_namespace.read(
            &memo_attribution(self),
            |file_dependencies_by_namespace_memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_on_dedicated_pool(
                    self,
                    file_dependencies_by_namespace_memo,
                    || {
                        let mut grouped: HashMap<String, HashSet<ProjectFile>> = HashMap::default();
                        for unit in self
                            .inner
                            .all_declarations()
                            .filter(|unit| unit.kind() == CodeUnitType::Class)
                        {
                            grouped
                                .entry(unit.package_name().to_string())
                                .or_default()
                                .insert(unit.source().clone());
                        }
                        grouped
                            .into_iter()
                            .map(|(namespace, files)| {
                                let mut files = files.into_iter().collect::<Vec<_>>();
                                files.sort();
                                (namespace, Arc::new(files))
                            })
                            .collect()
                    },
                )
            },
            |_| AuthorityInputs::SourceOf(&[brokk_bifrost_core::analyzer::model::Language::CSharp]),
        )
    }

    fn implicit_reference_index(
        &self,
        token: QueryToken<'_>,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    > {
        self.memo_caches.implicit_reference_index.read(
            &memo_attribution(self),
            |implicit_reference_index_memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool(
                    self,
                    implicit_reference_index_memo,
                    || compute_implicit_reference_index(self, token, true),
                    || compute_implicit_reference_index(self, token, false),
                )
            },
            |_| AuthorityInputs::SourceOf(&[brokk_bifrost_core::analyzer::model::Language::CSharp]),
        )
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::csharp::imports::*;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("bfa4064d30d5: C# global using dependencies recover after missing publication")]
    fn global_using_dependencies_recover_after_missing_publication() {
        let fixture = InlineTestProject::with_language(Language::CSharp)
            .file("A/GlobalUsings.cs", "global using Shared;")
            .file("A/App.cs", "namespace A; class App {}")
            .build();
        let project = fixture.project_dyn();
        let context =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::persistent_store_context_without_automatic_gc(
                project.as_ref(),
            )
            .unwrap();
        let mut analyzer = CSharpAnalyzer::new_with_config_store_context(
            project,
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            context,
            None,
        )
        .unwrap();
        analyzer.inner.clear_retained_file_states_for_test();
        let app = fixture.file("A/App.cs");
        let global = fixture.file("A/GlobalUsings.cs");
        let cancellation = CancellationToken::new();
        let conn = brokk_bifrost_core::cache_db::open_unified_connection(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.inner.analyzer_store().as_ref(),
            )
            .db_path()
            .expect("persistent database"),
        )
        .unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             CREATE TEMP TABLE saved_source_manifests AS SELECT * FROM source_fact_manifests;
             DROP TRIGGER source_fact_manifests_no_direct_delete;
             DELETE FROM source_fact_manifests;",
        )
        .unwrap();
        {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let partial = analyzer
                .additional_direct_file_dependencies(std::slice::from_ref(&app), &cancellation)
                .expect("not cancelled");
            assert!(!partial.complete);
            assert!(partial.dependencies.is_empty());
        }
        conn.execute_batch(
            "UPDATE saved_source_manifests SET publication_state='building';
             INSERT INTO source_fact_manifests SELECT * FROM saved_source_manifests;
             UPDATE source_fact_manifests SET publication_state='complete';",
        )
        .unwrap();
        analyzer.prefetch_file_dependency_targets(
            std::slice::from_ref(&app),
            Some(&HashMap::default()),
            &cancellation,
        );
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let result = analyzer
            .additional_direct_file_dependencies(std::slice::from_ref(&app), &cancellation)
            .expect("not cancelled after publication repair");
        assert!(result.complete);
        assert!(
            result
                .dependencies
                .get(&app)
                .is_some_and(|files| files.contains(&global))
        );
    }
}
