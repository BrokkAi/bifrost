//! `KotlinAnalyzer`'s `ImportAnalysisProvider` impl and the memo cells behind
//! it.
//!
//! What an `import` header *says*, and how Kotlin's explicit, same-package,
//! star and default tiers turn one into declarations, moved to
//! [`brokk_bifrost_jvm::kotlin::imports`]. The caching stays here: two
//! realm-keyed moka caches, the once-per-generation package export table, the
//! reverse import index and the same-package reference index all read the
//! analyzer's own cells, which `IAnalyzer::update`/`update_all` rebuild
//! wholesale.

use brokk_bifrost_core::analyzer::common::language_for_file as file_language;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BulkFileStateSource;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_core::analyzer::model::ImportInfo;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_jvm::kotlin::graph_support::KotlinSource;
use brokk_bifrost_jvm::kotlin::imports::{
    compute_kotlin_same_package_reference_index, is_kotlin_importable_top_level,
    kotlin_could_import_file, kotlin_import_path, resolve_kotlin_import_infos,
};
use std::sync::Arc;

use crate::analyzer::kotlin::KotlinAnalyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

#[derive(Default)]
pub(crate) struct KotlinFileDependencyIndex {
    declaration_files: HashMap<String, HashSet<ProjectFile>>,
    importable_files_by_package: HashMap<String, HashSet<ProjectFile>>,
    direct_member_files: HashMap<String, HashSet<ProjectFile>>,
}

impl KotlinFileDependencyIndex {
    pub(super) fn retained_bytes(&self) -> usize {
        [&self.declaration_files, &self.importable_files_by_package, &self.direct_member_files]
            .into_iter().map(|map| {
                map.capacity().saturating_mul(2).saturating_mul(std::mem::size_of::<(String, HashSet<ProjectFile>)>() + 1)
                    .saturating_add(map.iter().map(|(key, files)| key.capacity().saturating_add(crate::analyzer::jvm::hierarchy::retained_referencing_file_set_bytes(files))).fold(0usize, usize::saturating_add))
            }).fold(0usize, usize::saturating_add)
    }

    fn build(
        analyzer: &KotlinAnalyzer,
        files: &[ProjectFile],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<Self> {
        let states = analyzer.bulk_file_states(files.iter().cloned(), BulkFileStateSource::Omit);
        if cancellation.is_cancelled() {
            return None;
        }
        let kotlin_file_count = files
            .iter()
            .filter(|file| file_language(file) == Language::Kotlin)
            .count();
        if states.len() != kotlin_file_count {
            return None;
        }

        let mut index = Self::default();
        for (file, state) in states {
            if cancellation.is_cancelled() {
                return None;
            }
            for declaration in &state.declarations {
                if declaration.is_synthetic() {
                    continue;
                }
                index
                    .declaration_files
                    .entry(declaration.fq_name())
                    .or_default()
                    .insert(file.clone());
                if is_kotlin_importable_top_level(declaration) {
                    index
                        .importable_files_by_package
                        .entry(declaration.package_name().to_string())
                        .or_default()
                        .insert(file.clone());
                }
            }
            for (owner, children) in state.children.iter() {
                if !owner.is_class() {
                    continue;
                }
                let targets = index
                    .direct_member_files
                    .entry(owner.fq_name())
                    .or_default();
                targets.extend(
                    children
                        .iter()
                        .filter(|child| !child.is_synthetic())
                        .map(|child| child.source().clone()),
                );
            }
        }
        Some(index)
    }

    fn resolve_imports(&self, file: &ProjectFile, imports: &[ImportInfo]) -> HashSet<ProjectFile> {
        let mut imported = HashSet::default();
        for import in imports {
            let Some(path) = kotlin_import_path(import) else {
                continue;
            };
            if import.is_wildcard {
                if let Some(files) = self.importable_files_by_package.get(&path) {
                    imported.extend(files.iter().cloned());
                } else if let Some(files) = self.direct_member_files.get(&path) {
                    imported.extend(files.iter().cloned());
                }
            } else if let Some(files) = self.declaration_files.get(&path) {
                imported.extend(files.iter().cloned());
            }
        }
        imported.remove(file);
        imported
    }
}

impl KotlinAnalyzer {
    pub(super) fn reverse_import_index(
        &self,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    > {
        crate::analyzer::jvm::authority::source_read(
            self,
            brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::KotlinReverseImports,
        );
        brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool(
            self,
            &self.reverse_import_index,
            || {
                brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index(
                    &(self.inner.all_files()),
                    |candidate| self.imported_code_units_of(candidate),
                    true,
                )
            },
            || {
                brokk_bifrost_core::analyzer::capabilities::build_reverse_import_index(
                    &(self.inner.all_files()),
                    |candidate| self.imported_code_units_of(candidate),
                    false,
                )
            },
        )
    }

    /// The declarations a Kotlin file imports within its own analyzer.
    pub(crate) fn imported_code_units_for_file(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        crate::analyzer::jvm::hierarchy::derived_read(&self.imported_code_units, self, file, || {
            let resolved = {
                if file_language(file) == Language::Kotlin {
                    let imports = self.inner.import_info_of(token, file);
                    resolve_kotlin_import_infos(self, token, &imports, None)
                } else {
                    HashSet::default()
                }
            };
            let bytes = crate::analyzer::jvm::hierarchy::retained_code_unit_set_bytes(&resolved);
            (resolved, bytes)
        })
    }

    /// Files that can see one another without an import because they declare
    /// the same package and spell one another's names.
    pub(super) fn same_package_reference_index(
        &self,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    > {
        crate::analyzer::jvm::authority::source_read(
            self,
            brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::KotlinSamePackageReferences,
        );

        brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool(
            self,
            &self.same_package_reference_index,
            || compute_kotlin_same_package_reference_index(self, true),
            || compute_kotlin_same_package_reference_index(self, false),
        )
    }
}

impl ImportAnalysisProvider for KotlinAnalyzer {
    fn import_packages_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<brokk_bifrost_core::hash::HashMap<ProjectFile, String>> {
        Some(self.inner.bulk_import_packages(files.iter().cloned()))
    }

    fn jvm_import_segment_candidates(
        &self,
        segments: &[Vec<String>],
        inventory: &[ProjectFile],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<(brokk_bifrost_core::hash::HashSet<ProjectFile>, bool)> {
        self.inner
            .jvm_import_segment_candidates(segments, inventory, cancellation)
    }

    fn package_import_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<
        brokk_bifrost_core::hash::HashMap<
            ProjectFile,
            (String, Vec<brokk_bifrost_core::analyzer::model::ImportInfo>),
        >,
    > {
        Some(
            self.inner
                .bulk_import_facts(files.iter().cloned())
                .into_iter()
                .map(|(file, facts)| (file, (facts.package_name, facts.imports)))
                .collect(),
        )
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
        {
            let scope = AnalyzerQueryScope::new(self);
            let token = scope.token();
            self.imported_code_units_for_file(token, file)
        }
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

    fn imported_code_units_from_infos(
        &self,
        _file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<Arc<HashSet<CodeUnit>>> {
        let scope = AnalyzerQueryScope::new(self);
        Some(Arc::new(resolve_kotlin_import_infos(
            self,
            scope.token(),
            imports,
            None,
        )))
    }

    fn imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        crate::analyzer::jvm::authority::source_read(
            self,
            brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::KotlinFileDependencies,
        );

        self.file_dependency_index
            .get()
            .map(|index| index.resolve_imports(file, imports))
    }

    fn prefetch_file_dependency_targets(
        &self,
        files: &[ProjectFile],
        _import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        crate::analyzer::jvm::authority::source_read(
            self,
            brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::KotlinFileDependencies,
        );
        drop(
            brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool_while(
                self,
                &self.file_dependency_index,
                &|| !cancellation.is_cancelled(),
                || KotlinFileDependencyIndex::build(self, files, cancellation),
                || KotlinFileDependencyIndex::build(self, files, cancellation),
            ),
        );
    }

    /// Kotlin answers "could this file import the target" by resolving each
    /// import path against the workspace's declarations, so the shared
    /// candidate walk charged one relational point batch per distinct import
    /// path per request (#1748's shape, Rust's batch precedent). Every path
    /// the walk will ask about is derivable from the import facts it already
    /// has, so resolve them all here through the same two batched reads the
    /// point path would issue one name at a time.
    fn prefetch_import_targets(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        // Without an open request scope there is no shared memo to fill, so a
        // prefetch would resolve into a lookup nobody else can see.
        if self.inner.definition_lookup_memo().is_none() {
            return;
        }
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        let packages = self.top_level_declarations_by_package();
        let mut paths: Vec<String> = Vec::new();
        for file in files {
            if cancellation.is_cancelled() {
                return;
            }
            if file_language(file) != Language::Kotlin {
                continue;
            }
            let owned_imports;
            let imports = match import_infos.and_then(|all| all.get(file)) {
                Some(imports) => imports.as_slice(),
                None => {
                    owned_imports = self.inner.import_info_of(token, file);
                    &owned_imports
                }
            };
            for import in imports {
                let Some(path) = kotlin_import_path(import) else {
                    continue;
                };
                // A star import over a workspace package answers from the
                // per-generation package export table, not the fqn memo; only
                // the object-star and single-name forms reach the lookup.
                if import.is_wildcard && packages.contains_key(&path) {
                    continue;
                }
                paths.push(path);
            }
        }
        if cancellation.is_cancelled() {
            return;
        }
        paths.sort_unstable();
        paths.dedup();
        let lookup = brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup::new(self, Language::Kotlin);
        lookup.prefetch_fqns(&paths);
    }

    /// Kotlin files that reference `file`.
    ///
    /// Deliberately Kotlin-to-Kotlin, even under a multi-language analyzer.
    /// Answering "which Kotlin files reference this *Java* file" needs both
    /// halves of this index to cross the realm, and only one of them can:
    /// the import half could consult the realm view, but the same-package half
    /// needs each JVM member's files and top-level declarations, which the
    /// realm's forward-query surface does not expose. A half-crossing answer —
    /// imports counted, same-package references silently dropped — would be
    /// worse than a clearly bounded one, so this index stays within one
    /// language.
    ///
    /// The usage graphs do not depend on it crossing: a cross-language JVM type
    /// query widens its own candidate set over every JVM language directly
    /// (`usages/candidates.rs::add_cross_language_jvm_candidates`), so a Kotlin
    /// reference to a Java type is found without this relation having an opinion
    /// about it (#1239 milestone 4).
    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile> {
        crate::analyzer::jvm::authority::source_read(
            self,
            brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::KotlinReferencingFiles,
        );

        if let Some(cached) = self.referencing_files.get(file) {
            return (**cached).clone();
        }
        let cache_fill = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);
        if file_language(file) != Language::Kotlin {
            return HashSet::default();
        }
        let reverse_index = self.reverse_import_index();
        let mut result = reverse_index
            .get(file)
            .map(|files| (**files).clone())
            .unwrap_or_default();
        if let Some(files) = self.same_package_reference_index().get(file) {
            result.extend(files.iter().cloned());
        }

        {
            let cache_key = file.clone();
            let cache_value = result.clone();
            if cache_fill.is_complete() {
                self.referencing_files.insert(cache_key, cache_value);
            }
        };
        result
    }

    fn could_import_file(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> bool {
        let scope = AnalyzerQueryScope::new(self);
        kotlin_could_import_file(self, scope.token(), source_file, imports, target)
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::kotlin::imports::*;

    use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;

    use crate::analyzer::KotlinAnalyzer;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn retained_kotlin_imports_isolate_and_retire_java_domains() {
        use crate::analyzer::JavaAnalyzer;
        use brokk_bifrost_core::analyzer::CodeUnitIndex;
        use brokk_bifrost_jvm::realm::JvmSourceRealm;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file(
                "Service.java",
                "package api; public class Service { public void javaOnly() {} }",
            )
            .file(
                "Consumer.kt",
                "package app\nimport api.Service\nclass Consumer\n",
            )
            .build();
        let project = fixture.project_dyn();
        let java = JavaAnalyzer::new(Arc::clone(&project));
        let kotlin = KotlinAnalyzer::new(project);
        let realm = JvmSourceRealm::new(vec![(Language::Java, &java), (Language::Kotlin, &kotlin)]);
        let outer_scope = AnalyzerQueryScope::new(&java);
        let outer = java
            .inner()
            .active_query_bookkeeping_slot::<AtomicUsize>()
            .unwrap();
        outer.store(19, Ordering::Relaxed);
        for iteration in 0..4 {
            {
                let fill = AnalyzerQueryScope::for_retained_fill(&kotlin);
                let infos = kotlin.import_info_of(fill.token(), &fixture.file("Consumer.kt"));
                let imported =
                    resolve_kotlin_import_infos(&kotlin, fill.token(), &infos, Some(&realm));
                assert!(
                    imported.iter().any(|unit| unit.fq_name() == "api.Service"),
                    "{imported:?}"
                );
                assert!(
                    java.declarations(&fixture.file("Service.java"))
                        .iter()
                        .any(|unit| unit.identifier() == "javaOnly")
                );
                let own = java
                    .inner()
                    .active_query_bookkeeping_slot::<AtomicUsize>()
                    .unwrap();
                // Fills started in one request share one retained domain,
                // apart from the request's ordinary domain (#8191).
                assert_eq!(
                    own.load(Ordering::Relaxed),
                    if iteration == 0 { 0 } else { 7 }
                );
                assert!(!Arc::ptr_eq(&outer, &own));
                own.store(7, Ordering::Relaxed);
                assert_eq!(java.inner().retained_fill_domain_count_for_test(), 1);
                // Reasons propagate upward from the scope that read them; they
                // do not pass down into a nested peer scope (#11701).
                kotlin.record_query_incomplete(
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                        "own fill".into(),
                    ),
                );
                let nested = AnalyzerQueryScope::capturing_read_incompleteness(&java);
                assert!(
                    nested.captured_read_incompleteness().is_empty(),
                    "a lazily accessed peer reports only its own reads"
                );
            }
            // The shared domain lives as long as its request.
            assert_eq!(java.inner().retained_fill_domain_count_for_test(), 1);
            assert_eq!(outer.load(Ordering::Relaxed), 19);
        }
        // A caller may hold a cache guard after its fill scope closes. Closing
        // the fill does not wait for the guard, because the shared domain stays
        // registered until its request ends.
        let held;
        {
            let _fill = AnalyzerQueryScope::for_retained_fill(&kotlin);
            held = java.inner().query_read_cache_lock();
        }
        assert_eq!(java.inner().retained_fill_domain_count_for_test(), 1);
        drop(held);
        assert_eq!(java.inner().retained_fill_domain_count_for_test(), 1);
        // The domain retires with its request.
        drop(outer_scope);
        assert_eq!(java.inner().retained_fill_domain_count_for_test(), 0);
        assert_eq!(kotlin.inner.retained_fill_domain_count_for_test(), 0);
    }

    /// Cost pin for the scan-path milestone: after `prefetch_import_targets`,
    /// resolving the import paths the candidate walk will ask about costs no
    /// further store reads, and the memoized answers are the point path's.
    #[test]
    #[hardwon(
        "#2883: Kotlin import prefetch left candidate lookups on per-import relational reads"
    )]
    fn import_target_prefetch_fills_the_shared_definition_memo() {
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file(
                "Service.kt",
                "package api\n\nclass Service { fun run() {} }\n",
            )
            .file(
                "Registry.kt",
                "package api\n\nobject Registry { fun register() {} }\n",
            )
            .file(
                "Consumer.kt",
                "package app\n\nimport api.Service\nimport api.Registry.*\n\
                 import api.missing.Thing\n\n\
                 class Consumer { fun call(service: Service) { service.run() } }\n",
            )
            .build();
        let files = [
            ProjectFile::new(fixture.root(), "Service.kt"),
            ProjectFile::new(fixture.root(), "Registry.kt"),
            ProjectFile::new(fixture.root(), "Consumer.kt"),
        ];
        let analyzer = KotlinAnalyzer::new(fixture.project_arc());
        let names = ["api.Service", "api.Registry", "api.missing.Thing"];
        let unprefetched: Vec<_> = {
            let _scope = AnalyzerQueryScope::new(&analyzer);
            let lookup = AnalyzerDefinitionLookup::new(&analyzer, Language::Kotlin);
            names.iter().map(|name| lookup.fqn(name)).collect()
        };
        assert_eq!(
            unprefetched[0]
                .iter()
                .map(|unit| unit.fq_name())
                .collect::<Vec<_>>(),
            vec!["api.Service".to_string()],
            "the fixture's class must resolve, or this test pins nothing"
        );
        assert_eq!(
            unprefetched[1]
                .iter()
                .map(|unit| unit.fq_name())
                .collect::<Vec<_>>(),
            vec!["api.Registry".to_string()],
            "the single-line object must resolve: the pinned grammar parses \
             it as a real object_declaration"
        );

        let _scope = AnalyzerQueryScope::new(&analyzer);
        analyzer.prefetch_import_targets(
            &files,
            None,
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );

        let before = analyzer.relational_batch_reader_checkouts_for_test();
        let lookup = AnalyzerDefinitionLookup::new(&analyzer, Language::Kotlin);
        let prefetched: Vec<_> = names.iter().map(|name| lookup.fqn(name)).collect();
        assert_eq!(
            analyzer.relational_batch_reader_checkouts_for_test() - before,
            0,
            "every import path the walk will ask about must answer from the shared memo"
        );
        assert_eq!(
            prefetched, unprefetched,
            "a memoized answer must equal the point path's"
        );
    }
}
