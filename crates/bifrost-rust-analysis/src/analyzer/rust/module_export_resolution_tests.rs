use crate::analyzer::rust::RustAnalyzer;
use brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::model::Language;

use crate::inline_project::InlineTestProject;
use brokk_bifrost_core::analyzer::capabilities::{
    ImportAnalysisProvider, TypeAliasProvider, TypeHierarchyProvider,
};
use brokk_bifrost_core::analyzer::model::CodeUnitType;
use brokk_bifrost_core::analyzer::project::{Project, SelectedSourceMembership};
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::usages::model::{
    ExportEntry, ExportIndex, ImportBinder, ReexportStar,
};
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, ProjectFile, Range};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_rust::graph_support::{
    ReferenceContextError, ReferenceContextResult, RustCargoRouteError,
    RustDeclarationSourceProperties, RustPackageFileIndex, RustPackageFileRow, RustRoutedAnswer,
    RustSource, resolve_direct_import_files, resolve_module_files,
};
use brokk_bifrost_test_macros::hardwon;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn package_files(files: &[ProjectFile]) -> Vec<RustPackageFileRow> {
    files
        .iter()
        .map(|file| RustPackageFileRow {
            file: file.clone(),
            package_components: brokk_bifrost_rust::declarations::rust_package_name_with(
                &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                ),
                file,
            )
            .split('.')
            .map(str::to_owned)
            .collect(),
            crate_name: String::new(),
            target_kind: String::new(),
            is_root_member: false,
        })
        .collect()
}

#[test]
fn package_file_index_reads_live_summary_members_and_crate_roots() {
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"package-index\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "pub mod nested; pub mod consumer;\n")
        .file("src/nested.rs", "pub fn item() {}\n")
        .file("src/consumer.rs", "use package_index::nested;\n")
        .build();
    let workspace = fixture.certified_workspace_analyzer(
        brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
    );
    crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
    let analyzer =
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(
            workspace.analyzer(),
        )
        .expect("workspace contains the Rust analyzer");
    let consumer = fixture.file("src/consumer.rs");
    let nested = fixture.file("src/nested.rs");
    let scope = AnalyzerQueryScope::new(analyzer);
    let package_files = RustPackageFileIndex::new(analyzer, scope.token(), None);
    for member in [fixture.file("src/lib.rs"), consumer.clone(), nested.clone()] {
        let answer = package_files.contains(&member).expect("membership");
        assert!(answer.value && answer.complete, "{member:?} {answer:?}");
    }
    let resolved = resolve_direct_import_files(
        &package_files,
        &consumer,
        &["package_index".to_string(), "nested".to_string()],
    )
    .expect("direct import files");
    assert!(resolved.complete);
    assert_eq!(
        resolved.value,
        vec![nested],
        "the normalized crate root routes to its live member summary rows"
    );
}

struct ExportWalkSource {
    caches: crate::analyzer::rust::RustAdapter,
    project: Arc<dyn Project>,
    analyzed_files: Vec<ProjectFile>,
    package_files: Vec<RustPackageFileRow>,
    export_indices:
        HashMap<ProjectFile, Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>>>,
    terminal_module: CodeUnit,
    module_file_resolutions: AtomicUsize,
    incomplete_inline_lookup: bool,
    unavailable_file: Option<ProjectFile>,
    analyzer: Option<RustAnalyzer>,
    replayed_failures: std::sync::Mutex<
        Vec<brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete>,
    >,
}

impl CodeUnitIndex for ExportWalkSource {
    fn project(&self) -> &dyn Project {
        self.project.as_ref()
    }

    fn languages(&self) -> BTreeSet<Language> {
        BTreeSet::from([Language::Rust])
    }

    fn analyzed_files(&self) -> Vec<ProjectFile> {
        self.analyzed_files.clone()
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        Box::new(std::iter::once(self.terminal_module.clone()))
    }

    fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        if self.terminal_module.fq_name() == fq_name {
            Box::new(std::iter::once(self.terminal_module.clone()))
        } else {
            Box::new(std::iter::empty())
        }
    }

    fn search_definitions(&self, _pattern: &str, _auto_quote: bool) -> BTreeSet<CodeUnit> {
        BTreeSet::new()
    }

    fn enclosing_code_unit(&self, _file: &ProjectFile, _range: &Range) -> Option<CodeUnit> {
        None
    }

    fn enclosing_code_unit_for_lines(
        &self,
        _file: &ProjectFile,
        _start_line: usize,
        _end_line: usize,
    ) -> Option<CodeUnit> {
        None
    }

    fn get_skeleton(&self, _code_unit: &CodeUnit) -> Option<String> {
        None
    }

    fn get_skeleton_header(&self, _code_unit: &CodeUnit) -> Option<String> {
        None
    }

    fn get_source(&self, _code_unit: &CodeUnit, _include_comments: bool) -> Option<String> {
        None
    }

    fn get_sources(&self, _code_unit: &CodeUnit, _include_comments: bool) -> BTreeSet<String> {
        BTreeSet::new()
    }
}

impl ImportAnalysisProvider for ExportWalkSource {
    fn imported_code_units_of(
        &self,
        _file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
        brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
            || -> HashSet<CodeUnit> { HashSet::default() },
        )
    }

    fn referencing_files_of(&self, _file: &ProjectFile) -> HashSet<ProjectFile> {
        HashSet::default()
    }
}

impl TypeAliasProvider for ExportWalkSource {}

impl TypeHierarchyProvider for ExportWalkSource {
    fn get_direct_ancestors(&self, _code_unit: &CodeUnit) -> HierarchyAnswer {
        HierarchyAnswer::complete(Vec::new())
    }

    fn get_direct_descendants(&self, _code_unit: &CodeUnit) -> HierarchyAnswer {
        HierarchyAnswer::complete(Vec::new())
    }
}

impl RustSource for ExportWalkSource {
    fn workspace_file_exists(&self, file: &ProjectFile) -> bool {
        self.analyzed_files.contains(file)
    }

    fn selected_source_membership(&self, file: &ProjectFile) -> SelectedSourceMembership {
        if self.unavailable_file.as_ref() == Some(file) {
            SelectedSourceMembership::Unavailable
        } else if self.analyzed_files.contains(file) {
            SelectedSourceMembership::Selected(git2::Oid::zero())
        } else {
            SelectedSourceMembership::Absent
        }
    }

    fn crate_naming_caches(&self) -> &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches {
        &self.caches.naming
    }

    fn lexical_caches(&self) -> &brokk_bifrost_rust::lexical_scope::RustLexicalCaches {
        self.caches.lexical_caches()
    }

    fn code_units(&self) -> &dyn CodeUnitIndex {
        self
    }

    fn structural_parent_of(&self, _code_unit: &CodeUnit) -> Option<CodeUnit> {
        None
    }

    fn declaration_candidates_by_fqn_while(
        &self,
        fq_name: &str,
        keep_going: &dyn Fn() -> bool,
    ) -> ReferenceContextResult<brokk_bifrost_rust::graph_support::RustRoutedAnswer<Vec<CodeUnit>>>
    {
        if keep_going() {
            Ok(brokk_bifrost_rust::graph_support::RustRoutedAnswer {
                value: (self.terminal_module.fq_name() == fq_name)
                    .then(|| self.terminal_module.clone())
                    .into_iter()
                    .collect(),
                complete: !self.incomplete_inline_lookup,
            })
        } else {
            Err(ReferenceContextError::Interrupted)
        }
    }

    fn declaration_source_properties(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<
        Arc<brokk_bifrost_core::retention_budget::Accounted<RustDeclarationSourceProperties>>,
        RustCargoRouteError,
    > {
        if keep_going() {
            use brokk_bifrost_core::analyzer::rust_facts::{
                RustCfgCondition, RustDeclarationBoundary, RustDeclarationKind,
                RustDeclarationPropertyFact, RustVisibility,
            };
            use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;

            let mut properties = HashMap::default();
            if self.terminal_module.source() == file {
                properties.insert(
                    self.terminal_module.physical_declaration_key(),
                    vec![RustDeclarationPropertyFact {
                        declaration: SourceDeclarationId::new(0),
                        kind: RustDeclarationKind::ExternalModule,
                        visibility: RustVisibility::Public,
                        cfg_condition: RustCfgCondition::Always,
                        value_constructor: None,
                        macro_exported: false,
                        trait_impl_member: false,
                        has_impl_or_trait_ancestor: false,
                        nearest_declaration_boundary: RustDeclarationBoundary::ModuleOrFile,
                        derive_helper_attributes: None,
                        builtin_derives: None,
                        generated_surface: false,
                    }],
                );
            }
            Ok(Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::uncharged(properties),
            ))
        } else {
            Err(RustCargoRouteError::Cancelled)
        }
    }

    fn direct_ancestors(
        &self,
        _code_unit: &CodeUnit,
    ) -> Result<Vec<CodeUnit>, RustCargoRouteError> {
        Ok(Vec::new())
    }

    fn prepared_syntax(
        &self,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        _file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        None
    }

    fn unscoped_libraries(
        &self,
        _normalized_name: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<brokk_bifrost_rust::cargo_routes::RustUnscopedLibraries, RustCargoRouteError> {
        if progress.is_some_and(|p| !p()) {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(RustRoutedAnswer::complete(Vec::new()))
    }

    fn files_that_can_reference_target_of(
        &self,
        _file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        if progress.is_some_and(|p| !p()) {
            return Err(RustCargoRouteError::Cancelled);
        }
        // ExportWalkSource provides no Cargo target routes, so reachability is
        // unrooted/unknown rather than a proven closed empty domain (#14968).
        Ok(RustRoutedAnswer::incomplete(Vec::new()))
    }

    fn file_routes(
        &self,
        _file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<brokk_bifrost_rust::cargo_routes::RustFileRoutes, RustCargoRouteError> {
        if progress.is_some_and(|p| !p()) {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(brokk_bifrost_rust::cargo_routes::RustFileRoutes::new(
            Vec::new(),
        ))
    }

    fn package_files_of(
        &self,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        package: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<ProjectFile>>, RustCargoRouteError> {
        if progress.is_some_and(|p| !p()) {
            return Err(RustCargoRouteError::Cancelled);
        }
        let mut files = self
            .package_files
            .iter()
            .filter(|row| row.package_components.join(".") == package)
            .map(|row| row.file.clone())
            .collect::<Vec<_>>();
        files.sort();
        files.dedup();
        Ok(RustRoutedAnswer::complete(files))
    }

    fn package_contains(
        &self,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<bool>, RustCargoRouteError> {
        if progress.is_some_and(|p| !p()) {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(RustRoutedAnswer::complete(
            self.package_files.iter().any(|row| &row.file == file),
        ))
    }

    fn crate_package_names(
        &self,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        _import_name: &str,
        progress: Option<&dyn Fn() -> bool>,
    ) -> Result<RustRoutedAnswer<Vec<String>>, RustCargoRouteError> {
        if progress.is_some_and(|p| !p()) {
            return Err(RustCargoRouteError::Cancelled);
        }
        Ok(RustRoutedAnswer::complete(Vec::new()))
    }

    fn import_binder_of(&self, _file: &ProjectFile) -> ImportBinder {
        ImportBinder::empty()
    }

    fn export_index_of(
        &self,
        file: &ProjectFile,
    ) -> ReferenceContextResult<Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>>>
    {
        Ok(self.export_indices.get(file).cloned().unwrap_or_else(|| {
            Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                ExportIndex::empty(),
            ))
        }))
    }

    fn export_index_of_while(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> ReferenceContextResult<Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>>>
    {
        if keep_going() {
            self.export_index_of(file)
        } else {
            Err(ReferenceContextError::Interrupted)
        }
    }

    fn note_module_file_resolution(&self) {
        self.module_file_resolutions.fetch_add(1, Ordering::Relaxed);
    }

    fn note_export_name_canonicalization(&self) {}
}

#[test]
#[hardwon("#4500: nested Rust module re-exports overflowed the resolver stack")]
fn module_reexport_chain_uses_an_explicit_stack() {
    const CHAIN_LENGTH: usize = 10_000;

    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("fixture/src/lib.rs", "")
        .file("fixture/src/terminal.rs", "")
        .file("fixture/src/terminal/leaf.rs", "")
        .build();
    let root = fixture.file("fixture/src/lib.rs");
    let terminal = fixture.file("fixture/src/terminal.rs");
    let leaf = fixture.file("fixture/src/terminal/leaf.rs");
    let analyzed_files = vec![root.clone(), terminal.clone(), leaf.clone()];

    let mut root_exports = ExportIndex::empty();
    for index in 0..CHAIN_LENGTH {
        let (module_specifier, imported_name) = if index + 1 == CHAIN_LENGTH {
            ("crate::terminal".to_string(), "leaf".to_string())
        } else {
            (format!("crate::m{}", index + 1), format!("m{}", index + 1))
        };
        root_exports.exports_by_name.insert(
            format!("m{index}"),
            ExportEntry::ReexportedNamed {
                module_specifier,
                imported_name,
            },
        );
    }
    let mut terminal_exports = ExportIndex::empty();
    terminal_exports.exports_by_name.insert(
        "leaf".to_string(),
        ExportEntry::Local {
            local_name: "leaf".to_string(),
        },
    );
    let mut leaf_exports = ExportIndex::empty();
    for index in 1..CHAIN_LENGTH {
        leaf_exports.exports_by_name.insert(
            format!("m{index}"),
            ExportEntry::ReexportedNamed {
                module_specifier: "crate::terminal".to_string(),
                imported_name: "leaf".to_string(),
            },
        );
    }
    let mut export_indices = HashMap::default();
    export_indices.insert(
        root.clone(),
        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
            root_exports,
        )),
    );
    export_indices.insert(
        terminal.clone(),
        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
            terminal_exports,
        )),
    );
    export_indices.insert(
        leaf.clone(),
        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
            leaf_exports,
        )),
    );

    let terminal_module = CodeUnit::new(
        leaf.clone(),
        CodeUnitType::Module,
        "fixture.src.terminal",
        "leaf",
    );
    assert_eq!(terminal_module.fq_name(), "fixture.src.terminal.leaf");
    let package_files = package_files(&analyzed_files);
    let project = fixture.project_dyn();
    let mut source = ExportWalkSource {
        caches: crate::analyzer::rust::RustAdapter::for_tests(),
        project: Arc::clone(&project),
        analyzed_files,
        package_files,
        export_indices,
        terminal_module,
        module_file_resolutions: AtomicUsize::default(),
        incomplete_inline_lookup: false,
        unavailable_file: None,
        analyzer: None,
        replayed_failures: std::sync::Mutex::new(Vec::new()),
    };
    let analyzer = RustAnalyzer::new(project);
    let scope = AnalyzerQueryScope::new(&analyzer);

    let files = resolve_module_files(&source, scope.token(), &root, "crate::m0")
        .expect("resolve the generated public module chain");

    assert_eq!(files, vec![leaf]);
    drop(scope);
    source.incomplete_inline_lookup = true;
    let scope = AnalyzerQueryScope::new(&analyzer);
    assert_eq!(
        resolve_module_files(&source, scope.token(), &root, "crate::m0"),
        Err(ReferenceContextError::CargoRoutes(
            RustCargoRouteError::Unavailable
        )),
        "an incomplete inline lookup cannot certify a single module file"
    );
}

#[test]
#[hardwon("#4510: an active path-to-module lookup was re-entered through a re-export cycle")]
fn rust_reexport_cycle_does_not_reenter_a_live_module_path_lookup() {
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("fixture/src/lib.rs", "")
        .build();
    let root = fixture.file("fixture/src/lib.rs");
    let mut exports = ExportIndex::empty();
    exports.exports_by_name.insert(
        "looped".to_string(),
        ExportEntry::ReexportedNamed {
            module_specifier: "crate::looped".to_string(),
            imported_name: "looped".to_string(),
        },
    );
    let mut export_indices = HashMap::default();
    export_indices.insert(
        root.clone(),
        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
            exports,
        )),
    );
    let analyzed_files = vec![root.clone()];
    let package_files = package_files(&analyzed_files);
    let project = fixture.project_dyn();
    let source = ExportWalkSource {
        caches: crate::analyzer::rust::RustAdapter::for_tests(),
        project: Arc::clone(&project),
        analyzed_files,
        package_files,
        export_indices,
        terminal_module: CodeUnit::new(root.clone(), CodeUnitType::Module, "fixture.src", "lib"),
        module_file_resolutions: AtomicUsize::default(),
        incomplete_inline_lookup: false,
        unavailable_file: None,
        analyzer: None,
        replayed_failures: std::sync::Mutex::new(Vec::new()),
    };
    let analyzer = RustAnalyzer::new(project);
    let scope = AnalyzerQueryScope::new(&analyzer);

    let files = resolve_module_files(&source, scope.token(), &root, "crate::looped")
        .expect("an unresolved cyclic re-export terminates");

    assert!(files.is_empty());
    assert_eq!(source.module_file_resolutions.load(Ordering::Relaxed), 1);
}

#[test]
#[hardwon("#4510: repeated aliases in a diamond re-expanded the same module-path frame")]
fn rust_diamond_reexports_reuse_repeated_alias_path_frames() {
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("fixture/src/lib.rs", "")
        .file("fixture/src/left.rs", "")
        .file("fixture/src/right.rs", "")
        .file("fixture/src/shared.rs", "")
        .file("fixture/src/shared/target.rs", "")
        .build();
    let root = fixture.file("fixture/src/lib.rs");
    let left = fixture.file("fixture/src/left.rs");
    let right = fixture.file("fixture/src/right.rs");
    let shared = fixture.file("fixture/src/shared.rs");
    let target = fixture.file("fixture/src/shared/target.rs");
    let analyzed_files = vec![
        root.clone(),
        left.clone(),
        right.clone(),
        shared.clone(),
        target.clone(),
    ];

    let mut root_exports = ExportIndex::empty();
    root_exports.reexport_stars = ["crate::left", "crate::left", "crate::right"]
        .into_iter()
        .map(|module_specifier| ReexportStar {
            module_specifier: module_specifier.to_string(),
        })
        .collect();
    let mut left_exports = ExportIndex::empty();
    left_exports.reexport_stars.push(ReexportStar {
        module_specifier: "crate::shared".to_string(),
    });
    let mut right_exports = ExportIndex::empty();
    right_exports.reexport_stars.push(ReexportStar {
        module_specifier: "crate::shared".to_string(),
    });
    let mut shared_exports = ExportIndex::empty();
    shared_exports.exports_by_name.insert(
        "item".to_string(),
        ExportEntry::Local {
            local_name: "target".to_string(),
        },
    );
    let mut export_indices = HashMap::default();
    export_indices.insert(
        root.clone(),
        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
            root_exports,
        )),
    );
    export_indices.insert(
        left.clone(),
        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
            left_exports,
        )),
    );
    export_indices.insert(
        right.clone(),
        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
            right_exports,
        )),
    );
    export_indices.insert(
        shared.clone(),
        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
            shared_exports,
        )),
    );
    let package_files = package_files(&analyzed_files);
    let project = fixture.project_dyn();
    let source = ExportWalkSource {
        caches: crate::analyzer::rust::RustAdapter::for_tests(),
        project: Arc::clone(&project),
        analyzed_files,
        package_files,
        export_indices,
        terminal_module: CodeUnit::new(
            shared.clone(),
            CodeUnitType::Module,
            "fixture.src.shared",
            "target",
        ),
        module_file_resolutions: AtomicUsize::default(),
        incomplete_inline_lookup: false,
        unavailable_file: None,
        analyzer: None,
        replayed_failures: std::sync::Mutex::new(Vec::new()),
    };
    let analyzer = RustAnalyzer::new(project);
    let scope = AnalyzerQueryScope::new(&analyzer);

    let files = resolve_module_files(&source, scope.token(), &root, "crate::item")
        .expect("the re-export diamond resolves its shared module");

    assert_eq!(files, vec![target]);
    // The Files entry also counts the initial `crate::item` lookup. The
    // duplicate `crate::left` request must reuse its completed frame; disabling
    // completed-frame reuse makes the count 6.
    assert_eq!(source.module_file_resolutions.load(Ordering::Relaxed), 5);
}

impl brokk_bifrost_rust::graph_support::RustFactSource for ExportWalkSource {
    fn capture_walk_completion(
        &self,
        build: &mut dyn FnMut(),
    ) -> Option<brokk_bifrost_rust::route_cache::WalkCompletion> {
        build();
        None
    }

    fn capture_leaf_completion(
        &self,
        build: &mut dyn FnMut(),
    ) -> brokk_bifrost_rust::route_cache::LeafCompletion {
        build();
        // Simulate a producer that returns incomplete without recording any cause.
        brokk_bifrost_rust::route_cache::LeafCompletion::Closed
    }

    fn replay_route_failure(
        &self,
        reasons: &[brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete],
    ) {
        self.replayed_failures
            .lock()
            .unwrap()
            .extend(reasons.iter().cloned());
    }

    fn record_import_binding_inputs(&self, _: &ProjectFile) -> Result<(), RustCargoRouteError> {
        unimplemented!()
    }

    fn walk_completion_is_current(
        &self,
        _: &brokk_bifrost_rust::route_cache::WalkCompletion,
    ) -> bool {
        false
    }

    fn read_capability(&self) -> brokk_bifrost_core::analyzer::project_reads::ReadCapability {
        self.analyzer
            .as_ref()
            .expect("ExportWalkSource analyzer for fact-source test")
            .read_capability()
    }

    fn rust_usage_facts_of_blob(
        &self,
        _: git2::Oid,
    ) -> Result<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_core::analyzer::rust_facts::RustUsageFacts,
            >,
        >,
        RustCargoRouteError,
    > {
        unimplemented!()
    }

    fn rust_import_target_blobs(&self, _: &str) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_parent_import_target_blobs(&self) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_module_import_candidate_blobs(
        &self,
        _: &str,
    ) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_export_blobs(&self, _: &str) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_traits_implemented_by_proof(
        &self,
        _: &brokk_bifrost_rust::graph_support::RustPlacedDeclaration,
    ) -> Result<
        brokk_bifrost_rust::graph_support::RustProofAnswer<
            Vec<brokk_bifrost_rust::graph_support::RustPlacedDeclaration>,
        >,
        RustCargoRouteError,
    > {
        unimplemented!()
    }

    fn rust_types_implementing_proof(
        &self,
        _: &brokk_bifrost_rust::graph_support::RustPlacedDeclaration,
    ) -> Result<
        brokk_bifrost_rust::graph_support::RustProofAnswer<
            Vec<brokk_bifrost_rust::graph_support::RustPlacedDeclaration>,
        >,
        RustCargoRouteError,
    > {
        unimplemented!()
    }

    fn rust_trait_impl_rows_navigation(
        &self,
        _: &brokk_bifrost_rust::graph_support::RustPlacedDeclaration,
    ) -> Result<Vec<brokk_bifrost_rust::graph_support::RustTraitImplRow>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_trait_impl_rows_proof(
        &self,
        _: &brokk_bifrost_rust::graph_support::RustPlacedDeclaration,
    ) -> Result<
        brokk_bifrost_rust::graph_support::RustProofAnswer<
            Vec<brokk_bifrost_rust::graph_support::RustTraitImplRow>,
        >,
        RustCargoRouteError,
    > {
        unimplemented!()
    }

    fn rust_traits_of_impl_proof(
        &self,
        _: &brokk_bifrost_rust::graph_support::RustPlacedDeclaration,
    ) -> Result<
        brokk_bifrost_rust::graph_support::RustProofAnswer<
            Vec<brokk_bifrost_rust::graph_support::RustPlacedDeclaration>,
        >,
        RustCargoRouteError,
    > {
        unimplemented!()
    }

    fn rust_trait_impl_spellings(
        &self,
        _: &brokk_bifrost_rust::graph_support::RustPlacedDeclaration,
    ) -> Result<Vec<String>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_alias_blobs_mentioning(&self, _: &str) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_unresolved_trait_impl_files(
        &self,
        _: &str,
    ) -> Result<Vec<brokk_bifrost_rust::graph_support::RustUnresolvedImpl>, RustCargoRouteError>
    {
        unimplemented!()
    }

    fn rust_identifier_occurrence_blobs(
        &self,
        _: &str,
    ) -> Result<Vec<(git2::Oid, u32)>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_include_blobs(&self, _: &str) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_include_host_blobs(&self) -> Result<Vec<git2::Oid>, RustCargoRouteError> {
        unimplemented!()
    }

    fn rust_declaration_facts_of(
        &self,
        _: &ProjectFile,
    ) -> Result<Arc<brokk_bifrost_rust::declaration_rows::RustDeclarationFacts>, RustCargoRouteError>
    {
        unimplemented!()
    }

    fn canonical_rust_hierarchy_source_facts(
        &self,
        _: &ProjectFile,
        _: &dyn Fn() -> bool,
    ) -> Result<
        Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_rust::hierarchy::RustHierarchySourceFacts,
            >,
        >,
        RustCargoRouteError,
    > {
        unimplemented!()
    }

    fn live_blobs(&self) -> Arc<dyn brokk_bifrost_rust::graph_support::RustLiveBlobs> {
        self.analyzer
            .as_ref()
            .expect("ExportWalkSource analyzer for fact-source test")
            .live_blobs()
    }

    fn walk_caches(&self) -> &Arc<brokk_bifrost_rust::route_cache::RustWalkCaches> {
        self.analyzer
            .as_ref()
            .expect("ExportWalkSource analyzer for fact-source test")
            .walk_caches()
    }

    fn reference_context_of<'a>(
        &'a self,
        _: brokk_bifrost_core::analyzer::query_token::QueryToken<'a>,
        _: &ProjectFile,
    ) -> brokk_bifrost_rust::graph_support::RustReferenceContext<'a> {
        unimplemented!()
    }

    fn reference_context_of_with_progress<'a>(
        &'a self,
        _: brokk_bifrost_core::analyzer::query_token::QueryToken<'a>,
        _: &ProjectFile,
        _: &'a dyn Fn() -> bool,
    ) -> Option<brokk_bifrost_rust::graph_support::RustReferenceContext<'a>> {
        unimplemented!()
    }
}

#[test]
fn unavailable_competing_module_keeps_export_targets_open() {
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "pub fn item() {}")
        .file("src/unavailable.rs", "")
        .build();
    let root = fixture.file("src/lib.rs");
    let unavailable = fixture.file("src/unavailable.rs");
    let analyzed_files = vec![root.clone()];
    let mut exports = ExportIndex::empty();
    exports.exports_by_name.insert(
        "item".into(),
        ExportEntry::Local {
            local_name: "item".into(),
        },
    );
    let mut export_indices = HashMap::default();
    export_indices.insert(
        root.clone(),
        Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
            exports,
        )),
    );
    let project = fixture.project_dyn();
    let analyzer = RustAnalyzer::new(Arc::clone(&project));
    let source = ExportWalkSource {
        caches: crate::analyzer::rust::RustAdapter::for_tests(),
        project,
        package_files: package_files(&analyzed_files),
        analyzed_files,
        export_indices,
        terminal_module: CodeUnit::new(root.clone(), CodeUnitType::Module, "src", "lib"),
        module_file_resolutions: AtomicUsize::default(),
        incomplete_inline_lookup: false,
        unavailable_file: Some(unavailable.clone()),
        analyzer: Some(analyzer.clone()),
        replayed_failures: std::sync::Mutex::new(Vec::new()),
    };
    let scope = AnalyzerQueryScope::new(&analyzer);
    assert_eq!(
        brokk_bifrost_rust::usage::exported_targets_from_files(
            &source,
            scope.token(),
            std::slice::from_ref(&root),
            "item"
        )
        .unwrap(),
        BTreeSet::from([(root.clone(), "item".to_owned())])
    );
    assert!(matches!(
        brokk_bifrost_rust::usage::exported_targets_from_files(
            &source,
            scope.token(),
            &[root, unavailable],
            "item"
        ),
        Err(RustCargoRouteError::Unavailable)
    ));
}

#[test]
#[hardwon(
    "#14968: RustUsageWalks::files_that_can_reference_target_of must record a fallback gap if a RustSource returns incomplete without recording a cause"
)]
fn silent_incomplete_reaching_files_triggers_fallback_guard() {
    use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
    use brokk_bifrost_rust::usage_walks::RustUsageWalks;

    let fixture = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "pub fn lonely() {}\n")
        .build();
    let root = fixture.file("src/lib.rs");
    let analyzed_files = vec![root.clone()];
    let package_files = package_files(&analyzed_files);
    let project = fixture.project_dyn();
    let analyzer = RustAnalyzer::new(Arc::clone(&project));
    let source = ExportWalkSource {
        caches: crate::analyzer::rust::RustAdapter::for_tests(),
        project,
        analyzed_files,
        package_files,
        export_indices: HashMap::default(),
        terminal_module: CodeUnit::new(root.clone(), CodeUnitType::Module, "src", "lib"),
        module_file_resolutions: AtomicUsize::default(),
        incomplete_inline_lookup: false,
        unavailable_file: None,
        analyzer: Some(analyzer.clone()),
        replayed_failures: std::sync::Mutex::new(Vec::new()),
    };
    let scope = AnalyzerQueryScope::new(&analyzer);
    let walks = RustUsageWalks::new(&source, scope.token()).expect("walks");
    let answer = walks.files_that_can_reference_target_of(&root);
    assert!(answer.value.is_empty() && !answer.complete, "{answer:?}");
    let replayed = source.replayed_failures.lock().unwrap();
    assert!(
        replayed.iter().any(|c| matches!(
            c,
            QueryReadIncomplete::SemanticEvidenceGap(msg)
                if msg.starts_with("Rust route reachability is incomplete for \"")
                    && msg.contains("src/lib.rs")
        )),
        "fallback guard must fire when a RustSource returns incomplete with LeafCompletion::Closed: {replayed:?}"
    );
}

#[test]
fn request_pin_pending_work_is_discharged_only_by_its_owner() {
    use brokk_bifrost_analysis::analyzer::IAnalyzer;
    let (_fixture, source) = super::test_support::certified_project(&[
        (
            "Cargo.toml",
            "[package]\nname='owner_fence'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", "pub struct Marker;\n"),
    ]);
    let root = source.inner.project().root().to_path_buf();
    let mut owner = source.clone();
    source.carry_pending_non_rs_changes(
        &mut owner,
        &BTreeSet::from([ProjectFile::new(root, ".bifrostignore")]),
    );
    let mut pin = owner.clone();
    pin.detach_resolution_context();
    let sibling = source.clone();
    let token = brokk_bifrost_core::CancellationToken::new();
    assert!(matches!(
        sibling.ensure_resolution_for_tool(&token, &token).unwrap(),
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionEnsureOutcome::Ready(_)
    ));
    assert!(
        pin.resolution_context
            .read()
            .unwrap()
            .pending_non_rs_changes
            .contains(".bifrostignore")
    );
    assert!(matches!(
        owner.ensure_resolution_for_tool(&token, &token).unwrap(),
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionEnsureOutcome::Ready(_)
    ));
    pin.inherit_request_preparation(&owner);
    assert!(
        pin.resolution_context
            .read()
            .unwrap()
            .pending_non_rs_changes
            .is_empty()
    );
}

#[test]
fn request_pin_inherits_owner_overflow_discharge() {
    use brokk_bifrost_analysis::analyzer::IAnalyzer;
    let (_fixture, mut owner) = super::test_support::certified_project(&[
        (
            "Cargo.toml",
            "[package]\nname='overflow_pin'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", "pub struct Marker;\n"),
    ]);
    let root = owner.inner.project().root().to_path_buf();
    for n in 0..(super::RUST_PENDING_NON_RS_CHANGE_LIMIT + 1) {
        let mut next = owner.clone();
        owner.carry_pending_non_rs_changes(
            &mut next,
            &BTreeSet::from([ProjectFile::new(root.clone(), format!("change{n}.txt"))]),
        );
        owner = next;
    }
    let mut pin = owner.clone();
    pin.detach_resolution_context();
    assert!(
        pin.resolution_context
            .read()
            .unwrap()
            .pending_non_rs_overflow
    );
    let token = brokk_bifrost_core::CancellationToken::new();
    assert!(matches!(
        owner.ensure_resolution_for_tool(&token, &token).unwrap(),
        brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionEnsureOutcome::Ready(_)
    ));
    pin.inherit_request_preparation(&owner);
    assert!(
        !pin.resolution_context
            .read()
            .unwrap()
            .pending_non_rs_overflow
    );
}
