use super::*;
use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon("#21741: unsupported keyword arguments under negation must not prove absence")]
fn legacy_keyword_negation_withholds_calls() {
    for (language, file, source) in [
        (
            Language::Go,
            "main.go",
            "package main\nfunc sink(x int) {}\nfunc main() { sink(1) }\n",
        ),
        (
            Language::JavaScript,
            "main.js",
            "function sink(x) {}\nsink(1);\n",
        ),
        (
            Language::Cpp,
            "main.cpp",
            "void sink(int) {}\nvoid f() { sink(1); }\n",
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let query = CodeQuery::from_json(&json!({
            "languages": [language.config_label()],
            "match": {"kind": "call", "not": {"kind": "call", "kwargs": {"flag": {"name": "x"}}}}
        }))
        .unwrap();
        for mode in [
            StructuralAccessMode::ScanOnly,
            StructuralAccessMode::IndexedRequired,
        ] {
            let result = execute_code_query_with_access_mode(
                analyzer.as_ref(),
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .expect("query should execute");
            assert!(
                result.result.results.is_empty(),
                "{language:?} {mode:?}: {:?}",
                result.result
            );
            assert!(matches!(
                result.result.completion(),
                CodeQueryCompletion::Incomplete { .. }
            ));
            assert!(
                result
                    .result
                    .diagnostics
                    .iter()
                    .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature)
            );
        }
    }
}

struct UniversalCapabilityAnalyzer<A> {
    inner: A,
    absent_file: ProjectFile,
    language: Language,
    capabilities: &'static brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable,
    role_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    reachable_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

struct LegacyCapabilityAnalyzer<A> {
    inner: A,
    absent_file: ProjectFile,
    language: Language,
    capabilities: &'static brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable,
    role_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    reachable_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

fn with_secondary_members_coverage(
    facts: Arc<crate::structural::facts::FileFacts>,
) -> Arc<crate::structural::facts::FileFacts> {
    use brokk_bifrost_core::analyzer::structural::code::VocabularyCode;
    use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
    let mut rows = facts.persisted_rows().unwrap();
    for node in &rows.nodes {
        if node.kind == NormalizedKind::Assignment.code()
            && node.secondary_kind == Some(NormalizedKind::Declaration.code())
        {
            rows.role_coverage
                .push((node.node_id, Role::Members.code(), 0, None));
        }
    }
    rows.role_coverage
        .sort_unstable_by_key(|row| (row.0, row.1));
    Arc::new(
        crate::structural::facts::FileFacts::from_persisted_rows(facts.source().into(), rows)
            .unwrap(),
    )
}

macro_rules! impl_test_capability_analyzer {
    ($name:ident { $($capability:item)* }) => {
impl<A: IAnalyzer> crate::analyzer::CodeUnitIndex for $name<A> {
    fn project(&self) -> &dyn crate::analyzer::Project {
        crate::analyzer::CodeUnitIndex::project(&self.inner)
    }
    fn languages(&self) -> BTreeSet<Language> {
        crate::analyzer::CodeUnitIndex::languages(&self.inner)
    }
    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        crate::analyzer::CodeUnitIndex::all_declarations(&self.inner)
    }
    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
        crate::analyzer::CodeUnitIndex::search_definitions(&self.inner, pattern, auto_quote)
    }
    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
        crate::analyzer::CodeUnitIndex::enclosing_code_unit(&self.inner, file, range)
    }
    fn enclosing_code_unit_for_lines(
        &self,
        file: &ProjectFile,
        start_line: usize,
        end_line: usize,
    ) -> Option<CodeUnit> {
        crate::analyzer::CodeUnitIndex::enclosing_code_unit_for_lines(
            &self.inner,
            file,
            start_line,
            end_line,
        )
    }
    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        crate::analyzer::CodeUnitIndex::get_skeleton(&self.inner, code_unit)
    }
    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        crate::analyzer::CodeUnitIndex::get_skeleton_header(&self.inner, code_unit)
    }
    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        crate::analyzer::CodeUnitIndex::get_source(&self.inner, code_unit, include_comments)
    }
    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        crate::analyzer::CodeUnitIndex::get_sources(&self.inner, code_unit, include_comments)
    }
}

impl<A: IAnalyzer> IAnalyzer for $name<A> {
    brokk_bifrost_analysis::forward_query_read_ledger!();
    fn workspace_listing_omissions(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::i_analyzer::WorkspaceListingOmissions {
        self.inner.workspace_listing_omissions()
    }

    fn update_with_listing(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        Self {
            inner: IAnalyzer::update_with_listing(&self.inner, changed_files, listing),
            absent_file: self.absent_file.clone(),
            language: self.language,
            capabilities: self.capabilities,
            role_calls: self.role_calls.clone(),
            reachable_calls: self.reachable_calls.clone(),
        }
    }
    fn update_all(&self) -> Self {
        Self {
            inner: IAnalyzer::update_all(&self.inner),
            absent_file: self.absent_file.clone(),
            language: self.language,
            capabilities: self.capabilities,
            role_calls: self.role_calls.clone(),
            reachable_calls: self.reachable_calls.clone(),
        }
    }
    fn is_access_expression(&self, file: &ProjectFile, start_byte: usize, end_byte: usize) -> bool {
        IAnalyzer::is_access_expression(&self.inner, file, start_byte, end_byte)
    }
    fn find_nearest_declaration(
        &self,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
        ident: &str,
    ) -> Option<crate::analyzer::DeclarationInfo> {
        IAnalyzer::find_nearest_declaration(&self.inner, file, start_byte, end_byte, ident)
    }
    fn structural_fact_providers(
        &self,
    ) -> Vec<&dyn crate::analyzer::structural::StructuralFactProvider> {
        vec![self]
    }
    fn workspace_content_identity(
        &self,
    ) -> Option<crate::analyzer::content_identity::WorkspaceContentIdentity> {
        self.inner.workspace_content_identity()
    }
    fn workspace_content_matches(
        &self,
        identity: crate::analyzer::content_identity::WorkspaceContentIdentity,
    ) -> bool {
        self.inner.workspace_content_matches(identity)
    }
}

impl<A: IAnalyzer> crate::analyzer::structural::StructuralFactProvider
    for $name<A>
{
    fn structural_recovered_inventory(
        &self,
        index: Option<
            &brokk_bifrost_analysis::analyzer::structural::index::SnapshotStructuralIndex,
        >,
        limits: brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryLimits,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryOutcome
    {
        self.inner.structural_fact_providers()[0].structural_recovered_inventory(
            index,
            limits,
            cancellation,
        )
    }
    fn structural_inventory_complete(&self) -> bool {
        self.inner.structural_fact_providers()[0].structural_inventory_complete()
    }
    fn structural_selection_authority(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest> {
        self.inner.structural_fact_providers()[0].structural_selection_authority()
    }
    fn structural_selected_seed_domain_proof(
        &self,
        files: &[ProjectFile],
    ) -> brokk_bifrost_analysis::analyzer::structural::provider::StructuralSeedDomainProof {
        self.inner.structural_fact_providers()[0].structural_selected_seed_domain_proof(files)
    }
    fn structural_language(&self) -> Language {
        self.language
    }
    $($capability)*

    fn structural_emitted_kinds(
        &self,
    ) -> Vec<crate::analyzer::structural::NormalizedKind> {
        self.reachable_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self.language == Language::Rust && self.capabilities.support(crate::analyzer::structural::NormalizedKind::Declaration, crate::analyzer::structural::Role::Members) == Some(brokk_bifrost_core::analyzer::structural::kinds::KindRoleSupport::CheckedPerFact) {
            return vec![crate::analyzer::structural::NormalizedKind::Assignment, crate::analyzer::structural::NormalizedKind::Declaration];
        }
        let mut kinds =
            self.inner.structural_fact_providers()[0].structural_emitted_kinds();
        if self.language == Language::Rust
            && !kinds.contains(&crate::analyzer::structural::NormalizedKind::Declaration)
        {
            kinds.push(crate::analyzer::structural::NormalizedKind::Declaration);
        }
        kinds
    }
    fn structural_syntax_limited(
        &self,
        file: &ProjectFile,
        max_source_bytes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::structural::provider::StructuralSyntaxLimitedOutcome
    {
        self.inner.structural_fact_providers()[0].structural_syntax_limited(
            file,
            max_source_bytes,
            cancellation,
        )
    }
    fn structural_facts_limited(
        &self,
        file: &ProjectFile,
        source: &str,
        max_fact_nodes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::structural::provider::StructuralFactsLimitedOutcome {
        use brokk_bifrost_analysis::analyzer::structural::provider::StructuralFactsLimitedOutcome;
        use brokk_bifrost_core::analyzer::structural::kinds::{KindRoleSupport, NormalizedKind, Role};
        let result = self.inner.structural_fact_providers()[0].structural_facts_limited(file, source, max_fact_nodes, cancellation);
        if self.language == Language::Rust && self.capabilities.support(NormalizedKind::Declaration, Role::Members) == Some(KindRoleSupport::CheckedPerFact)
            && let StructuralFactsLimitedOutcome::Available { facts, cache_outcome } = result {
                return StructuralFactsLimitedOutcome::Available { facts: with_secondary_members_coverage(facts), cache_outcome };
        }
        result
    }
    fn structural_files(&self) -> Vec<ProjectFile> {
        self.inner.structural_fact_providers()[0].structural_files()
    }
    fn structural_source(&self, file: &ProjectFile) -> Option<String> {
        if file == &self.absent_file {
            None
        } else {
            self.inner.structural_fact_providers()[0].structural_source(file)
        }
    }
    fn structural_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<crate::structural::facts::FileFacts>> {
        if file == &self.absent_file {
            None
        } else {
            let facts = self.inner.structural_fact_providers()[0].structural_facts(file)?;
            if self.language == Language::Rust && self.capabilities.support(crate::analyzer::structural::NormalizedKind::Declaration, crate::analyzer::structural::Role::Members) == Some(brokk_bifrost_core::analyzer::structural::kinds::KindRoleSupport::CheckedPerFact) {
                Some(with_secondary_members_coverage(facts))
            } else {
                Some(facts)
            }
        }
    }
    fn structural_extraction_count(&self) -> u64 {
        self.inner.structural_fact_providers()[0].structural_extraction_count()
    }
    fn structural_hydration_count(&self) -> u64 {
        self.inner.structural_fact_providers()[0].structural_hydration_count()
    }
    fn structural_supports_kind(&self, kind: crate::analyzer::structural::NormalizedKind) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_kind(kind)
    }
    fn structural_supported_kind_roles(&self) -> &'static [(crate::analyzer::structural::NormalizedKind, crate::analyzer::structural::Role)] { self.inner.structural_fact_providers()[0].structural_supported_kind_roles() }
    fn structural_supports_role(&self, role: crate::analyzer::structural::Role) -> bool {
        self.role_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.structural_fact_providers()[0].structural_supports_role(role)
    }
    fn structural_supports_occurrence_role(
        &self,
        role: crate::analyzer::structural::OccurrenceRole,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_occurrence_role(role)
    }
    fn structural_supports_environment_axis(
        &self,
        axis: crate::analyzer::structural::EnvironmentAxis,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_environment_axis(axis)
    }
    fn structural_supports_materialization_axis(
        &self,
        axis: crate::analyzer::structural::MaterializationAxis,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_materialization_axis(axis)
    }
    fn structural_supports_edge_axis(&self, axis: crate::analyzer::structural::EdgeAxis) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_edge_axis(axis)
    }
    fn structural_supports_identity_axis(
        &self,
        axis: crate::analyzer::structural::IdentityAxis,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_identity_axis(axis)
    }
    fn structural_supports_route_relation(
        &self,
        relation: crate::analyzer::structural::RouteHopKind,
    ) -> bool {
        self.inner.structural_fact_providers()[0].structural_supports_route_relation(relation)
    }
    fn structural_content_identity(
        &self,
    ) -> Option<crate::analyzer::content_identity::WorkspaceContentIdentity> {
        self.inner.structural_fact_providers()[0].structural_content_identity()
    }
    fn structural_file_read_key(&self, file: &ProjectFile) -> Option<crate::analyzer::ReadKey> {
        if file == &self.absent_file {
            Some(crate::analyzer::ReadKey::path_absent(
                self.language,
                crate::path_utils::rel_path_string(file),
            ))
        } else {
            self.inner.structural_fact_providers()[0].structural_file_read_key(file)
        }
    }
    fn snapshot_structural_index_cache(
        &self,
    ) -> Option<&crate::analyzer::structural::StructuralFactSnapshotCache> {
        self.inner.structural_fact_providers()[0].snapshot_structural_index_cache()
    }
}
    };
}

impl_test_capability_analyzer!(UniversalCapabilityAnalyzer {
   fn structural_kind_role_capabilities(&self) -> Option<&'static brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable> { Some(self.capabilities) }
});
impl_test_capability_analyzer!(LegacyCapabilityAnalyzer {});

#[test]
fn universal_provider_reports_missing_pair_before_pruning_and_withholds_negatives() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def sink(x): pass\nsink(1)\n")
        .build();
    let analyzer = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: PythonAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.py"),
        language: Language::Python,
        capabilities: const {
            &brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(&[(
                crate::analyzer::structural::NormalizedKind::Call,
                crate::analyzer::structural::Role::Callee,
                brokk_bifrost_core::analyzer::structural::kinds::KindRoleSupport::Total,
            )])
        },
    };
    let callee = json!({"kind": "call", "callee": {"name": "sink"}});
    let unsupported =
        json!({"kind": "call", "callee": {"name": "sink"}, "kwargs": {"flag": {"name": "x"}}});
    let mut scan_results = None;
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        let mut results = Vec::new();
        for seed in [
            json!({"languages": ["python"], "match": unsupported.clone()}),
            json!({"languages": ["python"], "match": {"kind": "call", "not": unsupported.clone()}}),
            json!({"except": [{"languages": ["python"], "match": callee.clone()}, {"languages": ["python"], "match": unsupported.clone()}]}),
            json!({"languages": ["python"], "match": {"kind": "call", "name": "missing", "kwargs": {"flag": {"name": "x"}}}}),
        ] {
            let query = CodeQuery::from_json(&seed).unwrap();
            let answer = execute_code_query_with_access_mode(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            results.push(serde_json::to_value(&answer.result).unwrap());
            assert!(
                answer.result.results.is_empty(),
                "{mode:?}: {seed:?} => {:?}",
                answer.result
            );
            assert!(
                matches!(
                    answer.result.completion(),
                    CodeQueryCompletion::Incomplete { .. }
                ),
                "{mode:?}: {seed:?}"
            );
            assert!(
                answer
                    .result
                    .diagnostics
                    .iter()
                    .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature),
                "{mode:?}: {seed:?} => {:?}",
                answer.result.diagnostics
            );
        }
        let union = CodeQuery::from_json(&json!({"union": [
            {"languages": ["python"], "match": callee.clone()},
            {"languages": ["python"], "match": unsupported.clone()}
        ]}))
        .unwrap();
        let union_answer = execute_code_query_with_access_mode(
            &analyzer,
            &union,
            CodeQueryExecutionLimits::default(),
            mode,
            true,
        )
        .unwrap();
        assert_eq!(
            union_answer.result.results.len(),
            1,
            "{mode:?}: {:?}",
            union_answer.result
        );
        assert!(matches!(
            union_answer.result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ));

        let query =
            CodeQuery::from_json(&json!({"languages": ["python"], "match": callee.clone()}))
                .unwrap();
        let answer = execute_code_query_with_access_mode(
            &analyzer,
            &query,
            CodeQueryExecutionLimits::default(),
            mode,
            true,
        )
        .unwrap();
        if matches!(mode, StructuralAccessMode::IndexedRequired) {
            let profile = answer.execution_profile().expect("indexed profile");
            assert!(
                profile.access_path.selected.starts_with("posting:"),
                "{profile:?}"
            );
        }
        results.push(serde_json::to_value(&answer.result).unwrap());
        if let Some(scan) = &scan_results {
            assert_eq!(scan, &results, "scan and indexed results differ");
        } else {
            scan_results = Some(results);
        }
        assert_eq!(
            answer.result.results.len(),
            1,
            "{mode:?}: {:?}",
            answer.result
        );
        assert_eq!(
            answer.result.completion(),
            CodeQueryCompletion::Complete,
            "{mode:?}: {:?}",
            answer.result.diagnostics
        );
    }
}

#[test]
fn universal_checked_per_fact_parameters_keep_positive_and_gap_distinct() {
    use brokk_bifrost_core::analyzer::structural::kinds::{KindRoleSupport, NormalizedKind, Role};
    let project = InlineTestProject::with_language(Language::CSharp)
        .file(
            "Typed.cs",
            "class Typed { void F() { System.Func<int,int> f = (int x) => x; } }\n",
        )
        .file(
            "Implicit.cs",
            "class Implicit { void F() { System.Func<int,int> f = x => x; } }\n",
        )
        .build();
    let analyzer = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: CSharpAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.cs"),
        language: Language::CSharp,
        capabilities: const {
            &brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(&[(
                NormalizedKind::Lambda,
                Role::Parameters,
                KindRoleSupport::CheckedPerFact,
            )])
        },
    };
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        for (file, expected_count, incomplete) in [("Typed.cs", 1, false), ("Implicit.cs", 0, true)]
        {
            let query = CodeQuery::from_json(&json!({"languages": ["csharp"], "where": [file], "match": {"kind": "lambda", "parameters": [{"name": "x"}]}})).unwrap();
            let answer = execute_code_query_with_access_mode(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            assert_eq!(
                answer.result.results.len(),
                expected_count,
                "{mode:?} {file}: {:?}",
                answer.result
            );
            if incomplete {
                assert!(
                    answer
                        .result
                        .diagnostics
                        .iter()
                        .any(|d| d.code()
                            == CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete),
                    "{mode:?} {file}: {:?}",
                    answer.result
                );
            } else {
                assert_eq!(
                    answer.result.completion(),
                    CodeQueryCompletion::Complete,
                    "{mode:?} {file}: {:?}",
                    answer.result.diagnostics
                );
            }
        }
    }
}

#[test]
fn universal_rust_secondary_declarations_and_imports_withhold_decorator_negation() {
    use brokk_bifrost_core::analyzer::structural::kinds::{KindRoleSupport, NormalizedKind, Role};
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "const VALUE: i32 = 1;\nuse std::fmt;\n")
        .build();
    let analyzer = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: RustAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("src/missing.rs"),
        language: Language::Rust,
        capabilities: const {
            &brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(&[(
                NormalizedKind::Function,
                Role::Decorator,
                KindRoleSupport::Total,
            )])
        },
    };
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        for kind in ["declaration", "import"] {
            let query = CodeQuery::from_json(&json!({"languages": ["rust"], "match": {"kind": kind, "not": {"kind": kind, "decorators": [{"name": "cfg"}]}}})).unwrap();
            let answer = execute_code_query_with_access_mode(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            assert!(
                matches!(
                    answer.result.completion(),
                    CodeQueryCompletion::Incomplete { .. }
                ),
                "{mode:?} {kind}: {:?}",
                answer.result
            );
            assert!(
                answer.result.results.is_empty(),
                "{mode:?} {kind}: {:?}",
                answer.result
            );
            assert!(
                answer
                    .result
                    .diagnostics
                    .iter()
                    .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature)
            );
        }
    }
}

#[test]
fn universal_python_comparison_chain_defers_only_broad_demands() {
    use brokk_bifrost_core::analyzer::structural::kinds::{KindRoleSupport, NormalizedKind, Role};
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "main.py",
            "def check(a, b, c):\n    # ==\n    return a < b < c\n",
        )
        .build();
    let analyzer = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: PythonAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.py"),
        language: Language::Python,
        capabilities: const {
            &brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(&[
                (
                    NormalizedKind::Comparison,
                    Role::Left,
                    KindRoleSupport::Total,
                ),
                (
                    NormalizedKind::Comparison,
                    Role::Right,
                    KindRoleSupport::Total,
                ),
                (
                    NormalizedKind::Comparison,
                    Role::Operator,
                    KindRoleSupport::Total,
                ),
            ])
        },
    };
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        for (pattern, complete) in [
            (
                json!({"kind":"comparison_chain", "left":{"kind":"identifier"}}),
                false,
            ),
            (
                json!({"kind":"comparison", "operator":{"name":"=="}, "right":{"kind":"null_literal"}}),
                true,
            ),
            (
                json!({"kind":"comparison", "not":{"kind":"comparison", "operator":{"name":"=="}}}),
                false,
            ),
        ] {
            let query =
                CodeQuery::from_json(&json!({"languages": ["python"], "match": pattern})).unwrap();
            let answer = execute_code_query_with_access_mode(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            assert_eq!(
                answer.result.completion() == CodeQueryCompletion::Complete,
                complete,
                "{mode:?}: {:?}",
                answer.result
            );
            assert!(
                answer.result.results.is_empty(),
                "{mode:?}: {:?}",
                answer.result
            );
        }
    }
}

#[test]
fn emitted_elements_without_coverage_keep_positive_and_refuse_negative_proofs() {
    use brokk_bifrost_core::analyzer::structural::kinds::{KindRoleSupport, NormalizedKind, Role};
    let project = InlineTestProject::with_language(Language::Go)
        .file("main.go", "package main\nvar x = 1\nvar items = []int{x}\n")
        .build();
    let analyzer = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: GoAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.go"),
        language: Language::Go,
        capabilities: const {
            &brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(&[(
                NormalizedKind::CollectionLiteral,
                Role::Element,
                KindRoleSupport::EmittedWithoutCoverage,
            )])
        },
    };
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        for (pattern, positive) in [
            (
                json!({"kind":"collection_literal", "elements":[{"kind":"identifier"}]}),
                true,
            ),
            (
                json!({"kind":"collection_literal", "elements":[{"kind":"string_literal"}]}),
                false,
            ),
            (
                json!({"kind":"collection_literal", "count":{"role":"elements", "pattern":{"name":"missing"}, "max":0}}),
                false,
            ),
        ] {
            let query =
                CodeQuery::from_json(&json!({"languages":["go"], "match":pattern})).unwrap();
            let answer = execute_code_query_with_access_mode(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            if positive {
                assert!(
                    !answer.result.results.is_empty(),
                    "{mode:?} {:?}",
                    answer.result
                );
            } else {
                assert!(answer.result.results.is_empty());
                assert!(
                    answer
                        .result
                        .diagnostics
                        .iter()
                        .any(|d| d.code()
                            == CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete),
                    "{mode:?} {:?}",
                    answer.result
                );
            }
            assert!(
                !answer
                    .result
                    .diagnostics
                    .iter()
                    .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature),
                "{mode:?} {:?}",
                answer.result
            );
        }
    }
}

#[test]
fn checked_function_parameters_prove_count_and_negated_list_misses() {
    use brokk_bifrost_core::analyzer::structural::kinds::{KindRoleSupport, NormalizedKind, Role};
    let project = InlineTestProject::with_language(Language::CSharp)
        .file(
            "main.cs",
            "class C { void M() { void Local(int x) {} Local(1); } }\n",
        )
        .build();
    let analyzer = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: CSharpAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.cs"),
        language: Language::CSharp,
        capabilities: const {
            &brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(&[(
                NormalizedKind::Function,
                Role::Parameters,
                KindRoleSupport::CheckedPerFact,
            )])
        },
    };
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        for pattern in [
            json!({"kind":"function", "count":{"role":"parameters", "pattern":{"name":"missing"}, "max":0}}),
            json!({"kind":"function", "not":{"kind":"function", "parameters":[{"name":"missing"}]}}),
        ] {
            let query =
                CodeQuery::from_json(&json!({"languages":["csharp"], "match":pattern})).unwrap();
            let answer = execute_code_query_with_access_mode(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            assert_eq!(
                answer.result.results.len(),
                1,
                "{mode:?} {:?}",
                answer.result
            );
            assert_eq!(
                answer.result.completion(),
                CodeQueryCompletion::Complete,
                "{mode:?} {:?}",
                answer.result
            );
        }
    }
}

#[test]
fn default_capabilities_wrapper_preserves_legacy_role_queries() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def sink(x): pass\nsink(1)\n")
        .build();
    let analyzer = LegacyCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: PythonAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.py"),
        language: Language::Python,
        capabilities: const {
            &brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable::new(&[])
        },
    };
    assert!(
        analyzer.structural_fact_providers()[0]
            .structural_kind_role_capabilities()
            .is_none()
    );
    let query = CodeQuery::from_json(
        &json!({"languages":["python"], "match":{"kind":"call", "callee":{"name":"sink"}}}),
    )
    .unwrap();
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        let answer = execute_code_query_with_access_mode(
            &analyzer,
            &query,
            CodeQueryExecutionLimits::default(),
            mode,
            true,
        )
        .unwrap();
        assert_eq!(
            answer.result.results.len(),
            1,
            "{mode:?} {:?}",
            answer.result
        );
        assert!(
            !answer
                .result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature)
        );
    }
}

#[test]
fn python_persisted_element_coverage_cannot_upgrade_uncovered_declaration() {
    use brokk_bifrost_core::analyzer::structural::{
        kinds::{KindRoleSupport, NormalizedKind, Role},
        spec::KindRoleCapabilityTable,
    };
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "items = [x]\n")
        .build();
    let analyzer = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: PythonAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.py"),
        language: Language::Python,
        capabilities: const {
            &KindRoleCapabilityTable::new(&[(
                NormalizedKind::ListLiteral,
                Role::Element,
                KindRoleSupport::EmittedWithoutCoverage,
            )])
        },
    };
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        for (pattern, positive) in [
            (
                json!({"kind":"list_literal", "elements":[{"kind":"identifier"}]}),
                true,
            ),
            (
                json!({"kind":"list_literal", "not":{"kind":"list_literal", "elements":[{"kind":"string_literal"}]}}),
                false,
            ),
            (
                json!({"kind":"list_literal", "count":{"role":"elements", "pattern":{"kind":"string_literal"}, "max":0}}),
                false,
            ),
        ] {
            let query =
                CodeQuery::from_json(&json!({"languages":["python"], "match":pattern})).unwrap();
            let answer = execute_code_query_with_access_mode(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            if positive {
                assert_eq!(
                    answer.result.results.len(),
                    1,
                    "{mode:?} {:?}",
                    answer.result
                );
            } else {
                assert!(answer.result.results.is_empty());
                assert!(
                    answer
                        .result
                        .diagnostics
                        .iter()
                        .any(|d| d.code()
                            == CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete),
                    "{mode:?} {:?}",
                    answer.result
                );
            }
        }
    }
}

#[test]
fn capability_lookup_counts_do_not_scale_with_files() {
    use brokk_bifrost_core::analyzer::structural::{
        kinds::{KindRoleSupport, NormalizedKind, Role},
        spec::KindRoleCapabilityTable,
    };
    use std::sync::atomic::Ordering;
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "def first(): f(1)\ndef second(): f(2)\n")
        .file("b.py", "def third(): f(2)\n")
        .file("c.py", "def fourth(): f(3)\n")
        .build();
    let legacy = LegacyCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: PythonAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.py"),
        language: Language::Python,
        capabilities: &KindRoleCapabilityTable::EMPTY,
    };
    let universal = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: PythonAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.py"),
        language: Language::Python,
        capabilities: const {
            &KindRoleCapabilityTable::new(&[
                (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
                (NormalizedKind::Call, Role::Arg, KindRoleSupport::Total),
            ])
        },
    };
    let query =
        CodeQuery::from_json(&json!({"languages":["python"], "match":{"kind":"call"}})).unwrap();
    for analyzer in [&legacy as &dyn IAnalyzer, &universal as &dyn IAnalyzer] {
        execute_code_query_with_access_mode(
            analyzer,
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap();
    }
    assert_eq!(legacy.role_calls.load(Ordering::Relaxed), 0);
    assert_eq!(legacy.reachable_calls.load(Ordering::Relaxed), 0);
    assert_eq!(universal.role_calls.load(Ordering::Relaxed), 0);
    assert_eq!(universal.reachable_calls.load(Ordering::Relaxed), 0);
    let kwargs = CodeQuery::from_json(
        &json!({"languages":["python"], "match":{"kind":"call", "kwargs":{"flag":{"name":"x"}}}}),
    )
    .unwrap();
    execute_code_query_with_access_mode(
        &legacy,
        &kwargs,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap();
    assert!(legacy.role_calls.load(Ordering::Relaxed) <= 1);
    assert_eq!(legacy.reachable_calls.load(Ordering::Relaxed), 0);
    let roles = CodeQuery::from_json(&json!({"languages":["python"], "match":{"kind":"call", "callee":{"name":"f"}, "args":[{"kind":"numeric_literal"}]}})).unwrap();
    execute_code_query_with_access_mode(
        &universal,
        &roles,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap();
    assert_eq!(universal.role_calls.load(Ordering::Relaxed), 0);
    assert_eq!(universal.reachable_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn scala_projected_call_requires_backing_field_capability() {
    use brokk_bifrost_core::analyzer::structural::{
        kinds::{KindRoleSupport, NormalizedKind, Role},
        spec::KindRoleCapabilityTable,
    };
    let project = InlineTestProject::with_language(Language::Scala)
        .file(
            "Main.scala",
            "object Main { def run(x: A) = x.foo }\nclass A { def foo = 1 }\n",
        )
        .build();
    let analyzer = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: ScalaAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.scala"),
        language: Language::Scala,
        capabilities: const {
            &KindRoleCapabilityTable::new(&[(
                NormalizedKind::Call,
                Role::Callee,
                KindRoleSupport::Total,
            )])
        },
    };
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        for seed in [
            json!({"languages":["scala"], "match":{"kind":"call", "callee":{"name":"missing"}}}),
            json!({"languages":["scala"], "match":{"kind":"call", "not":{"kind":"call", "callee":{"name":"missing"}}}}),
            json!({"except":[{"languages":["scala"],"match":{"kind":"field_access"}}, {"languages":["scala"],"match":{"kind":"call","callee":{"name":"missing"}}}]}),
        ] {
            let query = CodeQuery::from_json(&seed).unwrap();
            let answer = execute_code_query_with_access_mode(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            assert!(
                answer.result.results.is_empty(),
                "{mode:?} {seed:?} {:?}",
                answer.result
            );
            assert!(
                answer.result.diagnostics.iter().any(|d| d.code()
                    == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                    && d.message().contains("field_access:field")),
                "{mode:?} {seed:?} {:?}",
                answer.result
            );
        }
    }
    let supported = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: ScalaAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.scala"),
        language: Language::Scala,
        capabilities: const {
            &KindRoleCapabilityTable::new(&[
                (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
                (
                    NormalizedKind::FieldAccess,
                    Role::Field,
                    KindRoleSupport::Total,
                ),
            ])
        },
    };
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        for (provider, pattern) in [
            (
                &supported,
                json!({"kind":"call", "callee":{"name":"missing"}}),
            ),
            (
                &analyzer,
                json!({"kind":"call", "not_kind":"field_access", "callee":{"name":"missing"}}),
            ),
        ] {
            let query =
                CodeQuery::from_json(&json!({"languages":["scala"], "match":pattern})).unwrap();
            let answer = execute_code_query_with_access_mode(
                provider,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            assert!(
                !answer
                    .result
                    .diagnostics
                    .iter()
                    .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature),
                "{mode:?} {pattern:?} {:?}",
                answer.result
            );
        }
    }
    let rust_project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", "fn f() {} fn main() { f(); }\n")
        .build();
    let rust = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: RustAnalyzer::from_project(rust_project.project().clone()),
        absent_file: rust_project.file("missing.rs"),
        language: Language::Rust,
        capabilities: const {
            &KindRoleCapabilityTable::new(&[
                (NormalizedKind::Call, Role::Callee, KindRoleSupport::Total),
                (
                    NormalizedKind::ConcurrentSpawn,
                    Role::Callee,
                    KindRoleSupport::Total,
                ),
            ])
        },
    };
    let query = CodeQuery::from_json(
        &json!({"languages":["rust"],"match":{"kind":"call","callee":{"name":"f"}}}),
    )
    .unwrap();
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        let answer = execute_code_query_with_access_mode(
            &rust,
            &query,
            CodeQueryExecutionLimits::default(),
            mode,
            true,
        )
        .unwrap();
        assert!(
            !answer
                .result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature),
            "{mode:?} {:?}",
            answer.result
        );
    }
}

#[test]
fn same_language_provider_capabilities_do_not_bleed_across_interleaved_files() {
    use brokk_bifrost_core::analyzer::structural::{
        kinds::{KindRoleSupport, NormalizedKind, Role},
        spec::KindRoleCapabilityTable,
    };
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", "f(1)\n")
        .file("b.py", "f(2)\n")
        .file("c.py", "f(3)\n")
        .build();
    let supported = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: PythonAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.py"),
        language: Language::Python,
        capabilities: const {
            &KindRoleCapabilityTable::new(&[(
                NormalizedKind::Call,
                Role::Callee,
                KindRoleSupport::Total,
            )])
        },
    };
    let missing = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: PythonAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.py"),
        language: Language::Python,
        capabilities: &KindRoleCapabilityTable::EMPTY,
    };
    let feature =
        crate::structural::capabilities::QueryFeature::KindRole(NormalizedKind::Call, Role::Callee);
    for (provider, expected) in [
        (&supported, true),
        (&missing, false),
        (&supported, true),
        (&missing, false),
    ] {
        assert_eq!(
            super::render::provider_supports_feature(provider, feature.clone()),
            expected
        );
    }
}

#[test]
#[hardwon("#21741: secondary-kind checked coverage proves empty lists in scan and index")]
fn secondary_declaration_members_coverage_proves_empty() {
    use brokk_bifrost_core::analyzer::structural::kinds::{KindRoleSupport, NormalizedKind, Role};
    use brokk_bifrost_core::analyzer::structural::spec::KindRoleCapabilityTable;
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", "const X: i32 = 1;\n")
        .build();
    let analyzer = UniversalCapabilityAnalyzer {
        role_calls: Default::default(),
        reachable_calls: Default::default(),
        inner: RustAnalyzer::from_project(project.project().clone()),
        absent_file: project.file("missing.rs"),
        language: Language::Rust,
        capabilities: const {
            &KindRoleCapabilityTable::new(&[(
                NormalizedKind::Declaration,
                Role::Members,
                KindRoleSupport::CheckedPerFact,
            )])
        },
    };
    for mode in [
        StructuralAccessMode::ScanOnly,
        StructuralAccessMode::IndexedRequired,
    ] {
        for pattern in [
            json!({"kind":"declaration", "count":{"role":"members", "pattern":{"name":"missing"}, "max":0}}),
            json!({"kind":"declaration", "not":{"kind":"declaration", "members":[{"name":"missing"}]}}),
        ] {
            let query =
                CodeQuery::from_json(&json!({"languages":["rust"],"match":pattern})).unwrap();
            let answer = execute_code_query_with_access_mode(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                mode,
                true,
            )
            .unwrap();
            assert_eq!(
                answer.result.results.len(),
                1,
                "{mode:?}: {:?}",
                answer.result
            );
            assert_eq!(
                answer.result.completion(),
                CodeQueryCompletion::Complete,
                "{mode:?}: {:?}",
                answer.result
            );
        }
    }
}
