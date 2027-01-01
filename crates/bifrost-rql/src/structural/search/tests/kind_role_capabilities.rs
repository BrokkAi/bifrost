use super::*;
use brokk_bifrost_test_macros::hardwon;

#[test]
fn group_a_broad_decorator_queries_are_admitted() {
    for (language, file, source) in [
        (Language::Rust, "a.rs", "#[tag] struct A;"),
        (Language::JavaScript, "a.js", "@dec export class A {}"),
        (Language::TypeScript, "a.ts", "@dec export class A {}"),
        (Language::Python, "a.py", "@dec\ndef f(): pass\n"),
        (Language::Java, "A.java", "@Dec class A {}"),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let query = CodeQuery::from_json(&json!({"languages":[language.config_label()],"match":{"kind":"declaration","decorators":[{"kind":"decorator"}]}})).unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap();
        assert!(
            !result
                .result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature),
            "{language:?}: {:?}",
            result.result
        );
        assert!(
            !result.result.results.is_empty(),
            "{language:?}: {:?}",
            result.result
        );
    }
}

#[test]
fn rust_parenthesized_field_call_does_not_gain_method_receiver() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("a.rs", "fn f() { (value.field)(); value.field(); }")
        .build();
    let analyzer = language_analyzer(Language::Rust, project.project().clone());
    let query = CodeQuery::from_json(
        &json!({"languages":["rust"],"match":{"kind":"call","receiver":{"name":"value"}}}),
    )
    .unwrap();
    let result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap();
    assert_eq!(result.result.results.len(), 1, "{:?}", result.result);
}

#[test]
fn group_a_list_and_exact_operator_admission() {
    for (language, file, source, pattern, supported) in [
        (
            Language::Python,
            "a.py",
            "x = [1]\n",
            json!({"kind":"list_literal","elements":[{"kind":"numeric_literal"}]}),
            true,
        ),
        (
            Language::Java,
            "A.java",
            "class A { int[] x = {1}; }",
            json!({"kind":"collection_literal","elements":[{"kind":"numeric_literal"}]}),
            true,
        ),
        (
            Language::Python,
            "a.py",
            "x = 1\n",
            json!({"kind":"assignment","operator":{"name":"="}}),
            true,
        ),
        (
            Language::Python,
            "a.py",
            "x += 1\n",
            json!({"kind":"assignment","operator":{"name":"+="}}),
            false,
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let query =
            CodeQuery::from_json(&json!({"languages":[language.config_label()],"match":pattern}))
                .unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap();
        let unsupported = result
            .result
            .diagnostics
            .iter()
            .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature);
        assert_eq!(unsupported, !supported, "{language:?}: {:?}", result.result);
        if supported {
            assert!(
                !result.result.results.is_empty(),
                "{language:?}: {:?}",
                result.result
            );
        }
    }
}

#[test]
#[hardwon("#21741: grammar wrappers and comment extras must not hide supported role edges")]
fn group_a_role_producers_keep_wrapped_operands() {
    for (language, file, source, pattern) in [
        (
            Language::Go,
            "a.go",
            "package p\nfunc f() { go /* comment */ sink(x); return /* comment */ x }",
            json!({"kind":"concurrent_spawn","callee":{"name":"sink"},"args":[{"name":"x"}]}),
        ),
        (
            Language::Go,
            "a.go",
            "package p\nfunc f() { return /* comment */ x }",
            json!({"kind":"return","value":{"name":"x"}}),
        ),
        (
            Language::Go,
            "a.go",
            "package p\nvar a = []int{ /* comment */ value }",
            json!({"kind":"collection_literal","elements":[{"name":"value"}]}),
        ),
        (
            Language::Rust,
            "a.rs",
            "fn f(#[tag] x: i32) { (module::callee)(); }",
            json!({"kind":"parameter","decorators":[{"kind":"decorator"}]}),
        ),
        (
            Language::Rust,
            "a.rs",
            "fn f() { (module::callee)(); }",
            json!({"kind":"call","callee":{"name":"callee"}}),
        ),
        (
            Language::Rust,
            "a.rs",
            "mod m { #![allow(dead_code)] fn f() {} }",
            json!({"kind":"module","decorators":[{"kind":"decorator"}]}),
        ),
        (
            Language::Rust,
            "a.rs",
            "fn f() { #![allow(unused)] }",
            json!({"kind":"function","decorators":[{"kind":"decorator"}]}),
        ),
        (
            Language::Rust,
            "a.rs",
            "trait T { #![allow(unused)] fn f(); }",
            json!({"kind":"class","decorators":[{"kind":"decorator"}]}),
        ),
        (
            Language::Rust,
            "a.rs",
            "fn f() { (module::callee::<T>)(); }",
            json!({"kind":"call","callee":{"name":"callee"}}),
        ),
        (
            Language::Rust,
            "a.rs",
            "fn f() { let g = #[tag] || {}; }",
            json!({"kind":"lambda","decorators":[{"kind":"decorator"}]}),
        ),
        (
            Language::JavaScript,
            "a.js",
            "@dec export class A {}",
            json!({"kind":"class","decorators":[{"kind":"decorator"}]}),
        ),
        (
            Language::JavaScript,
            "a.jsx",
            "const v = <X {... /* comment */ props} />;",
            json!({"kind":"jsx_spread_attribute","value":{"name":"props"}}),
        ),
        (
            Language::TypeScript,
            "a.ts",
            "obj.method!(x);",
            json!({"kind":"call","receiver":{"name":"obj"}}),
        ),
        (
            Language::TypeScript,
            "a.ts",
            "new (obj.Ctor)!(x);",
            json!({"kind":"call","receiver":{"name":"obj"}}),
        ),
        (
            Language::TypeScript,
            "a.ts",
            "@((f(x))!) class A {}",
            json!({"kind":"decorator","args":[{"name":"x"}]}),
        ),
        (
            Language::Python,
            "a.py",
            "(obj.m)()\nf(x for x in xs)\n",
            json!({"kind":"call","receiver":{"name":"obj"}}),
        ),
        (
            Language::Python,
            "a.py",
            "( # comment\n obj.m)()\n",
            json!({"kind":"call","receiver":{"name":"obj"}}),
        ),
        (
            Language::Python,
            "a.py",
            "f(x for x in xs)\n",
            json!({"kind":"call","args":[{"text":{"regex":"x for x in xs"}}]}),
        ),
        (
            Language::Python,
            "a.py",
            "@dec(x for x in xs)\ndef f(): pass\n",
            json!({"kind":"decorator","args":[{"text":{"regex":"x for x in xs"}}]}),
        ),
        (
            Language::Java,
            "A.java",
            "class A { void f() { Runnable x = A::<String>new; } }",
            json!({"kind":"call","callee":{"name":"new"}}),
        ),
        (
            Language::Java,
            "A.java",
            "class A { void f() { Runnable x = A:: /* comment */ new; } }",
            json!({"kind":"call","callee":{"name":"new"}}),
        ),
        (
            Language::Java,
            "A.java",
            "record R(int x) {} class A { boolean f(Object x) { return x instanceof R(int y); } }",
            json!({"kind":"instance_of","type":{"name":"R"}}),
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let query =
            CodeQuery::from_json(&json!({"languages":[language.config_label()],"match":pattern}))
                .unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap();
        assert!(
            !result.result.results.is_empty(),
            "{language:?} {source}: {:?}",
            result.result
        );
        assert!(
            !result
                .result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature),
            "{language:?}: {:?}",
            result.result
        );
    }
}

#[test]
#[hardwon("#21741: unsupported kind-role demands must not silently match nothing")]
fn group_a_capability_admission() {
    let fixtures = [
        (
            Language::Rust,
            "a.rs",
            "fn f() { return; }",
            json!({"kind":"return","value":{"kind":"identifier"}}),
            "return:value",
        ),
        (
            Language::JavaScript,
            "a.js",
            "const a = 1;",
            json!({"kind":"cast","value":{"kind":"identifier"}}),
            "cast:value",
        ),
        (
            Language::Python,
            "a.py",
            "if ok:\n  f()\n",
            json!({"kind":"if","consequence":{"kind":"call"}}),
            "if:consequence",
        ),
        (
            Language::Java,
            "A.java",
            "class A { int x = 1; }",
            json!({"kind":"assignment","initializer_of":{"kind":"call"}}),
            "assignment:initializer_of",
        ),
    ];
    for (language, file, source, pattern, expected) in fixtures {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let query =
            CodeQuery::from_json(&json!({"languages":[language.config_label()],"match":pattern}))
                .unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap();
        assert!(
            result.result.diagnostics.iter().any(|d| d.code()
                == CodeQueryDiagnosticCode::UnsupportedStructuralFeature
                && d.message().contains(expected)),
            "{language:?}: {:?}",
            result.result
        );
    }
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("a.ts", "const a = x as T;")
        .build();
    let analyzer = language_analyzer(Language::TypeScript, project.project().clone());
    let query = CodeQuery::from_json(
        &json!({"languages":["typescript"],"match":{"kind":"cast","value":{"kind":"identifier"}}}),
    )
    .unwrap();
    let result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap();
    assert!(
        !result
            .result
            .diagnostics
            .iter()
            .any(|d| d.code() == CodeQueryDiagnosticCode::UnsupportedStructuralFeature),
        "{:?}",
        result.result
    );
    assert!(!result.result.results.is_empty(), "{:?}", result.result);
}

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

#[test]
#[hardwon("#21741: supported call, import and decorator roles were lost behind grammar wrappers")]
fn group_a_comment_and_wrapped_role_absence_is_sound() {
    fn count(language: Language, file: &str, source: &str, pattern: serde_json::Value) -> usize {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let query =
            CodeQuery::from_json(&json!({"languages":[language.config_label()], "match":pattern}))
                .unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap();
        assert_eq!(
            result.result.completion(),
            CodeQueryCompletion::Complete,
            "{language:?} {source}: {:?}",
            result.result
        );
        result.result.results.len()
    }
    fn role(
        language: Language,
        file: &str,
        source: &str,
        kind: &str,
        field: &str,
        nested: serde_json::Value,
    ) {
        let mut positive = json!({"kind":kind});
        positive[field] = nested.clone();
        let mut negative = json!({"kind":kind,"not":positive});
        if source == "new (obj.Ctor)!();" {
            positive["text"] = json!({"regex": r"^new \(obj\.Ctor\)$"});
            negative["text"] = json!({"regex": r"^new \(obj\.Ctor\)$"});
        }
        assert_eq!(
            count(language, file, source, positive),
            1,
            "{language:?} {source} {field}"
        );
        assert_eq!(
            count(language, file, source, negative),
            0,
            "{language:?} {source} {field}"
        );
    }
    role(
        Language::TypeScript,
        "a.ts",
        "import fs = require(\"fs\");",
        "import",
        "module",
        json!({"kind":"string_literal","name":"fs"}),
    );
    for (language, file, source) in [
        (Language::JavaScript, "a.js", "obj[\"method\"]();"),
        (Language::JavaScript, "a.js", "obj?.[\"method\"]();"),
        (Language::TypeScript, "a.ts", "(obj[\"method\"])!();"),
        (Language::JavaScript, "a.js", "new obj[\"Ctor\"]();"),
    ] {
        role(
            language,
            file,
            source,
            "call",
            "receiver",
            json!({"name":"obj"}),
        );
    }
    for (source, name) in [
        ("obj.method!();", "method"),
        ("(obj.method)!();", "method"),
        ("obj.method!<T>();", "method"),
        ("fn!();", "fn"),
        ("new (obj.Ctor)!();", "Ctor"),
    ] {
        role(
            Language::TypeScript,
            "a.ts",
            source,
            "call",
            "callee",
            json!({"name":name}),
        );
    }
    for (language, file) in [
        (Language::JavaScript, "a.js"),
        (Language::TypeScript, "a.ts"),
    ] {
        role(
            language,
            file,
            "@dec export default class {}",
            "class",
            "decorators",
            json!([{"name":"dec"}]),
        );
        role(
            language,
            file,
            "@/* comment */dec class A {}",
            "decorator",
            "name",
            json!("dec"),
        );
    }
    for (language, file, empty, two) in [
        (
            Language::JavaScript,
            "a.js",
            "f(/* comment */);",
            "f(a, /* comment */ b);",
        ),
        (
            Language::TypeScript,
            "a.ts",
            "f(/* comment */);",
            "f(a, /* comment */ b);",
        ),
        (
            Language::Go,
            "a.go",
            "package p\nfunc f(){ sink(/* comment */) }",
            "package p\nfunc f(){ sink(a, /* comment */ b) }",
        ),
        (
            Language::Java,
            "A.java",
            "class A { void f(){ sink(/* comment */); } }",
            "class A { void f(){ sink(a, /* comment */ b); } }",
        ),
    ] {
        assert_eq!(
            count(language, file, empty, json!({"kind":"call"})),
            1,
            "{empty}"
        );
        assert_eq!(
            count(
                language,
                file,
                empty,
                json!({"kind":"call","not":{"kind":"call","args":[{"text":{"regex":".+"}}]}})
            ),
            1,
            "{empty}"
        );
        assert_eq!(
            count(
                language,
                file,
                two,
                json!({"kind":"call","args":[{"name":"a"},{"name":"b"}]})
            ),
            1,
            "{two}"
        );
        assert_eq!(
            count(
                language,
                file,
                two,
                json!({"kind":"call","args":[{"name":"a"},{"name":"b"},{"text":{"regex":".+"}}]})
            ),
            0,
            "{two}"
        );
    }
    for (language, file) in [
        (Language::JavaScript, "a.js"),
        (Language::TypeScript, "a.ts"),
    ] {
        let source = "@dec(/* comment */) class A {}";
        assert_eq!(
            count(language, file, source, json!({"kind":"decorator"})),
            1
        );
        assert_eq!(
            count(
                language,
                file,
                source,
                json!({"kind":"decorator","not":{"kind":"decorator","args":[{"text":{"regex":".+"}}]}})
            ),
            1
        );
    }
}

#[test]
#[hardwon("#21741: total structural roles lost grouped annotations and wrapped producers")]
fn group_a_r3_role_producers_and_absence() {
    for (language, file, source, kind, field, nested) in [
        (
            Language::TypeScript,
            "a.ts",
            "(obj.method<string>)();",
            "call",
            "callee",
            json!({"name":"method"}),
        ),
        (
            Language::TypeScript,
            "a.ts",
            "obj.method<string>();",
            "call",
            "receiver",
            json!({"name":"obj"}),
        ),
        (
            Language::TypeScript,
            "a.ts",
            "((obj.method<string>)!)();",
            "call",
            "callee",
            json!({"name":"method"}),
        ),
        (
            Language::TypeScript,
            "a.ts",
            "class C { @A /*c*/ @B m(){} }",
            "method",
            "decorators",
            json!([{"name":"A"},{"name":"B"}]),
        ),
        (
            Language::TypeScript,
            "a.ts",
            "class C { @A /*c*/ m(){} }",
            "method",
            "decorators",
            json!([{"name":"A"}]),
        ),
        (
            Language::TypeScript,
            "a.ts",
            "@(/*c*/ dec(x)) class D {}",
            "class",
            "decorators",
            json!([{"name":"dec"}]),
        ),
        (
            Language::JavaScript,
            "a.js",
            "({m(){}});",
            "object_property",
            "key",
            json!({"name":"m"}),
        ),
        (
            Language::TypeScript,
            "a.ts",
            "({m(){}});",
            "object_property",
            "key",
            json!({"name":"m"}),
        ),
        (
            Language::Java,
            "A.java",
            "class A { void f(@A String... xs) {} }",
            "parameter",
            "decorators",
            json!([{"name":"A"}]),
        ),
        (
            Language::Java,
            "A.java",
            "class A { void f(@A String... xs) {} }",
            "declaration",
            "decorators",
            json!([{"name":"A"}]),
        ),
        (
            Language::Rust,
            "a.rs",
            "fn f() { (/*c*/ module::make::<T>)(); }",
            "call",
            "callee",
            json!({"name":"make"}),
        ),
        (
            Language::Python,
            "a.py",
            "( # comment\n obj.m)()\n",
            "call",
            "callee",
            json!({"name":"m"}),
        ),
        (
            Language::Python,
            "a.py",
            "( # comment\n obj.m)()\n",
            "call",
            "receiver",
            json!({"name":"obj"}),
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let mut positive = json!({"kind":kind});
        positive[field] = nested;
        let mut negative = json!({"kind":kind,"not":positive.clone()});
        if language == Language::Java && kind == "declaration" {
            positive["name"] = json!("xs");
            negative["name"] = json!("xs");
        }
        let run = |pattern| {
            let q = CodeQuery::from_json(
                &json!({"languages":[language.config_label()],"match":pattern}),
            )
            .unwrap();
            let result = execute_code_query_with_access_mode(
                analyzer.as_ref(),
                &q,
                CodeQueryExecutionLimits::default(),
                StructuralAccessMode::ScanOnly,
                true,
            )
            .unwrap();
            assert_eq!(
                result.result.completion(),
                CodeQueryCompletion::Complete,
                "{language:?} {source}: {:?}",
                result.result
            );
            result.result.results.len()
        };
        let expected = if language == Language::Java && kind == "declaration" {
            2
        } else {
            1
        };
        assert_eq!(run(positive), expected, "{language:?} {source} {field}");
        assert_eq!(run(negative), 0, "{language:?} {source} {field}");
    }
}

#[test]
#[hardwon("#21741: grouped annotations pooled sibling arguments and source-order role edges")]
fn group_a_r3_grouped_decorators_and_ordered_type_arguments() {
    use brokk_bifrost_core::analyzer::structural::kinds::Role;
    let source = "fn f() { Wrapper::<Outer>::make::<Inner>(); }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("a.rs", source)
        .build();
    let analyzer = language_analyzer(Language::Rust, project.project().clone());
    let file = project.file("a.rs");
    let facts = analyzer.structural_fact_providers()[0]
        .structural_facts(&file)
        .unwrap();
    let call = facts
        .nodes()
        .iter()
        .position(|node| node.kind == crate::structural::NormalizedKind::Call)
        .unwrap() as u32;
    let args = facts
        .role_targets(call, Role::TypeArguments)
        .map(|target| target.span.text(source).to_owned())
        .collect::<Vec<_>>();
    assert_eq!(args, ["Outer", "Inner"]);
}

#[test]
#[hardwon("#21741: comments appeared as Go list operands and C++ call arguments")]
fn group_a_r3_ordered_go_operands_and_cpp_empty_args() {
    use brokk_bifrost_core::analyzer::structural::kinds::Role;
    let source = "package p\nfunc f(){ a, /*c*/ b := x, y; return a, /*c*/ b }";
    let project = InlineTestProject::with_language(Language::Go)
        .file("a.go", source)
        .build();
    let analyzer = language_analyzer(Language::Go, project.project().clone());
    let facts = analyzer.structural_fact_providers()[0]
        .structural_facts(&project.file("a.go"))
        .unwrap();
    for (kind, role, expected) in [
        (
            crate::structural::NormalizedKind::Return,
            Role::Value,
            vec!["a", "b"],
        ),
        (
            crate::structural::NormalizedKind::Assignment,
            Role::Left,
            vec!["a", "b"],
        ),
    ] {
        let id = facts
            .nodes()
            .iter()
            .position(|node| node.kind == kind)
            .unwrap() as u32;
        let actual = facts
            .role_targets(id, role)
            .map(|target| target.span.text(source))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }
    let source = "void f() { g(/*c*/); }";
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("a.cpp", source)
        .build();
    let analyzer = language_analyzer(Language::Cpp, project.project().clone());
    let facts = analyzer.structural_fact_providers()[0]
        .structural_facts(&project.file("a.cpp"))
        .unwrap();
    let id = facts
        .nodes()
        .iter()
        .position(|node| node.kind == crate::structural::NormalizedKind::Call)
        .unwrap() as u32;
    assert_eq!(facts.role_targets(id, Role::Arg).count(), 0);
    let query=CodeQuery::from_json(&json!({"languages":["cpp"],"match":{"kind":"call","not":{"kind":"call","args":[{"text":{"regex":".+"}}]}}})).unwrap();
    let answer = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap();
    assert_eq!(answer.result.results.len(), 1, "{:?}", answer.result);
    assert_eq!(answer.result.completion(), CodeQueryCompletion::Complete);
}

#[test]
#[hardwon("#21741: generic instantiation over a call result fabricated a receiver or callee")]
fn group_a_r3_instantiation_stops_at_call_result() {
    let source = "(factory()<T>)();";
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("a.ts", source)
        .build();
    let analyzer = language_analyzer(Language::TypeScript, project.project().clone());
    for (pattern, expected) in [
        (
            json!({"kind":"call","text":{"regex":r"^\(factory\(\)<T>\)\(\)$"}}),
            1,
        ),
        (
            json!({"kind":"call","text":{"regex":r"^\(factory\(\)<T>\)\(\)$"},"callee":{"name":"factory"}}),
            0,
        ),
        (
            json!({"kind":"call","text":{"regex":r"^\(factory\(\)<T>\)\(\)$"},"receiver":{"name":"factory"}}),
            0,
        ),
    ] {
        let query =
            CodeQuery::from_json(&json!({"languages":["typescript"],"match":pattern})).unwrap();
        let answer = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap();
        assert_eq!(
            answer.result.completion(),
            CodeQueryCompletion::Complete,
            "{:?}",
            answer.result
        );
        assert_eq!(answer.result.results.len(), expected, "{:?}", answer.result);
    }
}

#[test]
#[hardwon("#21741: comment extras and grammar wrappers hid structural roles")]
fn group_a_r4_roles_and_complements() {
    for (language, file, source, positive, total, expected) in [
        (
            Language::Rust,
            "a.rs",
            "fn f() { <Vec<u8>>::new(); <Vec<u8> as Trait<u16>>::make::<u32>(); }",
            json!({"kind":"call","type-arguments":[{"text":{"regex":"^u8$"}}]}),
            "call",
            2,
        ),
        (
            Language::TypeScript,
            "a.ts",
            "const x = value as const;",
            json!({"kind":"cast","type":{"name":"const"}}),
            "cast",
            0,
        ),
        (
            Language::JavaScript,
            "a.js",
            "const o = { constructor() {}, get constructor() { return 1; } }; class C { constructor() {} }",
            json!({"kind":"constructor","name":"constructor","not":{"kind":"object_property"}}),
            "constructor",
            1,
        ),
        (
            Language::Rust,
            "a.rs",
            "fn f() { (value.field)(); value.field(); }",
            json!({"kind":"call","receiver":{"name":"value"}}),
            "call",
            1,
        ),
        (
            Language::TypeScript,
            "a.ts",
            "sink((/*c*/ v)); (/*c*/ obj).m();",
            json!({"kind":"call","receiver":{"name":"obj"}}),
            "call",
            1,
        ),
        (
            Language::JavaScript,
            "a.js",
            "sink((/*c*/ v)); (/*c*/ obj).m();",
            json!({"kind":"call","args":[{"name":"v"}]}),
            "call",
            1,
        ),
        (
            Language::JavaScript,
            "a.js",
            "sink((/*c*/ v)); (/*c*/ obj).m();",
            json!({"kind":"call","receiver":{"name":"obj"}}),
            "call",
            1,
        ),
        (
            Language::Rust,
            "a.rs",
            "fn f() { sink((/*c*/ v)); (/*c*/ obj).m(); (value.field)(); value.field(); }",
            json!({"kind":"call","receiver":{"name":"obj"}}),
            "call",
            1,
        ),
        (
            Language::Rust,
            "a.rs",
            "fn f() { sink((/*c*/ v)); (/*c*/ obj).m(); (value.field)(); value.field(); }",
            json!({"kind":"call","args":[{"name":"v"}]}),
            "call",
            1,
        ),
        (
            Language::JavaScript,
            "a.js",
            "const o = { constructor() {}, get constructor() { return 1; } }; class C { constructor() {} }",
            json!({"kind":"object_property","key":{"name":"constructor"}}),
            "object_property",
            2,
        ),
        (
            Language::Java,
            "A.java",
            "class A { void f() { here: ; while (true) { break; continue; } } }",
            json!({"kind":"label","body":{"text":{"regex":";"}}}),
            "label",
            1,
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let run = |pattern| {
            let query = CodeQuery::from_json(
                &json!({"languages":[language.config_label()],"match":pattern}),
            )
            .unwrap();
            let result = execute_code_query_with_access_mode(
                analyzer.as_ref(),
                &query,
                CodeQueryExecutionLimits::default(),
                StructuralAccessMode::ScanOnly,
                true,
            )
            .unwrap();
            assert_eq!(
                result.result.completion(),
                CodeQueryCompletion::Complete,
                "{language:?}: {:?}",
                result.result
            );
            result.result.results.len()
        };
        let all = run(json!({"kind":total}));
        let hits = run(positive.clone());
        assert_eq!(hits, expected, "{language:?} {positive}");
        assert_eq!(
            run(json!({"kind":total,"not":positive})),
            all - hits,
            "{language:?}"
        );
    }
}

#[test]
#[hardwon("#21741: Rust qualified callee paths lost inner generic arguments")]
fn group_a_r4_qualified_call_type_arguments() {
    use brokk_bifrost_core::analyzer::structural::kinds::Role;
    let source = "fn f() { <Vec<u8>>::new(); <Vec<u8> as Trait<u16>>::make::<u32>(); }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("a.rs", source)
        .build();
    let analyzer = language_analyzer(Language::Rust, project.project().clone());
    let facts = analyzer.structural_fact_providers()[0]
        .structural_facts(&project.file("a.rs"))
        .unwrap();
    let groups = facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, node)| node.kind == crate::structural::NormalizedKind::Call)
        .map(|(index, _)| {
            facts
                .role_targets(index as u32, Role::TypeArguments)
                .map(|target| target.span.text(source).to_owned())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(groups, [vec!["u8"], vec!["u8", "u16", "u32"]]);
}

#[test]
#[hardwon("#21741: empty Java label bodies must not create jump bodies")]
fn group_a_r4_java_unlabeled_jumps_have_no_body() {
    use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "A.java",
            "class A { void f() { while (true) { break; continue; } } }",
        )
        .build();
    let analyzer = language_analyzer(Language::Java, project.project().clone());
    let facts = analyzer.structural_fact_providers()[0]
        .structural_facts(&project.file("A.java"))
        .unwrap();
    let jumps = facts
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, node)| matches!(node.kind, NormalizedKind::Break | NormalizedKind::Continue))
        .collect::<Vec<_>>();
    assert_eq!(jumps.len(), 2);
    for (index, _) in jumps {
        assert_eq!(facts.role_targets(index as u32, Role::Body).count(), 0);
    }
}

#[test]
#[hardwon("#21741: comment extras hid signed numeric argument roles")]
fn group_a_r6_transparent_prefix_roles() {
    for (language, file, source, positive, kind, expected) in [
        (
            Language::Rust,
            "a.rs",
            "fn f() { sink(- /*c*/ 3); }",
            json!({"kind":"call","args":[{"kind":"numeric_literal"}]}),
            "call",
            1,
        ),
        (
            Language::JavaScript,
            "a.js",
            "sink(-(/*c*/ 3));",
            json!({"kind":"call","args":[{"kind":"numeric_literal"}]}),
            "call",
            1,
        ),
        (
            Language::TypeScript,
            "a.ts",
            "sink(-(/*c*/ 3));",
            json!({"kind":"call","args":[{"kind":"numeric_literal"}]}),
            "call",
            1,
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(file, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let run = |pattern| {
            let query = CodeQuery::from_json(
                &json!({"languages":[language.config_label()],"match":pattern}),
            )
            .unwrap();
            let result = execute_code_query_with_access_mode(
                analyzer.as_ref(),
                &query,
                CodeQueryExecutionLimits::default(),
                StructuralAccessMode::ScanOnly,
                true,
            )
            .unwrap();
            assert_eq!(
                result.result.completion(),
                CodeQueryCompletion::Complete,
                "{source}: {:?}",
                result.result
            );
            result.result.results.len()
        };
        let total = run(json!({"kind":kind}));
        assert_eq!(run(positive.clone()), expected, "{source}");
        assert_eq!(
            run(json!({"kind":kind,"not":positive})),
            total - expected,
            "{source}"
        );
    }
}

#[test]
fn go_deferred_and_kotlin_opted_in() {
    use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
    assert!(
        brokk_bifrost_go::structural::GO_STRUCTURAL_SPEC
            .kind_role_capabilities()
            .is_none()
    );
    assert!(
        brokk_bifrost_jvm::kotlin::structural::KOTLIN_STRUCTURAL_SPEC
            .kind_role_capabilities()
            .is_some()
    );
}

#[test]
#[hardwon("#21741: comments inside Rust parenthesized field calls hid the callee name")]
fn rust_commented_parenthesized_field_callee_survives_reload() {
    for expression in [
        "(/* comment */ value.field)()",
        "((/* comment */ value.field))()",
    ] {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(".gitignore", ".bifrost/cache/\n")
            .file("src/lib.rs", format!("fn f() {{ {expression}; }}"))
            .with_git()
            .build();
        let project = fixture.project_dyn();
        for round in 0..2 {
            let workspace = WorkspaceAnalyzer::build_persisted(
                std::sync::Arc::clone(&project),
                AnalyzerConfig::default(),
            )
            .unwrap();
            for mode in [
                StructuralAccessMode::ScanOnly,
                StructuralAccessMode::IndexedRequired,
            ] {
                for (pattern, expected) in [
                    (json!({"kind":"call","callee":{"name":"field"}}), 1),
                    (
                        json!({"kind":"call","not":{"kind":"call","callee":{"name":"field"}}}),
                        0,
                    ),
                    (json!({"kind":"call","receiver":{"name":"value"}}), 0),
                    (
                        json!({"kind":"call","not":{"kind":"call","receiver":{"name":"value"}}}),
                        1,
                    ),
                ] {
                    let query =
                        CodeQuery::from_json(&json!({"languages":["rust"],"match":pattern}))
                            .unwrap();
                    let result = execute_code_query_with_access_mode(
                        workspace.analyzer(),
                        &query,
                        CodeQueryExecutionLimits::default(),
                        mode,
                        true,
                    )
                    .unwrap();
                    assert_eq!(
                        result.result.completion(),
                        CodeQueryCompletion::Complete,
                        "{expression} round {round} {mode:?}: {:?}",
                        result.result
                    );
                    assert_eq!(
                        result.result.results.len(),
                        expected,
                        "{expression} round {round} {mode:?}: {:?}",
                        result.result
                    );
                }
            }
        }
    }
}

#[test]
#[hardwon("#21741: expression wrappers hid receiver and object names under Total capabilities")]
fn group_a_r10_wrapper_names_and_contracts_survive_reload() {
    for (language, file, source, base, positive, hits, total) in [
        (
            Language::Python,
            "src/a.py",
            "(a, b).m()\n",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"b"}}),
            0,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            r"f(**{'fl\x61g': x})",
            json!({"kind":"call"}),
            json!({"kind":"call","args":[{}]}),
            1,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            "f(**{'flag': x, **d})\n",
            json!({"kind":"call"}),
            json!({"kind":"call","args":[{}]}),
            1,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            "f(**d)\n",
            json!({"kind":"call"}),
            json!({"kind":"call","args":[{}]}),
            1,
            1,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "(obj as T).m();",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "(<T>obj).m();",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "(obj satisfies T).m();",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "(obj!).m();",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "(obj<T>).m();",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "(obj as T).field;",
            json!({"kind":"field_access"}),
            json!({"kind":"field_access","object":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "(a, b).m();",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"a"}}),
            0,
            1,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "(a, b).m();",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"b"}}),
            0,
            1,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "(factory()<T>)();",
            json!({"kind":"call","text":{"regex":"^\\(factory\\(\\)<T>\\)\\(\\)$"}}),
            json!({"kind":"call","text":{"regex":"^\\(factory\\(\\)<T>\\)\\(\\)$"},"callee":{"name":"factory"}}),
            0,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            "(obj).m()\n",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            "((# c\n obj)).m()\n",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            "(obj).field\n",
            json!({"kind":"field_access"}),
            json!({"kind":"field_access","object":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            "(a, b).m()\n",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"a"}}),
            0,
            1,
        ),
        (
            Language::Java,
            "src/A.java",
            "class A { void f() { (obj).m(); } }",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::Java,
            "src/A.java",
            "class A { void f() { ((/* c */ obj)).m(); } }",
            json!({"kind":"call"}),
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::Java,
            "src/A.java",
            "class A { void f() { var x = (obj).field; } }",
            json!({"kind":"field_access"}),
            json!({"kind":"field_access","object":{"name":"obj"}}),
            1,
            1,
        ),
        (
            Language::JavaScript,
            "src/a.js",
            "const o = { x: 1, [\"y\"]: 2, [k]: 3 };",
            json!({"kind":"object_property"}),
            json!({"kind":"object_property","key":{"name":"x"}}),
            1,
            3,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "const o = { x: 1, [\"y\"]: 2, [k]: 3 };",
            json!({"kind":"object_property"}),
            json!({"kind":"object_property","key":{"name":"x"}}),
            1,
            3,
        ),
        (
            Language::JavaScript,
            "src/a.js",
            "const o = { x: 1, [\"y\"]: 2, [k]: 3 };",
            json!({"kind":"computed_property"}),
            json!({"kind":"computed_property"}),
            2,
            2,
        ),
        (
            Language::TypeScript,
            "src/a.ts",
            "const o = { x: 1, [\"y\"]: 2, [k]: 3 };",
            json!({"kind":"computed_property"}),
            json!({"kind":"computed_property"}),
            2,
            2,
        ),
        (
            Language::Python,
            "src/a.py",
            "f(**{'flag': x})\n",
            json!({"kind":"call"}),
            json!({"kind":"call","kwargs":{"flag":{"name":"x"}}}),
            1,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            r"f(**{'fl\x61g': x})",
            json!({"kind":"call"}),
            json!({"kind":"call","kwargs":{"flag":{"name":"x"}}}),
            0,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            "f(**{'flag': x, **d})\n",
            json!({"kind":"call"}),
            json!({"kind":"call","kwargs":{"flag":{"name":"x"}}}),
            0,
            1,
        ),
        (
            Language::Python,
            "src/a.py",
            "f(**d)\n",
            json!({"kind":"call"}),
            json!({"kind":"call","kwargs":{"flag":{"name":"x"}}}),
            0,
            1,
        ),
    ] {
        let fixture = InlineTestProject::with_language(language)
            .file(".gitignore", ".bifrost/cache/\n")
            .file(file, source)
            .with_git()
            .build();
        let project = fixture.project_dyn();
        for round in 0..2 {
            let workspace = WorkspaceAnalyzer::build_persisted(
                std::sync::Arc::clone(&project),
                AnalyzerConfig::default(),
            )
            .unwrap();
            for mode in [
                StructuralAccessMode::ScanOnly,
                StructuralAccessMode::IndexedRequired,
            ] {
                let mut negative = base.clone();
                negative["not"] = positive.clone();
                for (query_value, expected) in [
                    (
                        json!({"languages":[language.config_label()],"match":positive.clone()}),
                        hits,
                    ),
                    (
                        json!({"languages":[language.config_label()],"match":negative}),
                        total - hits,
                    ),
                    (
                        json!({"except":[{"languages":[language.config_label()],"match":base.clone()},{"languages":[language.config_label()],"match":positive.clone()}]}),
                        total - hits,
                    ),
                ] {
                    let query = CodeQuery::from_json(&query_value).unwrap();
                    let answer = execute_code_query_with_access_mode(
                        workspace.analyzer(),
                        &query,
                        CodeQueryExecutionLimits::default(),
                        mode,
                        true,
                    )
                    .unwrap();
                    assert_eq!(
                        answer.result.completion(),
                        CodeQueryCompletion::Complete,
                        "{language:?} {source} {round} {mode:?} {query_value}: {:?}",
                        answer.result
                    );
                    assert_eq!(
                        answer.result.results.len(),
                        expected,
                        "{language:?} {source} {round} {mode:?} {query_value}: {:?}",
                        answer.result
                    );
                }
            }
        }
    }
}

#[test]
#[hardwon("#21741: Kotlin transparent wrappers and comment extras hid structural role targets")]
fn kotlin_pr2b_wrapper_roles_survive_reload() {
    for (source, kind, positive, hits, total) in [
        (
            "val n = @A -1",
            "assignment",
            json!({"kind":"assignment","right":{"kind":"numeric_literal"}}),
            1,
            1,
        ),
        (
            "fun f() { use(@A() ({ 1 })) }",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "fun f() { use(@A work@ ({ 1 })) }",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "val f = @A() ({ 1 })",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "fun f() { use(@A() (object : Foo {})) }",
            "class",
            json!({"kind":"class","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "fun f() { use(@A object : Foo {}) }",
            "class",
            json!({"kind":"class","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "fun f() { use(@A() (fun(): Int = 1)) }",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "val f = @A() (fun(): Int = 1)",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "val f = @A() (work@ { 1 } + 2)",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            0,
            1,
        ),
        (
            "val f = @A work@ ({ 1 })",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "val f = (@A { 1 })",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "fun f() { use(block = @A work@ ({ 1 })) }",
            "call",
            json!({"kind":"call","kwargs":{"block":{"kind":"lambda"}}}),
            1,
            1,
        ),
        (
            "fun f() { use(@A { 1 }) }",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "fun f() { use @A { 1 } }",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "fun f() { @A work@ ({ 1 }) }",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
            1,
        ),
        (
            "@A val f = { 1 }",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            0,
            1,
        ),
        (
            "fun f() { @B use({ 1 }) }",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"B"}]}),
            0,
            1,
        ),
        (
            "val b = @A !flag",
            "assignment",
            json!({"kind":"assignment","right":{"name":"flag"}}),
            0,
            1,
        ),
        (
            "val c = @A ++x",
            "assignment",
            json!({"kind":"assignment","right":{"name":"x"}}),
            0,
            1,
        ),
        (
            "fun f() { use(/* c */ a, /* c */ k = /* c */ b) }",
            "call",
            json!({"kind":"call","callee":{"name":"use"},"kwargs":{"k":{"name":"b"}}}),
            1,
            1,
        ),
        (
            "fun f() { use(*args) }",
            "call",
            json!({"kind":"call","args":[{"name":"args"}]}),
            1,
            1,
        ),
        (
            "fun f() { use(items = *args) }",
            "call",
            json!({"kind":"call","kwargs":{"items":{"text":{"regex":"^\\*args$"}}}}),
            1,
            1,
        ),
        (
            "fun f() { /* c */ a.b.c = /* c */ 1 }",
            "assignment",
            json!({"kind":"assignment","left":{"name":"c"}}),
            1,
            1,
        ),
        (
            "import a.C as /* c */ Alias",
            "import",
            json!({"kind":"import","module":{"name":"Alias"}}),
            1,
            1,
        ),
        (
            "@[A(1) B(k = 2)] class C",
            "class",
            json!({"kind":"class","decorators":[{"name":"A"},{"name":"B"}]}),
            1,
            1,
        ),
    ] {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        assert!(
            !parser.parse(source, None).unwrap().root_node().has_error(),
            "{source}"
        );
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file(".gitignore", ".bifrost/cache/\n")
            .file("src/A.kt", source)
            .with_git()
            .build();
        let project = fixture.project_dyn();
        for round in 0..2 {
            let workspace = WorkspaceAnalyzer::build_persisted(
                std::sync::Arc::clone(&project),
                AnalyzerConfig::default(),
            )
            .unwrap();
            for mode in [
                StructuralAccessMode::ScanOnly,
                StructuralAccessMode::IndexedRequired,
            ] {
                for (query_value, expected) in [
                    (
                        json!({"languages":["kotlin"],"match":positive.clone()}),
                        hits,
                    ),
                    (
                        json!({"languages":["kotlin"],"match":{"kind":kind,"not":positive.clone()}}),
                        total - hits,
                    ),
                    (
                        json!({"except":[{"languages":["kotlin"],"match":{"kind":kind}},{"languages":["kotlin"],"match":positive.clone()}]}),
                        total - hits,
                    ),
                ] {
                    let query = CodeQuery::from_json(&query_value).unwrap();
                    let answer = execute_code_query_with_access_mode(
                        workspace.analyzer(),
                        &query,
                        CodeQueryExecutionLimits::default(),
                        mode,
                        true,
                    )
                    .unwrap();
                    assert_eq!(
                        answer.result.completion(),
                        CodeQueryCompletion::Complete,
                        "{source} {round} {mode:?}: {:?}",
                        answer.result
                    );
                    assert_eq!(
                        answer.result.results.len(),
                        expected,
                        "{source} {round} {mode:?}: {:?}",
                        answer.result
                    );
                }
            }
        }
    }
}

#[test]
#[hardwon("#21741: Kotlin dynamic calls borrowed inner callee names")]
fn kotlin_pr2b_dynamic_callee_parity() {
    for (source, patterns) in [
        (
            "fun f() { f!!() }",
            vec![
                (json!({"kind":"call","name":"f"}), 0),
                (json!({"kind":"call","not":{"kind":"call","name":"f"}}), 1),
            ],
        ),
        (
            "fun f() { make()() }",
            vec![
                (json!({"kind":"call","name":"make"}), 1),
                (
                    json!({"kind":"call","not":{"kind":"call","name":"make"}}),
                    1,
                ),
                (
                    json!({"kind":"call","callee":{"kind":"call","name":"make"}}),
                    1,
                ),
                (
                    json!({"kind":"call","callee":{"kind":"identifier","name":"make"}}),
                    1,
                ),
                (
                    json!({"kind":"call","not":{"kind":"call","callee":{"kind":"call"}}}),
                    1,
                ),
            ],
        ),
        (
            "fun f() { val x = ({ 1 })() }",
            vec![
                (json!({"kind":"call","callee":{"kind":"lambda"}}), 1),
                (
                    json!({"kind":"call","not":{"kind":"call","callee":{"kind":"lambda"}}}),
                    0,
                ),
            ],
        ),
        (
            "fun f() { arr[0]() }",
            vec![
                (json!({"kind":"call","name":"arr"}), 0),
                (json!({"kind":"call","callee":{"name":"arr"}}), 0),
                (
                    json!({"kind":"call","not":{"kind":"call","callee":{"name":"arr"}}}),
                    1,
                ),
            ],
        ),
    ] {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        assert!(
            !parser.parse(source, None).unwrap().root_node().has_error(),
            "{source}"
        );
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file(".gitignore", ".bifrost/cache/\n")
            .file("src/A.kt", source)
            .with_git()
            .build();
        let project = fixture.project_dyn();
        for round in 0..2 {
            let workspace = WorkspaceAnalyzer::build_persisted(
                std::sync::Arc::clone(&project),
                AnalyzerConfig::default(),
            )
            .unwrap();
            for mode in [
                StructuralAccessMode::ScanOnly,
                StructuralAccessMode::IndexedRequired,
            ] {
                for (pattern, expected) in &patterns {
                    let query =
                        CodeQuery::from_json(&json!({"languages":["kotlin"],"match":pattern}))
                            .unwrap();
                    let answer = execute_code_query_with_access_mode(
                        workspace.analyzer(),
                        &query,
                        CodeQueryExecutionLimits::default(),
                        mode,
                        true,
                    )
                    .unwrap();
                    assert_eq!(
                        answer.result.completion(),
                        CodeQueryCompletion::Complete,
                        "{source} {round} {mode:?}: {:?}",
                        answer.result
                    );
                    assert_eq!(
                        answer.result.results.len(),
                        *expected,
                        "{source} {round} {mode:?}: {:?}",
                        answer.result
                    );
                }
            }
        }
    }
}

#[test]
#[hardwon("#21741: Kotlin declared kind-role capabilities need complete producers")]
fn kotlin_pr2b_capability_pair_matrix() {
    for (source, kind, positive, expected) in [
        (
            "fun f() { val x = (/* c */ foo)() }",
            "call",
            json!({"kind":"call","callee":{"name":"foo"}}),
            1,
        ),
        (
            "class C : Base(1)",
            "call",
            json!({"kind":"call","callee":{"name":"Base"}}),
            1,
        ),
        (
            "fun f() { a pair b }",
            "call",
            json!({"kind":"call","callee":{"name":"pair"},"receiver":{"name":"a"},"args":[{"name":"b"}]}),
            1,
        ),
        (
            "val x by /* c */ lazy { 1 }",
            "assignment",
            json!({"kind":"assignment","right":{"name":"lazy"}}),
            1,
        ),
        (
            "@file:Suppress(\"x\")\nclass C",
            "decorator",
            json!({"kind":"decorator","name":"Suppress","args":[{"kind":"string_literal"}]}),
            1,
        ),
        (
            "import a.B as Alias",
            "import",
            json!({"kind":"import","module":{"name":"a.B"}}),
            1,
        ),
        (
            "fun f() { foo<Int>(1) }",
            "call",
            json!({"kind":"call","callee":{"name":"foo"}}),
            1,
        ),
        (
            "fun f() { obj.m() }",
            "call",
            json!({"kind":"call","receiver":{"name":"obj"}}),
            1,
        ),
        (
            "fun f() { foo<Int>(1) }",
            "call",
            json!({"kind":"call","args":[{"kind":"numeric_literal"}]}),
            1,
        ),
        (
            "fun f() { foo(k = 1) }",
            "call",
            json!({"kind":"call","kwargs":{"k":{"kind":"numeric_literal"}}}),
            1,
        ),
        (
            "@A(1) class C",
            "decorator",
            json!({"kind":"decorator","name":"A","args":[{"kind":"numeric_literal"}]}),
            1,
        ),
        (
            "@A(k = 1) class C",
            "decorator",
            json!({"kind":"decorator","name":"A","kwargs":{"k":{"kind":"numeric_literal"}}}),
            1,
        ),
        (
            "val x = 1",
            "assignment",
            json!({"kind":"assignment","left":{"name":"x"}}),
            1,
        ),
        (
            "val x = 1",
            "assignment",
            json!({"kind":"assignment","right":{"kind":"numeric_literal"}}),
            1,
        ),
        (
            "fun f() { x += 1 }",
            "assignment",
            json!({"kind":"assignment","operator":{"name":"+="}}),
            1,
        ),
        (
            "@A val x = 1",
            "declaration",
            json!({"kind":"declaration","decorators":[{"name":"A"}]}),
            1,
        ),
        (
            "@A fun top() {}",
            "function",
            json!({"kind":"function","decorators":[{"name":"A"}]}),
            1,
        ),
        (
            "class C { @A fun method() {} }",
            "method",
            json!({"kind":"method","decorators":[{"name":"A"}]}),
            1,
        ),
        (
            "class C @A constructor() {}",
            "constructor",
            json!({"kind":"constructor","decorators":[{"name":"A"}]}),
            1,
        ),
        (
            "@A class C",
            "class",
            json!({"kind":"class","decorators":[{"name":"A"}]}),
            1,
        ),
        (
            "import a.B",
            "import",
            json!({"kind":"import","decorators":[{"name":"A"}]}),
            0,
        ),
        (
            "val f = @A { 1 }",
            "lambda",
            json!({"kind":"lambda","decorators":[{"name":"A"}]}),
            1,
        ),
        (
            "import a.B as Alias",
            "import",
            json!({"kind":"import","module":{"name":"Alias"}}),
            1,
        ),
        (
            "val x = obj.field",
            "field_access",
            json!({"kind":"field_access","object":{"name":"obj"}}),
            1,
        ),
        (
            "val x = obj.field",
            "field_access",
            json!({"kind":"field_access","field":{"name":"field"}}),
            1,
        ),
    ] {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&brokk_bifrost_jvm::kotlin::language::LANGUAGE.into())
            .unwrap();
        assert!(
            !parser.parse(source, None).unwrap().root_node().has_error(),
            "{source}"
        );
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file(".gitignore", ".bifrost/cache/\n")
            .file("src/A.kt", source)
            .with_git()
            .build();
        let project = fixture.project_dyn();
        for round in 0..2 {
            let workspace = WorkspaceAnalyzer::build_persisted(
                std::sync::Arc::clone(&project),
                AnalyzerConfig::default(),
            )
            .unwrap();
            for mode in [
                StructuralAccessMode::ScanOnly,
                StructuralAccessMode::IndexedRequired,
            ] {
                let run = |query_value| {
                    let query = CodeQuery::from_json(&query_value).unwrap();
                    let answer = execute_code_query_with_access_mode(
                        workspace.analyzer(),
                        &query,
                        CodeQueryExecutionLimits::default(),
                        mode,
                        true,
                    )
                    .unwrap();
                    assert_eq!(
                        answer.result.completion(),
                        CodeQueryCompletion::Complete,
                        "{source} {round} {mode:?}: {:?}",
                        answer.result
                    );
                    answer.result.results.len()
                };
                let base = json!({"languages":["kotlin"],"match":{"kind":kind}});
                let select = json!({"languages":["kotlin"],"match":positive.clone()});
                let total = run(base.clone());
                assert_eq!(run(select.clone()), expected, "{source} {round} {mode:?}");
                assert_eq!(
                    run(
                        json!({"languages":["kotlin"],"match":{"kind":kind,"not":positive.clone()}})
                    ),
                    total - expected,
                    "{source} {round} {mode:?}"
                );
                assert_eq!(
                    run(json!({"except":[base,select]})),
                    total - expected,
                    "{source} {round} {mode:?}"
                );
            }
        }
    }
}
