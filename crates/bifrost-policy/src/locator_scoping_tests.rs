use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use brokk_bifrost_analysis::analyzer::semantic_model::{
    ActiveSemanticModelShard, CatalogCoordinate, CatalogOptions, CatalogPackSourceKind,
    CompiledSemanticModelPack, CompilerOptions, DecodeLimits, EvidenceRank, FamilyOpen,
    ResolvedActiveSemanticModels, SemanticModelActivationEvidence, SemanticModelActivationReport,
    SemanticModelOverlay, SemanticModelOverlayRead, SemanticPackCatalog, SessionPackSource,
    SessionPackSourceKind, SourceFormat, compile_source, decode_shard,
};
use brokk_bifrost_analysis::analyzer::store::active_models::{
    ActiveSemanticModelShardMetadata, MatcherIndexes,
};
use brokk_bifrost_analysis::analyzer::store::model_catalog::{
    ActivationRowReaderSource, RequestRowReader, RequestRowReaderSource,
};
use brokk_bifrost_analysis::analyzer::{
    CodeUnit, CodeUnitIndex, DeclarationInfo, EmptyAnalyzer, IAnalyzer, Language, Project,
    ProjectFile, QueryBatch, Range, TestProject,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::retention_budget::RetentionBudget;
use serde_json::json;

use crate::{
    CatalogRegistryLimits, PolicyRegistry, PolicyRegistryError, PolicyRegistryLimits,
    PolicySourceIdentity, TaintCatalogRegistry,
};

#[derive(Debug)]
struct OpenJvmRequestSource {
    jvm_reader_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl RequestRowReaderSource for OpenJvmRequestSource {
    fn jvm_reader(
        &self,
        _activation: &ResolvedActiveSemanticModels,
    ) -> Result<RequestRowReader, FamilyOpen> {
        self.jvm_reader_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(FamilyOpen::jvm("JVM selection incomplete"))
    }
}

fn compile_callable_pack(
    pack_id: &str,
    language: &str,
    ecosystem: &str,
    package: &str,
    owner_fqn: &str,
    member: &str,
) -> CompiledSemanticModelPack {
    let type_id = format!("type.{pack_id}.owner");
    let member_id = format!("member.{pack_id}.{}", member.to_ascii_lowercase());
    let source = json!({
        "schema_version": 2,
        "pack_id": pack_id,
        "version": "1.0.0",
        "producer": {"name": "test-fixture", "version": "1.0.0"},
        "language": language,
        "ecosystem": ecosystem,
        "compatibility": {"bifrost": "*", "toolchains": []},
        "provenance": {"source": "test:locator-scoping"},
        "license": "NOASSERTION",
        "completeness": "complete",
        "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{
            "id": format!("decl.{pack_id}"),
            "activation": [{"package": {"name": package}}],
            "payload": {
                "kind": "declaration_facts",
                "types": [{
                    "id": type_id,
                    "name": owner_fqn,
                    "type_kind": "class",
                    "visibility": "public",
                    "locator": {
                        "kind": "artifact",
                        "path": format!("{pack_id}/api"),
                        "symbol": owner_fqn
                    }
                }],
                "members": [{
                    "id": member_id,
                    "owner": type_id,
                    "name": member,
                    "member_kind": "method",
                    "visibility": "public",
                    "signature": {"parameters": []},
                    "locator": {
                        "kind": "artifact",
                        "path": format!("{pack_id}/api"),
                        "symbol": format!("{owner_fqn}.{member}")
                    }
                }]
            }
        }]
    });
    compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap_or_else(|diagnostics| panic!("compile {pack_id}: {diagnostics:#?}"))
}

fn build_multi_family_overlay(jvm_selection_incomplete: bool) -> Arc<SemanticModelOverlay> {
    build_multi_family_overlay_with_jvm_counter(jvm_selection_incomplete).0
}

fn build_multi_family_overlay_with_jvm_counter(
    jvm_selection_incomplete: bool,
) -> (
    Arc<SemanticModelOverlay>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let jvm_reader_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dir = tempfile::tempdir().unwrap();
    let base_analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(dir.path(), Language::Java)));

    let packs = [
        (
            compile_callable_pack(
                "test.csharp.console",
                "csharp",
                "nuget",
                "System.Console",
                "System.Console",
                "WriteLine",
            ),
            CatalogPackSourceKind::WorkspaceProduced,
        ),
        (
            compile_callable_pack(
                "test.jvm.widget",
                "java",
                "maven",
                "com.acme:widget",
                "com.acme.Widget",
                "run",
            ),
            CatalogPackSourceKind::Generated,
        ),
        (
            compile_callable_pack(
                "test.js.exec",
                "javascript",
                "npm",
                "acme-js",
                "acme.js.Runner",
                "exec",
            ),
            CatalogPackSourceKind::WorkspaceProduced,
        ),
        (
            compile_callable_pack(
                "test.ts.exec",
                "typescript",
                "npm",
                "acme-ts",
                "acme.ts.Runner",
                "exec",
            ),
            CatalogPackSourceKind::WorkspaceProduced,
        ),
        (
            compile_callable_pack("test.c.stdlib", "cpp-c", "c", "libc", "libc", "system"),
            CatalogPackSourceKind::WorkspaceProduced,
        ),
    ];

    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let mut shards = Vec::new();
    for (pack, _source_kind) in &packs {
        catalog
            .register_compiled_pack(
                pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::EphemeralWorkspace,
                    source_id: pack.manifest.pack_id.clone(),
                },
            )
            .unwrap();
        let manifest = Arc::new(pack.manifest.clone());
        let evidence = SemanticModelActivationEvidence {
            language: manifest.language.clone(),
            ecosystem: manifest.ecosystem.clone(),
            package: Some(CatalogCoordinate {
                name: manifest.pack_id.clone(),
                version: Some(semver::Version::new(1, 0, 0)),
            }),
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        };
        for artifact in &pack.shards {
            let decoded = decode_shard(
                &artifact.descriptor,
                &artifact.bytes,
                &DecodeLimits::default(),
            )
            .unwrap();
            let metadata = Arc::new(ActiveSemanticModelShardMetadata {
                assumed_rust_toolchain: false,
                approximation: None,
                descriptor: artifact.descriptor.clone(),
                selectors: decoded.activation().to_vec(),
                row_store: None,
                has_callable_values: decoded.callable_values().is_some(),
                manifest: Arc::clone(&manifest),
                source_kind: CatalogPackSourceKind::EphemeralWorkspace,
                source_id: pack.manifest.pack_id.clone(),
                matched_evidence: evidence.clone(),
                matching_evidence: vec![evidence.clone()],
                evidence_rank: EvidenceRank::VersionedCoordinate,
                source_rank: 0,
                extraction_deferred: false,
            });
            shards.push(Arc::new(ActiveSemanticModelShard {
                metadata,
                decoded: None,
            }));
        }
    }

    let mut active = ResolvedActiveSemanticModels::new(
        "test:locator-scoping".into(),
        None,
        shards,
        MatcherIndexes::default(),
        Vec::new(),
        Default::default(),
        Default::default(),
        SemanticModelActivationReport::default(),
    );
    let (reader, row_identities) = catalog
        .runtime_source_reader_with_shard_keys(active.shards.iter().map(|shard| {
            (
                shard.manifest.content_sha256.as_str(),
                shard.descriptor.shard_id.as_str(),
                shard.source_kind,
            )
        }))
        .unwrap();
    for ((shard, identity), (_, source_kind)) in active
        .shards
        .iter_mut()
        .zip(row_identities)
        .zip(packs.iter())
    {
        let shard = Arc::get_mut(shard).unwrap();
        let meta = Arc::get_mut(&mut shard.metadata).unwrap();
        meta.row_store = Some(identity);
        meta.source_kind = *source_kind;
    }
    let reader = Arc::new(reader);
    active.source_reader = Some(Arc::clone(&reader));
    let request_source: Arc<dyn RequestRowReaderSource> = if jvm_selection_incomplete {
        Arc::new(OpenJvmRequestSource {
            jvm_reader_calls: Arc::clone(&jvm_reader_calls),
        })
    } else {
        Arc::new(ActivationRowReaderSource::new(
            Arc::clone(&reader),
            &active.active_model_set_hash,
        ))
    };
    active.install_request_source(Some(request_source)).unwrap();
    let active = Arc::new(active);

    (
        Arc::new(
            SemanticModelOverlay::build(
                &base_analyzer,
                &active,
                &CancellationToken::default(),
                u64::MAX,
                &RetentionBudget::for_tests(),
            )
            .unwrap(),
        ),
        jvm_reader_calls,
    )
}

type ScopedDefinitionCalls = Arc<Mutex<Vec<(Vec<Language>, String)>>>;

/// Serializes tests that assert exact `RegistrationLocatorMemo` hit counts
/// against tests that advance the process-global `analyzer_input_epoch()`,
/// preventing in-process flakes under `cargo test --lib`.
static INPUT_EPOCH_TEST_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone)]
struct LocatorTestAnalyzer {
    inner: EmptyAnalyzer,
    overlay: Arc<SemanticModelOverlay>,
    analyzed_files: HashMap<Language, Vec<ProjectFile>>,
    definitions: Vec<CodeUnit>,
    analyzed_files_calls: Arc<Mutex<HashMap<Language, usize>>>,
    begin_query_calls: Arc<std::sync::atomic::AtomicUsize>,
    scoped_definition_calls: ScopedDefinitionCalls,
    unscoped_definition_calls: Arc<Mutex<Vec<String>>>,
    read_ledger_attached: bool,
    query_read_incomplete: bool,
    record_thread_incomplete_on_def_name: Option<String>,
    advance_epoch_on_def_name: Option<String>,
}

impl LocatorTestAnalyzer {
    fn new(
        root: &std::path::Path,
        overlay: Arc<SemanticModelOverlay>,
        languages_with_files: &[Language],
    ) -> Self {
        let mut analyzed_files = HashMap::new();
        for &lang in languages_with_files {
            let ext = match lang {
                Language::CSharp => "cs",
                Language::Java => "java",
                Language::Kotlin => "kt",
                Language::Scala => "scala",
                Language::JavaScript => "js",
                Language::TypeScript => "ts",
                Language::Python => "py",
                Language::Rust => "rs",
                _ => "txt",
            };
            let rel = PathBuf::from(format!("src/sample.{ext}"));
            let file = ProjectFile::new(root.to_path_buf(), rel);
            analyzed_files.insert(lang, vec![file]);
        }
        Self {
            inner: EmptyAnalyzer::new(Arc::new(TestProject::new(root, Language::Java))),
            overlay,
            analyzed_files,
            definitions: Vec::new(),
            analyzed_files_calls: Arc::new(Mutex::new(HashMap::new())),
            begin_query_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            scoped_definition_calls: Arc::new(Mutex::new(Vec::new())),
            unscoped_definition_calls: Arc::new(Mutex::new(Vec::new())),
            read_ledger_attached: false,
            query_read_incomplete: false,
            record_thread_incomplete_on_def_name: None,
            advance_epoch_on_def_name: None,
        }
    }
}

impl CodeUnitIndex for LocatorTestAnalyzer {
    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
        self.inner.enclosing_code_unit(file, range)
    }

    fn enclosing_code_unit_for_lines(
        &self,
        file: &ProjectFile,
        start_line: usize,
        end_line: usize,
    ) -> Option<CodeUnit> {
        self.inner
            .enclosing_code_unit_for_lines(file, start_line, end_line)
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        self.inner.all_declarations()
    }

    fn languages(&self) -> BTreeSet<Language> {
        self.analyzed_files.keys().copied().collect()
    }

    fn project(&self) -> &dyn Project {
        self.inner.project()
    }

    fn get_definitions(&self, fq_name: &str) -> Vec<CodeUnit> {
        self.unscoped_definition_calls
            .lock()
            .unwrap()
            .push(fq_name.to_owned());
        self.definitions
            .iter()
            .filter(|unit| unit.fq_name() == fq_name)
            .cloned()
            .collect()
    }

    fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.inner.direct_children(code_unit)
    }

    fn ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
        self.inner.ranges(code_unit)
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        self.inner.get_skeleton(code_unit)
    }

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String> {
        self.inner.get_skeleton_header(code_unit)
    }

    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        self.inner.get_source(code_unit, include_comments)
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        self.inner.get_sources(code_unit, include_comments)
    }

    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
        self.inner.search_definitions(pattern, auto_quote)
    }

    fn indexed_source_files(&self) -> QueryBatch<ProjectFile> {
        self.inner.indexed_source_files()
    }

    fn analyzed_files_for_language(&self, language: Language) -> Vec<ProjectFile> {
        *self
            .analyzed_files_calls
            .lock()
            .unwrap()
            .entry(language)
            .or_insert(0) += 1;
        self.analyzed_files
            .get(&language)
            .cloned()
            .unwrap_or_default()
    }
}

impl IAnalyzer for LocatorTestAnalyzer {
    fn begin_query(&self, context: &Arc<brokk_bifrost_analysis::analyzer::AnalyzerQueryContext>) {
        self.begin_query_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.begin_query(context);
    }

    fn end_query(&self, context: &Arc<brokk_bifrost_analysis::analyzer::AnalyzerQueryContext>) {
        self.inner.end_query(context);
    }

    fn record_query_incomplete(
        &self,
        reason: brokk_bifrost_analysis::analyzer::QueryReadIncomplete,
    ) {
        self.inner.record_query_incomplete(reason);
    }

    fn supports_selected_read_recording(&self) -> bool {
        !self.query_read_incomplete
    }

    fn read_ledger_attached(&self) -> bool {
        self.read_ledger_attached
    }

    fn current_query_read_completion(
        &self,
    ) -> Result<(), brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
        if self.query_read_incomplete {
            Err(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    "injected store read failure".into(),
                ),
            )
        } else {
            self.inner.current_query_read_completion()
        }
    }

    fn get_definitions_for_languages(
        &self,
        languages: &[Language],
        fq_name: &str,
    ) -> Vec<CodeUnit> {
        self.scoped_definition_calls
            .lock()
            .unwrap()
            .push((languages.to_vec(), fq_name.to_owned()));
        if self.record_thread_incomplete_on_def_name.as_deref() == Some(fq_name) {
            self.record_query_failure(brokk_bifrost_core::analyzer::store_error::StoreError::new(
                "injected thread store read failure",
            ));
            return Vec::new();
        }
        if self.advance_epoch_on_def_name.as_deref() == Some(fq_name) {
            brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
        }
        self.definitions
            .iter()
            .filter(|unit| {
                unit.fq_name() == fq_name && languages.contains(&unit.source().language())
            })
            .cloned()
            .collect()
    }

    fn semantic_model_overlay_read(&self) -> SemanticModelOverlayRead {
        SemanticModelOverlayRead::Published(Arc::clone(&self.overlay))
    }

    fn update_with_listing(
        &self,
        _changed_files: &BTreeSet<ProjectFile>,
        _listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        self.clone()
    }

    fn update_all(&self) -> Self {
        self.clone()
    }

    fn is_access_expression(&self, _file: &ProjectFile, _start: usize, _end: usize) -> bool {
        false
    }

    fn find_nearest_declaration(
        &self,
        _file: &ProjectFile,
        _start: usize,
        _end: usize,
        _ident: &str,
    ) -> Option<DeclarationInfo> {
        None
    }
}

fn qualified_call_policy(id: &str, lang: &str, target: &str) -> String {
    format!(
        r#"(policy :schema-version 1 :id "{id}" :name "Test" :message "Hit" :severity warning
  :analysis (analysis :type match
    :selector (rql :schema-version 1
      (language {lang}
        (resolved-call :resolves-to "{target}" :proof declared
          (call-bindings (call-shape (call))))))))"#
    )
}

fn fresh_registry() -> PolicyRegistry {
    let catalogs = Arc::new(TaintCatalogRegistry::new_without_workspace(
        CatalogRegistryLimits::default(),
    ));
    PolicyRegistry::new_without_workspace(catalogs, PolicyRegistryLimits::default())
}

#[test]
fn csharp_qualified_call_locator_ignores_incomplete_jvm_selection() {
    let dir = tempfile::tempdir().unwrap();
    let (overlay, jvm_reader_calls) = build_multi_family_overlay_with_jvm_counter(true);
    let analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        overlay,
        &[
            Language::CSharp,
            Language::Java,
            Language::Kotlin,
            Language::Scala,
        ],
    );

    let mut registry = fresh_registry();
    let csharp_policy =
        qualified_call_policy("test.csharp.call", "csharp", "System.Console.WriteLine");
    let loaded = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("csharp.rqlp"),
            csharp_policy.as_bytes(),
            &analyzer,
        )
        .expect("C# qualified call locator must not fail because JVM selection is incomplete");
    assert_eq!(loaded.resolved_selectors().len(), 1);
    assert_eq!(loaded.resolved_selectors()[0].resolved_locators.len(), 1);
    assert_eq!(
        jvm_reader_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "scoped C# locator resolution (including callable certification) must never invoke the JVM request reader"
    );

    // Negative control: Java, Kotlin, and Scala must STILL fail closed when JVM selection is incomplete.
    for lang in ["java", "kotlin", "scala"] {
        let jvm_policy =
            qualified_call_policy(&format!("test.{lang}.call"), lang, "com.acme.Widget.run");
        let err = registry
            .register_policy_bytes_with_analyzer(
                PolicySourceIdentity::new(format!("{lang}.rqlp")),
                jvm_policy.as_bytes(),
                &analyzer,
            )
            .expect_err(&format!(
                "{lang} must fail closed when JVM selection is incomplete"
            ));
        match err {
            PolicyRegistryError::Source(source_err) => {
                assert_eq!(source_err.diagnostic.code, "qualified-call-locator-partial");
                assert!(
                    source_err
                        .diagnostic
                        .message
                        .contains("JVM selection incomplete"),
                    "unexpected diagnostic for {lang}: {}",
                    source_err.diagnostic.message
                );
            }
            other => panic!("unexpected error variant for {lang}: {other:?}"),
        }
    }

    // Inert C# policy (zero C# files in workspace) must also register cleanly
    // rather than failing with JVM selection incomplete.
    let no_csharp_analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        build_multi_family_overlay(true),
        &[Language::Java],
    );
    let mut inert_registry = fresh_registry();
    let inert_csharp =
        qualified_call_policy("test.csharp.inert", "csharp", "System.Missing.NeverExists");
    inert_registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("csharp-inert.rqlp"),
            inert_csharp.as_bytes(),
            &no_csharp_analyzer,
        )
        .expect("inert C# policy with no C# files must not fail on incomplete JVM selection");

    // Unconstrained (no language filter) policy still sees all families and fails closed.
    let unconstrained_policy = r#"(policy :schema-version 1 :id "test.unconstrained.call" :name "Test" :message "Hit" :severity warning
  :analysis (analysis :type match
    :selector (rql :schema-version 1
      (resolved-call :resolves-to "com.acme.Widget.run" :proof declared
        (call-bindings (call-shape (call)))))))"#;
    let err = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("unconstrained.rqlp"),
            unconstrained_policy.as_bytes(),
            &analyzer,
        )
        .expect_err("unconstrained policy must still fail closed on incomplete JVM selection");
    match err {
        PolicyRegistryError::Source(source_err) => {
            assert_eq!(source_err.diagnostic.code, "qualified-call-locator-partial");
        }
        other => panic!("unexpected unconstrained error: {other:?}"),
    }
}

#[test]
fn cross_language_families_resolve_shared_surface_and_isolate_other_families() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = build_multi_family_overlay(false);
    let analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        overlay,
        &[
            Language::CSharp,
            Language::Java,
            Language::Kotlin,
            Language::Scala,
            Language::JavaScript,
            Language::TypeScript,
        ],
    );
    let mut registry = fresh_registry();

    // JVM cross-language family: Kotlin and Scala resolve Java-declared symbols.
    let java_loaded = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("java.rqlp"),
            qualified_call_policy("test.java.widget", "java", "com.acme.Widget.run").as_bytes(),
            &analyzer,
        )
        .unwrap()
        .resolved_selectors()[0]
        .resolved_locators
        .clone();
    assert_eq!(java_loaded.len(), 1);
    for lang in ["kotlin", "scala"] {
        let loaded = registry
            .register_policy_bytes_with_analyzer(
                PolicySourceIdentity::new(format!("{lang}.rqlp")),
                qualified_call_policy(&format!("test.{lang}.widget"), lang, "com.acme.Widget.run")
                    .as_bytes(),
                &analyzer,
            )
            .unwrap_or_else(|e| panic!("{lang} must resolve Java symbol in JVM family: {e:?}"));
        assert_eq!(
            loaded.resolved_selectors()[0].resolved_locators,
            java_loaded
        );
    }

    // JS/TS cross-language family: TypeScript resolves JS-declared symbols and vice versa.
    let js_loaded = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("js.rqlp"),
            qualified_call_policy("test.js.runner", "javascript", "acme.js.Runner.exec").as_bytes(),
            &analyzer,
        )
        .unwrap()
        .resolved_selectors()[0]
        .resolved_locators
        .clone();
    let ts_calling_js = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("ts-js.rqlp"),
            qualified_call_policy("test.ts.jsrunner", "typescript", "acme.js.Runner.exec")
                .as_bytes(),
            &analyzer,
        )
        .expect("TypeScript must resolve JavaScript symbol in JS/TS family");
    assert_eq!(
        ts_calling_js.resolved_selectors()[0].resolved_locators,
        js_loaded
    );

    let ts_loaded = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("ts.rqlp"),
            qualified_call_policy("test.ts.runner", "typescript", "acme.ts.Runner.exec").as_bytes(),
            &analyzer,
        )
        .unwrap()
        .resolved_selectors()[0]
        .resolved_locators
        .clone();
    let js_calling_ts = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("js-ts.rqlp"),
            qualified_call_policy("test.js.tsrunner", "javascript", "acme.ts.Runner.exec")
                .as_bytes(),
            &analyzer,
        )
        .expect("JavaScript must resolve TypeScript symbol in JS/TS family");
    assert_eq!(
        js_calling_ts.resolved_selectors()[0].resolved_locators,
        ts_loaded
    );

    // Cross-family isolation: C# must NOT resolve a Java symbol.
    let err = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("csharp-java.rqlp"),
            qualified_call_policy("test.csharp.jvm", "csharp", "com.acme.Widget.run").as_bytes(),
            &analyzer,
        )
        .expect_err("C# policy must not resolve Java-family symbols");
    match err {
        PolicyRegistryError::Source(source_err) => {
            assert_eq!(source_err.diagnostic.code, "qualified-call-locator-zero");
        }
        other => panic!("unexpected error for C# -> Java lookup: {other:?}"),
    }

    // Scoped definition lookups never fell back to unscoped get_definitions for language-scoped plans.
    assert!(
        analyzer
            .unscoped_definition_calls
            .lock()
            .unwrap()
            .is_empty()
    );
    let scoped = analyzer.scoped_definition_calls.lock().unwrap();
    assert!(scoped.iter().any(|(langs, name)| langs
        == &vec![Language::Java, Language::Kotlin, Language::Scala]
        && name == "com.acme.Widget.run"));
    assert!(scoped.iter().any(|(langs, name)| langs
        == &vec![Language::JavaScript, Language::TypeScript]
        && name == "acme.js.Runner.exec"));
    assert!(
        scoped
            .iter()
            .any(|(langs, name)| langs == &vec![Language::CSharp] && name == "com.acme.Widget.run")
    );
}

#[test]
fn scoped_and_unscoped_resolution_match_when_jvm_is_complete() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = build_multi_family_overlay(false);
    let analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        overlay,
        &[
            Language::CSharp,
            Language::Java,
            Language::Kotlin,
            Language::Scala,
            Language::JavaScript,
            Language::TypeScript,
        ],
    );
    let mut registry = fresh_registry();
    let cases = [
        ("csharp", "System.Console.WriteLine"),
        ("java", "com.acme.Widget.run"),
        ("kotlin", "com.acme.Widget.run"),
        ("scala", "com.acme.Widget.run"),
        ("javascript", "acme.js.Runner.exec"),
        ("typescript", "acme.ts.Runner.exec"),
    ];
    for (index, (lang, target)) in cases.iter().enumerate() {
        let scoped = registry
            .register_policy_bytes_with_analyzer(
                PolicySourceIdentity::new(format!("scoped-{index}.rqlp")),
                qualified_call_policy(&format!("test.scoped.{index}"), lang, target).as_bytes(),
                &analyzer,
            )
            .unwrap()
            .resolved_selectors()[0]
            .resolved_locators
            .clone();
        let unscoped_policy = format!(
            r#"(policy :schema-version 1 :id "test.unscoped.{index}" :name "Test" :message "Hit" :severity warning
  :analysis (analysis :type match
    :selector (rql :schema-version 1
      (resolved-call :resolves-to "{target}" :proof declared
        (call-bindings (call-shape (call)))))))"#
        );
        let unscoped = registry
            .register_policy_bytes_with_analyzer(
                PolicySourceIdentity::new(format!("unscoped-{index}.rqlp")),
                unscoped_policy.as_bytes(),
                &analyzer,
            )
            .unwrap()
            .resolved_selectors()[0]
            .resolved_locators
            .clone();
        assert_eq!(scoped, unscoped, "parity mismatch for {lang} -> {target}");
    }
}

#[test]
fn registration_locator_memo_deduplicates_within_request_and_never_leaks_across_requests() {
    let dir = tempfile::tempdir().unwrap();
    let _epoch_guard = INPUT_EPOCH_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let overlay = build_multi_family_overlay(false);
    // Request 1: workspace has NO C# files, so missing C# locators are inert.
    let analyzer_req1 =
        LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Java]);
    let mut registry_req1 = fresh_registry();
    let budget = RetentionBudget::for_tests();
    let memo_req1 = super::RegistrationLocatorMemo::new(&budget);
    for i in 0..3 {
        let policy = qualified_call_policy(
            &format!("test.csharp.inert.{i}"),
            "csharp",
            "System.Missing.Repeat",
        );
        registry_req1
            .register_policy_bytes_with_analyzer_and_memo(
                PolicySourceIdentity::new(format!("inert-{i}.rqlp")),
                policy.as_bytes(),
                &analyzer_req1,
                &memo_req1,
            )
            .expect("inert C# locator succeeds when workspace has no C# files");
    }
    assert_eq!(
        analyzer_req1
            .analyzed_files_calls
            .lock()
            .unwrap()
            .get(&Language::CSharp)
            .copied(),
        Some(1),
        "memo must call analyzed_files_for_language(CSharp) once across 3 policies in one request"
    );
    assert_eq!(
        analyzer_req1.scoped_definition_calls.lock().unwrap().len(),
        1,
        "memo must deduplicate repeated identical source definition lookups within one request"
    );
    assert!(
        memo_req1.retained_entries() >= 2,
        "memo entries must be admitted through RetentionBudget regions"
    );
    drop(memo_req1);
    assert_eq!(
        budget.occupied_bytes(),
        0,
        "dropping RegistrationLocatorMemo must release all budgeted entries before evaluation"
    );

    // Request 2: a fresh analyzer now has a C# file, and uses a fresh request-scoped memo.
    // The missing C# locator must now fail (proving zero cross-request leakage).
    let analyzer_req2 =
        LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Java, Language::CSharp]);
    let mut registry_req2 = fresh_registry();
    let memo_req2 = super::RegistrationLocatorMemo::new(&budget);
    let policy = qualified_call_policy("test.csharp.now-active", "csharp", "System.Missing.Repeat");
    let err = registry_req2
        .register_policy_bytes_with_analyzer_and_memo(
            PolicySourceIdentity::new("now-active.rqlp"),
            policy.as_bytes(),
            &analyzer_req2,
            &memo_req2,
        )
        .expect_err("fresh request with C# files must not reuse prior request's inert memo");
    match err {
        PolicyRegistryError::Source(source_err) => {
            assert_eq!(source_err.diagnostic.code, "qualified-call-locator-zero");
        }
        other => panic!("unexpected error on request 2: {other:?}"),
    }

    // When a read ledger is attached, the memo bypasses caches so every lookup
    // hits the analyzer and records its reads faithfully.
    let mut ledger_analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        build_multi_family_overlay(false),
        &[Language::Java],
    );
    ledger_analyzer.read_ledger_attached = true;
    let mut ledger_registry = fresh_registry();
    let ledger_memo = super::RegistrationLocatorMemo::new(&budget);
    for i in 0..2 {
        let policy = qualified_call_policy(
            &format!("test.csharp.ledger.{i}"),
            "csharp",
            "System.Missing.Ledger",
        );
        ledger_registry
            .register_policy_bytes_with_analyzer_and_memo(
                PolicySourceIdentity::new(format!("ledger-{i}.rqlp")),
                policy.as_bytes(),
                &ledger_analyzer,
                &ledger_memo,
            )
            .expect("inert C# locator succeeds");
    }
    assert_eq!(
        ledger_analyzer
            .analyzed_files_calls
            .lock()
            .unwrap()
            .get(&Language::CSharp)
            .copied(),
        Some(2)
    );
    assert_eq!(
        ledger_analyzer
            .scoped_definition_calls
            .lock()
            .unwrap()
            .len(),
        2
    );

    // When a declaration read fails (leaving the query read incomplete), the
    // memo must NOT admit the partial/empty result so later policies retry.
    let mut failing_analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        build_multi_family_overlay(false),
        &[Language::Java],
    );
    failing_analyzer.query_read_incomplete = true;
    let mut failing_registry = fresh_registry();
    let failing_memo = super::RegistrationLocatorMemo::new(&budget);
    for i in 0..2 {
        let policy = qualified_call_policy(
            &format!("test.csharp.failed.{i}"),
            "csharp",
            "System.Missing.FailedRead",
        );
        failing_registry
            .register_policy_bytes_with_analyzer_and_memo(
                PolicySourceIdentity::new(format!("failed-{i}.rqlp")),
                policy.as_bytes(),
                &failing_analyzer,
                &failing_memo,
            )
            .expect("inert C# locator succeeds");
    }
    assert_eq!(
        failing_analyzer
            .scoped_definition_calls
            .lock()
            .unwrap()
            .len(),
        2,
        "incomplete declaration reads must not be cached in RegistrationLocatorMemo"
    );
    assert_eq!(
        failing_memo.retained_entries(),
        0,
        "failed reads must admit zero entries into the memo's RetentionBudget regions"
    );
}

#[test]
fn python_resolved_value_locator_binds_csharp_clr_workspace_declaration_under_incomplete_jvm() {
    let dir = tempfile::tempdir().unwrap();
    let (overlay, jvm_reader_calls) = build_multi_family_overlay_with_jvm_counter(true);
    let cs_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/Enums.cs"));
    let clr_enum_member = CodeUnit::new(
        cs_file,
        brokk_bifrost_analysis::analyzer::CodeUnitType::Field,
        "Python.Test",
        "ULongEnum.Max",
    );
    let expected_id = clr_enum_member.declaration_id().to_string();
    let mut analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        overlay,
        &[Language::Python, Language::CSharp, Language::Java],
    );
    analyzer.definitions.push(clr_enum_member);

    let policy = r#"(policy :schema-version 1 :id "test.python.clr-value" :name "CLR Value" :message "Hit" :severity warning
  :analysis (analysis :type match
    :selector (rql :schema-version 1
      (language python
        (resolved-value :resolves-to "Python.Test.ULongEnum.Max" :proof exact
          (identifier :name "Max"))))))"#;
    let mut registry = fresh_registry();
    let loaded = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("python-clr.rqlp"),
            policy.as_bytes(),
            &analyzer,
        )
        .expect("Python resolved-value locator must still bind indexed C# CLR declarations");
    assert_eq!(loaded.resolved_selectors().len(), 1);
    assert_eq!(loaded.resolved_selectors()[0].resolved_locators.len(), 1);
    assert_eq!(
        loaded.resolved_selectors()[0].resolved_locators[0].identity,
        expected_id
    );
    assert_eq!(
        jvm_reader_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "Python locator must still keep semantic-model overlay lookup isolated from incomplete JVM selection"
    );
}

#[test]
fn registration_locator_memo_admits_clean_fills_after_unrelated_open_lookup_and_ignores_other_request_ledgers()
 {
    let _epoch_guard = INPUT_EPOCH_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let overlay = build_multi_family_overlay(true);
    let mut analyzer =
        LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Java, Language::CSharp]);
    // Simulate another concurrent request holding a read ledger on the shared
    // workspace while this request's own query scope has no read ledger.
    analyzer.read_ledger_attached = true;

    let budget = RetentionBudget::for_tests();
    let memo = super::RegistrationLocatorMemo::new(&budget);
    let mut registry = fresh_registry();

    // Catalog acquisition must precede captured semantic reads. The second
    // analyzer's overlay registers a semantic-pack catalog, so build it before
    // installing the request attribution frame below.
    let mut partial_analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        build_multi_family_overlay(false),
        &[Language::Java],
    );
    partial_analyzer.record_thread_incomplete_on_def_name =
        Some("System.Missing.ThreadIncomplete".into());

    let _request_attribution =
        brokk_bifrost_analysis::analyzer::ReadAttribution::for_request().install();
    let outer = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&analyzer);
    // Step 1: An early Java policy hits the incomplete JVM selection and marks
    // the enclosing registration scope incomplete.
    let jvm_err = registry.register_policy_bytes_with_analyzer_and_memo(
        PolicySourceIdentity::new("early-java.rqlp"),
        qualified_call_policy("test.early.java", "java", "com.acme.Widget.run").as_bytes(),
        &analyzer,
        &memo,
    );
    assert!(jvm_err.is_err());
    assert!(
        outer.read_completion().is_err(),
        "earlier JVM open lookup must remain recorded on the enclosing registration scope"
    );

    // Step 2: Subsequent clean C# policies in the same registration batch must
    // still admit and deduplicate their successful fills even though the outer
    // scope saw the earlier JVM open lookup and another request has a ledger.
    for i in 0..2 {
        registry
            .register_policy_bytes_with_analyzer_and_memo(
                PolicySourceIdentity::new(format!("later-csharp-{i}.rqlp")),
                qualified_call_policy(
                    &format!("test.later.csharp.{i}"),
                    "csharp",
                    "System.Console.WriteLine",
                )
                .as_bytes(),
                &analyzer,
                &memo,
            )
            .expect("C# policy must succeed after earlier JVM open lookup");
    }
    let csharp_def_calls = analyzer
        .scoped_definition_calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, name)| name == "System.Console.WriteLine")
        .count();
    assert_eq!(
        csharp_def_calls, 1,
        "clean C# fills after an unrelated JVM open lookup must still be admitted and deduplicated"
    );
    assert_eq!(
        analyzer
            .begin_query_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1,
        "memo fills must not open nested AnalyzerQueryScope / begin_query across delegates"
    );

    // Step 3: A fill that records incompleteness on the current thread during
    // a real (`supports_selected_read_recording() == true`) lookup must NOT be
    // admitted to the memo, while still leaving unrelated clean lookups cached.
    let partial_memo = super::RegistrationLocatorMemo::new(&budget);
    let mut partial_registry = fresh_registry();
    for i in 0..2 {
        partial_registry
            .register_policy_bytes_with_analyzer_and_memo(
                PolicySourceIdentity::new(format!("thread-incomplete-{i}.rqlp")),
                qualified_call_policy(
                    &format!("test.csharp.thread-incomplete.{i}"),
                    "csharp",
                    "System.Missing.ThreadIncomplete",
                )
                .as_bytes(),
                &partial_analyzer,
                &partial_memo,
            )
            .expect("inert C# locator succeeds");
    }
    let partial_def_calls = partial_analyzer
        .scoped_definition_calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, name)| name == "System.Missing.ThreadIncomplete")
        .count();
    assert_eq!(
        partial_def_calls, 2,
        "a fill that records thread-level read incompleteness must not be cached"
    );
    assert_eq!(
        partial_analyzer
            .begin_query_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "memo fills must never invoke begin_query"
    );
}

#[test]
fn cpp_language_locator_resolves_cpp_c_dialect_models_without_touching_jvm() {
    let dir = tempfile::tempdir().unwrap();
    let (overlay, jvm_reader_calls) = build_multi_family_overlay_with_jvm_counter(true);
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Cpp, Language::Java]);
    let mut registry = fresh_registry();
    let c_policy = qualified_call_policy("test.cpp.c-stdlib", "cpp", "libc.system");
    let loaded = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("cpp-c.rqlp"),
            c_policy.as_bytes(),
            &analyzer,
        )
        .expect("language cpp policy must resolve cpp-c dialect semantic-pack symbols");
    assert_eq!(loaded.resolved_selectors().len(), 1);
    assert_eq!(loaded.resolved_selectors()[0].resolved_locators.len(), 1);
    assert_eq!(
        jvm_reader_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cpp/cpp-c locator resolution must never invoke the JVM request reader"
    );
}

#[test]
fn cross_language_step_widens_downstream_resolved_value_locator_scope() {
    let dir = tempfile::tempdir().unwrap();
    let overlay = build_multi_family_overlay(false);
    let analyzer =
        LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Python, Language::CSharp]);
    let policy = r#"(policy :schema-version 1 :id "test.python.cross-lang-value" :name "Cross-Lang Value" :message "Hit" :severity warning
  :analysis (analysis :type match
    :selector (rql :schema-version 1
      (resolved-value :resolves-to "System.Console.WriteLine" :proof exact
        (call-argument :formal-index 0
          (call-bindings
            (call-shape
              (call-sites-from
                (occurrence-target
                  (language python (occurrences :role [value_reference])))))))))))"#;
    let mut registry = fresh_registry();
    let loaded = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("python-cross-lang.rqlp"),
            policy.as_bytes(),
            &analyzer,
        )
        .expect(
            "downstream resolved-value after occurrence-target must resolve modeled C# symbols",
        );
    assert_eq!(loaded.resolved_selectors().len(), 1);
    assert_eq!(loaded.resolved_selectors()[0].resolved_locators.len(), 1);
    assert_eq!(
        loaded.resolved_selectors()[0].resolved_locators[0].identity,
        "member.test.csharp.console.writeline"
    );

    // When the workspace has no Python files, the Python-seeded plan still
    // produces no rows and stays inert even after widening across
    // `occurrence-target` under incomplete JVM selection.
    let java_only_analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        build_multi_family_overlay(true),
        &[Language::Java],
    );
    let mut inert_registry = fresh_registry();
    inert_registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("python-cross-lang-inert.rqlp"),
            policy.as_bytes(),
            &java_only_analyzer,
        )
        .expect("Python-seeded plan with no Python files must stay inert");
}

fn qualified_source_call_policy(id: &str, language: &str, qualified_name: &str) -> String {
    format!(
        r#"(policy :schema-version 1 :id "{id}" :name "Test" :message "Hit" :severity warning
  :analysis (analysis :type match
    :selector (rql :schema-version 1
      (language {language}
        (resolved-call :resolves-to "{qualified_name}" :proof exact
          (call-bindings (call-shape (call))))))))"#
    )
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15281: RegistrationLocatorMemo retained pre-withdrawal locator entries across mid-batch analyzer_input_epoch advance"
)]
fn registration_locator_memo_invalidates_on_mid_batch_analyzer_input_epoch_advance() {
    let _epoch_guard = INPUT_EPOCH_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let overlay = build_multi_family_overlay(false);

    // 1. Mid-batch source-publication withdrawal invalidates cached source definitions.
    let java_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/App.java"));
    let target_unit = CodeUnit::new(
        java_file,
        brokk_bifrost_analysis::analyzer::CodeUnitType::Function,
        "pkg",
        "App.target",
    );
    let mut analyzer =
        LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Java]);
    analyzer.definitions.push(target_unit);

    let budget = RetentionBudget::for_tests();
    let memo = super::RegistrationLocatorMemo::new(&budget);
    let mut registry = fresh_registry();

    registry
        .register_policy_bytes_with_analyzer_and_memo(
            PolicySourceIdentity::new("java-target-1.rqlp"),
            qualified_source_call_policy("test.java.target.1", "java", "pkg.App.target").as_bytes(),
            &analyzer,
            &memo,
        )
        .expect("first policy must resolve existing Java target");
    assert_eq!(analyzer.scoped_definition_calls.lock().unwrap().len(), 1);
    assert!(memo.retained_entries() >= 1);
    assert!(budget.occupied_bytes() > 0);

    // Simulate a corrupt source publication withdrawn mid-batch.
    analyzer.definitions.clear();
    brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();

    let err = registry
        .register_policy_bytes_with_analyzer_and_memo(
            PolicySourceIdentity::new("java-target-2.rqlp"),
            qualified_source_call_policy("test.java.target.2", "java", "pkg.App.target").as_bytes(),
            &analyzer,
            &memo,
        )
        .expect_err(
            "mid-batch epoch advance must invalidate cached pre-withdrawal source definitions",
        );
    match err {
        PolicyRegistryError::Source(source_err) => {
            assert_eq!(source_err.diagnostic.code, "qualified-call-locator-zero");
        }
        other => panic!("unexpected error after withdrawal: {other:?}"),
    }
    assert_eq!(
        analyzer.scoped_definition_calls.lock().unwrap().len(),
        2,
        "second policy must re-query source definitions after analyzer_input_epoch advance"
    );

    // 2. Mid-batch epoch advance also invalidates cached language_is_empty results.
    registry
        .register_policy_bytes_with_analyzer_and_memo(
            PolicySourceIdentity::new("csharp-inert-1.rqlp"),
            qualified_call_policy("test.csharp.epoch.1", "csharp", "System.Missing.Epoch")
                .as_bytes(),
            &analyzer,
            &memo,
        )
        .expect("inert C# locator succeeds while workspace has no C# files");
    assert_eq!(
        analyzer
            .analyzed_files_calls
            .lock()
            .unwrap()
            .get(&Language::CSharp)
            .copied(),
        Some(1)
    );

    let cs_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/Sample.cs"));
    analyzer
        .analyzed_files
        .insert(Language::CSharp, vec![cs_file]);
    brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();

    let err = registry
        .register_policy_bytes_with_analyzer_and_memo(
            PolicySourceIdentity::new("csharp-active-2.rqlp"),
            qualified_call_policy("test.csharp.epoch.2", "csharp", "System.Missing.Epoch")
                .as_bytes(),
            &analyzer,
            &memo,
        )
        .expect_err("mid-batch epoch advance must invalidate cached language_is_empty state");
    match err {
        PolicyRegistryError::Source(source_err) => {
            assert_eq!(source_err.diagnostic.code, "qualified-call-locator-zero");
        }
        other => panic!("unexpected error after C# file appeared: {other:?}"),
    }
    assert_eq!(
        analyzer
            .analyzed_files_calls
            .lock()
            .unwrap()
            .get(&Language::CSharp)
            .copied(),
        Some(2),
        "second policy must re-query analyzed_files_for_language after analyzer_input_epoch advance"
    );

    // 3. Epoch advance evicts retained model_symbols and source_definitions and releases budget.
    registry
        .register_policy_bytes_with_analyzer_and_memo(
            PolicySourceIdentity::new("csharp-model-1.rqlp"),
            qualified_call_policy("test.csharp.model.1", "csharp", "System.Console.WriteLine")
                .as_bytes(),
            &analyzer,
            &memo,
        )
        .expect("modeled C# locator resolves");
    assert!(memo.retained_entries() >= 2);
    assert!(budget.occupied_bytes() > 0);

    brokk_bifrost_core::analyzer::project::advance_analyzer_input_epoch();
    analyzer.query_read_incomplete = true;
    registry
        .register_policy_bytes_with_analyzer_and_memo(
            PolicySourceIdentity::new("python-inert-evict.rqlp"),
            qualified_call_policy("test.python.inert.evict", "python", "pkg.Missing.Evict")
                .as_bytes(),
            &analyzer,
            &memo,
        )
        .expect("inert Python policy succeeds while triggering epoch sync");
    assert_eq!(
        memo.retained_entries(),
        0,
        "epoch advance must evict all stale source_definitions and model_symbols entries"
    );
    assert_eq!(
        budget.occupied_bytes(),
        0,
        "evicting stale memo entries on epoch advance must release RetentionBudget bytes"
    );

    // 4. Mid-fill epoch advance (TOCTOU race) must not admit the in-flight read.
    let mid_fill_file =
        ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/MidFill.java"));
    let mid_fill_unit = CodeUnit::new(
        mid_fill_file,
        brokk_bifrost_analysis::analyzer::CodeUnitType::Function,
        "pkg",
        "App.midFill",
    );
    let mut race_analyzer =
        LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Java]);
    race_analyzer.definitions.push(mid_fill_unit);
    race_analyzer.advance_epoch_on_def_name = Some("pkg.App.midFill".to_owned());
    let race_budget = RetentionBudget::for_tests();
    let race_memo = super::RegistrationLocatorMemo::new(&race_budget);
    let mut race_registry = fresh_registry();

    race_registry
        .register_policy_bytes_with_analyzer_and_memo(
            PolicySourceIdentity::new("java-midfill-1.rqlp"),
            qualified_source_call_policy("test.java.midfill.1", "java", "pkg.App.midFill")
                .as_bytes(),
            &race_analyzer,
            &race_memo,
        )
        .expect("mid-fill call returns its live result");
    assert_eq!(
        race_memo.retained_source_definition_entries(),
        0,
        "source definition filled across an analyzer_input_epoch advance must not be admitted to the memo"
    );

    race_analyzer.definitions.clear();
    race_analyzer.advance_epoch_on_def_name = None;
    let err = race_registry
        .register_policy_bytes_with_analyzer_and_memo(
            PolicySourceIdentity::new("java-midfill-2.rqlp"),
            qualified_source_call_policy("test.java.midfill.2", "java", "pkg.App.midFill")
                .as_bytes(),
            &race_analyzer,
            &race_memo,
        )
        .expect_err("subsequent policy must re-query after mid-fill epoch advance skipped caching");
    match err {
        PolicyRegistryError::Source(source_err) => {
            assert_eq!(source_err.diagnostic.code, "qualified-call-locator-zero");
        }
        other => panic!("unexpected error after mid-fill withdrawal: {other:?}"),
    }
    assert_eq!(
        race_analyzer.scoped_definition_calls.lock().unwrap().len(),
        2
    );
}
