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
    compile_callable_pack_with_root_alias(
        pack_id, language, ecosystem, package, owner_fqn, member, None,
    )
}

fn compile_callable_pack_with_root_alias(
    pack_id: &str,
    language: &str,
    ecosystem: &str,
    package: &str,
    owner_fqn: &str,
    member: &str,
    root_alias: Option<&str>,
) -> CompiledSemanticModelPack {
    let type_id = format!("type.{pack_id}.owner");
    let member_id = format!("member.{pack_id}.{}", member.to_ascii_lowercase());
    let mut source = json!({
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
    if let Some(alias) = root_alias {
        source["shards"][0]["payload"]["types"][0]["aliases"] = json!([alias]);
    }
    compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap_or_else(|diagnostics| panic!("compile {pack_id}: {diagnostics:#?}"))
}

fn compile_python_inherited_pack() -> CompiledSemanticModelPack {
    let base_id = "type.test.python.owner.base";
    let child_id = "type.test.python.owner.child";
    let source = json!({
        "schema_version": 2,
        "pack_id": "test.python.owner",
        "version": "1.0.0",
        "producer": {"name": "test-fixture", "version": "1.0.0"},
        "language": "python",
        "ecosystem": "pypi",
        "compatibility": {"bifrost": "*", "toolchains": []},
        "provenance": {"source": "test:locator-scoping"},
        "license": "NOASSERTION",
        "completeness": "complete",
        "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{
            "id": "decl.test.python.owner",
            "activation": [{"package": {"name": "pkg"}}],
            "payload": {
                "kind": "declaration_facts",
                "types": [
                    {
                        "id": base_id,
                        "name": "pkg.Base",
                        "type_kind": "class",
                        "visibility": "public",
                        "locator": {
                            "kind": "artifact",
                            "path": "test.python.owner/api",
                            "symbol": "pkg.Base"
                        }
                    },
                    {
                        "id": child_id,
                        "name": "pkg.Child",
                        "type_kind": "class",
                        "visibility": "public",
                        "hierarchy": [{
                            "hierarchy_kind": "extends",
                            "target": {"kind": "declared", "id": base_id}
                        }],
                        "locator": {
                            "kind": "artifact",
                            "path": "test.python.owner/api",
                            "symbol": "pkg.Child"
                        }
                    }
                ],
                "members": [{
                    "id": "member.test.python.owner.base.run",
                    "owner": base_id,
                    "name": "run",
                    "member_kind": "method",
                    "visibility": "public",
                    "signature": {"parameters": []},
                    "locator": {
                        "kind": "artifact",
                        "path": "test.python.owner/api",
                        "symbol": "pkg.Base.run"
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
    .unwrap_or_else(|diagnostics| panic!("compile test.python.owner: {diagnostics:#?}"))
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
    build_multi_family_overlay_with_jvm_counter_and_python(jvm_selection_incomplete, false)
}

fn build_multi_family_overlay_with_jvm_counter_and_python(
    jvm_selection_incomplete: bool,
    with_python_owner: bool,
) -> (
    Arc<SemanticModelOverlay>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let jvm_reader_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dir = tempfile::tempdir().unwrap();
    let base_analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(dir.path(), Language::Java)));

    let mut packs = vec![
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
    if with_python_owner {
        packs.push((
            compile_python_inherited_pack(),
            CatalogPackSourceKind::WorkspaceProduced,
        ));
    }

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
            authored_block: None,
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
                hidden_ids: None,
                standard_library_selection: None,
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
    active.source_reader = Some(reader.clone());
    let request_source: Arc<dyn RequestRowReaderSource> = if jvm_selection_incomplete {
        Arc::new(OpenJvmRequestSource {
            jvm_reader_calls: Arc::clone(&jvm_reader_calls),
        })
    } else {
        Arc::new(ActivationRowReaderSource::new(
            reader.clone(),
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
    snapshot: Option<
        Arc<brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot>,
    >,
    python_provider: Option<
        Arc<
            dyn brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonModelAncestryProvider,
        >,
    >,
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
            snapshot: None,
            python_provider: None,
        }
    }

    fn with_model_snapshot(
        mut self,
        snapshot: Arc<
            brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    ) -> Self {
        self.snapshot = Some(snapshot);
        self
    }

    fn with_python_ancestry_provider(
        mut self,
        provider: Arc<
            dyn brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonModelAncestryProvider,
        >,
    ) -> Self {
        self.python_provider = Some(provider);
        self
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
    fn indexed_source_files_of(
        &self,
        language: Language,
    ) -> brokk_bifrost_analysis::analyzer::QueryBatch<ProjectFile> {
        self.inner.indexed_source_files_of(language)
    }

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

    fn active_semantic_model_snapshot(
        &self,
    ) -> Option<Arc<brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot>>
    {
        self.snapshot.clone()
    }

    fn python_model_ancestry_provider(
        &self,
    ) -> Option<
        &dyn brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonModelAncestryProvider,
    >{
        self.python_provider.as_deref()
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
#[brokk_bifrost_test_macros::hardwon(
    "#17677: loop pattern skipped qualifying type locator resolution"
)]
fn locator_inside_iteration_resolves_nested_qualifying_type() {
    let dir = tempfile::tempdir().unwrap();
    let (overlay, _) = build_multi_family_overlay_with_jvm_counter(false);
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::CSharp]);
    let mut registry = fresh_registry();
    let policy = r#"(policy :schema-version 1 :id "test.iteration.locator" :name "Test" :message "Hit" :severity warning
      :analysis (analysis :type match :selector (rql (language csharp
        (inside-iteration (loop :has (call :qualifying-type (instantiated-type :identity (qualified "Missing.Type")))) (call))))))"#;
    let error = registry
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("iteration.rqlp"),
            policy.as_bytes(),
            &analyzer,
        )
        .expect_err("missing nested type locator must fail registration");
    match error {
        PolicyRegistryError::Source(error) => {
            assert_eq!(error.diagnostic.code, "qualified-receiver-locator-zero")
        }
        other => panic!("unexpected error: {other:?}"),
    }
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

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17742: an authored Ruby alias crossed singleton and instance locator domains"
)]
fn ruby_explicit_locator_excludes_an_alias_from_the_opposite_domain() {
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    let owner = class("Foo", "ruby");
    let mut instance = method(&owner, "member.foo.instance", "run", None);
    instance.is_static = false;
    instance.aliases.push("Foo::run".to_owned());
    let mut singleton = method(&owner, "member.foo.singleton", "run", None);
    singleton.is_static = true;
    singleton.aliases.push("Foo::run".to_owned());
    for include_singleton in [false, true] {
        let mut symbols = vec![owner.clone(), instance.clone()];
        if include_singleton {
            symbols.push(singleton.clone());
        }
        let overlay = Arc::new(test_overlay(symbols, Vec::new()));
        let dir = tempfile::tempdir().unwrap();
        let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Ruby]);
        let candidates = super::qualified_locator_candidates(
            &analyzer,
            None,
            &super::PolicyLocator {
                value: "Foo::run".to_owned(),
                range: 0..0,
            },
            super::LocatorRole::Callable,
            &[Language::Ruby],
        );
        let (_, records) = candidates.model_records.expect("model records");
        let ids = records
            .iter()
            .map(|record| record.id.as_str())
            .collect::<Vec<_>>();
        if include_singleton {
            assert_eq!(ids, [singleton.id.as_str()]);
        } else {
            assert!(
                ids.is_empty(),
                "instance alias must not match singleton locator: {ids:?}"
            );
        }
    }
}

#[test]
fn a_java_field_and_method_with_the_same_name_resolves_the_method() {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    let widget = class("com.acme.Widget", "java");
    let mut field = method(&widget, "member.field", "both", None);
    field.kind = SemanticModelSymbolKind::Field;
    let callable = method(&widget, "member.method", "both", None);
    let overlay = Arc::new(test_overlay(
        vec![widget.clone(), field, callable.clone()],
        Vec::new(),
    ));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Java]);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "com.acme.Widget.both".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Java],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "Java call syntax selects the method; the mixed-kind guard is Python-only"
    );
    let (_, records) = candidates.model_records.expect("model records");
    assert_eq!(
        records
            .iter()
            .map(|record| record.id.as_str())
            .collect::<Vec<_>>(),
        vec![callable.id.as_str()]
    );
}

#[test]
fn an_all_non_callable_python_conflict_is_not_reported_as_mixed() {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    let widget = class("pkg.Widget", "python");
    let mut first = method(&widget, "member.first", "both", None);
    first.kind = SemanticModelSymbolKind::Field;
    let mut second = method(&widget, "member.second", "both", None);
    second.kind = SemanticModelSymbolKind::Field;
    let overlay = Arc::new(test_overlay(vec![widget, first, second], Vec::new()));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Python]);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Widget.both".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "an all-non-callable conflict is not a mixed callable conflict"
    );
    let (_, records) = candidates.model_records.expect("model records");
    assert!(records.is_empty());
}

#[test]
fn a_model_refresh_between_lookups_uses_one_publication() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let base = class("pkg.Base", "python");
    let child = class("pkg.Child", "python");
    let run = method(&base, "member.run", "run", None);
    let old = Arc::new(test_overlay(
        vec![base.clone(), child.clone()],
        vec![extends(&child, &base.id)],
    ));
    let refreshed = Arc::new(test_overlay(
        vec![base.clone(), child.clone(), run.clone()],
        vec![extends(&child, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&refreshed));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), old, &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    // The request's effective overlay is the one the locator reads. A snapshot
    // that refreshed after that read is a different publication: the owner and
    // member lookups use the effective overlay, and the ancestry walk fails
    // closed on the publication mismatch instead of mixing the two.
    let (_, records) = candidates.model_records.expect("model records");
    assert!(
        records.is_empty(),
        "the effective overlay has no `run`: {records:?}"
    );
    let failure = candidates
        .inherited_failure
        .expect("a refreshed snapshot is another publication");
    assert_eq!(failure.diagnostic.code, "qualified-call-locator-partial");
    assert!(
        failure.diagnostic.message.contains("different overlay"),
        "{}",
        failure.diagnostic.message
    );
}

#[test]
fn a_mixed_language_exact_and_python_inherited_member_are_ambiguous() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let python_child = class("pkg.Child", "python");
    let mut java_child = class("pkg.Child", "java");
    java_child.id = "type.java.pkg.Child".to_owned();
    let python_base = class("pkg.Base", "python");
    let java_run = method(&java_child, "member.java.run", "run", None);
    let python_run = method(&python_base, "member.python.run", "run", None);
    let overlay = Arc::new(test_overlay(
        vec![
            python_child.clone(),
            java_child,
            python_base.clone(),
            java_run,
            python_run,
        ],
        vec![extends(&python_child, &python_base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: python_child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: python_base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[],
    );
    let (_, records) = candidates.model_records.expect("model records");
    assert!(
        records.len() > 1,
        "both the exact Java target and the Python inherited member are candidates"
    );
    let error = super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[],
    );
    let error = match error {
        Err(error) => error,
        Ok(_) => panic!("an exact Java target plus a Python inherited member is ambiguous"),
    };
    assert_eq!(error.diagnostic.code, "qualified-call-locator-ambiguous");
}

#[test]
fn an_alias_field_on_an_unrelated_class_does_not_make_a_python_binding_mixed() {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    let owner = class("pkg.A", "python");
    let other = class("pkg.B", "python");
    let callable = method(&owner, "member.a.run", "run", None);
    let mut field = method(&other, "member.b.run", "run", None);
    field.kind = SemanticModelSymbolKind::Field;
    field.aliases = vec!["pkg.A.run".to_owned()];
    let overlay = Arc::new(test_overlay(
        vec![owner.clone(), other, callable.clone(), field],
        Vec::new(),
    ));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Python]);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.A.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "an alias field on another owner is not the same Python binding"
    );
    let (_, records) = candidates.model_records.expect("model records");
    assert_eq!(
        records
            .iter()
            .map(|record| record.id.as_str())
            .collect::<Vec<_>>(),
        vec![callable.id.as_str()]
    );
}

#[test]
fn an_ownerless_locator_without_a_snapshot_keeps_zero_candidates() {
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, overlay as test_overlay,
    };
    let value = class("pkg.A", "python");
    let overlay = Arc::new(test_overlay(vec![value], Vec::new()));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Python]);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "nodot".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "an ownerless spelling must keep its zero-candidate result"
    );
}

#[test]
fn a_locator_without_a_python_owner_keeps_zero_candidates_without_a_snapshot() {
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, overlay as test_overlay,
    };
    let value = class("pkg.A", "python");
    let overlay = Arc::new(test_overlay(vec![value], Vec::new()));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Python]);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Missing.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "no Python owner candidate means no ancestry question"
    );
}

#[test]
fn a_python_owner_without_a_snapshot_is_partial() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed;
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(Vec::<PythonModelAncestor>::new())
        }
    }
    let owner = class("pkg.A", "python");
    let overlay = Arc::new(test_overlay(vec![owner], Vec::new()));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Python])
        .with_python_ancestry_provider(Arc::new(Fixed));
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.A.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let failure = candidates
        .inherited_failure
        .expect("a Python owner without a publication is partial");
    assert_eq!(failure.diagnostic.code, "qualified-call-locator-partial");
    assert!(failure.diagnostic.message.contains("snapshot"));
}

#[test]
fn a_non_python_workspace_declaration_does_not_skip_python_inherited_candidates() {
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let run = method(&base, "member.run", "run", None);
    let overlay = Arc::new(test_overlay(
        vec![child.clone(), base.clone(), run.clone()],
        vec![extends(&child, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let mut analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        Arc::clone(&overlay),
        &[Language::Python, Language::Java],
    )
    .with_model_snapshot(snapshot)
    .with_python_ancestry_provider(provider);
    let java_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/App.java"));
    analyzer.definitions.push(CodeUnit::new(
        java_file,
        CodeUnitType::Function,
        "pkg.Child",
        "run",
    ));
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[],
    );
    let (_, records) = candidates.model_records.expect("model records");
    assert!(
        records.iter().any(|record| record.id == run.id),
        "a non-Python workspace declaration must not skip the Python inherited candidate"
    );
    let error = super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[],
    );
    let error = match error {
        Err(error) => error,
        Ok(_) => panic!("a Java workspace method plus an inherited Python member is ambiguous"),
    };
    assert_eq!(error.diagnostic.code, "qualified-call-locator-ambiguous");
}

#[test]
fn a_java_field_plus_inherited_python_resolves_the_python_method() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let mut java_child = class("pkg.Child", "java");
    java_child.id = "type.java.pkg.Child".to_owned();
    let mut java_field = method(&java_child, "member.java.field", "run", None);
    java_field.kind = SemanticModelSymbolKind::Field;
    let run = method(&base, "member.run", "run", None);
    let overlay = Arc::new(test_overlay(
        vec![
            child.clone(),
            base.clone(),
            java_child,
            java_field,
            run.clone(),
        ],
        vec![extends(&child, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "a non-callable exact record does not compete with the inherited callable"
    );
    let (_, records) = candidates.model_records.expect("model records");
    assert_eq!(
        records
            .iter()
            .map(|record| record.id.as_str())
            .collect::<Vec<_>>(),
        vec![run.id.as_str()]
    );
}

#[test]
fn an_alias_field_on_an_unrelated_owner_does_not_shadow_the_inherited_member() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let other = class("pkg.Other", "python");
    let inherited = method(&base, "member.base.m", "m", None);
    let mut alias_field = method(&other, "member.other.m", "m", None);
    alias_field.kind = SemanticModelSymbolKind::Field;
    alias_field.aliases = vec!["pkg.Child.m".to_owned()];
    let overlay = Arc::new(test_overlay(
        vec![
            child.clone(),
            base.clone(),
            other,
            inherited.clone(),
            alias_field,
        ],
        vec![extends(&child, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Child.m".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let (_, records) = candidates.model_records.expect("model records");
    assert_eq!(
        records
            .iter()
            .map(|record| record.id.as_str())
            .collect::<Vec<_>>(),
        vec![inherited.id.as_str()],
        "an alias on another owner cannot shadow the inherited member"
    );
}

#[test]
fn an_open_inventory_beside_known_records_stays_open() {
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
    // The plan selects C# and the JVM together. The C# row read answers with
    // the known `WriteLine` member while the JVM request reader is open, so
    // the combined locator keeps the open inventory beside the record instead
    // of narrowing it to one candidate.
    let dir = tempfile::tempdir().unwrap();
    let (overlay, _jvm_reader_calls) = build_multi_family_overlay_with_jvm_counter(true);
    let analyzer =
        LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::CSharp, Language::Java]);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "System.Console.WriteLine".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::CSharp, Language::Java],
    );
    let (disposition, records) = candidates.model_records.expect("model records");
    assert!(
        matches!(disposition, SemanticModelOverlayDisposition::Open(_)),
        "an open inventory stays open beside known records: {disposition:?}"
    );
    assert_eq!(
        records
            .iter()
            .map(|record| record.id.as_str())
            .collect::<Vec<_>>(),
        vec!["member.test.csharp.console.writeline"],
        "the known C# record is still reported"
    );
}

#[test]
fn an_open_other_language_realm_does_not_skip_the_python_inherited_candidate() {
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition;
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    // The JVM realm's request reader is open; the Python realm is complete and
    // supplies `pkg.Base.run` to `pkg.Child`. The locator's exact spelling has
    // no model records, and a Java workspace method answers the same spelling.
    let (overlay, _jvm_reader_calls) =
        build_multi_family_overlay_with_jvm_counter_and_python(true, true);
    let child = overlay
        .symbols_named_for("pkg.Child", "python")
        .records
        .first()
        .cloned()
        .expect("the fixture declares pkg.Child");
    let base = overlay
        .symbols_named_for("pkg.Base", "python")
        .records
        .first()
        .cloned()
        .expect("the fixture declares pkg.Base");
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: child.as_ref().clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.as_ref().clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let mut analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        Arc::clone(&overlay),
        &[Language::Python, Language::Java],
    )
    .with_model_snapshot(snapshot)
    .with_python_ancestry_provider(provider);
    let java_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/App.java"));
    analyzer.definitions.push(CodeUnit::new(
        java_file,
        CodeUnitType::Function,
        "pkg.Child",
        "run",
    ));
    let locator = super::PolicyLocator {
        value: "pkg.Child.run".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python, Language::Java],
    );
    let (disposition, records) = candidates.model_records.expect("model records");
    assert!(
        matches!(disposition, SemanticModelOverlayDisposition::Open(_)),
        "the open JVM realm keeps the combined disposition open: {disposition:?}"
    );
    assert!(
        records
            .iter()
            .any(|record| record.id == "member.test.python.owner.base.run"),
        "the open JVM realm must not suppress the Python inherited candidate: {records:?}"
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python, Language::Java],
    ) {
        Err(error) => assert_eq!(error.diagnostic.code, "qualified-call-locator-partial"),
        Ok(_) => panic!("a known inherited Python member must prevent a unique Java answer"),
    }
}

#[test]
fn an_ambiguous_python_owner_stops_before_member_shadowing() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let mut first = class("pkg.First", "python");
    first.aliases = vec!["pkg.Owner".to_owned()];
    let mut second = class("pkg.Second", "python");
    second.aliases = vec!["pkg.Owner".to_owned()];
    let base = class("pkg.Base", "python");
    let mut exact = method(&first, "member.first.m", "m", None);
    exact.aliases = vec!["pkg.Owner.m".to_owned()];
    let inherited = method(&base, "member.base.m", "m", None);
    let overlay = Arc::new(test_overlay(
        vec![
            first.clone(),
            second.clone(),
            base.clone(),
            exact,
            inherited,
        ],
        vec![extends(&first, &base.id), extends(&second, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: second.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Owner.m".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let failure = candidates
        .inherited_failure
        .expect("two model classes claim the owner alias");
    assert_eq!(failure.diagnostic.code, "qualified-call-locator-ambiguous");
    assert!(
        candidates
            .model_records
            .expect("model records")
            .1
            .is_empty(),
        "the ambiguous owner must not offer one owner's exact callable"
    );
}

/// Scope-boundary guard, not a red-before-the-fix test. Before the fix the
/// owner read was unconditional but had no observable outcome in this
/// harness: only the JVM realm can be opened here
/// (`RequestRowReaderSource::jvm_reader`), decoded overlay symbols never
/// report an open lookup, and the finding's effect needs an unavailable
/// Python catalog. The test goes red if the owner admission is widened to
/// non-Python or non-Callable locators.
#[test]
fn python_owner_reads_are_scoped_to_callable_python_locators() {
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    // Two Python classes claim `pkg.Owner`. A callable locator in a Java-only
    // plan and a receiver-type locator in a Python plan never resolve inherited
    // members, so neither may read the Python owner or report its ambiguity.
    let mut first = class("pkg.First", "python");
    first.aliases = vec!["pkg.Owner".to_owned()];
    let mut second = class("pkg.Second", "python");
    second.aliases = vec!["pkg.Owner".to_owned()];
    let mut receiver = class("pkg.Actual", "python");
    receiver.aliases = vec!["pkg.Owner.Inner".to_owned()];
    let mut exact = method(&first, "member.first.run", "run", None);
    exact.aliases = vec!["pkg.Owner.run".to_owned()];
    let overlay = Arc::new(test_overlay(
        vec![first, second, receiver, exact],
        Vec::new(),
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let dir = tempfile::tempdir().unwrap();
    let mut analyzer = LocatorTestAnalyzer::new(
        dir.path(),
        Arc::clone(&overlay),
        &[Language::Java, Language::Python],
    )
    .with_model_snapshot(snapshot);
    let java_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/App.java"));
    let java_method = CodeUnit::new(java_file, CodeUnitType::Function, "pkg.Owner", "run");
    let expected_identity = java_method.declaration_id().to_string();
    analyzer.definitions.push(java_method);
    let java_callable = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Owner.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Java],
    );
    assert!(
        java_callable.inherited_failure.is_none(),
        "a Java-only locator must not read the Python owner"
    );
    let identity = match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &super::PolicyLocator {
            value: "pkg.Owner.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Java],
    ) {
        Ok(identity) => identity,
        Err(error) => panic!("a Java-only locator resolves its workspace declaration: {error:?}"),
    };
    assert_eq!(identity.identity(), expected_identity);
    let receiver_type = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Owner.Inner".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::ReceiverType,
        &[Language::Python],
    );
    assert!(
        receiver_type.inherited_failure.is_none(),
        "a receiver-type locator must not read the Python owner"
    );
    let (_, records) = receiver_type.model_records.expect("model records");
    assert_eq!(
        records
            .iter()
            .map(|record| record.id.as_str())
            .collect::<Vec<_>>(),
        vec!["type.pkg.Actual"]
    );
}

#[test]
fn a_certifying_pack_record_survives_deduplication_before_certification() {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    let owner = class("pkg.Child", "python");
    let signature = || Signature {
        bounds: None,
        type_parameters: Vec::new(),
        parameters: Vec::new(),
        returns: None,
    };
    let mut first = method(&owner, "member.run", "run", Some(signature()));
    first.provenance.pack_digest = "pack.a".to_owned();
    first.callable_family_complete = false;
    let mut second = method(&owner, "member.run", "run", Some(signature()));
    second.provenance.pack_digest = "pack.b".to_owned();
    second.callable_family_complete = true;
    let overlay = Arc::new(test_overlay(vec![owner.clone(), first, second], Vec::new()));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python]);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        !candidates.answered_by_other_pack,
        "the certifying pack's record must survive until certification"
    );
    let (disposition, records) = candidates.model_records.expect("model records");
    assert_eq!(disposition, SemanticModelOverlayDisposition::Unique);
    assert_eq!(
        records.len(),
        1,
        "one declaration id stays one candidate: {records:?}"
    );
    assert_eq!(records[0].provenance.pack_digest, "pack.b");
}

#[test]
fn a_cancelled_ancestry_read_stops_before_the_ancestor_member_walk() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    // The provider cancels the request token during the ancestry read, so the
    // token is cancelled after a Complete ancestry call and before the first
    // ancestor member read. No harness timing is needed. The post-read recheck
    // (after members_of_for and members_named_for) has no injectable
    // cancellation point because those reads are pure in-memory overlay reads,
    // so it is a structural guard; this test pins the cancellation contract
    // (partial, never a selected identity) for the walk.
    struct Cancelling(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Cancelling {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            if let Some(cancellation) = cancellation {
                cancellation.cancel();
            }
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let run = method(&base, "member.base.run", "run", None);
    let overlay = Arc::new(test_overlay(
        vec![child.clone(), base.clone(), run],
        vec![extends(&child, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Cancelling(vec![
        PythonModelAncestor {
            symbol: child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let failure = candidates
        .inherited_failure
        .expect("a cancelled member walk must not select an identity");
    assert_eq!(failure.diagnostic.code, "qualified-call-locator-partial");
    assert!(
        failure.diagnostic.message.contains("cancelled"),
        "{}",
        failure.diagnostic.message
    );
    assert!(
        candidates
            .model_records
            .expect("model records")
            .1
            .is_empty()
    );
}

#[test]
fn a_workspace_python_class_owner_keeps_the_model_inherited_member_unproven() {
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    // Vendored-shaped fixture: the workspace declares `pkg.Child` with a
    // different base and no `run`, while the pack models a different
    // `pkg.Child` extending `pkg.Base` and declares `Base.run`. The workspace
    // class owns the spelling, so the pack's ancestry must not answer it.
    let other = class("pkg.Other", "python");
    let model_child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let run = method(
        &base,
        "member.base.run",
        "run",
        Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        }),
    );
    let overlay = Arc::new(test_overlay(
        vec![other, model_child.clone(), base.clone(), run.clone()],
        vec![extends(&model_child, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: model_child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let mut analyzer =
        LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
            .with_model_snapshot(snapshot)
            .with_python_ancestry_provider(provider);
    let other_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/other.py"));
    analyzer.definitions.push(CodeUnit::new(
        other_file,
        CodeUnitType::Class,
        "pkg",
        "Other",
    ));
    let child_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/child.py"));
    analyzer.definitions.push(CodeUnit::new(
        child_file,
        CodeUnitType::Class,
        "pkg",
        "Child",
    ));
    let locator = super::PolicyLocator {
        value: "pkg.Child.run".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let (_, records) = candidates.model_records.expect("model records");
    assert!(
        records.is_empty(),
        "the workspace class owns the spelling: {records:?}"
    );
    let failure = candidates
        .inherited_failure
        .expect("the workspace owner is not the model owner");
    assert_eq!(failure.diagnostic.code, "qualified-call-locator-partial");
    assert!(
        failure.diagnostic.message.contains("pkg.Child"),
        "{}",
        failure.diagnostic.message
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Err(error) => assert_eq!(error.diagnostic.code, "qualified-call-locator-partial"),
        Ok(_) => panic!("the pack's inherited identity must not bind over the workspace class"),
    }
}

#[test]
fn an_ambiguous_provider_record_reaches_the_resolver() {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    let owner = class("pkg.Child", "python");
    let signature = || Signature {
        bounds: None,
        type_parameters: Vec::new(),
        parameters: Vec::new(),
        returns: None,
    };
    // Two packs publish the same declaration id; only the second marks its
    // record ambiguous. Neither certifies the callable.
    let mut first = method(&owner, "member.run", "run", Some(signature()));
    first.provenance.pack_digest = "pack.a".to_owned();
    first.callable_family_complete = false;
    let mut second = method(&owner, "member.run", "run", Some(signature()));
    second.provenance.pack_digest = "pack.b".to_owned();
    second.provenance.ambiguous = true;
    second.callable_family_complete = false;
    let overlay = Arc::new(test_overlay(vec![owner.clone(), first, second], Vec::new()));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python]);
    let locator = super::PolicyLocator {
        value: "pkg.Child.run".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let (disposition, records) = candidates.model_records.expect("model records");
    assert_eq!(
        disposition,
        SemanticModelOverlayDisposition::Unique,
        "the decision counts one distinct declaration id"
    );
    assert_eq!(
        records.len(),
        2,
        "every provider record reaches the resolver, not just one survivor"
    );
    assert!(
        records.iter().any(|record| record.provenance.ambiguous),
        "the ambiguous provider record must reach the resolver"
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Err(error) => assert_eq!(error.diagnostic.code, "qualified-call-locator-ambiguous"),
        Ok(_) => panic!("an ambiguous provider record must not resolve uniquely"),
    }
}

#[test]
fn an_unrelated_workspace_python_class_does_not_block_a_java_method() {
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::overlay as test_overlay;
    // The workspace has a Python class with the owner spelling but no `run`,
    // and a Java method `pkg.Child.run`. The active overlay has no Python model
    // class for `pkg.Child`, so there is no model ancestry to block; the Java
    // method is the only candidate and must resolve, as on master.
    let overlay = Arc::new(test_overlay(Vec::new(), Vec::new()));
    let dir = tempfile::tempdir().unwrap();
    let mut analyzer =
        LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python]);
    let child_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/child.py"));
    analyzer.definitions.push(CodeUnit::new(
        child_file,
        CodeUnitType::Class,
        "pkg",
        "Child",
    ));
    let java_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/Child.java"));
    let java_method = CodeUnit::new(java_file, CodeUnitType::Function, "pkg.Child", "run");
    analyzer.definitions.push(java_method.clone());
    let locator = super::PolicyLocator {
        value: "pkg.Child.run".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "a workspace class with no model ancestry blocks nothing"
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[],
    ) {
        Ok(identity) => assert_eq!(
            identity.identity(),
            java_method.declaration_id().to_string()
        ),
        Err(error) => panic!(
            "the Java method must stay resolvable: {} {}",
            error.diagnostic.code, error.diagnostic.message
        ),
    }
}

#[test]
fn an_ancestor_member_alias_stops_the_walk_before_a_farther_declaration() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let signature = || Signature {
        bounds: None,
        type_parameters: Vec::new(),
        parameters: Vec::new(),
        returns: None,
    };
    let child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let far = class("pkg.Far", "python");
    // The nearest ancestor declares `execute` only as an alias of `run`; a
    // farther ancestor declares `execute` literally. The walk must fail closed
    // at the alias instead of continuing to the farther declaration.
    let mut run = method(&base, "member.base.run", "run", Some(signature()));
    run.aliases = vec!["execute".to_owned()];
    let far_execute = method(&far, "member.far.execute", "execute", Some(signature()));
    let overlay = Arc::new(test_overlay(
        vec![child.clone(), base.clone(), far.clone(), run, far_execute],
        vec![extends(&child, &base.id), extends(&base, &far.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: far.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let locator = super::PolicyLocator {
        value: "pkg.Child.execute".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let failure = candidates
        .inherited_failure
        .expect("an ancestor member alias must stop the walk");
    assert_eq!(failure.diagnostic.code, "qualified-call-locator-partial");
    assert!(
        failure
            .diagnostic
            .message
            .contains("ancestor member alias not supported"),
        "{}",
        failure.diagnostic.message
    );
    assert!(
        candidates
            .model_records
            .expect("model records")
            .1
            .is_empty()
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Err(error) => assert_eq!(error.diagnostic.code, "qualified-call-locator-partial"),
        Ok(_) => panic!("a farther literal declaration must not answer past the alias"),
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17890: targeted selector rejected before shared policy language scope"
)]
fn targeted_external_selector_loads_with_shared_rust_scope() {
    let source = r#"(policy :schema-version 1 :id "test.shared-rust" :name "Shared Rust" :message "call" :severity warning
      :analysis (analysis :type match :languages [rust] :selector (rql :schema-version 1
        (exact-external-callee :resolves-to "std.mem.drop" (call-shape (call))))))"#;
    fresh_registry()
        .register_policy_bytes(PolicySourceIdentity::new("rust.rqlp"), source.as_bytes())
        .expect("shared Rust scope must load");
    let python = source.replace("[rust]", "[python]");
    let error = fresh_registry()
        .register_policy_bytes(PolicySourceIdentity::new("python.rqlp"), python.as_bytes())
        .expect_err("shared Python scope must not load");
    assert!(format!("{error:?}").contains("Rust-only"), "{error:?}");
}

#[test]
fn an_exact_workspace_callable_survives_an_ambiguous_model_owner() {
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, overlay as test_overlay,
    };
    // The workspace defines `pkg.Owner.m`; two model classes claim `pkg.Owner`
    // and neither publishes an exact `pkg.Owner.m` record. The exact workspace
    // declaration means no inherited walk is needed, so the model-owner
    // ambiguity must not replace the workspace answer.
    let mut first = class("pkg.First", "python");
    first.aliases = vec!["pkg.Owner".to_owned()];
    let mut second = class("pkg.Second", "python");
    second.aliases = vec!["pkg.Owner".to_owned()];
    let overlay = Arc::new(test_overlay(vec![first, second], Vec::new()));
    let dir = tempfile::tempdir().unwrap();
    let mut analyzer =
        LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python]);
    let file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/owner.py"));
    let workspace_method = CodeUnit::new(file, CodeUnitType::Function, "pkg.Owner", "m");
    analyzer.definitions.push(workspace_method.clone());
    let locator = super::PolicyLocator {
        value: "pkg.Owner.m".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "an exact workspace declaration means the inherited walk is not needed"
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Ok(identity) => assert_eq!(
            identity.identity(),
            workspace_method.declaration_id().to_string()
        ),
        Err(error) => panic!(
            "the exact workspace identity must win: {} {}",
            error.diagnostic.code, error.diagnostic.message
        ),
    }
}

#[test]
fn a_class_and_an_unrelated_function_make_the_python_owner_ambiguous() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let owner = class("pkg.Owner", "python");
    let base = class("pkg.Base", "python");
    let run = method(
        &base,
        "member.base.run",
        "run",
        Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        }),
    );
    // A module-level function shares the owner spelling but is not a proven
    // construction function for the class, so the name has two bindings.
    let mut unrelated = class("pkg.Owner", "python");
    unrelated.id = "function.pkg.Owner".to_owned();
    unrelated.kind = SemanticModelSymbolKind::Function;
    unrelated.owner_id = Some("module.pkg".to_owned());
    let overlay = Arc::new(test_overlay(
        vec![owner.clone(), base.clone(), run.clone(), unrelated],
        vec![extends(&owner, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: owner.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let locator = super::PolicyLocator {
        value: "pkg.Owner.run".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let failure = candidates
        .inherited_failure
        .expect("a class plus an unrelated function is not one owner");
    assert_eq!(failure.diagnostic.code, "qualified-call-locator-ambiguous");
    assert!(
        candidates
            .model_records
            .expect("model records")
            .1
            .is_empty()
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Err(error) => assert_eq!(error.diagnostic.code, "qualified-call-locator-ambiguous"),
        Ok(_) => panic!("an unrelated function must keep the owner ambiguous"),
    }
}

#[test]
fn a_proven_construction_function_keeps_the_python_owner_resolvable() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::{Signature, TypeRef};
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let owner = class("pkg.Owner", "python");
    let base = class("pkg.Base", "python");
    let run = method(
        &base,
        "member.base.run",
        "run",
        Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        }),
    );
    // The shared Python binding rule collapses a class and its proven
    // construction function to the class alone.
    let mut constructor = class("pkg.Owner", "python");
    constructor.id = "function.pkg.Owner".to_owned();
    constructor.kind = SemanticModelSymbolKind::Function;
    constructor.owner_id = Some("module.pkg".to_owned());
    constructor.exact_return_classes = vec![TypeRef::Named {
        name: "pkg.Owner".to_owned(),
        arguments: Vec::new(),
        nullable: false,
    }];
    let overlay = Arc::new(test_overlay(
        vec![owner.clone(), base.clone(), run.clone(), constructor],
        vec![extends(&owner, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: owner.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let locator = super::PolicyLocator {
        value: "pkg.Owner.run".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "a proven construction function is the class's own binding"
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Ok(identity) => assert_eq!(identity.identity(), run.id),
        Err(error) => panic!(
            "the proven constructor pair must still resolve the inherited member: {} {}",
            error.diagnostic.code, error.diagnostic.message
        ),
    }
}

#[test]
fn duplicate_module_owner_records_do_not_make_a_class_owner_ambiguous() {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    // Two packs publish the same module `rsa`, so the name lookup has two
    // records. Neither is a class, so the inherited walk does not apply and
    // the exact member identity must still resolve.
    let mut first = class("rsa", "python");
    first.id = "type.python.rsa-module".to_owned();
    first.kind = SemanticModelSymbolKind::Module;
    first.provenance.pack_digest = "pack.fixture".to_owned();
    let mut second = class("rsa", "python");
    second.id = "type.test.rsa-module".to_owned();
    second.kind = SemanticModelSymbolKind::Module;
    second.provenance.pack_digest = "pack.test".to_owned();
    let newkeys = method(
        &first,
        "member.python.rsa.newkeys",
        "newkeys",
        Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        }),
    );
    let overlay = Arc::new(test_overlay(
        vec![first, second, newkeys.clone()],
        Vec::new(),
    ));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python]);
    let locator = super::PolicyLocator {
        value: "rsa.newkeys".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "two module records are not a class owner"
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Ok(identity) => assert_eq!(identity.identity(), newkeys.id),
        Err(error) => panic!(
            "the exact module member must resolve: {} {}",
            error.diagnostic.code, error.diagnostic.message
        ),
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16932: sink-fix review: a class plus an unrelated non-class owner binding must stay ambiguous even with an exact member"
)]
fn unrelated_non_class_owner_keeps_exact_member_ambiguous() {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    let owner = class("pkg.Owner", "python");
    let mut duplicate = owner.clone();
    duplicate.provenance.pack_digest = "pack.b".to_owned();
    let mut constructor = class("pkg.Owner", "python");
    constructor.id = "function.pkg.Owner".to_owned();
    constructor.kind = SemanticModelSymbolKind::Function;
    constructor.owner_id = Some("module.pkg".to_owned());
    let exact = method(&owner, "member.pkg.Owner.m", "m", None);
    let overlay = Arc::new(test_overlay(
        vec![owner, duplicate, constructor, exact],
        Vec::new(),
    ));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Python]);
    let locator = super::PolicyLocator {
        value: "pkg.Owner.m".to_owned(),
        range: 0..0,
    };
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Ok(identity) => panic!(
            "ambiguous owner must not register identity: {}",
            identity.identity()
        ),
        Err(error) => assert_eq!(error.diagnostic.code, "qualified-call-locator-ambiguous"),
    }
}

#[test]
fn unrelated_owner_exact_member_does_not_shadow_ambiguous_walk() {
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    let mut first = class("pkg.First", "python");
    first.aliases = vec!["pkg.Owner".to_owned()];
    let mut second = class("pkg.Second", "python");
    second.aliases = vec!["pkg.Owner".to_owned()];
    let outsider = class("pkg.Outside", "python");
    let mut exact = method(&outsider, "member.outside.m", "m", None);
    exact.aliases = vec!["pkg.Owner.m".to_owned()];
    let overlay = Arc::new(test_overlay(
        vec![first, second, outsider, exact],
        Vec::new(),
    ));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Python]);
    let locator = super::PolicyLocator {
        value: "pkg.Owner.m".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert_eq!(
        candidates.inherited_failure.unwrap().diagnostic.code,
        "qualified-call-locator-ambiguous"
    );
    assert!(candidates.model_records.unwrap().1.is_empty());
}

#[test]
fn two_packs_with_one_class_id_keep_the_exact_model_method() {
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, method, overlay as test_overlay,
    };
    // Two packs publish agreeing records for one class id, and the class has
    // an exact model method. The owner is one class, so the exact method must
    // resolve through certification instead of becoming ambiguous.
    let owner = class("pkg.Owner", "python");
    let mut duplicate = class("pkg.Owner", "python");
    duplicate.provenance.pack_digest = "pack.b".to_owned();
    let exact = method(
        &owner,
        "member.pkg.Owner.m",
        "m",
        Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        }),
    );
    let overlay = Arc::new(test_overlay(
        vec![owner.clone(), duplicate, exact.clone()],
        Vec::new(),
    ));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python]);
    let locator = super::PolicyLocator {
        value: "pkg.Owner.m".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "one declaration id is one owner"
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Ok(identity) => assert_eq!(identity.identity(), exact.id),
        Err(error) => panic!(
            "the exact model method must resolve: {} {}",
            error.diagnostic.code, error.diagnostic.message
        ),
    }
}

#[test]
fn a_workspace_python_function_owner_keeps_the_model_inherited_member_unproven() {
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    // The workspace binds `pkg.Child` to a function, while the pack models a
    // class with that name extending pkg.Base. The workspace declaration owns
    // the spelling, so the pack's inherited Base.run must not answer.
    let model_child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let run = method(
        &base,
        "member.base.run",
        "run",
        Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        }),
    );
    let overlay = Arc::new(test_overlay(
        vec![model_child.clone(), base.clone(), run.clone()],
        vec![extends(&model_child, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: model_child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let mut analyzer =
        LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
            .with_model_snapshot(snapshot)
            .with_python_ancestry_provider(provider);
    let child_file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/child.py"));
    analyzer.definitions.push(CodeUnit::new(
        child_file,
        CodeUnitType::Function,
        "pkg",
        "Child",
    ));
    let locator = super::PolicyLocator {
        value: "pkg.Child.run".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let failure = candidates
        .inherited_failure
        .expect("a workspace function owns the owner spelling");
    assert_eq!(failure.diagnostic.code, "qualified-call-locator-partial");
    assert!(
        failure
            .diagnostic
            .message
            .contains("workspace Python function `pkg.Child`"),
        "{}",
        failure.diagnostic.message
    );
    assert!(
        candidates
            .model_records
            .expect("model records")
            .1
            .is_empty()
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Err(error) => assert_eq!(error.diagnostic.code, "qualified-call-locator-partial"),
        Ok(_) => panic!("the pack's inherited identity must not bind over the workspace function"),
    }
}

#[test]
fn a_qualified_ancestor_member_alias_stops_the_walk() {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let signature = || Signature {
        bounds: None,
        type_parameters: Vec::new(),
        parameters: Vec::new(),
        returns: None,
    };
    let child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let far = class("pkg.Far", "python");
    // The nearest ancestor records the alias in the name index's qualified
    // form; a farther ancestor declares the requested name literally.
    let mut run = method(&base, "member.base.run", "run", Some(signature()));
    run.aliases = vec!["pkg.Base.execute".to_owned()];
    let far_execute = method(&far, "member.far.execute", "execute", Some(signature()));
    let overlay = Arc::new(test_overlay(
        vec![child.clone(), base.clone(), far.clone(), run, far_execute],
        vec![extends(&child, &base.id), extends(&base, &far.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: far.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let analyzer = LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
        .with_model_snapshot(snapshot)
        .with_python_ancestry_provider(provider);
    let locator = super::PolicyLocator {
        value: "pkg.Child.execute".to_owned(),
        range: 0..0,
    };
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    let failure = candidates
        .inherited_failure
        .expect("a qualified ancestor alias must stop the walk");
    assert_eq!(failure.diagnostic.code, "qualified-call-locator-partial");
    assert!(
        failure
            .diagnostic
            .message
            .contains("ancestor member alias not supported"),
        "{}",
        failure.diagnostic.message
    );
    assert!(
        candidates
            .model_records
            .expect("model records")
            .1
            .is_empty()
    );
    match super::resolve_qualified_locator(
        Some(&analyzer),
        None,
        &locator,
        super::LocatorRole::Callable,
        &[Language::Python],
    ) {
        Err(error) => assert_eq!(error.diagnostic.code, "qualified-call-locator-partial"),
        Ok(_) => panic!("a farther literal declaration must not answer past the qualified alias"),
    }
}

#[test]
fn a_partial_and_complete_record_for_one_type_id_never_bind() {
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, overlay as test_overlay,
    };
    // Two packs contribute the same qualifying type id; only one is Partial.
    // The decision counts one declaration id, but the resolver must still see
    // the Partial record and refuse to bind, in either provider order.
    for complete_first in [true, false] {
        let mut complete = class("pkg.Owner", "python");
        complete.provenance.completeness = SemanticModelCompleteness::Complete;
        let mut partial = class("pkg.Owner", "python");
        partial.provenance.completeness = SemanticModelCompleteness::Partial;
        let records = if complete_first {
            vec![complete, partial]
        } else {
            vec![partial, complete]
        };
        let overlay = Arc::new(test_overlay(records, Vec::new()));
        let dir = tempfile::tempdir().unwrap();
        let analyzer =
            LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python]);
        let locator = super::PolicyLocator {
            value: "pkg.Owner".to_owned(),
            range: 0..0,
        };
        match super::resolve_qualified_type_family(
            Some(&analyzer),
            None,
            &locator,
            &[Language::Python],
        ) {
            Err(error) => assert_eq!(
                error.diagnostic.code, "qualified-receiver-locator-partial",
                "complete_first={complete_first}"
            ),
            Ok(identities) => panic!(
                "a partial record must keep the type unresolved (complete_first={complete_first}, identities={})",
                identities.len()
            ),
        }
    }
}

#[test]
fn the_python_owner_lookup_is_python_scoped_in_a_mixed_language_workspace() {
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::model::Signature;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let model_child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let run = method(
        &base,
        "member.base.run",
        "run",
        Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        }),
    );
    let overlay = Arc::new(test_overlay(
        vec![model_child.clone(), base.clone(), run],
        vec![extends(&model_child, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: model_child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let mut analyzer =
        LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
            .with_model_snapshot(snapshot)
            .with_python_ancestry_provider(provider);
    analyzer.definitions.push(CodeUnit::new(
        ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/child.py")),
        CodeUnitType::Class,
        "pkg",
        "Child",
    ));
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[],
    );
    assert!(
        candidates.inherited_failure.is_some(),
        "the workspace Python class owns the spelling"
    );
    let scoped = analyzer.scoped_definition_calls.lock().unwrap().clone();
    assert!(
        scoped
            .iter()
            .any(|(languages, name)| languages == &[Language::Python] && name == "pkg.Child"),
        "the owner lookup is Python-scoped: {scoped:?}"
    );
    assert!(
        scoped
            .iter()
            .all(|(languages, _)| languages == &[Language::Python]),
        "the owner lookup reads no other language: {scoped:?}"
    );
    let unscoped = analyzer.unscoped_definition_calls.lock().unwrap().clone();
    assert!(
        unscoped.iter().any(|name| name == "pkg.Child.run"),
        "the exact spelling still uses the workspace lookup: {unscoped:?}"
    );
    assert!(
        !unscoped.iter().any(|name| name == "pkg.Child"),
        "the owner lookup must not be workspace-wide: {unscoped:?}"
    );
}

#[test]
fn an_exact_workspace_match_makes_no_python_owner_lookup() {
    use brokk_bifrost_analysis::analyzer::CodeUnitType;
    use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
        class, extends, method, overlay as test_overlay,
    };
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::{
        PythonModelAncestor, PythonModelAncestryAnswer, PythonModelAncestryProvider,
    };
    struct Fixed(Vec<PythonModelAncestor>);
    impl PythonModelAncestryProvider for Fixed {
        fn model_ancestry(
            &self,
            _class: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
            _cancellation: Option<&CancellationToken>,
            _snapshot: &ActiveSemanticModelSnapshot,
        ) -> PythonModelAncestryAnswer {
            PythonModelAncestryAnswer::complete(self.0.clone())
        }
    }
    let model_child = class("pkg.Child", "python");
    let base = class("pkg.Base", "python");
    let inherited = method(&base, "member.base.run", "run", None);
    let overlay = Arc::new(test_overlay(
        vec![model_child.clone(), base.clone(), inherited],
        vec![extends(&model_child, &base.id)],
    ));
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::clone(&overlay));
    let provider = Arc::new(Fixed(vec![
        PythonModelAncestor {
            symbol: model_child.clone(),
            member_surface_exact: true,
        },
        PythonModelAncestor {
            symbol: base.clone(),
            member_surface_exact: true,
        },
    ]));
    let dir = tempfile::tempdir().unwrap();
    let mut analyzer =
        LocatorTestAnalyzer::new(dir.path(), Arc::clone(&overlay), &[Language::Python])
            .with_model_snapshot(snapshot)
            .with_python_ancestry_provider(provider);
    let workspace_run = CodeUnit::new(
        ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/child.py")),
        CodeUnitType::Function,
        "pkg.Child",
        "run",
    );
    analyzer.definitions.push(workspace_run);
    let candidates = super::qualified_locator_candidates(
        &analyzer,
        None,
        &super::PolicyLocator {
            value: "pkg.Child.run".to_owned(),
            range: 0..0,
        },
        super::LocatorRole::Callable,
        &[Language::Python],
    );
    assert!(
        candidates.inherited_failure.is_none(),
        "the exact workspace declaration answers"
    );
    let scoped = analyzer.scoped_definition_calls.lock().unwrap().clone();
    assert!(
        scoped.is_empty(),
        "an exact match must make no scoped owner lookup: {scoped:?}"
    );
    let unscoped = analyzer.unscoped_definition_calls.lock().unwrap().clone();
    assert!(
        unscoped.iter().any(|name| name == "pkg.Child.run"),
        "the exact spelling is still looked up: {unscoped:?}"
    );
    assert!(
        !unscoped.iter().any(|name| name == "pkg.Child"),
        "an exact match must make no owner lookup: {unscoped:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16561: a non-Python qualified locator recorded the active snapshot's model digest and could not replay its policy unit"
)]
fn a_non_python_locator_records_only_the_effective_model_read() {
    use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
    use brokk_bifrost_analysis::analyzer::ReadKey;
    use brokk_bifrost_analysis::analyzer::ReadLedger;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::i_analyzer::current_model_set_digest;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        ActiveSemanticModelSnapshot, SemanticModelActivationRead, SemanticModelInput,
        SemanticModelOverlayStatus,
    };

    use crate::inline_project::InlineTestProject;

    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Example.java",
            "class Widget { int create(int value) { return value; } }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    // A publication with active models and no declaration overlay.
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_active_models_only(Arc::new(
        ResolvedActiveSemanticModels::default(),
    ));
    let active_digest =
        current_model_set_digest(Some(snapshot.active_models().active_model_set_hash()));
    let no_overlay_digest = workspace.analyzer().model_snapshot_digest(Some(&snapshot));
    let model_input = SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
        Some(Arc::clone(&snapshot)),
        SemanticModelOverlayStatus::NoModels,
    ));
    let ledger = Arc::new(ReadLedger::new());
    let locator = super::PolicyLocator {
        value: "Widget.create".to_owned(),
        range: 0..0,
    };
    {
        let _input_scope =
            AnalyzerQueryScope::with_semantic_model_input(workspace.analyzer(), model_input);
        let _ledger_scope =
            AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), Arc::clone(&ledger));
        let sources = super::qualified_locator_candidates(
            workspace.analyzer(),
            None,
            &locator,
            super::LocatorRole::Callable,
            &[Language::Java],
        );
        assert_eq!(
            sources.source_identities.len(),
            1,
            "the workspace method answers the locator"
        );
    }
    let models = ledger
        .keys()
        .into_iter()
        .filter(|key| matches!(key, ReadKey::Models(_)))
        .collect::<Vec<_>>();
    assert_eq!(
        models,
        vec![ReadKey::Models(no_overlay_digest)],
        "the no-overlay publication differs from the overlay-present digest ({active_digest:?})"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17751: a facade-only model must not cause a targeted external locator to be skipped"
)]
fn external_callee_locator_keeps_possible_facade_target() {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        RustExternalReexport, RustExternalReexportTarget, RustReexportTargetNamespace,
    };

    let dir = tempfile::tempdir().unwrap();
    let base = EmptyAnalyzer::new(Arc::new(TestProject::new(dir.path(), Language::Rust)));
    let mut pack = compile_callable_pack_with_root_alias(
        "test.rust.facade",
        "rust",
        "cargo",
        "facade",
        "facade",
        "other",
        Some("facade_alias"),
    );
    // Only the facade's declaration shard is active: its edge names a
    // defining-crate callable whose own declaration model is not installed.
    pack.manifest.rust_external_reexports = vec![RustExternalReexport::ExplicitUse {
        facade_path: "facade.extract".into(),
        use_item_id: 1,
        target: RustExternalReexportTarget {
            namespace: Some(RustReexportTargetNamespace::Value),
            external_crate_id: 1,
            external_crate_name: "sevenz_rust2".into(),
            item_id: 2,
            path: vec!["sevenz_rust2".into(), "decompress_file".into()],
        },
    }];
    let manifest = Arc::new(pack.manifest.clone());
    let evidence = SemanticModelActivationEvidence {
        authored_block: None,
        language: "rust".into(),
        ecosystem: "cargo".into(),
        package: Some(CatalogCoordinate {
            name: "facade".into(),
            version: Some(semver::Version::new(1, 0, 0)),
        }),
        module: None,
        toolchain: None,
        target: None,
        configuration: None,
        production_input_digest: None,
        verified_raw_artifacts: Vec::new(),
    };
    let shards: Vec<_> = pack
        .shards
        .iter()
        .map(|artifact| {
            let decoded = decode_shard(
                &artifact.descriptor,
                &artifact.bytes,
                &DecodeLimits::default(),
            )
            .unwrap();
            Arc::new(ActiveSemanticModelShard {
                metadata: Arc::new(ActiveSemanticModelShardMetadata {
                    hidden_ids: None,
                    standard_library_selection: None,
                    assumed_rust_toolchain: false,
                    approximation: None,
                    descriptor: artifact.descriptor.clone(),
                    selectors: decoded.activation().to_vec(),
                    row_store: None,
                    has_callable_values: decoded.callable_values().is_some(),
                    manifest: Arc::clone(&manifest),
                    source_kind: CatalogPackSourceKind::EphemeralWorkspace,
                    source_id: "test:rust-facade".into(),
                    matched_evidence: evidence.clone(),
                    matching_evidence: vec![evidence.clone()],
                    evidence_rank: EvidenceRank::VersionedCoordinate,
                    source_rank: 0,
                    extraction_deferred: false,
                }),
                decoded: Some(decoded),
            })
        })
        .collect();
    let mut report = SemanticModelActivationReport::default();
    let indexes = MatcherIndexes::build(
        &shards,
        Default::default(),
        &CancellationToken::default(),
        &mut report,
    )
    .unwrap();
    let active = Arc::new(ResolvedActiveSemanticModels::new(
        "test:rust-facade".into(),
        None,
        shards,
        indexes,
        Vec::new(),
        Default::default(),
        Default::default(),
        report,
    ));
    let overlay = Arc::new(
        SemanticModelOverlay::build(
            &base,
            &active,
            &CancellationToken::default(),
            u64::MAX,
            &RetentionBudget::for_tests(),
        )
        .unwrap(),
    );
    assert_eq!(
        overlay.active_models().unwrap().shards().len(),
        1,
        "only facade active"
    );
    let mut analyzer = LocatorTestAnalyzer::new(dir.path(), overlay, &[Language::Rust]);
    let file = ProjectFile::new(dir.path().to_path_buf(), PathBuf::from("src/owner.rs"));
    analyzer.definitions.push(CodeUnit::new(
        file,
        brokk_bifrost_analysis::analyzer::CodeUnitType::Function,
        "pkg.Owner",
        "m",
    ));
    let workspace_policy = r#"(policy :schema-version 1 :id "test.workspace.external" :name "Workspace" :message "call" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (exact-external-callee :resolves-to "pkg.Owner.m" (call-shape (language rust (call)))))))"#;
    let error = fresh_registry()
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("workspace.rqlp"),
            workspace_policy.as_bytes(),
            &analyzer,
        )
        .expect_err("external selector must reject a workspace declaration");
    assert!(
        format!("{error:?}").contains("invalid-external-callee-source-locator"),
        "{error:?}"
    );
    let policy = r#"(policy :schema-version 1 :id "test.facade.locator" :name "Facade locator" :message "call" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (exact-external-callee :resolves-to "sevenz_rust2.decompress_file"
          (call-shape (language rust (call :arity 2)))))))"#;
    fresh_registry()
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("facade.rqlp"),
            policy.as_bytes(),
            &analyzer,
        )
        .expect("a possible active facade route must not become an absent-locator NotRun");
    assert!(!matches!(analyzer.semantic_model_overlay_read().published().unwrap().rust_reexport_lookup_recording("facade_alias.extract", brokk_bifrost_analysis::analyzer::semantic_model::overlay::RustReexportNamespace::Value), brokk_bifrost_analysis::analyzer::semantic_model::overlay::RustReexportLookup::Absent), "published alias must reach facade routing");
    let alias_policy = policy.replace("sevenz_rust2.decompress_file", "facade_alias.extract");
    fresh_registry()
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("facade-alias.rqlp"),
            alias_policy.as_bytes(),
            &analyzer,
        )
        .expect("a published crate-root alias must keep the facade route eligible");
    let unrelated = policy.replace("sevenz_rust2.decompress_file", "unrelated.target");
    let error = fresh_registry()
        .register_policy_bytes_with_analyzer(
            PolicySourceIdentity::new("unrelated.rqlp"),
            unrelated.as_bytes(),
            &analyzer,
        )
        .expect_err("an unrelated facade must not keep an absent target eligible");
    assert!(
        format!("{error:?}").contains("qualified-call-locator"),
        "{error:?}"
    );
}
