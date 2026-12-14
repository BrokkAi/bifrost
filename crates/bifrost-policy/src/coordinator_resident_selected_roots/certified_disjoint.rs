//! Coordinator controls for the selection-local certified-disjoint shortcut.

use super::*;

const POLICY_ID: &str = "test.certified-disjoint-cpp";

fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src/nested")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = \"disjoint\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.path().join("src/lib.rs"), "pub mod nested;\n").unwrap();
    fs::write(
        root.path().join("src/nested/mod.rs"),
        "pub fn rust_one() {}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/nested/two.rs"),
        "pub fn rust_two() {}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("target.cpp"),
        "int target() { return 42; }\n",
    )
    .unwrap();
    init_and_commit_git_repo(root.path());
    root
}

fn cpp_fallback_policy() -> String {
    rust_nested_except_fallback_policy(POLICY_ID).replace("language rust", "language cpp")
}

fn policy_table_contents(workspace: &WorkspaceAnalyzer, table: &str) -> Vec<Vec<String>> {
    #[allow(clippy::disallowed_methods)]
    let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    )
    .read_conn()
    .unwrap();
    let all_columns = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
    let names = all_columns.column_names();
    let projection = names
        .iter()
        .map(|name| format!("quote(\"{}\")", name.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(", ");
    let mut stmt = conn
        .prepare(&format!("SELECT {projection} FROM {table}"))
        .unwrap();
    let columns = names.len();
    let mut rows = stmt
        .query_map([], |row| {
            (0..columns)
                .map(|i| row.get::<_, String>(i))
                .collect::<Result<Vec<_>, _>>()
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    rows.sort();
    rows
}

fn persistent_policy_state(workspace: &WorkspaceAnalyzer) -> [Vec<Vec<String>>; 2] {
    [
        policy_table_contents(workspace, "policy_units"),
        policy_table_contents(workspace, "policy_evaluations"),
    ]
}

fn dispatch_is_disjoint(workspace: &WorkspaceAnalyzer, source: &str, paths: &[&str]) -> bool {
    let mut registry = PolicyRegistry::new_without_workspace(
        Arc::new(TaintCatalogRegistry::new_without_workspace(
            CatalogRegistryLimits::default(),
        )),
        PolicyRegistryLimits::default(),
    );
    let policy = registry
        .register_policy_bytes(PolicySourceIdentity::new("cpp.rqlp"), source.as_bytes())
        .unwrap();
    assert!(matches!(
        classify_resident_selected_roots_eligibility(policy),
        ResidentSelectedRootsEligibility::WholeFallback(_)
    ));
    assert!(crate::anchor_domain::selected_disjoint_anchor_languages(policy).is_some());
    let paths: Vec<_> = paths.iter().map(|path| rel(path)).collect();
    let budget = PolicyBatchBudget::default();
    let root = workspace.analyzer().project().root();
    let batch = ResidentSelectionBatch::build(
        &paths,
        root,
        Some(workspace),
        &workspace.analyzer().analyzed_files(),
        None,
        &HashMap::new(),
        std::iter::once(policy),
        budget.per_policy(),
        &eval_options(),
        None,
    )
    .unwrap();
    matches!(
        batch
            .require_dispatch(&policy.definition().metadata.id)
            .unwrap(),
        ResidentPolicyDispatch::CertifiedDisjoint { .. }
    )
}

// Keep the positive proof observable by component so a declined certificate
// identifies its missing authority rather than merely reporting no dispatch.
fn assert_rust_host_certificate(workspace: &WorkspaceAnalyzer, paths: &[&str]) {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::RenderAliasEvidence;
    let analyzer = workspace.analyzer();
    let generation = analyzer.generation_membership();
    let listing = generation
        .listing()
        .expect("generation listing")
        .files()
        .clone();
    let project = workspace
        .dependency_discovery_project()
        .expect("template generation facade");
    let templates = project
        .cached_listing_if_available()
        .expect("template listing lookup")
        .expect("template generation listing")
        .files()
        .clone();
    assert!(
        Arc::ptr_eq(&listing, &templates),
        "template listing differs from pinned generation"
    );
    assert!(
        !analyzer.additional_render_aliases_may_exist(),
        "supplemental alias evidence is incomplete"
    );
    assert!(
        analyzer.indexed_source_inventory_is_complete(),
        "indexed inventory incomplete"
    );
    assert_eq!(
        analyzer.selected_claim_derivations_complete(),
        Some(true),
        "claim derivation incomplete"
    );
    let paths: Vec<_> = paths.iter().map(|path| rel(path)).collect();
    for path in &paths {
        assert_eq!(
            analyzer
                .generation_membership()
                .listing_render_alias_evidence(generation, path.as_str()),
            RenderAliasEvidence::Clear,
            "alias evidence for {}",
            path.as_str()
        );
    }
    for path in &paths {
        let file = ProjectFile::new(analyzer.project().root(), path.as_path());
        let oid = analyzer
            .indexed_blob_oid(&file)
            .expect("selected indexed OID");
        assert!(
            analyzer.owns_source_file(&file),
            "selected source ownership: {}",
            path.as_str()
        );
        assert_eq!(
            analyzer.selected_source_admission_refused(file.rel_path()),
            Some(false),
            "selected source refusal: {}",
            path.as_str()
        );
        for language in analyzer.languages() {
            assert!(
                !analyzer.selected_path_evidence_denied(language, file.rel_path()),
                "selected path evidence denied: {language:?} {}",
                path.as_str()
            );
        }
        let snapshot = analyzer
            .project()
            .read_source_snapshot_limited(
                &file,
                brokk_bifrost_analysis::analyzer::source_admission::MAX_SOURCE_BYTES,
            )
            .expect("selected snapshot read")
            .expect("selected snapshot within source limit");
        assert_eq!(
            snapshot.oid(),
            oid,
            "selected source changed: {}",
            path.as_str()
        );
    }
    let files = analyzer.analyzed_files();
    let by_rel: HashMap<&Path, &ProjectFile> =
        files.iter().map(|file| (file.rel_path(), file)).collect();
    let certificate =
        selected_host_language_certificate(workspace, &paths, &by_rel, &CancellationToken::new())
            .expect("selected host certificate after listing and alias guards");
    assert_eq!(
        certificate.languages,
        BTreeSet::from([Language::Rust]),
        "selected host languages"
    );
    assert!(
        Arc::ptr_eq(&certificate.generation, generation),
        "host certificate generation"
    );
}

#[test]
#[hardwon("#16935: a disjoint empty result must not poison later resident or whole evaluation")]
fn certified_disjoint_replay_does_not_interfere_with_other_requests() {
    let root = fixture();
    let source = cpp_fallback_policy();
    let inputs = [embedded_input("cpp.rqlp", &source)];
    let workspace = build_persisted_workspace(root.path());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let s1 = ["src/nested/mod.rs", "src/nested/two.rs"];
    let s2 = ["src/nested/two.rs", "target.cpp"];
    assert!(workspace.analyzer().languages().contains(&Language::Cpp));
    assert_rust_host_certificate(&workspace, &s1);
    assert!(dispatch_is_disjoint(&workspace, &source, &s1));
    assert!(!dispatch_is_disjoint(&workspace, &source, &s2));
    let evaluate = |options: PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let selected = |paths: &[&str]| {
        eval_options().with_resident_selected_roots(paths.iter().map(|path| rel(path)))
    };
    let empty_state = persistent_policy_state(&workspace);
    assert!(empty_state.iter().all(Vec::is_empty));
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let accesses_before = store.policy_cache_accesses_for_test();

    let first = evaluate(selected(&s1));
    let first_run = run_by_id(first.report(), POLICY_ID);
    assert_eq!(first_run.completion(), &PolicyRunCompletion::Complete);
    assert!(first_run.findings().is_empty());
    assert!(first.published_snapshot().is_none());
    assert_eq!(persistent_policy_state(&workspace), empty_state);
    assert_eq!(store.policy_cache_accesses_for_test(), accesses_before);
    assert!(exhaustive_run_identities(first.report().runs()).is_empty());

    // Positive controls exercise both actual load entry points, independently
    // of whether the requested rows exist.
    use brokk_bifrost_analysis::analyzer::store::policy_units::{
        PolicyEvaluationRowKey, PolicyUnitPartitionRow, PolicyUnitRowKey,
    };
    let digest = "00".repeat(32);
    store
        .policy_units_for_keys(&[PolicyUnitRowKey {
            policy_semantic_hash: digest.clone(),
            family: "match".to_owned(),
            partition: PolicyUnitPartitionRow::Whole,
            configuration_fingerprint: digest.clone(),
            active_model_set_hash: digest.clone(),
            engine_epoch: digest.clone(),
        }])
        .unwrap();
    store
        .policy_evaluation_for_key(
            &PolicyEvaluationRowKey {
                base_tree_oid: "00".repeat(20),
                options_digest: digest.clone(),
                configuration_fingerprint: digest.clone(),
                active_model_set_hash: digest.clone(),
                engine_epoch: digest,
            },
            &[0; 32],
        )
        .unwrap();
    let after_probes = store.policy_cache_accesses_for_test();
    assert!(after_probes[0] > accesses_before[0]);
    assert!(after_probes[1] > accesses_before[1]);
    assert_eq!(after_probes[2..], accesses_before[2..]);

    // These two requests use the same resident workspace and flow state. An
    // accidentally retained empty memo must not hide the C++ finding from either.
    let overlap = evaluate(selected(&s2));
    let whole = evaluate(eval_options());
    let whole_run = run_by_id(whole.report(), POLICY_ID);
    assert!(
        !whole_run.findings().is_empty(),
        "fixture must exercise a true finding: {whole_run:#?}"
    );
    assert!(
        whole_run
            .findings()
            .iter()
            .any(|f| f.primary().path() == "target.cpp")
    );
    assert_selected_findings_match_whole_slice(
        run_by_id(overlap.report(), POLICY_ID),
        whole_run,
        &s2,
    );
    assert_eq!(
        run_by_id(overlap.report(), POLICY_ID).completion(),
        whole_run.completion()
    );

    // Use an independent, uncached oracle after the replay sequence. Compare
    // complete finding JSON, not merely counts or messages.
    let oracle_root = fixture();
    let oracle_workspace = build_persisted_workspace(oracle_root.path());
    let oracle = evaluate_policy_inputs_with_analyzer(
        oracle_root.path(),
        &inputs,
        &oracle_workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &eval_options().with_incremental(false),
        None,
        &budget,
    )
    .unwrap();
    let oracle_run = run_by_id(oracle.report(), POLICY_ID);
    assert_eq!(
        serde_json::to_vec(whole_run.findings()).unwrap(),
        serde_json::to_vec(oracle_run.findings()).unwrap()
    );
    assert_selected_findings_match_whole_slice(
        run_by_id(overlap.report(), POLICY_ID),
        oracle_run,
        &s2,
    );
    assert_selected_findings_match_whole_slice(first_run, oracle_run, &s1);

    // A whole run primes the persistent units and evaluation; a subsequent
    // disjoint skip must not change their contents or publish a snapshot.
    let primed = persistent_policy_state(&workspace);
    assert!(
        primed.iter().all(|rows| !rows.is_empty()),
        "whole run must prime both policy tables"
    );
    let primed_accesses = store.policy_cache_accesses_for_test();
    assert!(
        primed_accesses[2] > after_probes[2],
        "whole run must exercise the unit publication probe"
    );
    assert!(
        primed_accesses[3] > after_probes[3],
        "whole run must exercise the evaluation publication probe"
    );
    for _ in 0..5 {
        assert_rust_host_certificate(&workspace, &s1);
        assert!(dispatch_is_disjoint(&workspace, &source, &s1));
    }
    let after = evaluate(selected(&s1));
    assert_eq!(
        run_by_id(after.report(), POLICY_ID).completion(),
        &PolicyRunCompletion::Complete
    );
    assert_selected_findings_match_whole_slice(
        run_by_id(after.report(), POLICY_ID),
        oracle_run,
        &s1,
    );
    assert!(after.published_snapshot().is_none());
    assert_eq!(persistent_policy_state(&workspace), primed);
    assert_eq!(store.policy_cache_accesses_for_test(), primed_accesses);

    // Exercise S1 -> no selection without an intervening resident request.
    let direct_root = fixture();
    let direct_workspace = build_persisted_workspace(direct_root.path());
    let direct_flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    assert!(dispatch_is_disjoint(&direct_workspace, &source, &s1));
    let direct = |options: PolicyEvaluationOptions| {
        evaluate_policy_inputs_with_analyzer(
            direct_root.path(),
            &inputs,
            &direct_workspace,
            &direct_flow,
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let skipped = direct(selected(&s1));
    assert!(run_by_id(skipped.report(), POLICY_ID).findings().is_empty());
    let unselected = direct(eval_options());
    assert_eq!(
        serde_json::to_vec(run_by_id(unselected.report(), POLICY_ID).findings()).unwrap(),
        serde_json::to_vec(oracle_run.findings()).unwrap()
    );
}

#[test]
#[hardwon(
    "#16935: an owned unchanged source without an analyzed publication cannot certify a skip"
)]
fn certified_disjoint_declines_withdrawn_analyzed_publication() {
    use brokk_bifrost_core::gitblob::{BlobKey, ParseVariant};

    for (path, storage_language, host, other) in [
        ("sample.js", "javascript", Language::JavaScript, "cpp"),
        ("target.cpp", "cpp", Language::Cpp, "javascript"),
    ] {
        let root = fixture();
        fs::write(root.path().join("sample.js"), "function selected() {}\n").unwrap();
        let workspace = build_persisted_workspace(root.path());
        let analyzer = workspace.analyzer();
        let file = ProjectFile::new(analyzer.project().root(), path);
        let published_files = analyzer.analyzed_files();
        assert!(published_files.contains(&file), "{path}");
        let published_by_rel = published_files
            .iter()
            .map(|file| (file.rel_path(), file))
            .collect();
        assert!(
            selected_host_language_certificate(
                &workspace,
                &[rel(path)],
                &published_by_rel,
                &CancellationToken::new(),
            )
            .is_some()
        );
        let disjoint = rust_nested_except_fallback_policy(POLICY_ID)
            .replace("language rust", &format!("language {other}"));
        assert!(dispatch_is_disjoint(&workspace, &disjoint, &[path]));
        let oid = analyzer.indexed_blob_oid(&file).expect("indexed OID");
        let store = workspace.store().unwrap();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        // Withdraw every stored variant for this OID and language, including
        // C++ configuration variants, without changing source ownership.
        let variants: Vec<ParseVariant> = {
            #[allow(clippy::disallowed_methods)]
            let conn = concrete.read_conn().unwrap();
            let mut stmt = conn
                .prepare("SELECT parse_variant FROM blobs WHERE blob_oid = ?1 AND lang = ?2")
                .unwrap();
            stmt.query_map([oid.to_string(), storage_language.to_owned()], |row| {
                row.get(0)
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        };
        assert!(!variants.is_empty(), "{path}");
        for variant in variants {
            concrete.mark_parsed_blob_incomplete_for_test(&BlobKey {
                oid,
                lang: storage_language.to_owned(),
                variant,
            });
        }
        let files = analyzer.analyzed_files();
        assert!(!files.contains(&file), "withdrawn publication: {path}");
        assert!(analyzer.owns_source_file(&file));
        assert_eq!(analyzer.indexed_blob_oid(&file), Some(oid));
        let snapshot = analyzer
            .project()
            .read_source_snapshot_limited(
                &file,
                brokk_bifrost_analysis::analyzer::source_admission::MAX_SOURCE_BYTES,
            )
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.oid(), oid);
        let hosts = brokk_bifrost_analysis::analyzer::structural::selected_host_languages::selected_host_languages(
            analyzer, std::slice::from_ref(&file),
        ).expect("OID and ownership alone still produce host evidence");
        assert!(hosts.contains(&host), "{hosts:?}");
        let by_rel = files.iter().map(|file| (file.rel_path(), file)).collect();
        assert!(
            selected_host_language_certificate(
                &workspace,
                &[rel(path)],
                &by_rel,
                &CancellationToken::new(),
            )
            .is_none()
        );

        assert!(!dispatch_is_disjoint(&workspace, &disjoint, &[path]));
        // The matching policy exercises Slice 1a's selected-root gap alongside
        // the disjoint policy whose shortcut must now decline.
        let matching_id = "test.withdrawn-publication";
        let matching = rust_nested_except_fallback_policy(matching_id)
            .replace("language rust", &format!("language {storage_language}"));
        let inputs = [
            embedded_input("disjoint.rqlp", &disjoint),
            embedded_input("matching.rqlp", &matching),
        ];
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let options = eval_options().with_resident_selected_roots([rel(path)]);
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let evaluate = || {
            evaluate_policy_inputs_with_analyzer(
                root.path(),
                &inputs,
                &workspace,
                &flow,
                &options,
                None,
                &budget,
            )
            .unwrap()
        };
        let baseline = {
            let _disabled = DisableCertifiedDisjointGuard::new();
            evaluate()
        };
        assert!(!analyzer.analyzed_files().contains(&file), "{path}");
        let optimized = evaluate();
        for id in [POLICY_ID, matching_id] {
            assert_same_run_evidence(
                run_by_id(optimized.report(), id),
                run_by_id(baseline.report(), id),
            );
        }
        let matching_run = run_by_id(optimized.report(), matching_id);
        assert!(
            matching_run
                .diagnostics()
                .iter()
                .any(|d| d.message().contains("was not analyzed") && d.message().contains(path)),
            "{matching_run:#?}"
        );
    }
}

#[test]
#[hardwon("#16935: an unknown selected host must never certify a disjoint skip")]
fn certified_disjoint_declines_missing_unindexed_directory_and_changed_sources() {
    let source = cpp_fallback_policy();
    for path in ["missing.cpp", "src/nested"] {
        let root = fixture();
        let workspace = build_persisted_workspace(root.path());
        assert!(dispatch_is_disjoint(
            &workspace,
            &source,
            &["src/nested/mod.rs"]
        ));
        assert!(
            !dispatch_is_disjoint(&workspace, &source, &[path]),
            "{path}"
        );
    }
    for (path, content) in [
        ("refused.rs", b"fn refused() {\0}\n".as_slice()),
        ("view.erb", b"<%= target() %>\n".as_slice()),
    ] {
        let root = fixture();
        fs::write(root.path().join(path), content).unwrap();
        let workspace = build_persisted_workspace(root.path());
        assert!(
            !dispatch_is_disjoint(&workspace, &source, &[path]),
            "{path}"
        );
    }
    let root = fixture();
    let workspace = build_persisted_workspace(root.path());
    assert!(dispatch_is_disjoint(
        &workspace,
        &source,
        &["src/nested/mod.rs"]
    ));
    fs::write(
        root.path().join("src/nested/mod.rs"),
        "pub fn changed() {}\n",
    )
    .unwrap();
    assert!(!dispatch_is_disjoint(
        &workspace,
        &source,
        &["src/nested/mod.rs"]
    ));
}

#[test]
#[cfg(unix)]
#[hardwon("#16935: a lossy native alias must not authorize a disjoint skip")]
fn certified_disjoint_declines_ambiguous_rendered_selection() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::RenderAliasEvidence;

    // As in the Slice 1a alias control, index the lossy native spelling
    // before creating the portable spelling. Indexing both Rust spellings
    // together produces conflicting package anchors before dispatch runs.
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(root.path().join("src\\check.js"), "function target() {}\n").unwrap();
    fs::write(
        root.path().join("target.cpp"),
        "int target() { return 42; }\n",
    )
    .unwrap();
    let workspace = build_persisted_workspace(root.path());
    fs::write(root.path().join("src/check.js"), "// clean\n").unwrap();
    let generation = workspace.analyzer().generation_membership();
    let listing = generation.listing().unwrap();
    assert!(root.path().join("src/check.js").is_file());
    assert!(
        !listing
            .files()
            .iter()
            .any(|file| file.rel_path() == Path::new("src/check.js"))
    );
    assert!(
        listing
            .files()
            .iter()
            .any(|file| native_path_is_render_alias(file, &rel("src/check.js")))
    );
    // The real alias is in the listing. If the generation cannot prove its
    // alias evidence complete, Unknown must also prevent the shortcut.
    assert!(matches!(
        generation.listing_render_alias_evidence(generation, "src/check.js"),
        RenderAliasEvidence::Ambiguous | RenderAliasEvidence::Unknown
    ));
    assert!(!dispatch_is_disjoint(
        &workspace,
        &cpp_fallback_policy(),
        &["src/check.js"]
    ));
}

fn assert_same_run_evidence(left: &PolicyRun, right: &PolicyRun) {
    assert_eq!(left.completion(), right.completion());
    assert_eq!(
        serde_json::to_vec(left.findings()).unwrap(),
        serde_json::to_vec(right.findings()).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(left.obligations()).unwrap(),
        serde_json::to_vec(right.obligations()).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(left.diagnostics()).unwrap(),
        serde_json::to_vec(right.diagnostics()).unwrap()
    );
}

#[test]
#[hardwon("#16935: the shortcut must not conceal selected-root coverage gaps")]
fn certified_disjoint_matches_unoptimized_selected_root_gaps() {
    let root = fixture();
    fs::write(root.path().join("refused.cpp"), b"int x;\0\n").unwrap();
    let workspace = build_persisted_workspace(root.path());
    let source = cpp_fallback_policy();
    let inputs = [embedded_input("cpp.rqlp", &source)];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    for path in ["missing.cpp", "refused.cpp", "src/nested"] {
        let options = eval_options().with_resident_selected_roots([rel(path)]);
        let evaluate = || {
            evaluate_policy_inputs_with_analyzer(
                root.path(),
                &inputs,
                &workspace,
                &flow,
                &options,
                None,
                &budget,
            )
            .unwrap()
        };
        let baseline = {
            let _disabled = DisableCertifiedDisjointGuard::new();
            evaluate()
        };
        let optimized = evaluate();
        assert_same_run_evidence(
            run_by_id(optimized.report(), POLICY_ID),
            run_by_id(baseline.report(), POLICY_ID),
        );
        assert_eq!(
            serde_json::to_vec(optimized.report().diagnostics()).unwrap(),
            serde_json::to_vec(baseline.report().diagnostics()).unwrap()
        );
    }
}

#[test]
#[hardwon("#16935: shortcut finalization retains an incomplete rules-pack dependency")]
fn certified_disjoint_retains_pack_incompleteness() {
    const CHILD: &str = "BIFROST_TEST_CERTIFIED_DISJOINT_PACK_CHILD";
    const TYPO_POLICY_ID: &str = "test.certified-disjoint-typo";
    if std::env::var_os(CHILD).is_none() {
        let packs = tempfile::tempdir().unwrap();
        fs::create_dir(packs.path().join("broken")).unwrap();
        fs::write(packs.path().join("broken/manifest.json"), "{").unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "coordinator::resident_selected_roots_tests::certified_disjoint::certified_disjoint_retains_pack_incompleteness", "--nocapture"])
            .env(CHILD, "1")
            .env(crate::builtin::POLICY_PACK_ROOT_ENV, packs.path())
            .env_remove(crate::builtin::DEPRECATED_OPEN_POLICY_PACK_ROOT_ENV)
            .env_remove("BIFROST_TEST_DISABLE_CERTIFIED_DISJOINT")
            .output().unwrap();
        assert!(
            result.status.success(),
            "child stdout={} stderr={}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    assert!(crate::builtin::catalog_identifier_typos_gap().is_some());
    let root = fixture();
    fs::write(
        root.path().join("sample.js"),
        "function target() { const lenght = 1; return lenght; }\n",
    )
    .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let source = r#"(policy :schema-version 1 :id "test.certified-disjoint-typo" :name "Typo" :message "Typo"
      :severity warning :analysis (analysis :type match :selector (rql :schema-version 1
        (except
          (language javascript (identifier :language-rule "js/misspelled-identifier"))
          (except (language javascript (identifier :name "unused"))
                  (language javascript (identifier :name "other")))))))"#;
    let paths = ["src/nested/mod.rs"];
    // Missing pack data makes the evaluator's diagnostics unavailable to a
    // shortcut. Another policy in the same batch must still be able to skip.
    assert!(!dispatch_is_disjoint(&workspace, source, &paths));
    let cpp = cpp_fallback_policy();
    assert!(dispatch_is_disjoint(&workspace, &cpp, &paths));
    let inputs = [
        embedded_input("typo.rqlp", source),
        embedded_input("cpp.rqlp", &cpp),
    ];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = eval_options().with_resident_selected_roots(paths.map(rel));
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = || {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let baseline = {
        let _disabled = DisableCertifiedDisjointGuard::new();
        evaluate()
    };
    let optimized = evaluate();
    let baseline_run = run_by_id(baseline.report(), TYPO_POLICY_ID);
    let optimized_run = run_by_id(optimized.report(), TYPO_POLICY_ID);
    assert!(
        matches!(baseline_run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete))
    );
    assert_same_run_evidence(optimized_run, baseline_run);
    assert_same_run_evidence(
        run_by_id(optimized.report(), POLICY_ID),
        run_by_id(baseline.report(), POLICY_ID),
    );
    let diagnostics = serde_json::to_string(optimized.report().diagnostics()).unwrap();
    assert!(
        diagnostics.contains("identifier-typos-incomplete"),
        "{diagnostics}"
    );
    assert_eq!(
        serde_json::to_vec(optimized.report().diagnostics()).unwrap(),
        serde_json::to_vec(baseline.report().diagnostics()).unwrap()
    );
}

#[test]
#[hardwon("#16935: certified empty runs retain guard load notes and declared coverage")]
fn certified_disjoint_keeps_static_match_diagnostics_without_scanning() {
    let root = fixture();
    let workspace = build_persisted_workspace(root.path());
    // The unregistered removal vocabulary is the same advisory control as
    // evaluator::tests::match_guard_vocabulary_resolution_and_advisory_load_notes.
    let source = r#"(policy :schema-version 1 :id "test.certified-disjoint-cpp"
      :name "Guarded" :message "Guarded" :severity warning
      :coverage (proven-subset :reason "Only selected direct targets")
      :analysis (analysis :type match
        :selector (rql :schema-version 1
          (except (language cpp (function))
            (except (language cpp (function :name "unused"))
                    (language cpp (function :name "other")))))
        :guard-barriers [(guard-barrier :id checked
          :predicate (comparison-guard :relation equality :operand either)
          :clean-when true :removes [alias bogus])]))"#;
    let paths = ["src/nested/mod.rs"];
    assert!(dispatch_is_disjoint(&workspace, source, &paths));
    let inputs = [embedded_input("guarded.rqlp", source)];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = eval_options().with_resident_selected_roots(paths.map(rel));
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = || {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let baseline = {
        let _disabled = DisableCertifiedDisjointGuard::new();
        evaluate()
    };
    let optimized = evaluate();
    let baseline_run = run_by_id(baseline.report(), POLICY_ID);
    let optimized_run = run_by_id(optimized.report(), POLICY_ID);
    assert!(matches!(
        baseline_run.completion(),
        PolicyRunCompletion::ProvenSubset { .. }
    ));
    assert!(baseline_run.diagnostics().iter().any(|diagnostic| {
        diagnostic.code() == &PolicyDiagnosticCode::GuardRemovalVocabularyNote
    }));
    assert_same_run_evidence(optimized_run, baseline_run);
    assert_eq!(optimized_run.work().scanned_files(), 0);
    assert_eq!(optimized_run.work().scanned_source_bytes(), 0);
    assert_eq!(optimized_run.work().fact_nodes(), 0);
}

#[test]
#[hardwon("#16935: a cancelled batch must stop before selected host certification")]
fn cancelled_batch_does_not_certify_or_schedule_resident_policy() {
    let root = fixture();
    let workspace = build_persisted_workspace(root.path());
    let source = cpp_fallback_policy();
    let mut registry = PolicyRegistry::new_without_workspace(
        Arc::new(TaintCatalogRegistry::new_without_workspace(
            CatalogRegistryLimits::default(),
        )),
        PolicyRegistryLimits::default(),
    );
    let policy = registry
        .register_policy_bytes(PolicySourceIdentity::new("cpp.rqlp"), source.as_bytes())
        .unwrap();
    let paths = [rel("src/nested/mod.rs")];
    let files = workspace.analyzer().analyzed_files();
    let by_rel = files.iter().map(|file| (file.rel_path(), file)).collect();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert!(
        selected_host_language_certificate(&workspace, &paths, &by_rel, &cancellation).is_none()
    );
    let batch = ResidentSelectionBatch::build(
        &paths,
        root.path(),
        Some(&workspace),
        &files,
        None,
        &HashMap::new(),
        [policy],
        &PolicyBudget::default(),
        &eval_options(),
        Some(&cancellation),
    )
    .unwrap();
    assert!(batch.dispatch_by_policy.is_empty());
    assert!(policy_deadline_reached(Some(&cancellation)).is_err());

    let deadline = CancellationToken::new().with_timeout(Duration::ZERO);
    let batch = ResidentSelectionBatch::build(
        &paths,
        root.path(),
        Some(&workspace),
        &files,
        None,
        &HashMap::new(),
        [policy],
        &PolicyBudget::default(),
        &eval_options(),
        Some(&deadline),
    )
    .unwrap();
    assert!(batch.dispatch_by_policy.is_empty());
    assert!(policy_deadline_reached(Some(&deadline)).unwrap());
}

#[test]
#[hardwon("#16935: unsupported features on an excluded operand remain visible")]
fn certified_disjoint_declines_unsupported_except_operand() {
    let root = fixture();
    fs::write(
        root.path().join("sample.js"),
        "function probe() { target(); }\n",
    )
    .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let source = r#"(policy :schema-version 1 :id "test.certified-disjoint-cpp"
      :name "Unsupported exclusion" :message "Match" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (except (language cpp (function))
          (except (language javascript (call :unsafe-context true))
                  (language javascript (call :callee (name "ignored"))))))))"#;
    let paths = ["src/nested/mod.rs"];
    assert!(!dispatch_is_disjoint(&workspace, source, &paths));
    let inputs = [embedded_input("unsupported.rqlp", source)];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = eval_options().with_resident_selected_roots(paths.map(rel));
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = || {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let baseline = {
        let _disabled = DisableCertifiedDisjointGuard::new();
        evaluate()
    };
    let optimized = evaluate();
    let baseline_run = run_by_id(baseline.report(), POLICY_ID);
    let optimized_run = run_by_id(optimized.report(), POLICY_ID);
    assert!(
        matches!(
            baseline_run.completion(),
            PolicyRunCompletion::Inconclusive { .. }
        ),
        "{baseline_run:#?}"
    );
    assert!(baseline_run.diagnostics().iter().any(|diagnostic| {
        diagnostic.code() == &PolicyDiagnosticCode::CodeQuery {
            code: brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::UnsupportedStructuralFeature.try_into().unwrap(),
        } && diagnostic.message().contains("unsafe-context")
    }), "{baseline_run:#?}");
    assert_same_run_evidence(optimized_run, baseline_run);
}

#[test]
#[hardwon("#16935: a non-primary relational binding can report a static capability gap")]
fn certified_disjoint_checks_every_relational_binding() {
    let root = fixture();
    fs::write(
        root.path().join("sample.js"),
        "function probe() { target(); }\n",
    )
    .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let source = r#"(policy :schema-version 1 :id "test.certified-disjoint-cpp"
      :name "Relational capability" :message "Match" :severity warning
      :analysis (analysis :type assertion
        (bind :name checks :query (rql (language cpp (function))))
        (bind :name uses :query (rql (language javascript (call :unsafe-context true))))
        (bind :name reaches :query (rql (language cpp (function))))
        (join :left checks :right uses :on ((kind kind)))
        (join :left checks :right reaches :on ((id id)))
        (group :name by-use :by (uses.id)
          (aggregate :name matched :op count :where ((reaches.kind eq uses.kind))))
        (assert :group by-use :value matched :cardinality (exactly 0))))"#;
    let paths = ["src/nested/mod.rs"];
    assert!(!dispatch_is_disjoint(&workspace, source, &paths));
    let inputs = [embedded_input("relational.rqlp", source)];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = eval_options().with_resident_selected_roots(paths.map(rel));
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = || {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let baseline = {
        let _disabled = DisableCertifiedDisjointGuard::new();
        evaluate()
    };
    let optimized = evaluate();
    let baseline_run = run_by_id(baseline.report(), POLICY_ID);
    assert!(
        baseline_run
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.message().contains("unsafe-context")),
        "{baseline_run:#?}"
    );
    assert_same_run_evidence(run_by_id(optimized.report(), POLICY_ID), baseline_run);
}

#[test]
#[hardwon("#16935: assertion subject exclusions retain static capability diagnostics")]
fn certified_disjoint_checks_ordinary_assertion_subject() {
    let root = fixture();
    fs::write(
        root.path().join("sample.js"),
        "function probe() { target(); }\n",
    )
    .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let source = r#"(policy :schema-version 1 :id "test.certified-disjoint-cpp"
      :name "Subject capability" :message "Match" :severity warning
      :analysis (analysis :type assertion
        :subject (rql :schema-version 1
          (except (language cpp (identifier :capture "site"))
            (except (language javascript (call :unsafe-context true))
                    (language javascript (call)))))
        :asserts [(assert :id no-reads :at "site" :role value_reference :expect none)]))"#;
    let paths = ["src/nested/mod.rs"];
    assert!(!dispatch_is_disjoint(&workspace, source, &paths));
    let inputs = [embedded_input("assertion.rqlp", source)];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = eval_options().with_resident_selected_roots(paths.map(rel));
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = || {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let baseline = {
        let _disabled = DisableCertifiedDisjointGuard::new();
        evaluate()
    };
    let optimized = evaluate();
    let baseline_run = run_by_id(baseline.report(), POLICY_ID);
    // An incomplete non-local subject is summarized by assertion assembly.
    assert!(
        matches!(baseline_run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. }
            if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)),
        "{baseline_run:#?}"
    );
    assert_same_run_evidence(run_by_id(optimized.report(), POLICY_ID), baseline_run);
}

#[test]
#[hardwon("#16935: generated assertion queries can report unsupported occurrence roles")]
fn certified_disjoint_declines_uncertified_ordinary_assertion_queries() {
    let root = fixture();
    fs::write(
        root.path().join("Example.cs"),
        "class Example { int x; int Read() { return x; } }\n",
    )
    .unwrap();
    let workspace = build_persisted_workspace(root.path());
    let source = r#"(policy :schema-version 1 :id "test.certified-disjoint-assertion"
      :name "Occurrence role" :message "Match" :severity warning
      :analysis (analysis :type assertion
        :subject (rql :schema-version 1
          (except (language csharp (identifier :name "x" :capture "site"))
            (except (language csharp (identifier :name "unused"))
                    (language csharp (identifier :name "other")))))
        :asserts [(assert :id no-types :at "site" :role type_operand :expect none)]))"#;
    let paths = ["src/nested/mod.rs"];
    assert!(!dispatch_is_disjoint(&workspace, source, &paths));
    let cpp = cpp_fallback_policy();
    assert!(dispatch_is_disjoint(&workspace, &cpp, &paths));
    let inputs = [
        embedded_input("assertion.rqlp", source),
        embedded_input("cpp.rqlp", &cpp),
    ];
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let options = eval_options().with_resident_selected_roots(paths.map(rel));
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let evaluate = || {
        evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            None,
            &budget,
        )
        .unwrap()
    };
    let baseline = {
        let _disabled = DisableCertifiedDisjointGuard::new();
        evaluate()
    };
    let optimized = evaluate();
    let baseline_run = run_by_id(baseline.report(), "test.certified-disjoint-assertion");
    let optimized_run = run_by_id(optimized.report(), "test.certified-disjoint-assertion");
    assert!(
        matches!(baseline_run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. }
        if reasons.contains(&PolicyIncompleteReason::CapabilityIncomplete)),
        "{baseline_run:#?}"
    );
    assert!(
        baseline_run.diagnostics().iter().any(|diagnostic| {
            diagnostic.code().stable_label() == "code_query/occurrence_role_unsupported"
        }),
        "{baseline_run:#?}"
    );
    assert_same_run_evidence(optimized_run, baseline_run);
    let unrelated = run_by_id(optimized.report(), POLICY_ID);
    assert_eq!(unrelated.work().scanned_files(), 0, "{unrelated:#?}");
    assert_same_run_evidence(unrelated, run_by_id(baseline.report(), POLICY_ID));
}

#[test]
#[hardwon("#16935: an unrelated refusal cannot alias a portable top-level root")]
fn certified_disjoint_allows_portable_root_with_unrelated_refusal() {
    let root = fixture();
    fs::write(root.path().join("main.rs"), "fn main() {}\n").unwrap();
    fs::write(root.path().join("lossy\u{fffd}.rs"), "fn portable() {}\n").unwrap();
    fs::write(root.path().join("refused.rs"), b"fn refused() {\0}\n").unwrap();
    let workspace = build_persisted_workspace(root.path());
    let analyzer = workspace.analyzer();
    assert!(analyzer.additional_render_aliases_may_exist());
    assert_eq!(
        analyzer.selected_source_admission_refused(Path::new("refused.rs")),
        Some(true)
    );
    let source = cpp_fallback_policy();
    // These indexed roots both have host evidence; only the nested spelling
    // can be aliased by an unrelated lossy native path on Unix.
    for path in ["main.rs", "lossy\u{fffd}.rs", "src/nested/mod.rs"] {
        let file = ProjectFile::new(analyzer.project().root(), path);
        assert!(
            brokk_bifrost_analysis::analyzer::structural::selected_host_languages::selected_host_languages(
                analyzer,
                &[file],
            )
            .is_some(),
            "selected host evidence for {path}"
        );
    }
    assert!(dispatch_is_disjoint(&workspace, &source, &["main.rs"]));
    assert!(!dispatch_is_disjoint(&workspace, &source, &["refused.rs"]));
    assert!(!dispatch_is_disjoint(
        &workspace,
        &source,
        &["lossy\u{fffd}.rs"]
    ));
    #[cfg(unix)]
    {
        assert!(!dispatch_is_disjoint(
            &workspace,
            &source,
            &["src/nested/mod.rs"]
        ));
        assert!(!dispatch_is_disjoint(
            &workspace,
            &source,
            &["main.rs", "src/nested/mod.rs"]
        ));
    }
}

// The hook is thread-local so concurrent coordinator tests cannot observe it.
struct ProofSnapshotHookGuard;

impl Drop for ProofSnapshotHookGuard {
    fn drop(&mut self) {
        SELECTED_PROOF_SNAPSHOT_HOOK.with(|hook| *hook.borrow_mut() = None);
        SELECTED_PROOF_PUBLISHED_HOOK.with(|hook| *hook.borrow_mut() = None);
    }
}

#[test]
#[hardwon("#16935: a policy deadline during proof does not end the batch or poison its host memo")]
fn proof_deadline_is_local_for_disjoint_and_fallback() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for (path, disjoint) in [("src/nested/mod.rs", true), ("target.cpp", false)] {
        let root = fixture();
        let workspace = build_persisted_workspace(root.path());
        let ids = ["test.aaa-tight", "test.bbb-healthy", "test.ccc-reuse"];
        let sources = ids.map(|id| cpp_fallback_policy().replace(POLICY_ID, id));
        let inputs: Vec<_> = sources
            .iter()
            .enumerate()
            .map(|(i, source)| embedded_input(&format!("policy-{i}.rqlp"), source))
            .collect();
        let snapshots = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&snapshots);
        SELECTED_PROOF_SNAPSHOT_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |token, _file| {
                if observed.fetch_add(1, Ordering::SeqCst) == 0 && !disjoint {
                    // Interrupt before publishing the overlapping host result.
                    let deadline = token.clone().with_timeout(Duration::ZERO);
                    assert!(deadline.is_cancelled());
                    assert!(deadline.is_timed_out());
                }
            }));
        });
        if disjoint {
            SELECTED_PROOF_PUBLISHED_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|token| {
                    // The disjoint certificate completed, but its policy
                    // deadline expires before dispatch.
                    let deadline = token.clone().with_timeout(Duration::ZERO);
                    assert!(deadline.is_cancelled());
                    assert!(deadline.is_timed_out());
                }));
            });
        }
        let _hook = ProofSnapshotHookGuard;
        let options = eval_options()
            .with_resident_selected_roots([rel(path)])
            .with_policy_deadlines(PolicyDeadlines::from_unchecked(BTreeMap::from([(
                ids[0].to_owned(),
                60_000,
            )])));
        let batch = CancellationToken::new();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let outcome = evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            Some(&batch),
            &budget,
        )
        .unwrap();
        let report = outcome.report();
        let tight = run_by_id(report, ids[0]);
        assert!(
            matches!(tight.completion(), PolicyRunCompletion::Inconclusive { reasons, .. }
            if reasons.contains(&PolicyIncompleteReason::RuleDeadlineExceeded))
        );
        assert!(
            tight
                .budget_refusals()
                .contains(&"time/policy_deadline_ms".to_owned())
        );
        assert_eq!(tight.work().scanned_files(), 0);
        assert!(!batch.is_cancelled());
        assert_eq!(report.execution().termination(), None);
        assert_eq!(
            report.execution().timed_out_policy_ids(),
            &[PolicyId::new(ids[0]).unwrap()]
        );
        for id in &ids[1..] {
            let run = run_by_id(report, id);
            assert_eq!(run.completion(), &PolicyRunCompletion::Complete);
            if disjoint {
                assert_eq!(run.work().scanned_files(), 0);
                assert!(run.findings().is_empty());
            } else {
                assert!(!run.findings().is_empty());
            }
        }
        // A completed certificate survives its policy's later timeout. An
        // interrupted attempt is retried once; the third policy reuses it.
        assert_eq!(
            snapshots.load(Ordering::SeqCst),
            if disjoint { 1 } else { 2 }
        );
    }
}

#[test]
#[hardwon("#16935: a completed negative host proof is reused after a local interruption")]
fn completed_negative_host_proof_is_memoized() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let root = fixture();
    let workspace = build_persisted_workspace(root.path());
    // The resident workspace is already prepared before disk drift: its IR is
    // complete for the selected view it was built from, so the policy run's
    // demand ensure is a verify rather than an unreadable-source refusal.
    let cancellation = CancellationToken::default();
    assert!(matches!(
        workspace
            .ensure_resolution_for_languages(&[Language::Rust], &cancellation, &cancellation)
            .unwrap(),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
    ));
    match workspace
        .ensure_semantic_ir_for_languages(&[Language::Rust], &cancellation, &cancellation)
        .expect("pre-drift semantic IR ensure")
    {
        brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_) => {}
        other => panic!("pre-drift semantic IR was not ready: {other:?}"),
    }
    fs::write(
        root.path().join("src/nested/two.rs"),
        "pub fn changed() {}\n",
    )
    .unwrap();
    let ids = ["test.aaa-tight", "test.bbb-healthy", "test.ccc-reuse"];
    let sources = ids.map(|id| cpp_fallback_policy().replace(POLICY_ID, id));
    let inputs: Vec<_> = sources
        .iter()
        .enumerate()
        .map(|(i, source)| embedded_input(&format!("policy-{i}.rqlp"), source))
        .collect();
    let snapshots = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&snapshots);
    SELECTED_PROOF_SNAPSHOT_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |token, _file| {
            if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                let deadline = token.clone().with_timeout(Duration::ZERO);
                assert!(deadline.is_cancelled());
                assert!(deadline.is_timed_out());
            }
        }));
    });
    let _hook = ProofSnapshotHookGuard;
    let options = eval_options()
        .with_resident_selected_roots([rel("src/nested/mod.rs"), rel("src/nested/two.rs")])
        .with_policy_deadlines(PolicyDeadlines::from_unchecked(BTreeMap::from([(
            ids[0].to_owned(),
            60_000,
        )])));
    let batch = CancellationToken::new();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    let outcome = evaluate_policy_inputs_with_analyzer(
        root.path(),
        &inputs,
        &workspace,
        &flow,
        &options,
        Some(&batch),
        &budget,
    )
    .unwrap();
    let report = outcome.report();
    assert!(matches!(run_by_id(report, ids[0]).completion(),
        PolicyRunCompletion::Inconclusive { reasons, .. }
            if reasons.contains(&PolicyIncompleteReason::RuleDeadlineExceeded)));
    assert!(!batch.is_cancelled());
    assert_eq!(report.execution().termination(), None);
    assert!(
        report
            .execution()
            .completed_policy_ids()
            .iter()
            .any(|id| id.as_str() == ids[1])
    );
    assert!(
        report
            .execution()
            .completed_policy_ids()
            .iter()
            .any(|id| id.as_str() == ids[2])
    );
    // One interrupted read, then both reads to establish the changed source;
    // the final policy must reuse that completed negative evidence.
    assert_eq!(snapshots.load(Ordering::SeqCst), 3);
}

#[test]
#[hardwon("#16935: only actual anchor and host proof time consumes a rule deadline")]
fn fallback_bookkeeping_does_not_consume_the_proof_deadline() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // An unknown A may itself consume the rule's deadline, but expiry after
    // its decision belongs to existing fallback preparation. A known overlap
    // exercises the same distinction after a complete H certificate.
    for (known_anchor, expire_in_proof) in [(false, true), (false, false), (true, false)] {
        let root = fixture();
        let workspace = build_persisted_workspace(root.path());
        let ids = ["test.aaa-proof-clock", "test.bbb-proof-clock"];
        let make_source = |id: &str| {
            let source = cpp_fallback_policy().replace(POLICY_ID, id);
            if known_anchor {
                source
            } else {
                source.replacen("(language cpp (function))", "(function)", 1)
            }
        };
        let sources = ids.map(make_source);
        let registry = crate::test_support::registry_with_policy(
            "anchor.rqlp",
            &sources[0],
            "valid deadline fixture",
        );
        let policy = registry.policies().next().unwrap();
        assert_eq!(
            crate::anchor_domain::selected_disjoint_anchor_languages(policy).is_some(),
            known_anchor,
        );
        assert!(matches!(
            classify_resident_selected_roots_eligibility(policy),
            ResidentSelectedRootsEligibility::WholeFallback(_)
        ));
        let untimed = ResidentSelectionBatch::build(
            &[rel("target.cpp")],
            root.path(),
            Some(&workspace),
            &workspace.analyzer().analyzed_files(),
            None,
            &HashMap::new(),
            [policy],
            &PolicyBudget::default(),
            &eval_options(),
            None,
        )
        .unwrap();
        assert!(untimed.proof_elapsed_by_policy.is_empty());
        assert!(untimed.proof_timed_out.is_empty());
        let inputs: Vec<_> = sources
            .iter()
            .enumerate()
            .map(|(i, source)| embedded_input(&format!("proof-clock-{i}.rqlp"), source))
            .collect();
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&hook_calls);
        SELECTED_PROOF_PUBLISHED_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |token| {
                let call = observed.fetch_add(1, Ordering::SeqCst);
                // Event zero ends unknown-anchor extraction or publishes H;
                // event one is the subsequent fallback-bookkeeping boundary.
                if call == usize::from(!expire_in_proof) {
                    let deadline = token.clone().with_timeout(Duration::ZERO);
                    assert!(deadline.is_cancelled());
                    assert!(deadline.is_timed_out());
                }
            }));
        });
        let _hook = ProofSnapshotHookGuard;
        let options = eval_options()
            .with_resident_selected_roots([rel("target.cpp")])
            .with_policy_deadlines(PolicyDeadlines::from_unchecked(BTreeMap::from([(
                ids[0].to_owned(),
                60_000,
            )])));
        let batch = CancellationToken::new();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let outcome = evaluate_policy_inputs_with_analyzer(
            root.path(),
            &inputs,
            &workspace,
            &flow,
            &options,
            Some(&batch),
            &budget,
        )
        .unwrap();
        let report = outcome.report();
        assert!(hook_calls.load(Ordering::SeqCst) >= 2);
        assert!(!batch.is_cancelled());
        assert_eq!(report.execution().termination(), None);
        let first = run_by_id(report, ids[0]);
        if expire_in_proof {
            assert!(
                matches!(first.completion(), PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::RuleDeadlineExceeded))
            );
            assert_eq!(first.budget_refusals(), ["time/policy_deadline_ms"]);
            assert_eq!(first.work().scanned_files(), 0);
        } else {
            assert_eq!(first.completion(), &PolicyRunCompletion::Complete);
            assert!(first.budget_refusals().is_empty());
            assert!(
                first
                    .findings()
                    .iter()
                    .any(|finding| finding.primary().path() == "target.cpp")
            );
        }
        let sibling = run_by_id(report, ids[1]);
        assert_eq!(sibling.completion(), &PolicyRunCompletion::Complete);
        assert!(
            sibling
                .findings()
                .iter()
                .any(|finding| finding.primary().path() == "target.cpp")
        );
    }
}

#[test]
#[hardwon("#16759: related language hosts must retain relational whole-workspace evaluation")]
fn relational_effects_same_family_hosts_are_not_disjoint() {
    let root = fixture();
    for (path, source) in [
        ("host.ts", "function host() {}\n"),
        ("Host.kt", "fun host() {}\n"),
        ("host.c", "int host(void) { return 0; }\n"),
    ] {
        fs::write(root.path().join(path), source).unwrap();
    }
    let workspace = build_persisted_workspace(root.path());
    let js = include_str!("../../tests/fixtures/selected-root-relational/network-javascript.rqlp");
    let java = include_str!("../../tests/fixtures/selected-root-relational/network-java.rqlp");
    let cpp = js.replace("language javascript", "language cpp");
    assert!(!dispatch_is_disjoint(&workspace, js, &["host.ts"]));
    assert!(!dispatch_is_disjoint(&workspace, java, &["Host.kt"]));
    assert!(!dispatch_is_disjoint(&workspace, &cpp, &["host.c"]));
}

#[test]
#[hardwon("#16759: a selected exclusion operand can report a declaration provider failure")]
fn certified_disjoint_declines_cross_family_enclosing_decl_exclusion() {
    let root = fixture();
    fs::write(root.path().join("Example.java"), "class Example {}\n").unwrap();
    let workspace = build_persisted_workspace(root.path());
    let source = r#"(policy :schema-version 1 :id "test.certified-disjoint-cpp"
      :name "Cross-family exclusion" :message "Match" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (except (enclosing-decl (language java (class)))
                (enclosing-decl (language rust (function)))))))"#;
    let registry = crate::test_support::registry_with_policy(
        "cross-family.rqlp",
        source,
        "valid match policy",
    );
    let policy = registry.policies().next().unwrap();
    let query = crate::evaluator::compiled_match_query(policy).unwrap();
    let anchors = crate::anchor_domain::selected_disjoint_anchor_languages(policy).unwrap();
    assert!(
        brokk_bifrost_rql_api::engine::wrappers::static_capability_diagnostics_absent(
            workspace.analyzer(),
            &query.plan,
        )
    );
    assert!(query_uses_expanded_disjoint_admission(query));
    assert!(!queries_in_anchor_family(
        std::slice::from_ref(query),
        &anchors
    ));
    // A newly admitted step in a non-primary union branch is also seen.
    let only_exclusion = source.replace("(except", "(union").replace(
        "(enclosing-decl (language java (class)))",
        "(language java (class))",
    );
    let other = crate::test_support::registry_with_policy(
        "exclusion-only.rqlp",
        &only_exclusion,
        "valid match policy",
    );
    let other_query =
        crate::evaluator::compiled_match_query(other.policies().next().unwrap()).unwrap();
    assert!(query_uses_expanded_disjoint_admission(other_query));
    assert!(!dispatch_is_disjoint(
        &workspace,
        source,
        &["src/nested/mod.rs"]
    ));
}

#[test]
#[hardwon("#16759: existing match disjoint admissions must not narrow for multi-family operands")]
fn older_match_admission_does_not_require_single_family() {
    let source = r#"(policy :schema-version 1 :id "test.certified-disjoint-cpp"
      :name "Previous admission" :message "Match" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (except (language java (class))
                (language python (function))))))"#;
    let registry =
        crate::test_support::registry_with_policy("old.rqlp", source, "valid match policy");
    let policy = registry.policies().next().unwrap();
    let query = crate::evaluator::compiled_match_query(policy).unwrap();
    let anchors = crate::anchor_domain::selected_disjoint_anchor_languages(policy).unwrap();
    assert!(!query_uses_expanded_disjoint_admission(query));
    assert!(!queries_in_anchor_family(
        std::slice::from_ref(query),
        &anchors
    ));
}

#[test]
fn certified_disjoint_intersect_occurrence_target_contract_and_negatives() {
    let policy_source = r#"(policy :schema-version 1 :id "test.certified-disjoint-py-intersect"
      :name "Python member target intersect" :message "Matched member target" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (except
          (intersect
            (occurrence-target
              (occurrences-in :class reference :role member_position
                (language python
                  (call :callee (name "helper")
                    :receiver (identifier (name "self"))))))
            (enclosing-decl
              (language python
                (method :name "helper"))))
          (occurrence-target
            (occurrences-in :class reference :role member_position
              (language python
                (call :callee (name "excluded")
                  :receiver (identifier (name "self"))))))))))"#;
    let evaluate_for =
        |workspace: &WorkspaceAnalyzer, root: &Path, paths: &[&str], disable: bool| {
            let inputs = [embedded_input("py-intersect.rqlp", policy_source)];
            let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
            let rel_paths: Vec<_> = paths.iter().map(|path| rel(path)).collect();
            let options = eval_options().with_resident_selected_roots(rel_paths);
            let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
            let _guard = disable.then(DisableCertifiedDisjointGuard::new);
            evaluate_policy_inputs_with_analyzer(
                root, &inputs, workspace, &flow, &options, None, &budget,
            )
            .unwrap()
        };

    // Clean Python sibling plus unrelated Rust, C# and unknown-language files.
    let clean_root = fixture();
    fs::create_dir_all(clean_root.path().join("pkg")).unwrap();
    fs::write(
        clean_root.path().join("pkg/shared.py"),
        "class Box:\n    def helper(self):\n        return 1\n    def run(self):\n        return self.helper()\n",
    )
    .unwrap();
    fs::write(
        clean_root.path().join("Target.cs"),
        "public class Holder { public object items; }\n",
    )
    .unwrap();
    fs::write(clean_root.path().join("notes.txt"), "plain text\n").unwrap();
    let clean_workspace = build_persisted_workspace(clean_root.path());

    // Non-vacuous positive finding when selecting the Python file (never disjoint).
    assert!(!dispatch_is_disjoint(
        &clean_workspace,
        policy_source,
        &["pkg/shared.py"]
    ));
    let py_report = evaluate_for(
        &clean_workspace,
        clean_root.path(),
        &["pkg/shared.py"],
        false,
    );
    let py_run = run_by_id(py_report.report(), "test.certified-disjoint-py-intersect");
    assert!(!py_run.findings().is_empty(), "{py_run:#?}");

    // Rust-only selection certifies disjoint with zero scanned files and zero persisted writes.
    assert!(dispatch_is_disjoint(
        &clean_workspace,
        policy_source,
        &["src/nested/mod.rs"]
    ));
    let persisted_before = persistent_policy_state(&clean_workspace);
    let clean_opt = evaluate_for(
        &clean_workspace,
        clean_root.path(),
        &["src/nested/mod.rs"],
        false,
    );
    assert_eq!(persistent_policy_state(&clean_workspace), persisted_before);
    let clean_base = evaluate_for(
        &clean_workspace,
        clean_root.path(),
        &["src/nested/mod.rs"],
        true,
    );
    let clean_opt_run = run_by_id(clean_opt.report(), "test.certified-disjoint-py-intersect");
    let clean_base_run = run_by_id(clean_base.report(), "test.certified-disjoint-py-intersect");
    assert_eq!(
        clean_opt_run.work().scanned_files(),
        0,
        "{clean_opt_run:#?}"
    );
    assert!(
        clean_base_run.work().scanned_files() > 0,
        "{clean_base_run:#?}"
    );
    assert_eq!(clean_opt_run.findings().len(), 0, "{clean_opt_run:#?}");
    assert_eq!(clean_base_run.findings().len(), 0, "{clean_base_run:#?}");
    assert_eq!(
        clean_opt_run.completion(),
        &PolicyRunCompletion::Complete,
        "{clean_opt_run:#?}"
    );
    assert_same_run_evidence(clean_opt_run, clean_base_run);

    // Unknown-language file declines disjoint certification.
    assert!(!dispatch_is_disjoint(
        &clean_workspace,
        policy_source,
        &["notes.txt"]
    ));

    // Cross-family policy where the first branch is Python occurrence-target and
    // the later declaration arm is C# is rejected by queries_in_anchor_family.
    let cross_family = policy_source.replace(
        "(enclosing-decl\n              (language python\n                (method :name \"helper\")))",
        "(enclosing-decl (language csharp (class)))",
    );
    assert!(!dispatch_is_disjoint(
        &clean_workspace,
        &cross_family,
        &["src/nested/mod.rs"]
    ));

    // Selecting a pure C# host on the all-Python policy cannot receive a finding
    // even if the Python occurrence branch inspects cross-language targets.
    assert!(dispatch_is_disjoint(
        &clean_workspace,
        policy_source,
        &["Target.cs"]
    ));
    let cs_opt = evaluate_for(&clean_workspace, clean_root.path(), &["Target.cs"], false);
    let cs_base = evaluate_for(&clean_workspace, clean_root.path(), &["Target.cs"], true);
    assert!(
        run_by_id(cs_opt.report(), "test.certified-disjoint-py-intersect")
            .findings()
            .is_empty()
    );
    assert!(
        run_by_id(cs_base.report(), "test.certified-disjoint-py-intersect")
            .findings()
            .is_empty()
    );

    // Unsupported occurrence role in a direct seed branch declines certification.
    let unsupported_role = r#"(policy :schema-version 1 :id "test.certified-disjoint-cs-role"
      :name "Unsupported role" :message "Match" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (except
          (enclosing-decl (language csharp (class)))
          (occurrence-target (occurrences-in :role type_operand (language csharp (identifier))))))))"#;
    assert!(!dispatch_is_disjoint(
        &clean_workspace,
        unsupported_role,
        &["src/nested/mod.rs"]
    ));

    // Non-overlapping intersect language bounds yield None and stay WholeFallback.
    let disjoint_arms = r#"(policy :schema-version 1 :id "test.certified-disjoint-empty-intersect"
      :name "Disjoint intersect" :message "Match" :severity warning
      :analysis (analysis :type match :selector (rql :schema-version 1
        (except
          (intersect
            (enclosing-decl (language python (assignment)))
            (enclosing-decl (language rust (function))))
          (occurrence-target
            (occurrences-in :class reference :role member_position
              (language python (call))))))))"#;
    let registry =
        crate::test_support::registry_with_policy("disjoint-arms.rqlp", disjoint_arms, "valid");
    let disjoint_policy = registry.policies().next().unwrap();
    assert!(matches!(
        classify_resident_selected_roots_eligibility(disjoint_policy),
        ResidentSelectedRootsEligibility::WholeFallback(_)
    ));
    assert_eq!(
        crate::anchor_domain::selected_disjoint_anchor_languages(disjoint_policy),
        None
    );
    let batch = ResidentSelectionBatch::build(
        &[rel("target.cpp")],
        clean_workspace.analyzer().project().root(),
        Some(&clean_workspace),
        &clean_workspace.analyzer().analyzed_files(),
        None,
        &HashMap::new(),
        std::iter::once(disjoint_policy),
        PolicyBatchBudget::default().per_policy(),
        &eval_options(),
        None,
    )
    .unwrap();
    assert!(matches!(
        batch
            .require_dispatch(&disjoint_policy.definition().metadata.id)
            .unwrap(),
        ResidentPolicyDispatch::WholeFallback { .. }
    ));

    // Incomplete Python resolution: baseline evaluates Python and reports
    // incomplete status while certified-disjoint omits unselected Python
    // resolution gaps and returns Complete with empty findings.
    let incomplete_root = fixture();
    fs::create_dir_all(incomplete_root.path().join("pkg")).unwrap();
    fs::write(
        incomplete_root.path().join("pkg/incomplete.py"),
        "from missing_dep import UnknownBase\nclass Box(UnknownBase):\n    def run(self):\n        return self.helper()\n",
    )
    .unwrap();
    let incomplete_workspace = build_persisted_workspace(incomplete_root.path());
    assert!(dispatch_is_disjoint(
        &incomplete_workspace,
        policy_source,
        &["src/nested/mod.rs"]
    ));
    let inc_opt = evaluate_for(
        &incomplete_workspace,
        incomplete_root.path(),
        &["src/nested/mod.rs"],
        false,
    );
    let inc_base = evaluate_for(
        &incomplete_workspace,
        incomplete_root.path(),
        &["src/nested/mod.rs"],
        true,
    );
    let inc_opt_run = run_by_id(inc_opt.report(), "test.certified-disjoint-py-intersect");
    let inc_base_run = run_by_id(inc_base.report(), "test.certified-disjoint-py-intersect");
    assert!(inc_base_run.work().scanned_files() > 0, "{inc_base_run:#?}");
    assert!(
        matches!(
            inc_base_run.completion(),
            PolicyRunCompletion::Inconclusive { .. }
        ),
        "expected incomplete Python resolution in baseline: {inc_base_run:#?}"
    );
    assert_eq!(inc_opt_run.work().scanned_files(), 0, "{inc_opt_run:#?}");
    assert!(inc_opt_run.findings().is_empty(), "{inc_opt_run:#?}");
    assert!(inc_base_run.findings().is_empty(), "{inc_base_run:#?}");
    assert_eq!(
        inc_opt_run.completion(),
        &PolicyRunCompletion::Complete,
        "{inc_opt_run:#?}"
    );
    assert!(inc_opt_run.diagnostics().is_empty(), "{inc_opt_run:#?}");
}
