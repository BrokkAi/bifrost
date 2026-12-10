//! The store-backed recovered inventory (#15246): digest and path parity with
//! the posting index, fail-closed behavior on missing or stale structural
//! publications, cancellation, and the read recording the policy guard relies
//! on.

use super::*;
use crate::analyzer::ReadKey;
use brokk_bifrost_analysis::analyzer::structural::index::StructuralIndexAcquisition;
use brokk_bifrost_analysis::analyzer::structural::provider::{
    StructuralFactProvider, StructuralRecoveredInventoryOutcome,
    record_structural_recovered_inventory, recorded_structural_recovered_inventory,
};

const BROKEN: &str = "pub fn corrupted( {";
const BROKEN_DUP: &str = "pub fn duplicated( {";

fn rust_provider(workspace: &WorkspaceAnalyzer) -> &dyn StructuralFactProvider {
    workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
        .expect("Rust structural provider")
}

#[test]
fn store_recovered_inventory_matches_the_posting_index() {
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/broken.rs", BROKEN)
        .file("src/dup_a.rs", BROKEN_DUP)
        .file("src/dup_b.rs", BROKEN_DUP)
        .file("src/clean.rs", "pub fn clean() {}\n")
        .build();
    let workspace = owner.workspace_analyzer(AnalyzerConfig::default());
    let provider = rust_provider(&workspace);
    let token = CancellationToken::default();
    let StructuralIndexAcquisition::Ready { index, .. } = provider
        .snapshot_structural_index_cache()
        .expect("snapshot cache")
        .inner()
        .acquire(provider, &token)
    else {
        panic!("structural index builds for the fixture");
    };
    let (index_digest, index_paths) = index.recovered_inventory();
    let StructuralRecoveredInventoryOutcome::Complete(inventory) =
        provider.structural_recovered_inventory(None, Default::default(), &token)
    else {
        panic!("store inventory answers for the fixture");
    };
    let paths = &inventory.paths;
    let digest = inventory.digest;
    let identity = inventory.identity;
    assert_eq!(Some(identity), provider.structural_content_identity());
    assert_eq!(paths, &index_paths);
    assert_eq!(digest, index_digest);
    // One blob mounted at two paths stays two paths (#15246 I2).
    for file in [owner.file("src/dup_a.rs"), owner.file("src/dup_b.rs")] {
        assert!(paths.contains(&file), "both mounts of one blob: {paths:?}");
    }
    assert!(!paths.contains(&owner.file("src/clean.rs")), "{paths:?}");
}

#[test]
fn store_recovered_inventory_fails_closed_on_missing_publications() {
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/broken.rs", BROKEN)
        .file("src/clean.rs", "pub fn clean() {}\n")
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(owner.project_dyn(), AnalyzerConfig::default())
            .expect("persisted workspace");
    let provider = rust_provider(&workspace);
    // Baseline: on the pristine store every live mount is published and the
    // broken file is the whole recovered set.
    let StructuralRecoveredInventoryOutcome::Complete(inventory) = provider
        .structural_recovered_inventory(None, Default::default(), &CancellationToken::default())
    else {
        panic!("pristine store answers a complete inventory");
    };
    assert_eq!(inventory.paths, vec![owner.file("src/broken.rs")]);
    let db = brokk_bifrost_analysis::analyzer::store::analyzer_db_path(owner.root());
    let blob_oid = |source: &str| {
        git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
            .expect("blob oid")
            .to_string()
    };
    // A live blob whose structural facts rows are gone is missing (#15246 I4).
    let conn = rusqlite::Connection::open(&db).expect("open store");
    let deleted = conn
        .execute(
            "DELETE FROM source_structural_facts
             WHERE blob_id = (SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = 'rust')",
            [blob_oid(BROKEN)],
        )
        .expect("delete structural facts");
    assert_eq!(deleted, 1);
    drop(conn);
    let outcome = provider.structural_recovered_inventory(
        None,
        Default::default(),
        &CancellationToken::default(),
    );
    let StructuralRecoveredInventoryOutcome::MissingPublications(missing) = outcome else {
        panic!("missing publication must fail closed: {outcome:?}");
    };
    assert_eq!(missing, vec![owner.file("src/broken.rs")]);
}

#[test]
fn store_recovered_blob_inventory_requires_the_current_producer_version() {
    // The store half of #15246 I4: an older producer's manifest (facts_version
    // mismatch) is not a publication. Read the fixture store through a second
    // handle instead of mutating it under the live analyzer.
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/broken.rs", BROKEN)
        .file("src/clean.rs", "pub fn clean() {}\n")
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(owner.project_dyn(), AnalyzerConfig::default())
            .expect("persisted workspace");
    let db = brokk_bifrost_analysis::analyzer::store::analyzer_db_path(owner.root());
    let blob_key = |source: &str| brokk_bifrost_analysis::analyzer::store::BlobKey {
        oid: git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).expect("blob oid"),
        lang: "rust".to_string(),
        variant: brokk_bifrost_analysis::analyzer::store::ParseVariant::Empty,
    };
    let keys = vec![blob_key(BROKEN), blob_key("pub fn clean() {}\n")];
    let generation: i64 = rusqlite::Connection::open(&db)
        .expect("open store")
        .query_row(
            "SELECT generation FROM analysis_epochs WHERE lang = 'rust'",
            [],
            |row| row.get(0),
        )
        .expect("rust analysis epoch");
    let mut generations = brokk_bifrost_analysis::hash::HashMap::default();
    generations.insert(
        "rust".to_string(),
        brokk_bifrost_analysis::analyzer::store::GenerationId(generation),
    );
    let store =
        brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_persistent(&db)
            .expect("open a second store handle");
    let token = CancellationToken::default();
    use brokk_bifrost_analysis::analyzer::store::structural_vocabulary::{
        STRUCTURAL_FACTS_VERSION, StructuralFormatIdentity, structural_format_identity,
    };
    let identity = structural_format_identity(Language::Rust);
    let current = store
        .structural_recovered_blob_inventory(&keys, &generations, &token)
        .expect("current-version inventory");
    assert_eq!(
        current.published,
        keys.iter().cloned().collect(),
        "every live mount is published at the current producer version"
    );
    assert_eq!(current.recovered, [keys[0].clone()].into_iter().collect());
    let wrong_identity = StructuralFormatIdentity::new(STRUCTURAL_FACTS_VERSION + 1, None);
    let older_entries: Vec<_> = keys
        .iter()
        .cloned()
        .map(|key| (key, wrong_identity))
        .collect();
    let older = store
        .structural_recovered_blob_inventory_with_identities(&older_entries, &generations, &token)
        .expect("older-version inventory");
    assert!(
        older.published.is_empty(),
        "an older producer's manifest is not a publication: {:?}",
        older.published
    );
    let mixed = store
        .structural_recovered_blob_inventory_with_identities(
            &[
                (keys[0].clone(), identity),
                (keys[1].clone(), wrong_identity),
            ],
            &generations,
            &token,
        )
        .expect("mixed-format inventory");
    assert_eq!(mixed.published, [keys[0].clone()].into_iter().collect());
    assert_eq!(mixed.recovered, [keys[0].clone()].into_iter().collect());
    let tokenized = StructuralFormatIdentity::new(STRUCTURAL_FACTS_VERSION, Some([7; 32]));
    let mismatched = store
        .structural_recovered_blob_inventory_with_identities(
            &[(keys[0].clone(), tokenized)],
            &generations,
            &token,
        )
        .unwrap();
    assert!(mismatched.published.is_empty());
    assert!(mismatched.recovered.is_empty());
    let mut unknown = keys[0].clone();
    unknown.lang = "unknown-structural-language".to_owned();
    assert!(matches!(
        store
            .load_structural_facts_rows_limited(
                &unknown,
                brokk_bifrost_analysis::analyzer::store::GenerationId::BOOTSTRAP,
                usize::MAX,
                None,
            )
            .unwrap(),
        crate::analyzer::store::StructuralFactRowsRead::Unavailable
    ));
    assert!(
        store
            .structural_recovered_blob_inventory_with_identities(
                &[(keys[0].clone(), identity), (keys[0].clone(), tokenized)],
                &generations,
                &token,
            )
            .is_err()
    );
    drop(store);
    drop(workspace);
}

#[test]
fn store_recovered_inventory_honors_cancellation() {
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/broken.rs", BROKEN)
        .build();
    let workspace = owner.workspace_analyzer(AnalyzerConfig::default());
    let token = CancellationToken::default();
    token.cancel();
    let outcome =
        rust_provider(&workspace).structural_recovered_inventory(None, Default::default(), &token);
    assert!(
        matches!(outcome, StructuralRecoveredInventoryOutcome::Cancelled),
        "{outcome:?}"
    );
    // This tiny hydration polls only at entry and exit: the third check is
    // still pending when it returns complete rows. No SQL progress callback
    // consumes the finalization check for this fixture.
    let store = workspace.store().expect("store");
    let blob = crate::analyzer::store::BlobKey {
        oid: git2::Oid::hash_object(git2::ObjectType::Blob, BROKEN.as_bytes()).unwrap(),
        lang: "rust".to_owned(),
        variant: crate::analyzer::store::ParseVariant::Empty,
    };
    let hydration = CancellationToken::cancel_after_checks_for_test(3);
    assert!(matches!(
        store
            .load_structural_facts_rows_limited(
                &blob,
                store.current_generation("rust").unwrap(),
                2_000_000,
                Some(&hydration),
            )
            .unwrap(),
        crate::analyzer::store::StructuralFactRowsRead::Ready(_)
    ));
    assert!(!hydration.cancel_after_checks_tripped_for_test());

    // Entry, inventory chunk, file, hydration entry and hydration exit finish
    // before check six. Cancellation at the finalization poll must prevent a
    // complete inventory and its lookup certificate after the last digest.
    let late = CancellationToken::cancel_after_checks_for_test(6);
    let (outcome, ledger) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        recorded_structural_recovered_inventory(
            workspace.analyzer(),
            rust_provider(&workspace),
            None,
            Default::default(),
            &late,
        )
    });
    assert!(
        matches!(outcome, StructuralRecoveredInventoryOutcome::Cancelled),
        "{outcome:?}"
    );
    assert!(late.cancel_after_checks_tripped_for_test());
    assert!(ledger.unattributed_reads() > 0);
    assert!(!ledger.keys().iter().any(|key| matches!(
        key,
        ReadKey::Lookup {
            kind: crate::analyzer::LookupKind::StructuralRecoveredInventory,
            ..
        }
    )));
}

#[test]
fn recorded_inventory_records_the_lookup_and_one_key_per_recovered_file() {
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/broken.rs", BROKEN)
        .file("src/clean.rs", "pub fn clean() {}\n")
        .build();
    let workspace = owner.workspace_analyzer(AnalyzerConfig::default());
    let provider = rust_provider(&workspace);
    let token = CancellationToken::default();
    let (outcome, ledger) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        recorded_structural_recovered_inventory(
            workspace.analyzer(),
            provider,
            None,
            Default::default(),
            &token,
        )
    });
    let StructuralRecoveredInventoryOutcome::Complete(inventory) = &outcome else {
        panic!("store inventory answers for the fixture: {outcome:?}");
    };
    assert_eq!(inventory.paths.as_slice(), &[owner.file("src/broken.rs")]);
    let keys = ledger.keys();
    assert!(
        keys.iter().any(|key| matches!(
            key,
            ReadKey::Lookup {
                kind: crate::analyzer::LookupKind::StructuralRecoveredInventory,
                ..
            }
        )),
        "{keys:?}"
    );
    assert!(
        keys.iter().any(|key| matches!(key, ReadKey::File { .. })),
        "{keys:?}"
    );
}

#[test]
fn recorded_inventory_records_an_unattributed_read_on_failure() {
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/clean.rs", "pub fn clean() {}\n")
        .build();
    let workspace = owner.workspace_analyzer(AnalyzerConfig::default());
    let provider = rust_provider(&workspace);
    let (outcome, ledger) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        let outcome = StructuralRecoveredInventoryOutcome::Unavailable("test acquisition failure");
        record_structural_recovered_inventory(workspace.analyzer(), provider, &outcome);
        outcome
    });
    assert!(
        matches!(
            outcome,
            StructuralRecoveredInventoryOutcome::Unavailable("test acquisition failure")
        ),
        "{outcome:?}"
    );
    assert!(
        ledger.unattributed_reads() > 0,
        "a failed acquisition records an unattributed read: {:?}",
        ledger.keys()
    );
}

#[test]
fn recovered_inventory_hydration_budget_is_aggregate_and_counts_shared_blobs_once() {
    use brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryLimits;
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/dup_a.rs", BROKEN)
        .file("src/dup_b.rs", BROKEN)
        .build();
    let workspace = owner.workspace_analyzer(AnalyzerConfig::default());
    let provider = rust_provider(&workspace);
    let token = CancellationToken::default();
    for limits in [
        StructuralRecoveredInventoryLimits {
            max_source_bytes: 0,
            max_fact_nodes: 1_000_000,
        },
        StructuralRecoveredInventoryLimits {
            max_source_bytes: BROKEN.len(),
            max_fact_nodes: 0,
        },
    ] {
        let (outcome, ledger) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
            recorded_structural_recovered_inventory(
                workspace.analyzer(),
                provider,
                None,
                limits,
                &token,
            )
        });
        assert!(
            matches!(outcome, StructuralRecoveredInventoryOutcome::BudgetExceeded),
            "{outcome:?}"
        );
        assert!(ledger.unattributed_reads() > 0);
    }
    let outcome = provider.structural_recovered_inventory(
        None,
        StructuralRecoveredInventoryLimits {
            max_source_bytes: BROKEN.len(),
            max_fact_nodes: 1_000_000,
        },
        &token,
    );
    assert_eq!(
        outcome
            .paths()
            .expect("one hydration covers both mounts")
            .len(),
        2
    );
}

#[test]
fn indexed_recovered_inventory_skips_store_reads_and_records_identical_keys() {
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/broken.rs", BROKEN)
        .file("src/clean.rs", "pub fn clean() {}\n")
        .build();
    let workspace = owner.workspace_analyzer(AnalyzerConfig::default());
    let provider = rust_provider(&workspace);
    let token = CancellationToken::default();
    let StructuralIndexAcquisition::Ready { index, .. } = provider
        .snapshot_structural_index_cache()
        .expect("cache")
        .inner()
        .acquire(provider, &token)
    else {
        panic!("fixture index");
    };
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().expect("store").as_ref(),
    );
    store.take_structural_recovered_inventory_reads_for_test();
    let (stored, store_reads) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        recorded_structural_recovered_inventory(
            workspace.analyzer(),
            provider,
            None,
            Default::default(),
            &token,
        )
    });
    assert_eq!(
        store.take_structural_recovered_inventory_reads_for_test(),
        1
    );
    let (indexed, index_reads) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        recorded_structural_recovered_inventory(
            workspace.analyzer(),
            provider,
            Some(&index),
            Default::default(),
            &token,
        )
    });
    assert_eq!(
        store.take_structural_recovered_inventory_reads_for_test(),
        0
    );
    assert_eq!(stored.paths(), indexed.paths());
    assert_eq!(store_reads.keys(), index_reads.keys());
    assert_eq!(store_reads.unattributed_reads(), 0);
    assert_eq!(index_reads.unattributed_reads(), 0);
}

#[test]
fn recovered_inventory_does_not_retry_a_due_dirty_publication() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
        DirtyFileStateStatus, FileStateCacheKey, LanguageAdapter, TreeSitterAnalyzer,
    };
    fn make_due<A: LanguageAdapter>(
        inner: &TreeSitterAnalyzer<A>,
        file: &ProjectFile,
    ) -> FileStateCacheKey {
        let state = inner.fetch_file_state(file).expect("published file state");
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, state.source.as_bytes()).unwrap();
        let key = TreeSitterAnalyzer::<A>::transient_cache_key(oid, file);
        let dirty = TreeSitterAnalyzer::<A>::dirty_file_state(
            state,
            Arc::clone(&inner.store_context.generations),
            Vec::new(),
            0,
            "test publication retry".to_owned(),
            DirtyFileStateStatus::Retryable,
        );
        inner
            .state
            .insert_dirty_file_state_for_test(key.clone(), dirty);
        inner.state.force_dirty_retry_for_test(&key);
        key
    }
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "pub fn clean() {}\n")
        .build();
    let workspace =
        WorkspaceAnalyzer::build_persisted(owner.project_dyn(), AnalyzerConfig::default()).unwrap();
    let WorkspaceAnalyzer::Multi(multi) = &workspace else {
        panic!("Rust delegate");
    };
    let rust = multi
        .delegates()
        .get(&Language::Rust)
        .unwrap()
        .as_any()
        .downcast_ref::<crate::analyzer::RustAnalyzer>()
        .unwrap();
    let file = owner.file("src/lib.rs");
    let key = make_due(&rust.inner, &file);
    let conn = rusqlite::Connection::open(
        brokk_bifrost_analysis::analyzer::store::analyzer_db_path(owner.root()),
    )
    .unwrap();
    assert_eq!(conn.execute("DELETE FROM source_structural_facts WHERE blob_id = (SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = 'rust')", [key.oid.to_string()]).unwrap(), 1);
    let before: i64 = conn
        .query_row("SELECT count(*) FROM source_structural_facts", [], |r| {
            r.get(0)
        })
        .unwrap();
    let outcome = rust_provider(&workspace).structural_recovered_inventory(
        None,
        Default::default(),
        &CancellationToken::default(),
    );
    let after: i64 = conn
        .query_row("SELECT count(*) FROM source_structural_facts", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        after, before,
        "inventory must not repair missing publication rows"
    );
    assert!(
        matches!(&outcome, StructuralRecoveredInventoryOutcome::MissingPublications(paths) if paths == &[file]),
        "{outcome:?}"
    );
    let dirty = rust.inner.state.dirty_snapshot();
    assert_eq!(
        dirty
            .get(&key)
            .expect("reader leaves due dirty state untouched")
            .attempts,
        0
    );
}

#[test]
fn recovered_inventory_resolves_original_mount_keys_before_rebasing_output() {
    use crate::analyzer::store::liveness::LivePathEntry;
    let owner = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", BROKEN)
        .build();
    let workspace = owner.workspace_analyzer(AnalyzerConfig::default());
    let WorkspaceAnalyzer::Multi(multi) = &workspace else {
        panic!("Rust delegate");
    };
    let rust = multi
        .delegates()
        .get(&Language::Rust)
        .unwrap()
        .as_any()
        .downcast_ref::<crate::analyzer::RustAnalyzer>()
        .unwrap();
    let provider = rust_provider(&workspace);
    let token = CancellationToken::default();
    let original = provider.structural_recovered_inventory(None, Default::default(), &token);
    let StructuralRecoveredInventoryOutcome::Complete(original) = original else {
        panic!("published fixture");
    };
    let output = owner.file("src/lib.rs");
    let mount = ProjectFile::new(
        owner.root().parent().unwrap(),
        std::path::Path::new(owner.root().file_name().unwrap()).join("src/lib.rs"),
    );
    assert_ne!(mount.root(), output.root());
    assert_eq!(mount.abs_path(), output.abs_path());
    let oid = git2::Oid::hash_object(git2::ObjectType::Blob, BROKEN.as_bytes()).unwrap();
    rust.inner
        .store_context
        .live_paths
        .replace_all([LivePathEntry::filesystem(mount.clone(), oid)]);
    assert_eq!(
        rust.inner.live_snapshot().validated_oid_for_path(&output),
        None
    );
    assert_eq!(
        rust.inner.live_snapshot().validated_oid_for_path(&mount),
        Some(oid)
    );
    let rebased = provider.structural_recovered_inventory(None, Default::default(), &token);
    let StructuralRecoveredInventoryOutcome::Complete(rebased) = rebased else {
        panic!("original mount must resolve: {rebased:?}");
    };
    assert_eq!(rebased.paths, vec![output]);
    assert_eq!(rebased.digest, original.digest);
}

#[test]
fn recovered_inventory_replay_uses_structural_facts_not_pipeline_rows() {
    use crate::analyzer::{LookupReplayLimits, NoSummaryAnswers, replay_lookup};
    use brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryLimits;
    let mut source = "function huge() {\n".to_owned();
    for _ in 0..20_000 {
        source.push_str("work(1);\n");
    }
    source.push_str("}\nfunction broken( {\n");
    let owner = InlineTestProject::with_language(Language::TypeScript)
        .file("large.ts", &source)
        .build();
    let workspace = owner.workspace_analyzer(AnalyzerConfig::default());
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .next()
        .unwrap();
    let facts = provider.structural_facts(&owner.file("large.ts")).unwrap();
    let query_limits = CodeQueryExecutionLimits::default();
    assert!(facts.work_item_count() > query_limits.max_pipeline_rows);
    assert!(facts.work_item_count() < query_limits.max_fact_nodes);
    let structural = StructuralRecoveredInventoryLimits {
        max_source_bytes: query_limits.max_scanned_source_bytes,
        max_fact_nodes: query_limits.max_fact_nodes,
    };
    assert_eq!(structural, StructuralRecoveredInventoryLimits::default());
    let token = CancellationToken::default();
    let (outcome, ledger) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        recorded_structural_recovered_inventory(
            workspace.analyzer(),
            provider,
            None,
            structural,
            &token,
        )
    });
    assert!(
        matches!(outcome, StructuralRecoveredInventoryOutcome::Complete(_)),
        "{outcome:?}"
    );
    let keys = ledger.keys();
    let ReadKey::Lookup {
        kind,
        question,
        digest,
    } = keys
        .iter()
        .find(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: crate::analyzer::LookupKind::StructuralRecoveredInventory,
                    ..
                }
            )
        })
        .unwrap()
    else {
        unreachable!()
    };
    let mut limits = LookupReplayLimits::default();
    limits.call_relations.max_candidates = query_limits.max_pipeline_rows;
    limits.call_relations.max_source_bytes = query_limits.max_scanned_source_bytes;
    limits.structural = structural;
    assert_eq!(
        replay_lookup(&workspace, *kind, question, limits, &NoSummaryAnswers),
        Some(*digest)
    );
    limits.call_relations.max_source_bytes = 1;
    assert_eq!(
        replay_lookup(&workspace, *kind, question, limits, &NoSummaryAnswers),
        Some(*digest)
    );
    limits.structural.max_fact_nodes = query_limits.max_pipeline_rows;
    assert_eq!(
        replay_lookup(&workspace, *kind, question, limits, &NoSummaryAnswers),
        None
    );
}
