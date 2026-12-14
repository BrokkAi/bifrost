// Fresh, independently allocated tree sessions share content products, but must
// validate the dependency frontier against each session's own tree.
use brokk_bifrost_analysis::analyzer::workspace::{
    PinnedTreeView, SharedAnalyzerCache, WorkspaceAnalyzer,
};
use brokk_bifrost_analysis::revision_input::image::{RevisionImageProject, RevisionObjectDatabase};
use brokk_bifrost_analysis::revision_input::tree_builder::{SyntheticTreeBuilder, TreeChange};
use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};
use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

struct TreeFrontierFixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    objects: Arc<RevisionObjectDatabase>,
}

impl TreeFrontierFixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        git2::Repository::init(&root).unwrap();
        let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
        Self {
            _temp: temp,
            root,
            objects,
        }
    }

    fn image(&self, provider_source: &str) -> Arc<RevisionImageProject> {
        let files = [
            (
                "Cargo.toml",
                "[workspace]\nmembers=['leaf','middle','consumer']\nresolver='2'\n",
            ),
            (
                "leaf/Cargo.toml",
                "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("leaf/src/lib.rs", provider_source),
            (
                "middle/Cargo.toml",
                "[package]\nname='middle'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\n",
            ),
            ("middle/src/lib.rs", "pub use leaf::*;\n"),
            (
                "consumer/Cargo.toml",
                "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nmiddle={path='../middle'}\n",
            ),
            (
                "consumer/src/lib.rs",
                "use middle::*;\npub fn make() -> Item { Item }\n",
            ),
        ];
        let changes = files
            .into_iter()
            .map(|(path, source)| TreeChange::UpsertBytes {
                rel_path: path.into(),
                bytes: source.as_bytes().to_vec(),
                mode: 0o100644,
            })
            .collect::<Vec<_>>();
        let tree = SyntheticTreeBuilder::build(&self.objects, None, &changes).unwrap();
        Arc::new(
            RevisionImageProject::from_tree(
                Arc::clone(&self.objects),
                tree,
                self.root.clone(),
                TreeScope::Whole,
                // A production tree view has a host root for Cargo configuration.
                HostExternalContext {
                    host_root: Some(self.root.clone()),
                    ..HostExternalContext::default()
                },
                Vec::new(),
                Some(self.root.clone()),
            )
            .unwrap(),
        )
    }

    fn open(
        &self,
        image: Arc<RevisionImageProject>,
        cache: Option<&SharedAnalyzerCache>,
    ) -> PinnedTreeView {
        let budget = brokk_bifrost_analysis::analyzer::test_support::workspace_test_budget();
        let view = WorkspaceAnalyzer::open_tree_view(
            image.clone(),
            AnalyzerConfig::default(),
            Some(&BTreeSet::from([Language::Rust])),
            cache,
            Some(image.blob_identities()),
            &budget,
            &brokk_bifrost_analysis::CancellationToken::new(),
        )
        .unwrap();
        prepare_rust_for_test(view.analyzer());
        view
    }
}

fn tree_frontier_store(view: &PinnedTreeView) -> &ConcreteAnalyzerStore {
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(view.store().unwrap().as_ref())
}

// Select each session explicitly: multiple tree views can have live rows at once.
// Summary ids are store-local; content witnesses and crate keys are semantic.
type TreeFrontierIdentity = (
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    i64,
    Vec<u8>,
    Option<Vec<u8>>,
);

#[expect(
    clippy::disallowed_methods,
    reason = "inspect selected crate and summary identities"
)]
fn tree_frontier_identities(view: &PinnedTreeView) -> Vec<TreeFrontierIdentity> {
    let snapshot = &view.snapshots()["rust"];
    let store = tree_frontier_store(view);
    let conn = store.read_conn().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT t.crate_name, v.unit_key,
           (SELECT f.content_key FROM rust_content_frontiers f
            WHERE f.workspace_id=v.workspace_id AND f.generation=v.generation
              AND f.consumer_unit=v.unit_key AND f.summary_id=v.summary_id
            ORDER BY f.frontier_id DESC LIMIT 1),
           s.summary_id, s.summary_digest, s.output_digest
         FROM resolution_unit_summary_versions v
         JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
         JOIN resolution_unit_summaries s USING(summary_id)
         WHERE v.workspace_id=?1 AND v.lang='rust' AND v.generation=?2
           AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)
         ORDER BY t.crate_name",
        )
        .unwrap();
    stmt.query_map(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision
        ],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        },
    )
    .unwrap()
    .collect::<rusqlite::Result<Vec<_>>>()
    .unwrap()
}

fn tree_frontier_answer(view: &PinnedTreeView) -> serde_json::Value {
    let result = crate::searchtools::get_definitions_by_location(
        view.analyzer().analyzer(),
        crate::searchtools::GetDefinitionParams {
            references: vec![crate::searchtools::DefinitionReferenceQuery {
                path: "consumer/src/lib.rs".into(),
                line: Some(2),
                column: Some(19),
            }],
        },
    );
    assert_eq!(result.results[0].status, "resolved", "{result:?}");
    assert_eq!(result.results[0].definitions.len(), 1, "{result:?}");
    serde_json::to_value(result).unwrap()
}

#[expect(clippy::disallowed_methods, reason = "inspect selected crate exports")]
fn tree_frontier_exports(view: &PinnedTreeView) -> Vec<(String, String, String, String)> {
    let snapshot = &view.snapshots()["rust"];
    let store = tree_frontier_store(view);
    let conn = store.read_conn().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT t.crate_name, e.module_path, e.namespace, e.name
         FROM resolution_unit_summary_versions c JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
         JOIN rust_resolution_unit_summary_exports_surface e USING(summary_id)
         WHERE c.workspace_id=?1 AND c.lang='rust' AND c.generation=?2
           AND c.valid_from<=?3 AND (c.valid_until IS NULL OR ?3<c.valid_until)
         ORDER BY 1,2,3,4",
        )
        .unwrap();
    stmt.query_map(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision
        ],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )
    .unwrap()
    .collect::<rusqlite::Result<Vec<_>>>()
    .unwrap()
}

#[expect(
    clippy::disallowed_methods,
    reason = "inspect destination frontier attestation"
)]
fn assert_tree_frontier_attestations(view: &PinnedTreeView, identities: &[TreeFrontierIdentity]) {
    let snapshot = &view.snapshots()["rust"];
    let conn = tree_frontier_store(view).read_conn().unwrap();
    for (name, key, witness, summary, _, _) in identities {
        let present: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM rust_content_frontiers f
             WHERE f.workspace_id=?1 AND f.generation=?2 AND f.consumer_unit=?3
               AND f.content_key=?4 AND f.summary_id=?5 AND f.attested=1 AND f.publication_context IS NOT NULL)",
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    key,
                    witness,
                    summary
                ],
                |row| row.get(0),
            )
            .unwrap();
        assert!(present, "missing destination attestation for {name}");
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "inspect rejected destination frontier"
)]
fn assert_no_tree_frontier(view: &PinnedTreeView, unit: &[u8; 32]) {
    let snapshot = &view.snapshots()["rust"];
    let conn = tree_frontier_store(view).read_conn().unwrap();
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM rust_content_frontiers WHERE workspace_id=?1 AND generation=?2 AND consumer_unit=?3",
        params![snapshot.workspace_id.as_str(), snapshot.generation.0, unit.as_slice()],
        |row| row.get(0),
    ).unwrap();
    assert_eq!(
        count, 0,
        "damaged shared reader payload must not be republished"
    );
}

#[test]
fn tree_view_fresh_session_reuses_every_crate_frontier() {
    let fixture = TreeFrontierFixture::new();
    let budget = brokk_bifrost_analysis::analyzer::test_support::workspace_test_budget();
    let cache = SharedAnalyzerCache::open_shared(&fixture.root, &budget).unwrap();
    let image = fixture.image("pub struct Item;\n");
    let first = fixture.open(image.clone(), Some(&cache));
    let first_ids = tree_frontier_identities(&first);
    assert_eq!(
        first_ids
            .iter()
            .map(|row| row.0.as_str())
            .collect::<Vec<_>>(),
        ["consumer", "leaf", "middle"]
    );
    let answer = tree_frontier_answer(&first);
    take_s1_events_for_test(tree_frontier_store(&first));
    let second = fixture.open(image.clone(), Some(&cache));
    assert_ne!(
        first.snapshots()["rust"].workspace_id,
        second.snapshots()["rust"].workspace_id
    );
    assert_eq!(
        first.snapshots()["rust"].generation,
        second.snapshots()["rust"].generation
    );
    assert_eq!(
        second.snapshots()["rust"].revision,
        1,
        "the destination is an unseeded session"
    );
    let events = take_s1_events_for_test(tree_frontier_store(&second));
    let hits = events
        .iter()
        .filter_map(|event| match event {
            S1Event::Hit(key) => Some(key.to_vec()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let keys = first_ids
        .iter()
        .map(|row| row.1.clone())
        .collect::<BTreeSet<_>>();
    assert_eq!(hits, keys, "{events:?}");
    assert_eq!(
        events.len(),
        keys.len(),
        "each crate must hit once without any exporter or summary derivation: {events:?}"
    );
    assert_eq!(tree_frontier_identities(&second), first_ids);
    assert_eq!(tree_frontier_answer(&second), answer);

    // A global hit has to leave an attested frontier in the destination, not
    // merely borrow the source session's row for this one wave.
    let snapshot = &second.snapshots()["rust"];
    let store = tree_frontier_store(&second);
    assert_tree_frontier_attestations(&second, &first_ids);
    let consumer: [u8; 32] = first_ids
        .iter()
        .find(|row| row.0 == "consumer")
        .unwrap()
        .1
        .clone()
        .try_into()
        .unwrap();
    take_s1_events_for_test(store);
    let report = store
        .reconcile_rust_crates_scoped_for_test(
            snapshot,
            CrateReconcileScope::Reached {
                crates: HashSet::from([consumer]),
                from_revision: snapshot.revision,
                created: Vec::new(),
            },
        )
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert!(events.contains(&S1Event::Hit(consumer)), "{events:?}");
    assert!(
        events.iter().all(|event| !matches!(
            event,
            S1Event::ExporterStarted(_) | S1Event::SummaryDeriveStarted(_)
        )),
        "{events:?}"
    );
    assert_eq!(tree_frontier_identities(&second), first_ids);
    assert_eq!(tree_frontier_answer(&second), answer);

    let cold = fixture.open(image, None);
    let semantic = |view: &PinnedTreeView| {
        tree_frontier_identities(view)
            .into_iter()
            .map(|(name, key, _, _, summary, output)| (name, key, summary, output))
            .collect::<Vec<_>>()
    };
    assert_eq!(semantic(&second), semantic(&cold));
    assert_eq!(tree_frontier_exports(&second), tree_frontier_exports(&cold));
    assert_eq!(tree_frontier_answer(&second), tree_frontier_answer(&cold));
}

#[test]
#[hardwon("#17142: GC can remove a cached Rust publication between lookup and publication")]
fn global_frontier_deleted_between_lookup_and_publication_fails_closed() {
    use brokk_bifrost_store::analyzer::store::rust_crates::frontier_publication_test_hook;
    use std::sync::atomic::{AtomicBool, Ordering};

    let fixture = TreeFrontierFixture::new();
    let budget = brokk_bifrost_analysis::analyzer::test_support::workspace_test_budget();
    let cache = SharedAnalyzerCache::open_shared(&fixture.root, &budget).unwrap();
    let image = fixture.image("pub struct Item;\n");
    let first = fixture.open(image.clone(), Some(&cache));
    let identities = tree_frontier_identities(&first);
    let consumer: [u8; 32] = identities
        .iter()
        .find(|row| row.0 == "consumer")
        .unwrap()
        .1
        .clone()
        .try_into()
        .unwrap();
    take_s1_events_for_test(tree_frontier_store(&first));
    let path = tree_frontier_store(&first).db_path().unwrap().to_path_buf();
    let fired = Arc::new(AtomicBool::new(false));
    let observed = fired.clone();
    let db_path = path.clone();
    let _guard = frontier_publication_test_hook::arm(path, consumer, move |frontier_id| {
        let mut conn = rusqlite::Connection::open(&db_path).unwrap();
        brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
        assert_eq!(
            conn.execute(
                "DELETE FROM rust_content_frontiers WHERE frontier_id=?1",
                [frontier_id]
            )
            .unwrap(),
            1
        );
        observed.store(true, Ordering::SeqCst);
    });
    let second = fixture.open(image.clone(), Some(&cache));
    assert!(
        fired.load(Ordering::SeqCst),
        "candidate must be removed after lookup"
    );
    let events = take_s1_events_for_test(tree_frontier_store(&second));
    assert!(
        events.contains(&S1Event::ExporterStarted(consumer)),
        "removed candidate must trigger fresh derivation: {events:?}"
    );
    assert_tree_frontier_attestations(&second, &tree_frontier_identities(&second));
    let fresh = fixture.open(image, None);
    assert_eq!(
        tree_frontier_exports(&second),
        tree_frontier_exports(&fresh)
    );
    assert_eq!(tree_frontier_answer(&second), tree_frontier_answer(&fresh));
}

#[test]
#[hardwon("#18682: a verified global incomplete summary must attest the destination frontier")]
#[expect(
    clippy::disallowed_methods,
    reason = "inspect incomplete summary and frontier binding"
)]
fn tree_view_global_incomplete_attestation_survives_next_reconciliation() {
    let fixture = TreeFrontierFixture::new();
    let budget = brokk_bifrost_analysis::analyzer::test_support::workspace_test_budget();
    let cache = SharedAnalyzerCache::open_shared(&fixture.root, &budget).unwrap();
    let image = fixture.image("pub struct Item; pub use missing::Unrelated;\n");
    let first = fixture.open(image.clone(), Some(&cache));
    let ids = tree_frontier_identities(&first);
    let leaf = ids.iter().find(|row| row.0 == "leaf").unwrap();
    let key: [u8; 32] = leaf.1.clone().try_into().unwrap();
    let complete: bool = tree_frontier_store(&first)
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT complete FROM resolution_unit_summaries WHERE summary_id=?1",
            [leaf.3],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!complete);
    assert_tree_frontier_attestations(&first, std::slice::from_ref(leaf));
    take_s1_events_for_test(tree_frontier_store(&first));
    let second = fixture.open(image, Some(&cache));
    assert_ne!(
        first.snapshots()["rust"].workspace_id,
        second.snapshots()["rust"].workspace_id
    );
    let store = tree_frontier_store(&second);
    let events = take_s1_events_for_test(store);
    assert!(events.contains(&S1Event::Hit(key)), "{events:?}");
    assert_tree_frontier_attestations(&second, std::slice::from_ref(leaf));
    let snapshot = &second.snapshots()["rust"];
    let report = store
        .reconcile_rust_crates_scoped_for_test(
            snapshot,
            CrateReconcileScope::Reached {
                crates: HashSet::from([key]),
                from_revision: snapshot.revision,
                created: Vec::new(),
            },
        )
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert!(events.contains(&S1Event::Hit(key)), "{events:?}");
    assert!(!events.iter().any(|e| matches!(e, S1Event::LegacyTopologyVerified(k) | S1Event::ExporterStarted(k) | S1Event::SummaryDeriveStarted(k) if *k == key)), "{events:?}");
}

#[test]
fn tree_view_fresh_session_rejects_stale_dependency_frontier() {
    let fixture = TreeFrontierFixture::new();
    let budget = brokk_bifrost_analysis::analyzer::test_support::workspace_test_budget();
    let cache = SharedAnalyzerCache::open_shared(&fixture.root, &budget).unwrap();
    let original = fixture.open(fixture.image("pub struct Item;\n"), Some(&cache));
    let old_ids = tree_frontier_identities(&original);
    let consumer_key: [u8; 32] = old_ids
        .iter()
        .find(|row| row.0 == "consumer")
        .unwrap()
        .1
        .clone()
        .try_into()
        .unwrap();
    let changed = fixture.image("pub struct Item;\npub struct Added;\n");
    take_s1_events_for_test(tree_frontier_store(&original));
    let reopened = fixture.open(changed.clone(), Some(&cache));
    assert_ne!(
        original.snapshots()["rust"].workspace_id,
        reopened.snapshots()["rust"].workspace_id
    );
    let events = take_s1_events_for_test(tree_frontier_store(&reopened));
    assert!(
        !events.contains(&S1Event::Hit(consumer_key)),
        "stale consumer frontier was accepted: {events:?}"
    );
    assert!(
        events.contains(&S1Event::ExporterStarted(consumer_key)),
        "changed dependency must rederive the consumer: {events:?}"
    );
    let cold = fixture.open(changed, None);
    let semantic = |view: &PinnedTreeView| {
        tree_frontier_identities(view)
            .into_iter()
            .map(|(name, key, _, _, summary, output)| (name, key, summary, output))
            .collect::<Vec<_>>()
    };
    assert_eq!(semantic(&reopened), semantic(&cold));
    let exports = tree_frontier_exports(&reopened);
    assert!(
        exports
            .iter()
            .any(|(name, _, _, export)| name == "middle" && export == "Added"),
        "updated glob export missing: {exports:?}"
    );
    assert_eq!(exports, tree_frontier_exports(&cold));
    assert_eq!(tree_frontier_answer(&reopened), tree_frontier_answer(&cold));
}

#[test]
fn tree_view_fresh_session_rejects_corrupt_global_frontier() {
    for (label, corrupt_sql) in [
        (
            "header",
            "UPDATE rust_content_frontiers SET captured_identities_digest=zeroblob(32) WHERE workspace_id=?1 AND consumer_unit=?2",
        ),
        (
            "unchanged provider reader keys",
            "UPDATE rust_frontier_reader_sets SET keys=jsonb('[]') WHERE reader_set_id=(SELECT r.reader_set_id FROM rust_frontier_readers_v2 r JOIN rust_frontier_providers p USING(provider_id) JOIN rust_content_frontiers f USING(frontier_id) WHERE f.workspace_id=?1 AND f.consumer_unit=?2 AND p.availability='present' LIMIT 1)",
        ),
        (
            "unchanged provider reader key count",
            "UPDATE rust_frontier_reader_sets SET key_count=key_count+1 WHERE reader_set_id=(SELECT r.reader_set_id FROM rust_frontier_readers_v2 r JOIN rust_frontier_providers p USING(provider_id) JOIN rust_content_frontiers f USING(frontier_id) WHERE f.workspace_id=?1 AND f.consumer_unit=?2 AND p.availability='present' LIMIT 1)",
        ),
    ] {
        let fixture = TreeFrontierFixture::new();
        let budget = brokk_bifrost_analysis::analyzer::test_support::workspace_test_budget();
        let cache = SharedAnalyzerCache::open_shared(&fixture.root, &budget).unwrap();
        let image = fixture.image("pub struct Item;\n");
        let original = fixture.open(image.clone(), Some(&cache));
        let old_ids = tree_frontier_identities(&original);
        let consumer_key: [u8; 32] = old_ids
            .iter()
            .find(|row| row.0 == "consumer")
            .unwrap()
            .1
            .clone()
            .try_into()
            .unwrap();
        let workspace_id = original.snapshots()["rust"]
            .workspace_id
            .as_str()
            .to_owned();
        let store = tree_frontier_store(&original);
        store
            .conn
            .execute_fixture(move |conn| {
                let changed =
                    conn.execute(corrupt_sql, params![workspace_id, consumer_key.as_slice()])?;
                assert_eq!(
                    changed, 1,
                    "{label}: fixture must corrupt a consumer candidate"
                );
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        take_s1_events_for_test(store);
        // The identical image keeps every provider's publication unchanged.
        let reopened = fixture.open(image.clone(), Some(&cache));
        let events = take_s1_events_for_test(tree_frontier_store(&reopened));
        assert!(
            !events.contains(&S1Event::Hit(consumer_key)),
            "{label}: corrupt candidate was accepted: {events:?}"
        );
        assert!(
            events.contains(&S1Event::ExporterStarted(consumer_key)),
            "{label}: corrupt candidate must fall back: {events:?}"
        );
        assert_no_tree_frontier(&reopened, &consumer_key);
        let cold = fixture.open(image, None);
        let semantic = |view: &PinnedTreeView| {
            tree_frontier_identities(view)
                .into_iter()
                .map(|(name, key, _, _, summary, output)| (name, key, summary, output))
                .collect::<Vec<_>>()
        };
        assert_eq!(semantic(&reopened), semantic(&cold), "{label}");
        assert_eq!(
            tree_frontier_exports(&reopened),
            tree_frontier_exports(&cold),
            "{label}"
        );
        assert_eq!(
            tree_frontier_answer(&reopened),
            tree_frontier_answer(&cold),
            "{label}"
        );
    }
}

// #18815: Rust listing omission variants in project.rs do not provide a
// publishable time/budget/cap stop. Exercise the real bounded-selection
// certificate and recovery to the complete tree instead.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "inspect persisted summary flags and selected package rows"
)]
fn bounded_rust_listing_s1_recovery_matches_fresh_tree() {
    use brokk_bifrost_analysis::revision_input::image::bounded_listing::{
        BoundedSets, GitTreeResolver,
    };
    use brokk_bifrost_core::analyzer::project::{
        BoundedTreeOmission, WorkspaceFileOmission, WorkspaceFileOmissionReason,
    };
    use brokk_bifrost_store::analyzer::store::resolution_selection::{
        SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
    };
    use brokk_bifrost_store::analyzer::store::rust_unit_summaries::rust_unit_package_rows;

    let fixture = TreeFrontierFixture::new();
    let files = [
        (
            "Cargo.toml",
            "[package]\nname='sample'\nversion='0.1.0'\nedition='2021'\n",
        ),
        ("src/lib.rs", "pub struct Item;\n"),
        (
            "src/bin/extra/main.rs",
            "mod hidden;\nuse hidden::added;\nfn main() { added(); }\n",
        ),
        ("src/bin/extra/hidden.rs", "pub fn added() {}\n"),
    ];
    let changes = files
        .iter()
        .map(|(path, source)| TreeChange::UpsertBytes {
            rel_path: (*path).into(),
            bytes: source.as_bytes().to_vec(),
            mode: 0o100644,
        })
        .collect::<Vec<_>>();
    let tree = SyntheticTreeBuilder::build(&fixture.objects, None, &changes).unwrap();
    let oid: git2::Oid = tree.into();
    let selected = ["Cargo.toml", "src/lib.rs"];
    let entries = fixture
        .objects
        .with_repository(|repo| {
            let tree = repo.find_tree(oid).unwrap();
            selected
                .iter()
                .map(|path| {
                    (
                        PathBuf::from(path),
                        tree.get_path(Path::new(path)).unwrap().id(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .unwrap();
    let record = BoundedTreeOmission::new(oid, selected.iter().map(|s| (*s).to_owned()));
    let mut expected_materialized: Vec<String> = selected.iter().map(|s| (*s).to_owned()).collect();
    expected_materialized.sort();
    expected_materialized.dedup();
    let expected_digest = record.digest();
    let resolver = GitTreeResolver::open(
        Arc::clone(&fixture.objects),
        BoundedSets {
            tree: oid,
            materialized: Arc::clone(record.materialized()),
            overlay_present: Arc::clone(record.overlay_present()),
            overlay_absent: Arc::clone(record.overlay_absent()),
            digest: record.digest(),
        },
    )
    .unwrap();
    let omissions = vec![WorkspaceFileOmission {
        directory_entries: None,
        link_target: None,
        path: PathBuf::new(),
        reason: WorkspaceFileOmissionReason::BoundedTree,
        bounded: Some(Arc::new(record.with_resolver(Arc::new(resolver)))),
    }];
    let partial = Arc::new(
        RevisionImageProject::from_bounded_tree(
            Arc::clone(&fixture.objects),
            tree,
            fixture.root.clone(),
            entries,
            omissions,
            HostExternalContext::default(),
            Some(fixture.root.clone()),
        )
        .unwrap(),
    );
    let whole = Arc::new(
        RevisionImageProject::from_tree(
            Arc::clone(&fixture.objects),
            tree,
            fixture.root.clone(),
            TreeScope::Whole,
            HostExternalContext::default(),
            Vec::new(),
            Some(fixture.root.clone()),
        )
        .unwrap(),
    );
    let budget = brokk_bifrost_analysis::analyzer::test_support::workspace_test_budget();
    let cache = SharedAnalyzerCache::open_shared(&fixture.root, &budget).unwrap();
    let first = fixture.open(partial.clone(), Some(&cache));
    let ids = tree_frontier_identities(&first);
    assert_eq!(ids.len(), 1, "{ids:?}");
    let key: [u8; 32] = ids[0].1.clone().try_into().unwrap();
    let inspect = |view: &PinnedTreeView| {
        let snapshot = &view.snapshots()["rust"];
        let store = tree_frontier_store(view);
        let summary = tree_frontier_identities(view)
            .into_iter()
            .find(|row| row.1 == key)
            .unwrap()
            .3;
        let conn = store.read_conn().unwrap();
        let flags: (bool, bool) = conn.query_row("SELECT s.complete,ctx.broad_complete FROM resolution_unit_summaries s JOIN rust_resolution_unit_summary_contexts ctx USING(summary_id) WHERE s.summary_id=?1", [summary], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
        let failures = store
            .rust_source_listing_failures(
                snapshot,
                brokk_bifrost_analysis::analyzer::store::rust_source_listing_derivation_identity(),
            )
            .unwrap()
            .unwrap();
        drop(conn);
        let bounded = store
            .rust_source_listing_bounded_record(
                snapshot,
                brokk_bifrost_analysis::analyzer::store::rust_source_listing_derivation_identity(),
            )
            .unwrap();
        let inventory = match store
            .open_selected_resolution_mount_inventory(
                &snapshot.workspace_id,
                view.snapshots(),
                &[SelectedResolutionLanguage::new(
                    "rust".to_owned(),
                    Language::Rust,
                )],
                &[],
                &brokk_bifrost_analysis::CancellationToken::new(),
            )
            .unwrap()
        {
            SelectedResolutionMountInventoryOutcome::Ready(inventory) => inventory,
            _ => panic!("inventory unavailable"),
        };
        let (rows, complete) = rust_unit_package_rows(inventory.connection(), snapshot, &key)
            .unwrap()
            .unwrap();
        (
            flags,
            failures,
            // Every field of each selected package row, so reuse cannot keep the path
            // while losing its selected blob or placement.
            rows.into_iter()
                .map(|r| {
                    (
                        r.rel_path,
                        r.package_components,
                        r.crate_name,
                        r.target_kind,
                        r.blob_oid,
                        r.is_root_member,
                        r.unplaced_by_selection,
                    )
                })
                .collect::<Vec<_>>(),
            complete,
            bounded,
        )
    };
    // The partial snapshot must keep the typed bounded-tree record its readers
    // need, not only the omission's diagnostic row.
    let assert_bounded_record = |inspected: &(
        _,
        _,
        _,
        _,
        Option<brokk_bifrost_store::analyzer::store::BoundedTreeRecord>,
    )| {
        let bounded = inspected.4.as_ref().expect("bounded-tree record persisted");
        assert_eq!(bounded.tree, oid.as_bytes(), "{bounded:?}");
        assert_eq!(bounded.digest, expected_digest, "{bounded:?}");
        assert_eq!(bounded.materialized, expected_materialized, "{bounded:?}");
    };
    let initial = inspect(&first);
    assert_eq!(initial.0, (true, false), "{initial:?}");
    assert!(
        initial
            .1
            .iter()
            .any(|(_, reason)| reason == "omission: BoundedTree"),
        "{initial:?}"
    );
    assert!(!initial.3, "{initial:?}");
    assert!(
        initial
            .2
            .iter()
            .any(|row| row.0 == "src/lib.rs" && row.4.is_some()),
        "{initial:?}"
    );
    assert_bounded_record(&initial);
    take_s1_events_for_test(tree_frontier_store(&first));
    let second = fixture.open(partial.clone(), Some(&cache));
    let events = take_s1_events_for_test(tree_frontier_store(&second));
    assert!(events.contains(&S1Event::Hit(key)), "{events:?}");
    // The whole partial state survives the warm hit, not only its flags.
    assert_eq!(inspect(&second), initial);
    drop(first);
    drop(second);
    drop(cache);
    let cache = SharedAnalyzerCache::open_shared(&fixture.root, &budget).unwrap();
    let reopened = fixture.open(partial, Some(&cache));
    let events = take_s1_events_for_test(tree_frontier_store(&reopened));
    assert!(events.contains(&S1Event::Hit(key)), "{events:?}");
    assert_eq!(inspect(&reopened), initial);
    let recovered = fixture.open(whole.clone(), Some(&cache));
    let events = take_s1_events_for_test(tree_frontier_store(&recovered));
    assert!(!events.contains(&S1Event::Hit(key)), "{events:?}");
    let fresh = fixture.open(whole.clone(), None);
    assert_eq!(
        tree_frontier_exports(&recovered),
        tree_frontier_exports(&fresh)
    );
    assert_eq!(inspect(&recovered), inspect(&fresh));
    assert!(inspect(&recovered).3);
    let semantic = |view: &PinnedTreeView| {
        tree_frontier_identities(view)
            .into_iter()
            .map(|(name, key, _, _, summary, output)| (name, key, summary, output))
            .collect::<Vec<_>>()
    };
    assert_eq!(semantic(&recovered), semantic(&fresh));
    let recovered_ids = tree_frontier_identities(&recovered);
    assert!(
        recovered_ids.iter().any(|row| row.0 == "extra"),
        "{recovered_ids:?}"
    );
    let exports = tree_frontier_exports(&recovered);
    assert!(
        exports
            .iter()
            .any(|(name, module, _, export)| name == "extra"
                && module == "crate::hidden"
                && export == "added"),
        "{exports:?}"
    );
    take_s1_events_for_test(tree_frontier_store(&recovered));
    let clean = fixture.open(whole, Some(&cache));
    let events = take_s1_events_for_test(tree_frontier_store(&clean));
    assert!(events.contains(&S1Event::Hit(key)), "{events:?}");
    assert!(inspect(&clean).3);
}
