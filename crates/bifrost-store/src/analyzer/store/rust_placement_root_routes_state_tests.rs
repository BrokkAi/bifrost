use super::*;
use incremental::{FileKey, Product, Products};

fn key(n: u8) -> UnitKey {
    [n; 32]
}

fn snapshot(revision: i64) -> WorkspaceSnapshotId {
    WorkspaceSnapshotId {
        workspace_id: super::super::WorkspaceId("a".repeat(64)),
        lang: "rust".into(),
        generation: super::super::GenerationId::from_persisted(0),
        revision,
    }
}

// Keep the production selection/witness DDL and its foreign keys and trigger;
// only the unrelated upstream tables are reduced to the columns these tests use.
fn database() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE rust_placement_root_route_seals (
           summary_id INTEGER NOT NULL, rel_path TEXT NOT NULL, blob_id INTEGER NOT NULL,
           authority_digest BLOB NOT NULL, derivation_identity BLOB, interior_digest BLOB,
           PRIMARY KEY(summary_id, rel_path, blob_id, authority_digest));
         CREATE TABLE rust_placement_root_route_publications (
           workspace_id TEXT NOT NULL, lang TEXT NOT NULL, generation INTEGER NOT NULL,
           revision INTEGER NOT NULL,
           PRIMARY KEY(workspace_id,lang,generation,revision));
         CREATE TABLE workspace_file_versions (
           workspace_id TEXT NOT NULL, lang TEXT NOT NULL, generation INTEGER NOT NULL,
           input_kind TEXT NOT NULL, rel_path TEXT NOT NULL, blob_oid TEXT,
           valid_from INTEGER NOT NULL, valid_until INTEGER);
         CREATE TABLE blobs(id INTEGER PRIMARY KEY, blob_oid TEXT, lang TEXT, generation INTEGER, parse_variant BLOB);
         CREATE TABLE source_fact_manifests(blob_id INTEGER PRIMARY KEY, publication_state TEXT, facts_version INTEGER, structural_format_identity BLOB);
         CREATE TABLE analysis_epochs(lang TEXT PRIMARY KEY,generation INTEGER);
         CREATE TABLE blob_meta(blob_id INTEGER PRIMARY KEY,is_complete INTEGER,source_facts_version INTEGER,publication_witness INTEGER);
         CREATE TABLE source_fact_readiness(blob_id INTEGER PRIMARY KEY,available INTEGER);
         CREATE TABLE surface_sets(set_id INTEGER PRIMARY KEY,blob_id INTEGER,list_digest BLOB,generation INTEGER,source_facts_version INTEGER,go_source_version INTEGER,producer_epoch TEXT,publication_witness INTEGER,fingerprint BLOB,admitted INTEGER NOT NULL DEFAULT 1,format_tag BLOB);
         CREATE TABLE resolution_fragment_interiors(blob_id INTEGER PRIMARY KEY, publication_state TEXT,
           producer_epoch TEXT, interior_digest BLOB);
         CREATE TABLE resolution_producer_epochs(lang TEXT PRIMARY KEY, producer_epoch TEXT);
         CREATE TABLE resolution_unit_summary_members(summary_id INTEGER, rel_path TEXT);
         CREATE TABLE resolution_unit_summary_placements(summary_id INTEGER);",
    )
    .unwrap();
    brokk_bifrost_core::cache_db::test_install_schema_objects(
        &conn,
        &[
            "rust_placement_root_route_selections",
            "rust_placement_root_route_witnesses",
            "rust_placement_root_route_seals_revoke_publications",
        ],
    );
    conn
}

fn authority() -> SelectedAuthority {
    let mut selected = SelectedAuthority {
        units: BTreeMap::new(),
        states: BTreeMap::new(),
        unavailable: BTreeMap::new(),
        derivation: key(90),
        digest: key(91),
    };
    for n in [1, 2, 3, 5] {
        selected.units.insert(
            key(n),
            UnitContext {
                summary: i64::from(n) * 100 + 1,
                edition_2015: false,
            },
        );
        selected
            .states
            .insert(key(n), (key(n + 10), "2021".into(), key(n + 20)));
    }
    selected
        .unavailable
        .insert(key(3), vec![(key(80), "unavailable".into())]);
    selected
}

fn product(summary: i64, blob: i64, digest: u8) -> Product {
    Product {
        summary,
        blob,
        digest: key(digest),
    }
}

fn seed_seal(conn: &Connection, path: &str, product: &Product) {
    conn.prepare_cached(
        "INSERT INTO rust_placement_root_route_seals(summary_id,rel_path,blob_id,authority_digest) VALUES(?1,?2,?3,?4)",
    )
    .unwrap()
    .execute(params![product.summary, path, product.blob, product.digest])
    .unwrap();
}

fn seed_selection(
    conn: &Connection,
    unit: UnitKey,
    path: &str,
    from: i64,
    until: Option<i64>,
    product: &Product,
) {
    conn.prepare_cached(
        "INSERT INTO rust_placement_root_route_selections
         VALUES(?1,'rust',0,?2,?3,?4,?5,?6,?7,?8)",
    )
    .unwrap()
    .execute(params![
        snapshot(1).workspace_id.as_str(),
        unit,
        path,
        from,
        until,
        product.summary,
        product.blob,
        product.digest
    ])
    .unwrap();
}

fn seed_witness(
    conn: &Connection,
    path: &str,
    product: &Product,
    unit: UnitKey,
    selected: &SelectedAuthority,
) {
    let witness = selected.consulted_state(&unit);
    let (state, summary_digest, edition, feature_projection_digest, unavailable_digest) =
        witness.columns();
    conn.prepare_cached(
        "INSERT INTO rust_placement_root_route_witnesses VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
    )
    .unwrap()
    .execute(params![
        product.summary,
        path,
        product.blob,
        product.digest,
        unit,
        state,
        summary_digest,
        edition,
        feature_projection_digest,
        unavailable_digest
    ])
    .unwrap();
}

fn fixture() -> (Connection, SelectedAuthority) {
    let conn = database();
    let selected = authority();
    let products = Products::from([
        ((key(1), "owner.rs".into()), product(101, 11, 31)),
        ((key(2), "sibling.rs".into()), product(201, 12, 32)),
    ]);
    for ((unit, path), product) in &products {
        seed_seal(&conn, path, product);
        seed_selection(&conn, *unit, path, 1, None, product);
        seed_witness(&conn, path, product, *unit, &selected);
    }
    let owner = &products[&(key(1), "owner.rs".into())];
    // Include a missing lookup: a later appearance must invalidate its reader.
    for dependency in [key(3), key(4)] {
        seed_witness(&conn, "owner.rs", owner, dependency, &selected);
    }
    (conn, selected)
}

fn files(paths: &[(u8, &str)]) -> BTreeSet<FileKey> {
    paths
        .iter()
        .map(|(unit, path)| (key(*unit), (*path).into()))
        .collect()
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16766: carried placement products trusted a foreign source format"
)]
fn carried_validation_avoids_placement_reads_and_finds_changed_or_damaged_files() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let conn = database();
    let selected = authority();
    let products = Products::from([
        ((key(1), "unchanged.rs".into()), product(101, 11, 31)),
        ((key(1), "changed.rs".into()), product(101, 12, 32)),
        ((key(1), "removed.rs".into()), product(101, 13, 33)),
        ((key(2), "damaged.rs".into()), product(201, 14, 34)),
        ((key(1), "foreign.rs".into()), product(101, 15, 35)),
    ]);
    let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
        crate::analyzer::Language::Rust,
    );
    let epoch = super::super::resolution::resolution_bundle_epoch(crate::analyzer::Language::Rust);
    conn.execute("INSERT INTO analysis_epochs VALUES('rust',0)", [])
        .unwrap();
    for ((unit, path), product) in &products {
        seed_seal(&conn, path, product);
        seed_selection(&conn, *unit, path, 1, None, product);
        conn.execute("UPDATE rust_placement_root_route_seals SET derivation_identity=?1,interior_digest=?2 WHERE summary_id=?3 AND rel_path=?4",
            params![selected.derivation, key(60), product.summary, path]).unwrap();
        conn.execute(
            "INSERT INTO blobs VALUES(?1,?2,'rust',0,x'')",
            params![product.blob, format!("blob{}", product.blob)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests VALUES(?1,'complete',?2,?3)",
            params![
                product.blob,
                identity.facts_version,
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_meta VALUES(?1,1,?2,7)",
            params![product.blob, identity.facts_version],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_readiness VALUES(?1,1)",
            [product.blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,list_digest,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,fingerprint,format_tag) VALUES(?1,?1,?2,0,?3,NULL,?4,7,zeroblob(32),?5)",
            params![
                product.blob,
                *RUST_SURFACE_LIST,
                identity.facts_version,
                epoch,
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors VALUES(?1,'complete',?2,?3)",
            params![product.blob, epoch, key(60)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from,valid_until) VALUES(?1,'rust',0,'source',?2,?3,1,?4)",
            params![
                snapshot(1).workspace_id.as_str(),
                path,
                format!("blob{}", product.blob),
                if path == "changed.rs" || path == "removed.rs" {
                    Some(2)
                } else {
                    None
                }
            ],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO resolution_producer_epochs VALUES('rust',?1)",
        [epoch],
    )
    .unwrap();
    conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from,valid_until) VALUES(?1,'rust',0,'source','changed.rs','replacement',2,NULL)",
        [snapshot(1).workspace_id.as_str()]).unwrap();
    conn.execute(
        "UPDATE resolution_fragment_interiors SET publication_state='building' WHERE blob_id=14",
        [],
    )
    .unwrap();
    let marker =
        brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity::TOKENIZED_MARKER;
    let foreign_version = if identity.witness.is_some() {
        identity.facts_version
    } else {
        marker + identity.facts_version
    };
    let foreign_witness: [u8; 32] = if identity.witness == Some([0x5a; 32]) {
        [0x5b; 32]
    } else {
        [0x5a; 32]
    };
    conn.execute("UPDATE source_fact_manifests SET facts_version=?1,structural_format_identity=?2 WHERE blob_id=15",params![foreign_version,foreign_witness.as_slice()]).unwrap();
    conn.execute(
        "UPDATE blob_meta SET source_facts_version=?1 WHERE blob_id=15",
        [foreign_version],
    )
    .unwrap();
    conn.execute(
        "UPDATE surface_sets SET source_facts_version=?1,format_tag=?2 WHERE blob_id=15",
        params![foreign_version, foreign_witness.as_slice()],
    )
    .unwrap();
    conn.authorizer(Some(|context: AuthContext<'_>| match context.action {
        AuthAction::Read {
            table_name: "resolution_unit_summary_members" | "resolution_unit_summary_placements",
            ..
        } => Authorization::Deny,
        _ => Authorization::Allow,
    }))
    .unwrap();
    let mut dirty = BTreeSet::new();
    incremental::validate_carried(&conn, &snapshot(2), 1, &selected, &products, &mut dirty)
        .unwrap();
    assert_eq!(
        dirty,
        files(&[
            (1, "changed.rs"),
            (1, "removed.rs"),
            (2, "damaged.rs"),
            (1, "foreign.rs")
        ])
    );
}

#[test]
fn consulted_witness_tuple_and_digest_cover_selected_unavailable_and_absent() {
    let conn = database();
    let product = product(101, 11, 31);
    seed_seal(&conn, "owner.rs", &product);
    let mut selected = authority();
    selected
        .unavailable
        .insert(key(4), vec![(key(81), "z".into()), (key(80), "a".into())]);
    let original = selected.unit_state_digest(&key(4));
    selected.unavailable.get_mut(&key(4)).unwrap().reverse();
    assert_eq!(
        selected.unit_state_digest(&key(4)),
        original,
        "order is canonical"
    );
    for unit in [key(1), key(3), key(4), key(6)] {
        seed_witness(&conn, "owner.rs", &product, unit, &selected);
    }
    type WitnessRow = (
        Vec<u8>,
        String,
        Option<Vec<u8>>,
        Option<String>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    );
    let rows: Vec<WitnessRow> = conn
        .prepare("SELECT consulted_unit_key,state,summary_digest,edition,feature_projection_digest,unavailable_digest FROM rust_placement_root_route_witnesses ORDER BY consulted_unit_key")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)))
        .unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(
        rows[0],
        (
            key(1).to_vec(),
            "selected".into(),
            Some(key(11).to_vec()),
            Some("2021".into()),
            Some(key(21).to_vec()),
            None
        )
    );
    assert_eq!(rows[1].1, "selected");
    assert!(
        rows[1].5.is_some(),
        "selected can retain unavailable configurations"
    );
    assert_eq!(rows[2].1, "unavailable");
    assert!(rows[2].2.is_none() && rows[2].3.is_none() && rows[2].4.is_none());
    assert!(rows[2].5.is_some());
    assert_eq!(
        rows[3],
        (key(6).to_vec(), "absent".into(), None, None, None, None)
    );
    selected.unavailable.get_mut(&key(4)).unwrap()[0]
        .1
        .push('!');
    assert_ne!(
        selected.unit_state_digest(&key(4)),
        original,
        "reason changes the identity"
    );
}

#[test]
fn changed_unit_states_invalidate_only_consulting_file_groups() {
    let (conn, old) = fixture();
    let check = |label: &str,
                 current: SelectedAuthority,
                 owners: BTreeSet<UnitKey>,
                 dirty: BTreeSet<FileKey>| {
        let actual = incremental::affected(&conn, &snapshot(2), 1, &old, &current).unwrap();
        assert_eq!(actual, (owners, dirty), "{label}");
    };
    let owner_file = files(&[(1, "owner.rs")]);

    // Each mutation starts from an independent selected snapshot.
    let mut current = authority();
    current.states.get_mut(&key(3)).unwrap().2 = key(77);
    current.digest = key(92);
    check("feature", current, BTreeSet::new(), owner_file.clone());

    for edition in ["2015", "2018", "2024"] {
        let mut current = authority();
        current.states.get_mut(&key(3)).unwrap().1 = edition.into();
        current.units.get_mut(&key(3)).unwrap().edition_2015 = edition == "2015";
        current.digest = key(92);
        check(edition, current, BTreeSet::new(), owner_file.clone());
    }

    let mut current = authority();
    current.unavailable.get_mut(&key(3)).unwrap()[0].0 = key(81);
    current.digest = key(92);
    check(
        "unavailable configuration",
        current,
        BTreeSet::new(),
        owner_file.clone(),
    );

    let mut current = authority();
    current.unavailable.get_mut(&key(3)).unwrap()[0].1 = "different reason".into();
    current.digest = key(92);
    check(
        "unavailable reason",
        current,
        BTreeSet::new(),
        owner_file.clone(),
    );

    let mut current = authority();
    current.units.insert(
        key(4),
        UnitContext {
            summary: 401,
            edition_2015: false,
        },
    );
    current
        .states
        .insert(key(4), (key(14), "2021".into(), key(24)));
    current.digest = key(92);
    check(
        "absent to present",
        current,
        BTreeSet::from([key(4)]),
        owner_file.clone(),
    );

    let mut current = authority();
    current.units.remove(&key(3));
    current.states.remove(&key(3));
    current.unavailable.remove(&key(3));
    current.digest = key(92);
    check(
        "removed unit",
        current,
        BTreeSet::from([key(3)]),
        owner_file.clone(),
    );

    let mut current = authority();
    current.units.get_mut(&key(1)).unwrap().summary = 102;
    current.states.get_mut(&key(1)).unwrap().0 = key(78);
    current.digest = key(92);
    check(
        "owner summary retarget",
        current,
        BTreeSet::from([key(1)]),
        owner_file,
    );

    let mut current = authority();
    current.states.get_mut(&key(5)).unwrap().2 = key(79);
    current.digest = key(92);
    check(
        "unconsulted unit",
        current,
        BTreeSet::new(),
        BTreeSet::new(),
    );
    check("unchanged", authority(), BTreeSet::new(), BTreeSet::new());
}

fn seed_certificate(conn: &Connection, revision: i64) {
    conn.prepare_cached(
        "INSERT INTO rust_placement_root_route_publications VALUES(?1,'rust',0,?2)",
    )
    .unwrap()
    .execute(params![snapshot(1).workspace_id.as_str(), revision])
    .unwrap();
}

fn intervals(conn: &Connection) -> Vec<(i64, Option<i64>, i64)> {
    conn.prepare_cached("SELECT valid_from,valid_until,summary_id FROM rust_placement_root_route_selections ORDER BY valid_from,rowid")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn historical_install_splits_only_before_the_next_certificate() {
    let conn = database();
    let old = product(101, 11, 31);
    let replacement = product(102, 12, 32);
    seed_seal(&conn, "owner.rs", &old);
    seed_seal(&conn, "owner.rs", &replacement);
    seed_selection(&conn, key(1), "owner.rs", 1, None, &old);
    seed_certificate(&conn, 10);
    seed_certificate(&conn, 15);
    let products = Products::from([((key(1), "owner.rs".into()), replacement)]);
    let _scope = sealed_families::Scope::new(&conn, sealed_families::Owner::UnitSummary);
    incremental::install(&conn, &snapshot(5), &products).unwrap();
    assert_eq!(
        intervals(&conn),
        vec![(1, Some(5), 101), (5, Some(10), 102), (10, None, 101)]
    );
    let certificates: Vec<i64> = conn
        .prepare("SELECT revision FROM rust_placement_root_route_publications ORDER BY revision")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(certificates, vec![10, 15]);
    let before = conn.total_changes();
    incremental::install(&conn, &snapshot(5), &products).unwrap();
    assert_eq!(
        conn.total_changes(),
        before,
        "identical selection must not write"
    );
    assert_eq!(
        intervals(&conn),
        vec![(1, Some(5), 101), (5, Some(10), 102), (10, None, 101)]
    );
}

#[test]
fn same_revision_replacements_preserve_empty_versions_without_deletes() {
    let conn = database();
    let a = product(101, 11, 31);
    let b = product(102, 12, 32);
    seed_seal(&conn, "owner.rs", &a);
    seed_seal(&conn, "owner.rs", &b);
    seed_selection(&conn, key(1), "owner.rs", 5, None, &a);
    conn.execute_batch("CREATE TRIGGER no_publication_delete BEFORE DELETE ON rust_placement_root_route_selections BEGIN SELECT RAISE(ABORT,'publication deleted selection'); END;").unwrap();
    let _scope = sealed_families::Scope::new(&conn, sealed_families::Owner::UnitSummary);
    let selected = |product| Products::from([((key(1), "owner.rs".into()), product)]);
    incremental::install(&conn, &snapshot(5), &selected(b.clone())).unwrap();
    incremental::install(&conn, &snapshot(5), &selected(a.clone())).unwrap();
    assert_eq!(
        intervals(&conn),
        vec![(5, Some(5), 101), (5, Some(5), 102), (5, None, 101)]
    );
    let changes = conn.total_changes();
    incremental::install(&conn, &snapshot(5), &selected(a)).unwrap();
    assert_eq!(
        conn.total_changes(),
        changes,
        "empty rows do not obstruct a no-op"
    );
    let live: Vec<i64> = conn.prepare("SELECT summary_id FROM rust_placement_root_route_selections WHERE valid_from<=5 AND (valid_until IS NULL OR 5<valid_until)").unwrap()
        .query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(live, vec![101]);
}

#[test]
fn historical_replacement_preserves_old_empty_rows_and_later_selection() {
    let conn = database();
    let a = product(101, 11, 31);
    let b = product(102, 12, 32);
    seed_seal(&conn, "owner.rs", &a);
    seed_seal(&conn, "owner.rs", &b);
    seed_selection(&conn, key(1), "owner.rs", 1, Some(7), &a);
    seed_selection(&conn, key(1), "owner.rs", 7, Some(7), &a);
    seed_selection(&conn, key(1), "owner.rs", 7, None, &b);
    seed_certificate(&conn, 10);
    conn.execute_batch("CREATE TRIGGER no_publication_delete BEFORE DELETE ON rust_placement_root_route_selections BEGIN SELECT RAISE(ABORT,'publication deleted selection'); END;").unwrap();
    let _scope = sealed_families::Scope::new(&conn, sealed_families::Owner::UnitSummary);
    let products = Products::from([((key(1), "owner.rs".into()), a)]);
    incremental::install(&conn, &snapshot(5), &products).unwrap();
    assert_eq!(
        intervals(&conn),
        vec![
            (1, Some(5), 101),
            (5, Some(10), 101),
            (7, Some(7), 101),
            (7, Some(7), 102),
            (10, None, 102)
        ]
    );
    let later: i64 = conn.query_row("SELECT summary_id FROM rust_placement_root_route_selections WHERE valid_from<=10 AND (valid_until IS NULL OR 10<valid_until)", [], |row| row.get(0)).unwrap();
    assert_eq!(later, 102);
    let changes = conn.total_changes();
    incremental::install(&conn, &snapshot(5), &products).unwrap();
    assert_eq!(conn.total_changes(), changes);
}

#[test]
fn historical_removal_preserves_later_certificate_and_selection() {
    let conn = database();
    let old = product(101, 11, 31);
    seed_seal(&conn, "owner.rs", &old);
    seed_selection(&conn, key(1), "owner.rs", 1, None, &old);
    seed_certificate(&conn, 10);
    let _scope = sealed_families::Scope::new(&conn, sealed_families::Owner::UnitSummary);
    incremental::install(&conn, &snapshot(5), &Products::new()).unwrap();
    assert_eq!(intervals(&conn), vec![(1, Some(5), 101), (10, None, 101)]);
    let certificate: i64 = conn
        .query_row(
            "SELECT revision FROM rust_placement_root_route_publications",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(certificate, 10);
    let before = conn.total_changes();
    incremental::install(&conn, &snapshot(5), &Products::new()).unwrap();
    assert_eq!(
        conn.total_changes(),
        before,
        "repeated absence must not write"
    );
}

#[test]
fn prior_authority_survives_discovery_marker_advance() {
    let mut conn = Connection::open_in_memory().unwrap();
    brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
    super::super::rust_unit_summaries::register_digest_functions(&conn).unwrap();
    let prior = snapshot(1);
    let current = snapshot(2);
    let token = crate::CancellationToken::new();
    super::super::rust_feature_projections::tests::seed_summary(&conn, &prior, 1, key(1), "lib");
    super::super::rust_feature_projections::tests::seed_discovery(
        &conn,
        &prior,
        &[(key(1), "Cargo.toml")],
    );
    let selected = selected_authority(&conn, &prior, &token).unwrap().unwrap();
    conn.execute(
        "INSERT INTO rust_placement_root_route_publications VALUES(?1,'rust',?2,?3,?4,?5,?6,0)",
        params![
            prior.workspace_id.as_str(),
            prior.generation.0,
            prior.revision,
            revision_incarnation(&conn, &prior).unwrap().unwrap(),
            selected.derivation,
            selected.digest
        ],
    )
    .unwrap();
    conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',?2,?3)",
        params![current.workspace_id.as_str(),current.generation.0,current.revision]).unwrap();
    super::super::rust_feature_projections::tests::seed_discovery(
        &conn,
        &current,
        &[(key(1), "Cargo.toml")],
    );
    assert!(
        selected_authority(&conn, &prior, &token).unwrap().is_none(),
        "discovery moved"
    );
    let current_authority = selected_authority(&conn, &current, &token)
        .unwrap()
        .unwrap();
    let (revision, old, products) = incremental::base(&conn, &current, &current_authority, &token)
        .unwrap()
        .expect("retained summary must reconstruct prior authority");
    assert_eq!(revision, 1);
    assert_eq!(old.digest, selected.digest);
    assert!(products.is_empty());
    assert!(matches!(
        publish(
            &conn,
            &current,
            revision_incarnation(&conn, &current).unwrap(),
            &token,
            &RetentionBudget::for_tests()
        )
        .unwrap(),
        RootRoutePublication::Settled
    ));

    // Same-revision reuse uses the already selected authority, even when an
    // imported/seeded product has no historical configuration read.
    conn.execute(
        "DELETE FROM resolution_unit_summary_reads WHERE summary_id=1",
        [],
    )
    .unwrap();
    let (revision, same, _) = incremental::base(&conn, &current, &current_authority, &token)
        .unwrap()
        .expect("matching same-revision certificate is reusable");
    assert_eq!(revision, 2);
    assert_eq!(same.digest, current_authority.digest);
    let mut wrong = current_authority.clone();
    wrong.digest = [8; 32];
    assert!(
        incremental::base(&conn, &current, &wrong, &token)
            .unwrap()
            .is_none()
    );

    // Earlier revisions still require a complete reconstructed authority.
    conn.execute(
        "DELETE FROM rust_placement_root_route_publications WHERE revision=2",
        [],
    )
    .unwrap();
    assert!(
        incremental::base(&conn, &current, &current_authority, &token)
            .unwrap()
            .is_none()
    );
}
