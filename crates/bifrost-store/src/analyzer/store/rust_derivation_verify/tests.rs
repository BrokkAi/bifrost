//! Consistency and closed-world tests of the read spec and the id registry.
//! The tests that need a derived corpus run in `brokk-bifrost-tools`
//! (`engine_tests::rust_derivation_verify`).
use std::collections::BTreeSet;

use rusqlite::Connection;

use super::IdSpace;
use super::id_registry::{ID_COLUMNS, IdKind, JSON_COLUMNS, OUTPUT_FAMILIES};
use super::input_spec::{INPUT_SPEC, LogicalKey, OTHER_INPUT_FAMILIES, OTHER_INPUTS};
use super::recorder::{AttemptRecorder, ReadEvent, ReadSet, unlisted_reads};
use crate::analyzer::store::rust_unit_summaries::staged::{RELATIONS, SPOOL_ONLY};
use crate::analyzer::store::{AnalyzerStore, WorkspaceSnapshots};

/// Run `f` on a connection over an empty store whose TEMP schema is the
/// derivation's.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (schema test); must not produce answers"
)]
fn with_temp_schema<T>(f: impl FnOnce(&Connection) -> T) -> T {
    let dir = tempfile::tempdir().unwrap();
    let store = AnalyzerStore::open_persistent(&dir.path().join("cache.sqlite")).unwrap();
    let conn = store
        .read_conn_for_workspace(&WorkspaceSnapshots::default())
        .unwrap();
    crate::analyzer::store::sealed_families::Fixture::new(&conn);
    crate::analyzer::store::rust_crates::prepare_pin_context(&conn).unwrap();
    f(&conn)
}

fn columns(conn: &Connection, schema: &str, relation: &str) -> Vec<(String, String)> {
    conn.prepare(&format!(
        "SELECT name, type FROM pragma_table_info('{relation}', '{schema}')"
    ))
    .unwrap()
    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

#[test]
fn input_spec_matches_the_schema() {
    with_temp_schema(|conn| {
        let mut names = BTreeSet::new();
        let mut problems = Vec::new();
        for relation in INPUT_SPEC {
            if !names.insert(relation.name) {
                problems.push(format!("{} is listed twice", relation.name));
            }
            let live = columns(conn, "main", relation.name);
            if live.is_empty() {
                problems.push(format!("{} is not a relation of the schema", relation.name));
                continue;
            }
            let has = |name: &str| live.iter().any(|(column, _)| column == name);
            for key in relation.blob_key {
                if !has(key) {
                    problems.push(format!("{}.{key} (blob key) does not exist", relation.name));
                }
            }
            let mut flagged = Vec::new();
            for column in relation.columns {
                if !has(column.name) {
                    problems.push(format!("{}.{} does not exist", relation.name, column.name));
                }
                if column.logical_key {
                    flagged.push(column.name);
                }
            }
            let listed: Vec<&str> = match relation.logical_key {
                LogicalKey::Columns(columns) => columns.to_vec(),
                LogicalKey::None => Vec::new(),
            };
            if listed != flagged {
                problems.push(format!(
                    "{}: logical key {listed:?} is not the flagged columns {flagged:?}",
                    relation.name
                ));
            }
            // A table reads itself; a view reads its footprint and itself.
            let (read, _) = crate::analyzer::store::connection_authorizer::record_accesses(
                conn,
                &format!("SELECT * FROM main.{}", relation.name),
            );
            let expected: BTreeSet<String> = relation
                .view_footprint
                .iter()
                .map(|name| (*name).to_owned())
                .chain([relation.name.to_owned()])
                .collect();
            if read != expected {
                problems.push(format!(
                    "{}: reading it touches {read:?}, its footprint says {expected:?}",
                    relation.name
                ));
            }
            for footprint in relation.view_footprint {
                if !INPUT_SPEC.iter().any(|other| other.name == *footprint) {
                    problems.push(format!(
                        "{}: footprint relation {footprint} is not in the spec",
                        relation.name
                    ));
                }
            }
        }
        for (name, _) in OTHER_INPUTS {
            if columns(conn, "main", name).is_empty() {
                problems.push(format!("other input {name} is not a relation"));
            }
            if names.contains(name) {
                problems.push(format!("{name} is both an input and an other input"));
            }
        }
        for (prefix, _) in OTHER_INPUT_FAMILIES {
            let members: Vec<String> = conn
                .prepare("SELECT name FROM main.sqlite_schema WHERE type IN ('table','view') AND name LIKE ?1 || '%'")
                .unwrap()
                .query_map([prefix], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            if members.is_empty() {
                problems.push(format!("no relation has the family prefix {prefix}"));
            }
            for member in members {
                if names.contains(member.as_str()) {
                    problems.push(format!("{member} is both an input and an other input"));
                }
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    });
}

#[test]
fn the_recorder_check_is_whole_relation() {
    let event = |relation: &str, column: &str| ReadEvent {
        relation: relation.to_owned(),
        column: column.to_owned(),
        accessor: String::new(),
    };
    let reads: BTreeSet<ReadEvent> = [
        // Listed: an input relation and column, a column-less read, an other input.
        event("source_declarations", "start_byte"),
        event("source_declarations", ""),
        event("blobs", "id"),
        event("rust_resolution_unit_summary_versions", "summary_id"),
        event("sqlite_schema", "name"),
        // Not listed: a relation, and a column of a listed relation.
        event("workspace_file_versions", "blob_oid"),
        event("source_declarations", "no_such_column"),
    ]
    .into();
    assert_eq!(
        unlisted_reads(&reads),
        vec![
            event("source_declarations", "no_such_column"),
            event("workspace_file_versions", "blob_oid"),
        ]
    );
}

#[test]
fn recorder_rejects_actual_unlisted_main_column_read() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE source_declarations(start_byte INTEGER, unlisted INTEGER);
         INSERT INTO source_declarations VALUES (12, 34);",
    )
    .unwrap();
    let recorder = AttemptRecorder::install(&conn).unwrap();
    let value: i64 = conn
        .query_row("SELECT unlisted FROM main.source_declarations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(value, 34);
    let log = ReadSet::default();
    let error = recorder.finish(&log).unwrap_err().to_string();
    assert!(
        error.contains("source_declarations") && error.contains("unlisted"),
        "{error}"
    );
}

fn is_integer(declared: &str) -> bool {
    declared.to_ascii_uppercase().contains("INT")
}

#[test]
fn every_integer_column_of_an_output_family_is_registered() {
    let declared = |family: &str| -> &'static str {
        RELATIONS
            .iter()
            .chain(SPOOL_ONLY.iter())
            .find(|(name, _)| *name == family)
            .unwrap_or_else(|| panic!("{family} is not a spool family"))
            .1
    };
    let mut unregistered = Vec::new();
    let mut live = BTreeSet::new();
    for family in OUTPUT_FAMILIES {
        // The declarations are engine constants, not source text.
        for column in declared(family).split(',') {
            let mut parts = column.split_whitespace();
            let (name, kind) = (parts.next().unwrap(), parts.next().unwrap());
            if is_integer(kind) {
                live.insert((family.to_string(), name.to_string()));
                if super::id_registry::registered(family, name).is_none() {
                    unregistered.push(format!("{family}.{name}"));
                }
            }
        }
    }
    assert!(unregistered.is_empty(), "register: {unregistered:#?}");
    let stale: Vec<_> = ID_COLUMNS
        .iter()
        .filter(|entry| !entry.relation.starts_with("cr_"))
        .filter(|entry| !live.contains(&(entry.relation.to_owned(), entry.column.to_owned())))
        .map(|entry| format!("{}.{}", entry.relation, entry.column))
        .collect();
    assert!(
        stale.is_empty(),
        "registered but not an INTEGER output column: {stale:#?}"
    );
}

/// Native scope 0 is the module owner's scope when the owner is synthetic
/// (blob 0) and an ordinary scope of a file otherwise; the output families and
/// gap documents decide by the same blob.
#[test]
fn native_scope_zero_is_real_unless_its_owner_is_synthetic() {
    use super::id_registry::{IntegerLeaf, id_kind, json_column};
    use super::rename::rename_value;
    let shift = |space: IdSpace, _: Option<i64>, value: i64| value + 100 * (space as i64 + 1);
    let native = shift(IdSpace::NativeScope, None, 0);
    for (relation, column, blob) in [
        ("imports", "binder_scope", "blob_id"),
        ("globs", "binder_scope", "blob_id"),
        ("binding_owners", "native_scope", "blob_id"),
        ("binding_provenance", "binder_scope", "blob_id"),
        (
            "binding_provenance",
            "provider_binder_scope",
            "provider_blob_id",
        ),
    ] {
        let kind = id_kind(relation, column);
        assert_eq!(
            rename_value(kind, Some(5), 0, Some("5"), &shift),
            native,
            "{relation}.{column} in file 5"
        );
        assert_eq!(
            rename_value(kind, None, 0, Some("0"), &shift),
            0,
            "{relation}.{column} of a synthetic owner ({blob})"
        );
        assert_eq!(
            rename_value(kind, None, -1, Some("0"), &shift),
            -1,
            "{relation}.{column}: the extern prelude"
        );
        assert!(
            kind.accepts(0, Some("5")) && kind.accepts(-7, Some("5")),
            "{relation}.{column}"
        );
    }
    // The gap document decides by its own member blob.
    let leaf = |blob: &str| IntegerLeaf {
        path: "$.binder_scope".into(),
        key: "binder_scope".into(),
        value: 0,
        siblings: vec![("member_blob".into(), blob.into())],
    };
    let gaps = json_column("gaps", "detail").unwrap();
    assert_eq!(
        rename_value(leaf("5").kind_in(gaps).unwrap(), Some(5), 0, None, &shift),
        native
    );
    assert_eq!(
        rename_value(leaf("0").kind_in(gaps).unwrap(), None, 0, None, &shift),
        0
    );
}

/// The spaces a kind can hold, arms included.
fn spaces_of(kind: IdKind) -> Vec<IdSpace> {
    match kind {
        IdKind::Space(space) | IdKind::SpaceOrSentinel(space, _) | IdKind::Signed { space, .. } => {
            vec![space]
        }
        IdKind::Tagged {
            arms, otherwise, ..
        } => arms
            .iter()
            .flat_map(|(_, kind)| spaces_of(*kind))
            .chain(spaces_of(*otherwise))
            .collect(),
        _ => Vec::new(),
    }
}

#[test]
fn every_per_blob_dense_id_names_its_owning_blob() {
    use super::id_registry::BlobOwner;
    with_temp_schema(|conn| {
        let mut problems = Vec::new();
        for entry in ID_COLUMNS {
            let per_blob = spaces_of(entry.kind)
                .iter()
                .any(|space| *space != IdSpace::Blob);
            let named = |column: &str| {
                let live: Vec<String> = if entry.relation.starts_with("cr_") {
                    columns(conn, "temp", entry.relation)
                        .into_iter()
                        .map(|(n, _)| n)
                        .collect()
                } else {
                    super::id_registry::output_columns(entry.relation)
                };
                live.iter().any(|name| name == column)
            };
            match (per_blob, entry.owner) {
                (false, BlobOwner::Independent) => {}
                (false, owner) => problems.push(format!(
                    "{}.{} holds no per-blob id but names the owner {owner:?}",
                    entry.relation, entry.column
                )),
                (true, BlobOwner::Independent) => problems.push(format!(
                    "{}.{} holds a per-blob dense id and names no owning blob",
                    entry.relation, entry.column
                )),
                (true, BlobOwner::Column(column) | BlobOwner::SourcePath(column)) => {
                    if !named(column) {
                        problems.push(format!(
                            "{}.{}: owner column {column} is not a column of the relation",
                            entry.relation, entry.column
                        ));
                    }
                }
            }
        }
        for json in JSON_COLUMNS {
            for leaf in json.leaves {
                let per_blob = spaces_of(leaf.kind)
                    .iter()
                    .any(|space| *space != IdSpace::Blob);
                if per_blob == (leaf.owner == BlobOwner::Independent) {
                    problems.push(format!(
                        "{}.{} leaf {}: per-blob {per_blob} but owner {:?}",
                        json.relation, json.column, leaf.key, leaf.owner
                    ));
                }
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
    });
}

mod parity_tests {
    use std::ffi::OsStr;
    use std::num::NonZeroU64;

    use rusqlite::Connection;
    use rusqlite::types::Value;

    use super::super::id_registry::output_columns;
    use super::super::parity::{
        BlobNames, Cell, LogicalRelation, MultisetDigest, diff, resolve_references, translate_cell,
    };
    use super::super::verify::{VerifyMode, parse_mode, sampled, scope_for_test};

    /// A store stand-in that knows blobs by id: `blobs[i] = (id, oid)`.
    fn blob_table(blobs: &[(i64, &str)]) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(id INTEGER PRIMARY KEY, blob_oid TEXT, lang TEXT,
                                generation INTEGER, parse_variant BLOB);",
        )
        .unwrap();
        for (id, oid) in blobs {
            conn.execute(
                "INSERT INTO blobs VALUES(?1, ?2, 'rust', 1, x'')",
                rusqlite::params![id, oid],
            )
            .unwrap();
        }
        conn
    }

    /// A family with the given cells and every other column NULL.
    fn family(conn: &Connection, name: &str, rows: &[&[(&str, Value)]]) -> LogicalRelation {
        let columns = output_columns(name);
        let mut blobs = BlobNames::new(conn);
        let rows = rows
            .iter()
            .map(|cells| {
                columns
                    .iter()
                    .map(|column| {
                        let value = cells
                            .iter()
                            .find(|(candidate, _)| candidate == column)
                            .map_or(Value::Null, |(_, value)| value.clone());
                        translate_cell(name, column, value, &mut blobs).unwrap()
                    })
                    .collect()
            })
            .collect();
        LogicalRelation::new(name, columns, rows)
    }

    fn text(value: &str) -> Value {
        Value::Text(value.to_owned())
    }

    fn equal(left: Vec<LogicalRelation>, right: Vec<LogicalRelation>) -> bool {
        let (mut left, mut right) = (left, right);
        resolve_references(&mut left);
        resolve_references(&mut right);
        diff(left, right).is_empty()
    }

    #[test]
    fn the_switch_parses_off_all_and_every_nth() {
        let parse = |value: Option<&str>| parse_mode(value.map(OsStr::new));
        assert_eq!(parse(None), Ok(VerifyMode::Off));
        assert_eq!(parse(Some("off")), Ok(VerifyMode::Off));
        assert_eq!(parse(Some("all")), Ok(VerifyMode::Every(NonZeroU64::MIN)));
        assert_eq!(
            parse(Some("4")),
            Ok(VerifyMode::Every(NonZeroU64::new(4).unwrap()))
        );
        assert!(parse(Some("0")).is_err());
        assert!(parse(Some("often")).is_err());
    }

    #[test]
    fn the_diff_lists_every_surplus_row_with_its_multiplicity() {
        let conn = blob_table(&[]);
        let row = |name: &str| [("module_path", text("crate")), ("name", text(name))];
        let left = family(&conn, "exports", &[&row("a"), &row("a"), &row("b")]);
        let right = family(&conn, "exports", &[&row("a"), &row("c")]);
        let diffs = diff(vec![left], vec![right]);
        assert_eq!(diffs.len(), 1);
        let rendered = diffs[0].to_string();
        assert!(rendered.contains("candidate only x1"), "{rendered}");
        assert!(rendered.contains("fresh only x1"), "{rendered}");
        assert_eq!(diffs[0].only_in_candidate.len(), 2, "{rendered}");
        assert_eq!(diffs[0].only_in_fresh.len(), 1, "{rendered}");
    }

    /// Allocation is normalized away and a one-cell difference in each kind of
    /// column is detected.
    #[test]
    fn parity_normalizes_allocation_and_detects_a_difference_in_every_kind() {
        let one = blob_table(&[(1, "aa"), (2, "bb")]);
        // The same contents republished under other row ids.
        let renumbered = blob_table(&[(7, "aa"), (9, "bb")]);
        let export = |blob: i64, site: i64, name: &str| {
            [
                ("module_path", text("crate")),
                ("name", text(name)),
                ("declaration_blob_id", Value::Integer(blob)),
                ("declaration_site", Value::Integer(site)),
            ]
        };
        let base = || vec![family(&one, "exports", &[&export(1, 3, "f")])];
        // Normalized: a blob re-published under another id compares equal.
        assert!(equal(
            base(),
            vec![family(&renumbered, "exports", &[&export(7, 3, "f")])]
        ));
        // Detected, one cell at a time.
        for (why, other) in [
            ("a value", family(&one, "exports", &[&export(1, 3, "g")])),
            ("a dense id", family(&one, "exports", &[&export(1, 4, "f")])),
            (
                "a blob id naming other content",
                family(&one, "exports", &[&export(2, 3, "f")]),
            ),
            (
                "a blob sentinel",
                family(&one, "exports", &[&export(0, 3, "f")]),
            ),
        ] {
            assert!(!equal(base(), vec![other]), "{why} must be a difference");
        }
        // A staged TEMP relation: byte coordinates compare as they are.
        let scope = |start: i64| {
            LogicalRelation::new(
                "cr_scopes",
                vec![
                    "blob_id".into(),
                    "scope_ordinal".into(),
                    "start_byte".into(),
                    "end_byte".into(),
                ],
                vec![vec![
                    translate_cell(
                        "cr_scopes",
                        "blob_id",
                        Value::Integer(1),
                        &mut BlobNames::new(&one),
                    )
                    .unwrap(),
                    translate_cell(
                        "cr_scopes",
                        "scope_ordinal",
                        Value::Integer(0),
                        &mut BlobNames::new(&one),
                    )
                    .unwrap(),
                    translate_cell(
                        "cr_scopes",
                        "start_byte",
                        Value::Integer(start),
                        &mut BlobNames::new(&one),
                    )
                    .unwrap(),
                    translate_cell(
                        "cr_scopes",
                        "end_byte",
                        Value::Integer(90),
                        &mut BlobNames::new(&one),
                    )
                    .unwrap(),
                ]],
            )
        };
        assert!(equal(vec![scope(10)], vec![scope(10)]));
        assert!(
            !equal(vec![scope(10)], vec![scope(11)]),
            "a byte coordinate"
        );
    }

    #[test]
    fn parity_normalizes_json_and_detects_a_changed_leaf() {
        let one = blob_table(&[(1, "aa"), (2, "bb")]);
        let renumbered = blob_table(&[(7, "aa"), (9, "bb")]);
        let gap = |conn: &Connection, detail: &str| {
            vec![family(
                conn,
                "gaps",
                &[&[
                    ("gap_kind", text("unresolved_import")),
                    ("subject", text("m")),
                    ("detail", text(detail)),
                ]],
            )]
        };
        let base = || gap(&one, r#"{"member_blob":1,"reason":"x","n":9}"#);
        // Key order and a blob re-published under another id are not differences.
        assert!(equal(
            base(),
            gap(&one, r#"{"n":9,"reason":"x","member_blob":1}"#)
        ));
        assert!(equal(
            base(),
            gap(&renumbered, r#"{"member_blob":7,"reason":"x","n":9}"#)
        ));
        // A value leaf, a blob leaf naming other content, and a text value are.
        assert!(!equal(
            base(),
            gap(&one, r#"{"member_blob":1,"reason":"x","n":8}"#)
        ));
        assert!(!equal(
            base(),
            gap(&one, r#"{"member_blob":2,"reason":"x","n":9}"#)
        ));
        assert!(!equal(
            base(),
            gap(&one, r#"{"member_blob":1,"reason":"y","n":9}"#)
        ));
    }

    #[test]
    fn surrogates_compare_by_the_row_they_point_at() {
        let conn = blob_table(&[]);
        let decision = |gap: i64, subject: &str| {
            [
                ("gap_id", Value::Integer(gap)),
                ("gap_kind", text("open_export_inventory")),
                ("subject", text(subject)),
                ("module_path", text("crate")),
                ("detail", text("{}")),
                ("equal_ordinal", Value::Integer(0)),
            ]
        };
        let blocker = |name: &str| [("module_path", text("crate")), ("name", text(name))];
        let origin = |ordinal: i64, gap: i64| {
            [
                ("blocker_row_ordinal", Value::Integer(ordinal)),
                ("gap_id", Value::Integer(gap)),
            ]
        };
        let side = |first: i64, second: i64, points_at: i64, ordinal: i64| {
            vec![
                family(
                    &conn,
                    "binding_inventory_decisions",
                    &[&decision(first, "a"), &decision(second, "b")],
                ),
                family(&conn, "binding_blockers", &[&blocker("x"), &blocker("y")]),
                family(
                    &conn,
                    "binding_blocker_origins",
                    &[&origin(ordinal, points_at)],
                ),
            ]
        };
        // Gap rowids are attempt-local: renumbering them everywhere is equal.
        assert!(equal(side(1, 2, 1, 0), side(5, 6, 5, 0)));
        // The origin pointing at the other gap, or the other blocker, is not.
        assert!(!equal(side(1, 2, 1, 0), side(1, 2, 2, 0)), "another gap");
        assert!(
            !equal(side(1, 2, 1, 0), side(1, 2, 1, 1)),
            "another blocker"
        );
    }

    #[test]
    fn gap_origins_distinguish_equal_ordinals_with_different_details() {
        let conn = blob_table(&[]);
        let decision = |id, detail: &str| {
            [
                ("gap_id", Value::Integer(id)),
                ("gap_kind", text("open_export_inventory")),
                ("subject", text("same")),
                ("module_path", text("crate")),
                ("detail", text(detail)),
                ("equal_ordinal", Value::Integer(0)),
            ]
        };
        let side = |first, second, target| {
            vec![
                family(
                    &conn,
                    "binding_inventory_decisions",
                    &[
                        &decision(first, r#"{"reason":"a"}"#),
                        &decision(second, r#"{"reason":"b"}"#),
                    ],
                ),
                family(&conn, "binding_blockers", &[&[("name", text("blocker"))]]),
                family(
                    &conn,
                    "binding_blocker_origins",
                    &[&[
                        ("blocker_row_ordinal", Value::Integer(0)),
                        ("gap_id", Value::Integer(target)),
                    ]],
                ),
            ]
        };
        assert!(equal(side(1, 2, 1), side(5, 6, 5)));
        assert!(!equal(side(1, 2, 1), side(1, 2, 2)));
    }

    #[test]
    fn the_digest_is_order_independent_and_counts_multiplicity() {
        let row = |name: &str| vec![Cell::Text(name.to_owned()), Cell::Int(1)];
        let digest = |rows: &[Vec<Cell>]| {
            let mut digest = MultisetDigest::default();
            for row in rows {
                digest.add(row);
            }
            digest
        };
        let forward = digest(&[row("a"), row("b"), row("a")]);
        assert_eq!(forward, digest(&[row("a"), row("a"), row("b")]));
        assert_ne!(forward, digest(&[row("a"), row("b")]), "multiplicity");
        assert_ne!(forward, digest(&[row("a"), row("b"), row("b")]), "a row");
        assert_ne!(
            digest(&[vec![Cell::Int(1), Cell::Null]]),
            digest(&[vec![Cell::Null, Cell::Int(1)]]),
            "cell position"
        );
        assert_eq!(forward.rows, 3);
    }

    /// A test's switch applies to one workspace and consumer only.
    #[test]
    fn a_test_scope_covers_only_its_own_consumer() {
        let dir = tempfile::tempdir().unwrap();
        let mine = super::super::super::super::WorkspaceId::for_root(dir.path());
        let other = super::super::super::super::WorkspaceId::for_root(&dir.path().join("other"));
        let manifest = std::path::Path::new("Cargo.toml");
        let target_root = std::path::Path::new("src/lib.rs");
        let key = crate::analyzer::store::rust_crates::crate_key_parts(
            manifest,
            "lib",
            "mine",
            target_root,
        );
        let other_key = crate::analyzer::store::rust_crates::crate_key_parts(
            manifest,
            "lib",
            "other",
            target_root,
        );
        let guard = scope_for_test(
            dir.path(),
            manifest,
            "mine",
            target_root,
            VerifyMode::Every(NonZeroU64::MIN),
            None,
        );
        assert!(sampled(&mine, &key));
        assert!(!sampled(&other, &key));
        assert!(!sampled(&mine, &other_key));
        drop(guard);
        assert!(!sampled(&mine, &key));
    }
}
